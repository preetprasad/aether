//! Aether MVP 2.5: local-only interactive desktop with cancellable P2P engine.
//! Native functions delegate to the same pinned-contact / Olm / SQLCipher
//! implementation as the CLI. No hosted directory, relay, telemetry or CDN.
use aether_core::ContactCard;
use aether_peer::{
    authenticate_discovered_peer, benchmark_authenticated_peer, flush_ratchet_for,
    prepare_ratchet_prekeys, ratchet_outbound_until, serve_tcp_until, Profile,
};
use aether_ratchet::{RatchetStore, MAX_RATCHET_PLAINTEXT};
use serde::Serialize;
use std::{
    net::SocketAddr,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tauri::State;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use zeroize::Zeroizing;

#[derive(Default)]
struct SessionState {
    inner: Mutex<UnlockedSession>,
}
#[derive(Default)]
struct UnlockedSession {
    epoch: u64,
    profile: Option<Profile>,
    peer_service: Option<PeerService>,
    /// Cancels any ongoing on-demand timing probe when the device locks.
    benchmark_cancel: Option<watch::Sender<bool>>,
}

/// One daemon per unlocked desktop profile. No detached listeners: the
/// JoinHandle and cancellation sender are owned by the lockable desktop state.
struct PeerService {
    address: SocketAddr,
    cancel: watch::Sender<bool>,
    task: JoinHandle<Result<(), String>>,
}

#[derive(Debug, Serialize)]
struct PeerServiceStatus {
    running: bool,
    address: Option<String>,
    auto_retry: bool,
}

async fn finish_service(mut peer: PeerService) {
    let _ = peer.cancel.send(true);
    // Normal stop drains active connections. A bounded wait prevents a hung
    // worker from retaining identity keys after the user presses Lock.
    if tokio::time::timeout(Duration::from_secs(3), &mut peer.task)
        .await
        .is_err()
    {
        peer.task.abort();
        let _ = peer.task.await;
    }
}

/// Invalidate the profile epoch BEFORE waiting for shutdown, so overlapping
/// frontend reads cannot publish results from an old unlocked profile.
async fn terminate_session(state: &SessionState) -> Result<u64, String> {
    let (epoch, peer_service) = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "Session lock unavailable".to_string())?;
        guard.epoch = guard.epoch.wrapping_add(1);
        if let Some(cancel) = guard.benchmark_cancel.take() {
            let _ = cancel.send(true);
        }
        guard.profile = None;
        (guard.epoch, guard.peer_service.take())
    };
    if let Some(peer) = peer_service {
        finish_service(peer).await;
    }
    Ok(epoch)
}

async fn stop_service(state: &SessionState) -> Result<(), String> {
    let service = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "Session lock unavailable".to_string())?;
        guard.peer_service.take()
    };
    if let Some(peer) = service {
        finish_service(peer).await;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct Overview {
    schema: &'static str,
    identity_fingerprint: String,
    queued: i64,
    delivered: i64,
    received: i64,
    sqlcipher_checked: bool,
}
#[derive(Debug, Serialize)]
struct InboxEntry {
    message_id: String,
    sender_id: String,
    plaintext: String,
    sent_at_ms: u64,
}
#[derive(Debug, Serialize)]
struct ContactEntry {
    fingerprint: String,
}
#[derive(Debug, Serialize)]
struct OutboxEntry {
    message_id: String,
    recipient_id: String,
    status: String,
    sent_at_ms: u64,
}
#[derive(Debug, Serialize)]
struct QueuedMessage {
    message_id: String,
    status: &'static str,
}
#[derive(Debug, Serialize)]
struct DeliveryResult {
    delivered: usize,
    remaining_total: usize,
    attempt_ms: u64,
}
#[derive(Debug, Serialize)]
struct PeerRouteStatus {
    schema: &'static str,
    configured: bool,
    address: Option<String>,
    /// Deliberately NOT a reachability test: network/handshake state can change.
    reachability: &'static str,
}

#[derive(Debug, Serialize)]
struct PeerProbeStatus {
    schema: &'static str,
    /// authenticated, not_verified, or unconfigured; transient observation only.
    result: &'static str,
    address: Option<String>,
    /// Total TCP-connect + signed challenge/proof round-trip (NOT delivery latency).
    rtt_ms: Option<u64>,
}

impl PeerProbeStatus {
    fn new(result: &'static str, address: Option<String>) -> Self {
        Self {
            schema: "aether.desktop.peer-probe.v1",
            result,
            address,
            rtt_ms: None,
        }
    }
}

fn overview_for(profile: &Profile) -> Result<Overview, String> {
    let store = RatchetStore::open(profile.dir(), profile.identity())
        .map_err(|_| "Cannot open encrypted message database".to_string())?;
    store
        .audit()
        .map_err(|_| "Local database integrity check failed".to_string())?;
    let (queued, delivered, received) = store
        .counts()
        .map_err(|_| "Cannot read local message counts".to_string())?;
    Ok(Overview {
        schema: "aether.desktop.overview.v1",
        identity_fingerprint: profile
            .card()
            .map_err(|_| "Invalid identity".to_string())?
            .id,
        queued,
        delivered,
        received,
        sqlcipher_checked: true,
    })
}
fn current_profile(state: &SessionState) -> Result<(Profile, u64), String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| "Session lock unavailable".to_string())?;
    Ok((
        guard
            .profile
            .as_ref()
            .cloned()
            .ok_or_else(|| "Unlock a local profile first".to_string())?,
        guard.epoch,
    ))
}
fn require_epoch(state: &SessionState, epoch: u64) -> Result<(), String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch || guard.profile.is_none() {
        Err("Profile was locked or switched".to_string())
    } else {
        Ok(())
    }
}

#[tauri::command]
async fn unlock_profile(
    state: State<'_, SessionState>,
    profile_path: String,
    passphrase: String,
) -> Result<Overview, String> {
    let epoch = terminate_session(&state).await?;
    if profile_path.is_empty() || profile_path.len() > 4096 || passphrase.len() > 4096 {
        return Err("Invalid profile path or passphrase".into());
    }
    let profile = tauri::async_runtime::spawn_blocking(move || {
        let passphrase = Zeroizing::new(passphrase);
        Profile::load(Path::new(&profile_path), passphrase.as_str())
    })
    .await
    .map_err(|_| "Local profile unlock task failed".to_string())?
    .map_err(|_| "Unable to unlock profile; check path, permissions and passphrase".to_string())?;
    let snapshot = overview_for(&profile)?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch {
        return Err("Unlock was cancelled".into());
    }
    let (cancel, _) = watch::channel(false);
    guard.benchmark_cancel = Some(cancel);
    guard.profile = Some(profile);
    Ok(snapshot)
}
#[tauri::command]
async fn lock_profile(state: State<'_, SessionState>) -> Result<(), String> {
    terminate_session(&state).await.map(|_| ())
}

/// Explicit opt-in: bind to localhost by default. Binding 0.0.0.0 exposes a
/// direct listener on reachable interfaces but still authenticates pinned peers.
/// Bind before committing worker state to make startup errors visible to UI.
#[tauri::command]
async fn start_p2p(
    state: State<'_, SessionState>,
    bind: String,
    poll_ms: u64,
) -> Result<PeerServiceStatus, String> {
    let address: SocketAddr = bind
        .parse()
        .map_err(|_| "Enter a numeric IP:port for the local listener".to_string())?;
    if address.port() == 0 {
        return Err("Local listener port cannot be zero".into());
    }
    if !(100..=60_000).contains(&poll_ms) {
        return Err("Retry interval must be between 100 and 60000 milliseconds".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    // A completed worker is not a live service. Join it before restarting,
    // otherwise a previous transient error prevents the GUI from recovering.
    let previous = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "Session lock unavailable".to_string())?;
        if guard.epoch != epoch {
            return Err("Profile changed during startup".into());
        }
        if guard
            .peer_service
            .as_ref()
            .is_some_and(|p| !p.task.is_finished())
        {
            return Err("P2P engine already running".into());
        }
        guard.peer_service.take()
    };
    if let Some(previous) = previous {
        finish_service(previous).await;
    }
    // A failed port reservation does not start an outgoing worker.
    let listener = TcpListener::bind(address).await.map_err(|_| {
        "Cannot bind listener (address in use or not assigned to this device)".to_string()
    })?;
    let (cancel, rx) = watch::channel(false);
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch || guard.profile.is_none() {
        return Err("Profile was locked or switched before listener startup".into());
    }
    if guard.peer_service.is_some() {
        return Err("P2P engine already configured: stop it before starting again".into());
    }
    let task = tokio::spawn(async move {
        let incoming = serve_tcp_until(profile.clone(), listener, rx.clone());
        let outgoing = ratchet_outbound_until(profile, Duration::from_millis(poll_ms), rx);
        tokio::select! {
            incoming_result = incoming => incoming_result.map_err(|_| "Direct TCP listener stopped".to_string()),
            outgoing_result = outgoing => outgoing_result.map_err(|_| "Local retry worker stopped".to_string()),
        }
    });
    guard.peer_service = Some(PeerService {
        address,
        cancel,
        task,
    });
    Ok(PeerServiceStatus {
        running: true,
        address: Some(address.to_string()),
        auto_retry: true,
    })
}

#[tauri::command]
async fn stop_p2p(state: State<'_, SessionState>) -> Result<PeerServiceStatus, String> {
    stop_service(&state).await?;
    Ok(PeerServiceStatus {
        running: false,
        address: None,
        auto_retry: false,
    })
}

#[tauri::command]
fn p2p_status(state: State<'_, SessionState>) -> Result<PeerServiceStatus, String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| "Session lock unavailable".to_string())?;
    if guard.profile.is_none() {
        return Err("Unlock a local profile first".into());
    }
    let service = guard.peer_service.as_ref();
    let running = service.is_some_and(|p| !p.task.is_finished());
    Ok(PeerServiceStatus {
        running,
        address: if running {
            service.map(|p| p.address.to_string())
        } else {
            None
        },
        auto_retry: running,
    })
}
#[tauri::command]
async fn get_overview(state: State<'_, SessionState>) -> Result<Overview, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || overview_for(&profile))
        .await
        .map_err(|_| "Local status task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_recent_inbox(state: State<'_, SessionState>) -> Result<Vec<InboxEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        RatchetStore::open(profile.dir(), profile.identity())
            .map_err(|_| "Cannot open encrypted database".to_string())?
            .recent_inbox_timeline(50)
            .map(|rows| {
                rows.into_iter()
                    .map(
                        |(message_id, sender_id, plaintext, sent_at_ms)| InboxEntry {
                            message_id,
                            sender_id,
                            plaintext,
                            sent_at_ms,
                        },
                    )
                    .collect()
            })
            .map_err(|_| "Could not read local inbox".to_string())
    })
    .await
    .map_err(|_| "Local inbox task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_recent_outbox(state: State<'_, SessionState>) -> Result<Vec<OutboxEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        RatchetStore::open(profile.dir(), profile.identity())
            .map_err(|_| "Cannot open encrypted database".to_string())?
            .recent_outbox_timeline(50)
            .map(|rows| {
                rows.into_iter()
                    .map(
                        |(message_id, recipient_id, status, sent_at_ms)| OutboxEntry {
                            message_id,
                            recipient_id,
                            status,
                            sent_at_ms,
                        },
                    )
                    .collect()
            })
            .map_err(|_| "Could not read local outbox".to_string())
    })
    .await
    .map_err(|_| "Local outbox task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_contacts(state: State<'_, SessionState>) -> Result<Vec<ContactEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        profile
            .pinned_contacts()
            .map(|cards| {
                cards
                    .into_iter()
                    .map(|c| ContactEntry { fingerprint: c.id })
                    .collect()
            })
            .map_err(|_| "Cannot read trusted contacts".to_string())
    })
    .await
    .map_err(|_| "Contact list task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn import_contact(
    state: State<'_, SessionState>,
    card_json: String,
    expected_fingerprint: String,
) -> Result<(), String> {
    if card_json.len() > 16 * 1024 || card_json.is_empty() {
        return Err("Contact card must be a nonempty JSON document under 16 KiB".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let card: ContactCard = serde_json::from_str(&card_json)
            .map_err(|_| "Invalid contact card JSON".to_string())?;
        profile
            .add_verified_contact(&card, &expected_fingerprint)
            .map_err(|_| {
                "Contact card rejected: verify its signature and fingerprint separately".to_string()
            })
    })
    .await
    .map_err(|_| "Contact import task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(())
}
#[tauri::command]
async fn set_direct_route(
    state: State<'_, SessionState>,
    recipient_id: String,
    address: String,
) -> Result<(), String> {
    // Numeric LAN/LAN-reachable socket only. Never resolve remote hostnames or
    // contact a key directory when configuring local peer endpoints.
    let socket: SocketAddr = address
        .parse()
        .map_err(|_| "Enter a numeric IP:port address".to_string())?;
    if socket.port() == 0 {
        return Err("Destination port must be nonzero".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        profile
            .contact(&recipient_id)
            .map_err(|_| "Verify contact before saving a route".to_string())?;
        profile
            .store()
            .and_then(|db| db.upsert_route(&recipient_id, "desktop-tcp", "tcp", &address, 10))
            .map_err(|_| "Cannot save encrypted local peer route".to_string())
    })
    .await
    .map_err(|_| "Route task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(())
}
/// Read local route configuration, not network reachability. The UI must
/// never label a configured address "online" or "connected".
#[tauri::command]
async fn get_peer_route_status(
    state: State<'_, SessionState>,
    recipient_id: String,
) -> Result<PeerRouteStatus, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        profile
            .contact(&recipient_id)
            .map_err(|_| "Contact must be independently verified".to_string())?;
        let route = profile
            .store()
            .and_then(|db| db.routes_for(&recipient_id))
            .map_err(|_| "Cannot read local route configuration".to_string())?
            .into_iter()
            .find(|r| r.scheme == "tcp");
        Ok::<PeerRouteStatus, String>(PeerRouteStatus {
            schema: "aether.desktop.peer-route.v1",
            configured: route.is_some(),
            address: route.map(|r| r.address),
            reachability: "not_checked",
        })
    })
    .await
    .map_err(|_| "Local route task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}

/// On-demand authenticated reachability test. Only a pinned peer can satisfy
/// its fresh Ed25519 challenge; success is a point-in-time proof, not a
/// subscription to presence. No message payload, mailbox or relay is used.
/// Timeouts cover the entire handshake, including a connected silent peer.
async fn probe_trusted_peer(
    profile: Profile,
    recipient_id: String,
) -> Result<PeerProbeStatus, String> {
    let lookup = profile.clone();
    let (pinned, endpoint) = tauri::async_runtime::spawn_blocking(move || {
        let pinned = lookup
            .contact(&recipient_id)
            .map_err(|_| "Contact must be independently verified".to_string())?;
        let address = lookup
            .store()
            .and_then(|db| db.routes_for(&recipient_id))
            .map_err(|_| "Cannot read local peer route".to_string())?
            .into_iter()
            .find(|r| r.scheme == "tcp")
            .map(|r| r.address);
        Ok::<_, String>((pinned, address))
    })
    .await
    .map_err(|_| "Local peer lookup task failed".to_string())??;
    let Some(address) = endpoint else {
        return Ok(PeerProbeStatus::new("unconfigured", None));
    };
    // Treat malformed persisted addresses as unverified rather than resolving
    // arbitrary hostnames, contacting a directory, or trusting stored state.
    let Ok(socket) = address.parse::<SocketAddr>() else {
        return Ok(PeerProbeStatus::new("not_verified", Some(address)));
    };
    let started = Instant::now();
    let authenticated = matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            authenticate_discovered_peer(&profile, &pinned, socket),
        )
        .await,
        Ok(Ok(()))
    );
    let mut status = PeerProbeStatus::new(
        if authenticated {
            "authenticated"
        } else {
            "not_verified"
        },
        Some(address),
    );
    if authenticated {
        status.rtt_ms = Some(started.elapsed().as_millis() as u64);
    }
    Ok(status)
}

#[tauri::command]
async fn probe_peer(
    state: State<'_, SessionState>,
    recipient_id: String,
) -> Result<PeerProbeStatus, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = probe_trusted_peer(profile, recipient_id).await?;
    // Do not return an identity/address observation after Lock/profile switch.
    require_epoch(&state, epoch)?;
    Ok(result)
}

/// Opt-in local measurement. Does not transmit message bodies or expose keys.
/// Samples use fresh signed challenges; never label these timings "delivery".
#[tauri::command]
async fn benchmark_peer(
    state: State<'_, SessionState>,
    recipient_id: String,
    samples: u8,
) -> Result<aether_metrics::ProbeBenchmarkReport, String> {
    if samples == 0 || samples > 20 {
        return Err("Use 1–20 probe samples".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    let lookup = profile.clone();
    let (pinned, socket) = tauri::async_runtime::spawn_blocking(move || {
        let pinned = lookup
            .contact(&recipient_id)
            .map_err(|_| "Contact not independently verified".to_string())?;
        let address = lookup
            .store()
            .and_then(|db| db.routes_for(&recipient_id))
            .map_err(|_| "Cannot read local routes".to_string())?
            .into_iter()
            .find(|r| r.scheme == "tcp")
            .map(|r| r.address)
            .ok_or("No direct TCP route configured")?;
        let socket: SocketAddr = address
            .parse()
            .map_err(|_| "Direct route must be a numeric IP:port".to_string())?;
        Ok::<_, String>((pinned, socket))
    })
    .await
    .map_err(|_| "Local contact lookup task failed".to_string())??;
    // A profile lock actively cancels the benchmark future and drops its copy
    // of the unlocked identity instead of merely hiding an eventual UI result.
    let mut cancel = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "Session lock unavailable".to_string())?;
        if guard.epoch != epoch {
            return Err("Profile switched before benchmark".into());
        }
        guard
            .benchmark_cancel
            .as_ref()
            .ok_or("Benchmark cancellation unavailable")?
            .subscribe()
    };
    let report = tokio::select! {
        result = benchmark_authenticated_peer(&profile, &pinned, socket, samples) => {
            result.map_err(|_| "Authenticated probe benchmark failed".to_string())?
        },
        _ = async {
            loop {
                if *cancel.borrow() { break; }
                if cancel.changed().await.is_err() { break; }
            }
        } => return Err("Profile locked; probe benchmark cancelled".into()),
    };
    require_epoch(&state, epoch)?; // Lock/profile swap cancels publishing stale results.
    Ok(report)
}

#[tauri::command]
async fn queue_ratchet_message(
    state: State<'_, SessionState>,
    recipient_id: String,
    plaintext: String,
) -> Result<QueuedMessage, String> {
    if plaintext.is_empty() || plaintext.len() > MAX_RATCHET_PLAINTEXT {
        return Err("Message must contain 1–2048 UTF-8 bytes".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    let pinned = profile
        .contact(&recipient_id)
        .map_err(|_| "Contact is not verified".to_string())?;
    // Online: refresh signed prekeys directly over Noise if needed. Offline:
    // continue only with a previously authenticated usable key/session.
    prepare_ratchet_prekeys(&profile, &pinned, None)
        .await
        .map_err(|_| {
            "Cannot prepare secure messaging: a verified peer prekey is required".to_string()
        })?;
    require_epoch(&state, epoch)?; // Prevent queuing after a lock during network bootstrap.
    let packet = tauri::async_runtime::spawn_blocking(move || {
        let mut store = RatchetStore::open(profile.dir(), profile.identity())?;
        store.queue_with_cached_prekey(
            profile.identity(),
            &pinned,
            &plaintext,
            aether_peer::unix_time_ms()?,
        )
    })
    .await
    .map_err(|_| "Local send task failed".to_string())?
    .map_err(|_| "Could not persist encrypted message locally".to_string())?;
    require_epoch(&state, epoch)?;
    Ok(QueuedMessage {
        message_id: packet.message_id,
        status: "queued",
    })
}
#[tauri::command]
async fn deliver_ratchet_now(
    state: State<'_, SessionState>,
    recipient_id: String,
) -> Result<DeliveryResult, String> {
    let (profile, epoch) = current_profile(&state)?;
    let pinned = profile
        .contact(&recipient_id)
        .map_err(|_| "Contact is not verified".to_string())?;
    let started = Instant::now();
    let (delivered, remaining_total) = flush_ratchet_for(&profile, &pinned, None)
        .await
        .map_err(|_| "Direct delivery failed; message remains queued locally".to_string())?;
    require_epoch(&state, epoch)?;
    Ok(DeliveryResult {
        delivered,
        remaining_total,
        attempt_ms: started.elapsed().as_millis() as u64,
    })
}

/// Parse `AETHER_TOR_PROXY` (same variable and `IP:PORT` format as the CLI).
/// Unset or empty means no proxy; a malformed value is an error, never ignored.
fn parse_tor_proxy(value: Option<&str>) -> Result<Option<std::net::SocketAddr>, String> {
    match value.filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| "AETHER_TOR_PROXY must be IP:PORT".to_string()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Dial through Tor when configured; without it the transport still fails
    // closed for non-local addresses.
    let proxy = parse_tor_proxy(std::env::var("AETHER_TOR_PROXY").ok().as_deref())
        .expect("invalid AETHER_TOR_PROXY");
    if let Some(proxy) = proxy {
        aether_transport::proxy::set_tor_proxy(proxy).expect("cannot set Tor proxy");
    }
    aether_session::set_allow_classic_transport(
        std::env::var("AETHER_ALLOW_CLASSIC_TRANSPORT").is_ok_and(|v| v == "1"),
    );
    tauri::Builder::default()
        .manage(SessionState::default())
        .invoke_handler(tauri::generate_handler![
            unlock_profile,
            lock_profile,
            get_overview,
            get_recent_inbox,
            get_recent_outbox,
            get_contacts,
            import_contact,
            set_direct_route,
            queue_ratchet_message,
            deliver_ratchet_now,
            start_p2p,
            stop_p2p,
            p2p_status,
            get_peer_route_status,
            probe_peer,
            benchmark_peer,
        ])
        .run(tauri::generate_context!())
        .expect("Aether desktop window failed to start");
}

#[cfg(test)]
mod desktop_service_tests {
    use super::*;
    // tempfile >= 3.2x creates 0755 dirs; profiles require 0700.
    fn tempdir() -> std::io::Result<tempfile::TempDir> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
        }
        #[cfg(not(unix))]
        tempfile::tempdir()
    }

    #[test]
    fn tor_proxy_env_parses_or_fails() {
        assert_eq!(parse_tor_proxy(None), Ok(None));
        assert_eq!(parse_tor_proxy(Some("")), Ok(None));
        assert_eq!(
            parse_tor_proxy(Some("127.0.0.1:9050")),
            Ok(Some("127.0.0.1:9050".parse().unwrap()))
        );
        assert!(parse_tor_proxy(Some("localhost")).is_err());
    }

    #[tokio::test]
    async fn probe_requires_verified_contact_and_saved_route() {
        let base = tempdir().unwrap();
        let alice =
            Profile::init(&base.path().join("alice"), "test passphrase for desktop").unwrap();
        let bob = Profile::init(&base.path().join("bob"), "test passphrase for desktop").unwrap();
        let card = bob.card().unwrap();
        alice.add_verified_contact(&card, &card.id).unwrap();
        let result = probe_trusted_peer(alice.clone(), card.id.clone())
            .await
            .unwrap();
        assert_eq!(result.result, "unconfigured");
        assert!(probe_trusted_peer(alice, "not-pinned".into())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn probe_rejects_an_unproven_endpoint_and_authenticates_real_peer() {
        let base = tempdir().unwrap();
        let alice =
            Profile::init(&base.path().join("alice"), "test passphrase for desktop").unwrap();
        let bob = Profile::init(&base.path().join("bob"), "test passphrase for desktop").unwrap();
        let alice_card = alice.card().unwrap();
        let bob_card = bob.card().unwrap();
        alice.add_verified_contact(&bob_card, &bob_card.id).unwrap();
        bob.add_verified_contact(&alice_card, &alice_card.id)
            .unwrap();

        // A reachable socket without the pinned signing key is NOT online.
        let impostor = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let impostor_addr = impostor.local_addr().unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(
                &bob_card.id,
                "desktop-tcp",
                "tcp",
                &impostor_addr.to_string(),
                10,
            )
            .unwrap();
        let false_proof = probe_trusted_peer(alice.clone(), bob_card.id.clone())
            .await
            .unwrap();
        assert_eq!(false_proof.result, "not_verified");
        drop(impostor);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(&bob_card.id, "desktop-tcp", "tcp", &addr.to_string(), 10)
            .unwrap();
        let receiver = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = aether_peer::receive_connection(tcp, &bob).await;
        });
        let proof = probe_trusted_peer(alice, bob_card.id.clone())
            .await
            .unwrap();
        assert_eq!(proof.result, "authenticated");
        assert!(proof.rtt_ms.is_some());
        receiver.await.unwrap();
    }

    #[tokio::test]
    async fn locking_invalidates_epoch_and_drops_profile() {
        let dir = tempdir().unwrap();
        let state = SessionState::default();
        let profile = Profile::init(dir.path(), "test-password").unwrap();
        {
            let mut guard = state.inner.lock().unwrap();
            guard.profile = Some(profile);
        }
        let before = current_profile(&state).unwrap().1;
        terminate_session(&state).await.unwrap();
        assert!(current_profile(&state).is_err());
        assert!(require_epoch(&state, before).is_err());
    }
}
