//! Aether MVP 2.4: local-only interactive desktop bridge.
//! Native functions delegate to the same pinned-contact / Olm / SQLCipher
//! implementation as the CLI. No hosted directory, relay, telemetry or CDN.
use aether_core::ContactCard;
use aether_peer::{prepare_ratchet_prekeys, flush_ratchet_for, Profile};
use aether_ratchet::{RatchetStore, MAX_RATCHET_PLAINTEXT};
use serde::Serialize;
use std::{net::SocketAddr, path::Path, sync::Mutex};
use tokio::{net::TcpListener, task::JoinHandle};
use tauri::State;
use zeroize::Zeroizing;

#[derive(Default)]
struct SessionState { inner: Mutex<UnlockedSession> }
#[derive(Default)]
struct UnlockedSession {
    epoch: u64,
    profile: Option<Profile>,
    incoming: Option<JoinHandle<()>>,
    incoming_address: Option<String>,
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
struct InboxEntry { message_id: String, sender_id: String, plaintext: String }
#[derive(Debug, Serialize)]
struct ContactEntry { fingerprint: String }
#[derive(Debug, Serialize)]
struct OutboxEntry { message_id: String, recipient_id: String, status: String }
#[derive(Debug, Serialize)]
struct QueuedMessage { message_id: String, status: &'static str }
#[derive(Debug, Serialize)]
struct DeliveryResult { delivered: usize, remaining_total: usize }
#[derive(Debug, Serialize)]
struct ListenerStatus { running: bool, address: Option<String> }

fn overview_for(profile: &Profile) -> Result<Overview, String> {
    let store = RatchetStore::open(profile.dir(), profile.identity())
        .map_err(|_| "Cannot open encrypted message database".to_string())?;
    store.audit().map_err(|_| "Local database integrity check failed".to_string())?;
    let (queued, delivered, received) = store.counts()
        .map_err(|_| "Cannot read local message counts".to_string())?;
    Ok(Overview {
        schema: "aether.desktop.overview.v1",
        identity_fingerprint: profile.card().map_err(|_| "Invalid identity".to_string())?.id,
        queued, delivered, received, sqlcipher_checked: true,
    })
}
fn current_profile(state: &SessionState) -> Result<(Profile, u64), String> {
    let guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    Ok((guard.profile.as_ref().cloned()
        .ok_or_else(|| "Unlock a local profile first".to_string())?, guard.epoch))
}
fn require_epoch(state: &SessionState, epoch: u64) -> Result<(), String> {
    let guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch || guard.profile.is_none() {
        Err("Profile was locked or switched".to_string())
    } else { Ok(()) }
}
fn lock_state(state: &SessionState) -> Result<u64, String> {
    let mut guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    guard.epoch = guard.epoch.wrapping_add(1);
    if let Some(task) = guard.incoming.take() { task.abort(); }
    guard.incoming_address = None;
    guard.profile = None;
    Ok(guard.epoch)
}

#[tauri::command]
async fn unlock_profile(state: State<'_, SessionState>, profile_path: String, passphrase: String)
    -> Result<Overview, String>
{
    let epoch = lock_state(&state)?;
    if profile_path.is_empty() || profile_path.len() > 4096 || passphrase.len() > 4096 {
        return Err("Invalid profile path or passphrase".into());
    }
    let profile = tauri::async_runtime::spawn_blocking(move || {
        let passphrase = Zeroizing::new(passphrase);
        Profile::load(Path::new(&profile_path), passphrase.as_str())
    }).await.map_err(|_| "Local profile unlock task failed".to_string())?
      .map_err(|_| "Unable to unlock profile; check path, permissions and passphrase".to_string())?;
    let snapshot = overview_for(&profile)?;
    let mut guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch { return Err("Unlock was cancelled".into()); }
    guard.profile = Some(profile);
    Ok(snapshot)
}
#[tauri::command]
fn lock_profile(state: State<'_, SessionState>) -> Result<(), String> {
    lock_state(&state).map(|_| ())
}
#[tauri::command]
async fn get_overview(state: State<'_, SessionState>) -> Result<Overview, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || overview_for(&profile))
        .await.map_err(|_| "Local status task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_recent_inbox(state: State<'_, SessionState>) -> Result<Vec<InboxEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        RatchetStore::open(profile.dir(), profile.identity())
            .map_err(|_| "Cannot open encrypted database".to_string())?
            .recent_inbox_messages(50)
            .map(|rows| rows.into_iter().map(|(message_id, sender_id, plaintext)|
                InboxEntry { message_id, sender_id, plaintext }).collect())
            .map_err(|_| "Could not read local inbox".to_string())
    }).await.map_err(|_| "Local inbox task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_recent_outbox(state: State<'_, SessionState>) -> Result<Vec<OutboxEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        RatchetStore::open(profile.dir(), profile.identity())
            .map_err(|_| "Cannot open encrypted database".to_string())?
            .recent_outbox_status(50)
            .map(|rows| rows.into_iter().map(|(message_id, recipient_id, status)|
                OutboxEntry { message_id, recipient_id, status }).collect())
            .map_err(|_| "Could not read local outbox".to_string())
    }).await.map_err(|_| "Local outbox task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn get_contacts(state: State<'_, SessionState>) -> Result<Vec<ContactEntry>, String> {
    let (profile, epoch) = current_profile(&state)?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        profile.pinned_contacts()
            .map(|cards| cards.into_iter().map(|c| ContactEntry { fingerprint: c.id }).collect())
            .map_err(|_| "Cannot read trusted contacts".to_string())
    }).await.map_err(|_| "Contact list task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(result)
}
#[tauri::command]
async fn import_contact(
    state: State<'_, SessionState>, card_json: String, expected_fingerprint: String,
) -> Result<(), String> {
    if card_json.len() > 16 * 1024 || card_json.is_empty() {
        return Err("Contact card must be a nonempty JSON document under 16 KiB".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let card: ContactCard = serde_json::from_str(&card_json)
            .map_err(|_| "Invalid contact card JSON".to_string())?;
        profile.add_verified_contact(&card, &expected_fingerprint)
            .map_err(|_| "Contact card rejected: verify its signature and fingerprint separately".to_string())
    }).await.map_err(|_| "Contact import task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(())
}
#[tauri::command]
async fn set_direct_route(
    state: State<'_, SessionState>, recipient_id: String, address: String,
) -> Result<(), String> {
    // Numeric LAN/LAN-reachable socket only. Never resolve remote hostnames or
    // contact a key directory when configuring local peer endpoints.
    let socket: SocketAddr = address.parse().map_err(|_| "Enter a numeric IP:port address".to_string())?;
    if socket.port() == 0 { return Err("Destination port must be nonzero".into()); }
    let (profile, epoch) = current_profile(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        profile.contact(&recipient_id).map_err(|_| "Verify contact before saving a route".to_string())?;
        profile.store().and_then(|db| db.upsert_route(&recipient_id, "desktop-tcp", "tcp", &address, 10))
            .map_err(|_| "Cannot save encrypted local peer route".to_string())
    }).await.map_err(|_| "Route task failed".to_string())??;
    require_epoch(&state, epoch)?;
    Ok(())
}
#[tauri::command]
async fn queue_ratchet_message(
    state: State<'_, SessionState>, recipient_id: String, plaintext: String,
) -> Result<QueuedMessage, String> {
    if plaintext.is_empty() || plaintext.as_bytes().len() > MAX_RATCHET_PLAINTEXT {
        return Err("Message must contain 1–2048 UTF-8 bytes".into());
    }
    let (profile, epoch) = current_profile(&state)?;
    let pinned = profile.contact(&recipient_id).map_err(|_| "Contact is not verified".to_string())?;
    // Online: refresh signed prekeys directly over Noise if needed. Offline:
    // continue only with a previously authenticated usable key/session.
    prepare_ratchet_prekeys(&profile, &pinned, None).await
        .map_err(|_| "Cannot prepare secure messaging: a verified peer prekey is required".to_string())?;
    require_epoch(&state, epoch)?; // Prevent queuing after a lock during network bootstrap.
    let packet = tauri::async_runtime::spawn_blocking(move || {
        let mut store = RatchetStore::open(profile.dir(), profile.identity())?;
        store.queue_with_cached_prekey(profile.identity(), &pinned, &plaintext,
            aether_peer::unix_time_ms()?)
    }).await.map_err(|_| "Local send task failed".to_string())?
      .map_err(|_| "Could not persist encrypted message locally".to_string())?;
    require_epoch(&state, epoch)?;
    Ok(QueuedMessage { message_id: packet.message_id, status: "queued" })
}
#[tauri::command]
async fn deliver_ratchet_now(
    state: State<'_, SessionState>, recipient_id: String,
) -> Result<DeliveryResult, String> {
    let (profile, epoch) = current_profile(&state)?;
    let pinned = profile.contact(&recipient_id).map_err(|_| "Contact is not verified".to_string())?;
    let (delivered, remaining_total) = flush_ratchet_for(&profile, &pinned, None).await
        .map_err(|_| "Direct delivery failed; message remains queued locally".to_string())?;
    require_epoch(&state, epoch)?;
    Ok(DeliveryResult { delivered, remaining_total })
}

/// Starts only a direct listener on this desktop. No relay or background
/// account service is contacted. Binding occurs before reporting success.
#[tauri::command]
async fn start_listener(
    state: State<'_, SessionState>, bind: String,
) -> Result<ListenerStatus, String> {
    let socket: SocketAddr = bind.parse()
        .map_err(|_| "Enter a numeric local IP:port for the listener".to_string())?;
    if socket.port() == 0 { return Err("Listener port must be nonzero".into()); }
    let (profile, epoch) = current_profile(&state)?;
    {
        let guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
        if guard.incoming.as_ref().is_some_and(|task| !task.is_finished()) {
            return Err("An incoming listener is already running".into());
        }
    }
    let listener = TcpListener::bind(socket).await
        .map_err(|_| "Could not bind incoming TCP listener; check address or port".to_string())?;
    let bound = listener.local_addr().map_err(|_| "Could not read local bind address".to_string())?.to_string();
    let mut guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    if guard.epoch != epoch || guard.profile.is_none() { return Err("Profile was locked".into()); }
    if guard.incoming.as_ref().is_some_and(|task| !task.is_finished()) {
        return Err("An incoming listener is already running".into());
    }
    let task = tauri::async_runtime::spawn(async move {
        if let Err(error) = aether_peer::serve_listener(profile, listener).await {
            eprintln!("Aether direct listener stopped: {error:#}");
        }
    });
    guard.incoming = Some(task);
    guard.incoming_address = Some(bound.clone());
    Ok(ListenerStatus { running: true, address: Some(bound) })
}

#[tauri::command]
fn stop_listener(state: State<'_, SessionState>) -> Result<ListenerStatus, String> {
    let mut guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    if guard.profile.is_none() { return Err("Unlock a profile first".into()); }
    if let Some(task) = guard.incoming.take() { task.abort(); }
    guard.incoming_address = None;
    Ok(ListenerStatus { running: false, address: None })
}

#[tauri::command]
fn get_listener_status(state: State<'_, SessionState>) -> Result<ListenerStatus, String> {
    let mut guard = state.inner.lock().map_err(|_| "Session lock unavailable".to_string())?;
    if guard.profile.is_none() { return Err("Unlock a profile first".into()); }
    if guard.incoming.as_ref().is_some_and(|task| task.is_finished()) {
        guard.incoming.take();
        guard.incoming_address = None;
    }
    Ok(ListenerStatus {
        running: guard.incoming.is_some(),
        address: guard.incoming_address.clone(),
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(SessionState::default())
        .invoke_handler(tauri::generate_handler![
            unlock_profile, lock_profile, get_overview, get_recent_inbox,
            get_recent_outbox, get_contacts, import_contact, set_direct_route,
            queue_ratchet_message, deliver_ratchet_now,
            start_listener, stop_listener, get_listener_status,
        ])
        .run(tauri::generate_context!())
        .expect("Aether desktop window failed to start");
}
