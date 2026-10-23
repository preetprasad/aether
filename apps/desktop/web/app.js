"use strict";
// No client-side storage, external requests or remote rendering. Every IPC
// command is backed by the local Rust engine, never by a hosted service.
const $ = (id) => document.getElementById(id);
const api = () => {
  if (!window.__TAURI__?.core?.invoke) throw new Error("Open this interface in Aether's desktop application.");
  return window.__TAURI__.core.invoke;
};
let viewEpoch = 0;
let loadSequence = 0;
let routeSequence = 0;
let probeSequence = 0;
let benchmarkSequence = 0;
let serviceRunning = false;
let peerRouteConfigured = false;
let contacts = [], inbox = [], outbox = [];
const selectedPeer = () => $("peer-select").value;
const shortId = (id) => `${id.slice(0, 12)}…${id.slice(-8)}`;
const showError = (text) => { $("error").textContent = String(text || "Local operation failed"); $("error").classList.remove("hidden"); };
const clearError = () => { $("error").textContent = ""; $("error").classList.add("hidden"); };
const showNotice = (text) => { $("notice").textContent = String(text); $("notice").classList.remove("hidden"); };
const clearNotice = () => { $("notice").textContent = ""; $("notice").classList.add("hidden"); };
const validatedPeer = () => {
  const id = selectedPeer();
  if (!contacts.some(c => c.fingerprint === id)) throw new Error("Select an independently verified contact first.");
  return id;
};
const busy = async (control, fn) => {
  clearError(); clearNotice();
  control.disabled = true;
  try { await fn(); } catch (e) { showError(e); }
  finally {
    if (control.id === "start-p2p") control.disabled = serviceRunning || $("unlocked-panel").classList.contains("hidden");
    else if (control.id === "stop-p2p") control.disabled = !serviceRunning || $("unlocked-panel").classList.contains("hidden");
    else if (control.id === "probe-peer" || control.id === "benchmark-peer") {
      control.disabled = !peerRouteConfigured || !selectedPeer() || $("unlocked-panel").classList.contains("hidden");
    } else control.disabled = false;
  }
};
const empty = (text) => { const p = document.createElement("p"); p.className = "empty"; p.textContent = text; return p; };
const showLocked = () => {
  viewEpoch++; loadSequence++; routeSequence++; probeSequence++; benchmarkSequence++; serviceRunning = false; peerRouteConfigured = false;
  $("p2p-state").textContent = "Stopped · local keys are locked";
  $("peer-route-state").textContent = "Unlock and select a trusted contact.";
  $("peer-probe-state").textContent = "No authenticated connectivity check performed.";
  $("peer-bench-state").textContent = "No local probe benchmark performed.";
  $("probe-peer").disabled = true;
  $("benchmark-peer").disabled = true;
  $("start-p2p").disabled = true;
  $("stop-p2p").disabled = true;
  contacts = []; inbox = []; outbox = [];
  $("locked-panel").classList.remove("hidden");
  $("unlocked-panel").classList.add("hidden");
  $("lock").classList.add("hidden");
  $("fingerprint").textContent = "";
  ["queued", "delivered", "received"].forEach(id => { $(id).textContent = "—"; });
  ["compose", "contact-json", "contact-fingerprint", "peer-address", "secret"].forEach(id => { $(id).value = ""; });
  ["conversation", "contact-list", "peer-select"].forEach(id => $(id).replaceChildren());
  clearNotice();
};
const renderOverview = (data) => {
  if (data?.schema !== "aether.desktop.overview.v1") throw new Error("Unsupported local bridge schema");
  $("fingerprint").textContent = data.identity_fingerprint;
  $("queued").textContent = String(data.queued);
  $("delivered").textContent = String(data.delivered);
  $("received").textContent = String(data.received);
  $("health").textContent = data.sqlcipher_checked ? "Device-local SQLCipher integrity check passed" : "Local encryption status unavailable";
  $("locked-panel").classList.add("hidden");
  $("unlocked-panel").classList.remove("hidden");
  $("lock").classList.remove("hidden");
};
// The backend returns at most 50 recent entries per direction. This is a
// recent-message view, NOT a complete searchable conversation history.
const packetTime = item => {
  const time = Number(item.sent_at_ms);
  return Number.isSafeInteger(time) && time >= 0 && time <= 8640000000000000 ? time : 0;
};
const activityFor = id => {
  const activity = [
    ...inbox.filter(m => m.sender_id === id),
    ...outbox.filter(m => m.recipient_id === id),
  ];
  return {
    latest: activity.reduce((t, m) => Math.max(t, packetTime(m)), 0),
    pending: outbox.filter(m => m.recipient_id === id && m.status === "queued").length,
  };
};
const renderContacts = () => {
  const list = $("contact-list"); list.replaceChildren();
  const select = $("peer-select"); const wasSelected = select.value; select.replaceChildren();
  const option = document.createElement("option"); option.value=""; option.textContent="Select a verified contact"; select.append(option);
  if (!contacts.length) list.append(empty("No trusted contacts yet."));
  // Sort only by LOCAL message activity; never contact an external service.
  // A sender can choose a misleading timestamp, so this is not proof of age.
  const ordered = [...contacts].sort((a, b) => {
    const diff = activityFor(b.fingerprint).latest - activityFor(a.fingerprint).latest;
    return diff || a.fingerprint.localeCompare(b.fingerprint);
  });
  for (const c of ordered) {
    const activity = activityFor(c.fingerprint);
    const entry = document.createElement("div"); entry.className="contact-row";
    const title = document.createElement("strong"); title.textContent=shortId(c.fingerprint);
    const id = document.createElement("code"); id.textContent=c.fingerprint;
    const label = document.createElement("small");
    label.textContent = activity.pending > 0
      ? `${activity.pending} recently queued · Pinned identity`
      : activity.latest > 0 ? "Recent local activity · Pinned identity" : "Pinned identity · No recent messages";
    entry.append(title,id,label); list.append(entry);
    const opt = document.createElement("option"); opt.value=c.fingerprint; opt.textContent=shortId(c.fingerprint); select.append(opt);
  }
  if (contacts.some(c=>c.fingerprint===wasSelected)) select.value = wasSelected;
};
const renderConversation = () => {
  const peer = selectedPeer(); const dest = $("conversation"); dest.replaceChildren();
  if (!peer) { dest.append(empty("Select a trusted contact to view their local messages.")); return; }
  const items = [
    ...inbox.filter(x => x.sender_id === peer).map(x => ({...x, direction:"incoming"})),
    ...outbox.filter(x => x.recipient_id === peer).map(x => ({...x, direction:"outgoing"})),
  ].sort((a,b) => packetTime(a) - packetTime(b)
    || a.message_id.localeCompare(b.message_id)
    || a.direction.localeCompare(b.direction));
  if (!items.length) { dest.append(empty("No recent ratcheted messages with this contact.")); return; }
  for (const item of items) {
    const card = document.createElement("article"); card.className=`message ${item.direction}`;
    const author = document.createElement("div"); author.className="message-author";
    const state = item.status === "delivered" ? "delivered · signed receipt"
      : "queued · on this device";
    author.textContent = item.direction === "incoming" ? "RECEIVED" : `SENT · ${state}`;
    const body = document.createElement("p");
    body.textContent = item.direction === "incoming" ? item.plaintext : "Encrypted outgoing message";
    const meta = document.createElement("small");
    const time = packetTime(item);
    const displayedTime = time ? new Date(time).toLocaleString() : "time unavailable";
    meta.textContent = `${displayedTime} · ${item.message_id}`;
    card.append(author,body,meta); dest.append(card);
  }
};
const renderPeerRoute = status => {
  if (status?.schema !== "aether.desktop.peer-route.v1" || status?.reachability !== "not_checked") {
    throw new Error("Unsupported local route status");
  }
  $("peer-route-state").textContent = status.configured
    ? `Direct TCP route saved: ${status.address} · reachability not checked`
    : "No direct TCP route saved for this contact.";
  peerRouteConfigured = status.configured;
  $("probe-peer").disabled = !status.configured;
  $("benchmark-peer").disabled = !status.configured;
};
const loadPeerRoute = async () => {
  const peer = selectedPeer(), epoch = viewEpoch, sequence = ++routeSequence;
  // Any route refresh invalidates an earlier probe. Never retain a stale
  // "authenticated" label across address/peer changes or profile lock.
  probeSequence++; benchmarkSequence++;
  $("peer-bench-state").textContent = "No local probe benchmark performed.";
  $("benchmark-peer").disabled = true;
  $("peer-probe-state").textContent = "No authenticated connectivity check performed.";
  $("peer-bench-state").textContent = "No local probe benchmark performed.";
  $("probe-peer").disabled = true;
  $("benchmark-peer").disabled = true;
  peerRouteConfigured = false;
  if (!peer || !contacts.some(c => c.fingerprint === peer)) {
    $("peer-route-state").textContent = "Select a trusted contact to inspect its local route.";
    return;
  }
  $("peer-route-state").textContent = "Reading local route configuration…";
  const status = await api()("get_peer_route_status", { recipientId: peer });
  if (epoch !== viewEpoch || sequence !== routeSequence || peer !== selectedPeer()) return;
  renderPeerRoute(status);
};
const renderP2pStatus = (status) => {
  const running = !!status?.running;
  serviceRunning = running;
  $("p2p-state").textContent = running
    ? `Running locally · ${status.address} · automatic v2 retries`
    : "Stopped · messages remain in the encrypted local outbox";
  $("start-p2p").disabled = running;
  $("stop-p2p").disabled = !running;
};
const loadLocalData = async () => {
  const epoch = viewEpoch, sequence = ++loadSequence;
  const [overview, newContacts, newInbox, newOutbox, service] = await Promise.all([
    api()("get_overview"), api()("get_contacts"), api()("get_recent_inbox"),
    api()("get_recent_outbox"), api()("p2p_status")
  ]);
  if (epoch !== viewEpoch || sequence !== loadSequence) return;
  renderOverview(overview);
  contacts=newContacts; inbox=newInbox; outbox=newOutbox;
  renderContacts(); renderConversation(); renderP2pStatus(service);
  await loadPeerRoute();
};
$("unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("unlock"), async () => {
    const epoch = viewEpoch;
    const profilePath = $("profile").value.trim();
    const passphrase = $("secret").value;
    $("secret").value = "";
    const overview = await api()("unlock_profile", { profilePath, passphrase });
    if (epoch !== viewEpoch) return;
    renderOverview(overview);
    await loadLocalData();
  });
});
$("refresh").addEventListener("click", () => busy($("refresh"), loadLocalData));
$("p2p-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("start-p2p"), async () => {
    const epoch = viewEpoch;
    const bind = $("p2p-bind").value.trim();
    const pollMs = Number($("p2p-poll").value);
    if (!/^[0-9a-fA-F:.\[\]]+:[0-9]+$/.test(bind) || bind.length > 128)
      throw new Error("Enter a numeric listen address, such as 127.0.0.1:7878");
    if (!Number.isInteger(pollMs) || pollMs < 100 || pollMs > 60000)
      throw new Error("Retry interval must be between 100 and 60000 milliseconds");
    const result = await api()("start_p2p", { bind, pollMs });
    if (epoch !== viewEpoch) return;
    renderP2pStatus(result);
    showNotice(`Direct P2P engine started on ${result.address}.`);
  });
});
$("stop-p2p").addEventListener("click", () => busy($("stop-p2p"), async () => {
  const epoch = viewEpoch;
  const result = await api()("stop_p2p");
  if (epoch !== viewEpoch) return;
  renderP2pStatus(result);
  showNotice("Direct P2P engine stopped. Queued ciphertext remains local.");
}));
$("probe-peer").addEventListener("click", () => busy($("probe-peer"), async () => {
  const recipientId = validatedPeer();
  const epoch = viewEpoch, sequence = ++probeSequence;
  $("peer-probe-state").textContent = "Checking pinned peer identity over direct TCP…";
  const result = await api()("probe_peer", { recipientId });
  if (epoch !== viewEpoch || sequence !== probeSequence || selectedPeer() !== recipientId) return;
  if (result?.schema !== "aether.desktop.peer-probe.v1") throw new Error("Unsupported peer probe result");
  if (result.result === "authenticated") {
    const time = Number.isSafeInteger(result.rtt_ms) && result.rtt_ms >= 0
      ? ` · challenge round trip ${result.rtt_ms} ms` : "";
    $("peer-probe-state").textContent = `Authenticated just now${time} · not continuous presence`;
  } else if (result.result === "unconfigured") {
    $("peer-probe-state").textContent = "No configured route. Save a direct address first.";
  } else if (result.result === "not_verified") {
    $("peer-probe-state").textContent = "Could not authenticate peer · offline, unreachable or identity mismatch";
  } else throw new Error("Unexpected peer probe status");
}));
$("benchmark-peer").addEventListener("click", () => busy($("benchmark-peer"), async () => {
  const recipientId = validatedPeer();
  const samples = Number($("peer-bench-samples").value);
  if (!Number.isInteger(samples) || samples < 1 || samples > 20) {
    throw new Error("Choose 1–20 authenticated probe samples");
  }
  const epoch = viewEpoch, sequence = ++benchmarkSequence;
  $("peer-bench-state").textContent = `Measuring ${samples} authenticated TCP challenges locally…`;
  const result = await api()("benchmark_peer", { recipientId, samples });
  if (epoch !== viewEpoch || sequence !== benchmarkSequence || selectedPeer() !== recipientId) return;
  if (result?.schema !== "aether.bench.authenticated-probe.v1" ||
      result.metric !== "tcp_connect_and_signed_challenge_rtt" ||
      !Number.isSafeInteger(result.requested) || result.requested !== samples ||
      !Number.isSafeInteger(result.succeeded) || !Number.isSafeInteger(result.failed) ||
      result.succeeded + result.failed !== samples) {
    throw new Error("Unsupported local benchmark report");
  }
  const ms = key => Number.isSafeInteger(result[key]) && result[key] >= 0
    ? `${(result[key] / 1000).toFixed(2)} ms` : "n/a";
  $("peer-bench-state").textContent = result.succeeded === 0
    ? `0/${samples} authenticated · ${result.failed} failed; no RTT percentile available`
    : `${result.succeeded}/${samples} authenticated · ${result.failed} failed · `+
      `P50 ${ms("p50_us")} · P95 ${ms("p95_us")} · P99 ${ms("p99_us")} · `+
      `fresh TCP + signed challenge, NOT message latency`;
}));
$("peer-select").addEventListener("change", () => {
  renderConversation();
  const epoch = viewEpoch;
  loadPeerRoute().catch(error => { if (epoch === viewEpoch) showError(error); });
});
$("contact-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("import"), async () => {
    const epoch = viewEpoch;
    const cardJson = $("contact-json").value;
    const expectedFingerprint = $("contact-fingerprint").value.trim();
    if (!/^[0-9a-f]{64}$/.test(expectedFingerprint)) throw new Error("Enter the separately verified 64-character lowercase fingerprint.");
    if (new TextEncoder().encode(cardJson).length > 16 * 1024) throw new Error("Contact card exceeds 16 KiB.");
    await api()("import_contact", { cardJson, expectedFingerprint });
    if (epoch !== viewEpoch) return;
    $("contact-json").value=""; $("contact-fingerprint").value="";
    await loadLocalData();
    if (epoch === viewEpoch) showNotice("Verified contact saved to this device.");
  });
});
$("route-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("save-route"), async () => {
    const recipientId = validatedPeer();
    const epoch = viewEpoch;
    const address = $("peer-address").value.trim();
    if (!address || address.length > 128) throw new Error("Enter the peer's numeric IP:port address.");
    await api()("set_direct_route", { recipientId, address });
    if (epoch === viewEpoch) {
      await loadPeerRoute();
      if (epoch === viewEpoch) showNotice("Direct peer route saved locally; availability has not been checked.");
    }
  });
});
$("send-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await busy($("send"), async () => {
    const recipientId = validatedPeer(); const epoch = viewEpoch;
    const plaintext = $("compose").value;
    const size = new TextEncoder().encode(plaintext).length;
    if (size < 1 || size > 2048) throw new Error("A message must contain 1–2048 UTF-8 bytes.");
    const result = await api()("queue_ratchet_message", { recipientId, plaintext });
    if (epoch !== viewEpoch) return;
    $("compose").value = "";
    await loadLocalData();
    if (epoch === viewEpoch) showNotice(`Encrypted and queued locally: ${result.message_id}`);
  });
});
$("deliver").addEventListener("click", () => busy($("deliver"), async () => {
  const recipientId=validatedPeer(), epoch=viewEpoch;
  const result=await api()("deliver_ratchet_now", { recipientId });
  if (epoch !== viewEpoch) return;
  await loadLocalData();
  if (epoch === viewEpoch) showNotice(`${result.delivered} message(s) delivered directly; ${result.remaining_total} still queued on this device.` +
      (Number.isSafeInteger(result.attempt_ms) ? ` Direct batch attempt ${result.attempt_ms} ms (not offline queue wait).` : ""));
}));
$("lock").addEventListener("click", async () => {
  clearError(); showLocked(); // Remove decrypted plaintext before awaiting IPC.
  try { await api()("lock_profile"); } catch (e) { showError(e); }
});

// Local-only refresh. The epoch and sequence checks prevent late responses from
// repainting sensitive information after a lock or a newer refresh.
setInterval(() => {
  if ($("unlocked-panel").classList.contains("hidden")) return;
  const epoch = viewEpoch;
  loadLocalData().catch(error => { if (epoch === viewEpoch) showError(error); });
}, 4000);
