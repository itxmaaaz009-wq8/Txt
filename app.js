const $ = (id) => document.getElementById(id);

const screens = {
  landing: $("landing"),
  share: $("shareScreen"),
  name: $("namePrompt"),
  room: $("room"),
};

function show(screen) {
  Object.values(screens).forEach((s) => s.classList.add("hidden"));
  screen.classList.remove("hidden");
}

// ---- figure out room id from the URL ----
const pathMatch = window.location.pathname.match(/^\/r\/([a-zA-Z0-9_-]{40,50})$/);
let roomId = pathMatch ? pathMatch[1] : null;

// ---- figure out the E2EE key from the URL fragment (never sent to the server) ----
const fragMatch = window.location.hash.match(/(?:^|&)k=([A-Za-z0-9_-]+)/);
const keyFragFromUrl = fragMatch ? fragMatch[1] : null;
let cryptoKey = null; // CryptoKey (AES-GCM 256), set either on room creation or parsed from the link

let socket = null;
let myName = localStorage.getItem("tether:name") || "";
let meKey = null;

// ---- crypto helpers ----
function bufToBase64(buf) {
  let binary = "";
  new Uint8Array(buf).forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary);
}
function base64ToBuf(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
function bufToBase64Url(buf) {
  return bufToBase64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlToBuf(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return base64ToBuf(s);
}
async function generateRoomKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}
async function exportKeyToFragment(key) {
  const raw = await crypto.subtle.exportKey("raw", key);
  return bufToBase64Url(raw);
}
async function importKeyFromFragment(frag) {
  const raw = base64UrlToBuf(frag);
  return crypto.subtle.importKey("raw", raw, "AES-GCM", true, ["encrypt", "decrypt"]);
}
async function encryptText(text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cryptoKey, new TextEncoder().encode(text));
  return { iv: bufToBase64Url(iv), data: bufToBase64Url(ct) };
}
async function decryptText(payload) {
  const iv = new Uint8Array(base64UrlToBuf(payload.iv));
  const ct = base64UrlToBuf(payload.data);
  const buf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, cryptoKey, ct);
  return new TextDecoder().decode(buf);
}
async function encryptBuffer(buf) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cryptoKey, buf);
  const out = new Uint8Array(iv.byteLength + ct.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(ct), iv.byteLength);
  return out.buffer;
}
async function decryptBuffer(buf) {
  const iv = buf.slice(0, 12);
  const ct = buf.slice(12);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv }, cryptoKey, ct);
}

// ---- numeric 8-digit join code ----
function randomCode() {
  const max = 4294967296 - (4294967296 % 100000000); // rejection sampling: no modulo bias
  const n = new Uint32Array(1);
  do { crypto.getRandomValues(n); } while (n[0] >= max);
  return String(n[0] % 100000000).padStart(8, "0");
}
async function deriveFromCode(code) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", iterations: 300000, salt: enc.encode("tether-pair-v1") }, base, 512));
  const lookup = Array.from(bits.slice(0, 32), (b) => b.toString(16).padStart(2, "0")).join("");
  const wrapKey = await crypto.subtle.importKey("raw", bits.slice(32), "AES-GCM", false, ["encrypt", "decrypt"]);
  return { lookup, wrapKey };
}
const postJson = (url, body) =>
  fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// Per-browser secret that proves "I'm one of the two members" for this room.
function getClientId() {
  let id = localStorage.getItem("tether:client");
  if (!/^[a-f0-9]{64}$/.test(id || "")) {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    id = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem("tether:client", id);
  }
  return id;
}
const clientId = getClientId();

$("createRoomBtn").addEventListener("click", async () => {
  try {
    const res = await fetch("/api/room", { method: "POST" });
    const data = await res.json();
    cryptoKey = await generateRoomKey();
    const keyFrag = await exportKeyToFragment(cryptoKey);
    const link = `${window.location.origin}/r/${data.roomId}#k=${keyFrag}`;
    $("linkInput").value = link;
    const raw = await crypto.subtle.exportKey("raw", cryptoKey);
    let code = null;
    for (let i = 0; i < 5 && !code; i++) {
      const c = randomCode();
      const { lookup, wrapKey } = await deriveFromCode(c);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapKey, raw);
      const r = await postJson("/api/pair", { lookup, roomId: data.roomId, wrapped: { iv: bufToBase64Url(iv), data: bufToBase64Url(ct) } });
      if (r.ok) code = c;
      else if (r.status !== 409) throw new Error("pair failed");
    }
    if (!code) throw new Error("no code");
    $("codeDisplay").textContent = code.slice(0, 4) + " " + code.slice(4);
    roomId = data.roomId;
    history.replaceState(null, "", `/r/${data.roomId}#k=${keyFrag}`);
    show(screens.share);
  } catch (e) {
    $("landingError").textContent = "Couldn't create a room. Try again.";
  }
});

// Digits only, shown as "0000 0000"
$("codeInput").addEventListener("input", (e) => {
  const d = e.target.value.replace(/\D/g, "").slice(0, 8);
  e.target.value = d.length > 4 ? d.slice(0, 4) + " " + d.slice(4) : d;
});
$("codeInput").addEventListener("keydown", (e) => { if (e.key === "Enter") $("joinCodeBtn").click(); });

$("joinCodeBtn").addEventListener("click", async () => {
  const code = $("codeInput").value.replace(/\D/g, "");
  $("joinError").textContent = "";
  if (code.length !== 8) { $("joinError").textContent = "Enter the 8-digit code (numbers only)."; return; }
  try {
    const { lookup, wrapKey } = await deriveFromCode(code);
    const r = await postJson("/api/pair/claim", { lookup });
    if (!r.ok) throw new Error("not found");
    const { roomId: rid, wrapped } = await r.json();
    const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(base64UrlToBuf(wrapped.iv)) }, wrapKey, base64UrlToBuf(wrapped.data));
    cryptoKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", true, ["encrypt", "decrypt"]);
    roomId = rid;
    history.replaceState(null, "", `/r/${rid}#k=${bufToBase64Url(raw)}`);
    goToNameOrRoom();
  } catch (e) {
    $("joinError").textContent = "That code didn't work. It may have expired or already been used.";
  }
});

$("copyLinkBtn").addEventListener("click", () => {
  $("linkInput").select();
  navigator.clipboard?.writeText($("linkInput").value);
  $("copyLinkBtn").textContent = "Copied";
  setTimeout(() => ($("copyLinkBtn").textContent = "Copy"), 1500);
});

// Native share sheet (texting/WhatsApp/AirDrop/etc.) where supported, falling back to copy.
$("shareLinkBtn").addEventListener("click", async () => {
  const link = $("linkInput").value;
  if (navigator.share) {
    try {
      await navigator.share({ title: "Join me on Tether", text: "Here's our private room link:", url: link });
    } catch (e) {
      /* user cancelled the share sheet — nothing to do */
    }
  } else {
    await navigator.clipboard?.writeText(link);
    $("shareLinkBtn").textContent = "Copied — paste it wherever you'd like";
    setTimeout(() => ($("shareLinkBtn").textContent = "Share link…"), 1800);
  }
});

$("enterRoomBtn").addEventListener("click", () => goToNameOrRoom());

$("nameContinueBtn").addEventListener("click", () => {
  const val = $("nameInput").value.trim();
  if (!val) return;
  myName = val;
  localStorage.setItem("tether:name", val);
  enterRoom();
});

function goToNameOrRoom() {
  if (!myName) {
    show(screens.name);
  } else {
    enterRoom();
  }
}

function init() {
  if (roomId) {
    goToNameOrRoom();
  } else {
    show(screens.landing);
  }
}

// ---- Room / chat ----
async function enterRoom() {
  if (!cryptoKey) {
    if (!keyFragFromUrl) {
      alert("This link is missing its encryption key. Ask them to resend the full link (it should include a # part).");
      show(screens.landing);
      return;
    }
    try {
      cryptoKey = await importKeyFromFragment(keyFragFromUrl);
    } catch (e) {
      alert("This link's encryption key looks invalid.");
      show(screens.landing);
      return;
    }
  }

  show(screens.room);
  socket = io();
  socket.on("connect", () => socket.emit("join", { roomId, clientId, name: myName }));
  socket.on("joined", ({ me }) => { meKey = me; });

  socket.on("errorMsg", (msg) => {
    alert(msg);
  });

  socket.on("history", async (messages) => {
    $("messages").innerHTML = "";
    for (const m of messages) await renderMessage(m);
    scrollToBottom();
  });

  socket.on("chat:new", async (msg) => {
    await renderMessage(msg);
    scrollToBottom();
  });

  socket.on("peerStatus", ({ online, name }) => {
    $("peerDot").classList.toggle("online", !!online);
    $("peerLabel").textContent = online ? `${name || "They"} are here` : "Waiting for them to join…";
  });

  setupCallHandlers();
}

async function renderMessage(msg) {
  const mine = msg.senderKey === meKey;
  const el = document.createElement("div");
  el.className = `bubble ${mine ? "mine" : "theirs"}`;

  const senderLine = mine ? "" : `<span class="sender">${escapeHtml(msg.sender)}</span>`;
  const time = `<span class="time">${new Date(msg.ts).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}</span>`;
  if (msg.type === "text") {
    let text;
    try {
      text = await decryptText(msg.payload);
    } catch (e) {
      text = "⚠️ Couldn't decrypt this message (wrong or missing key).";
    }
    el.innerHTML = `${senderLine}${escapeHtml(text)}${time}`;
  } else if (msg.type === "voice") {
    el.innerHTML = `${senderLine}<audio controls></audio>${time}`;
    loadVoice(el.querySelector("audio"), msg.url, msg.mime);
  }
  $("messages").appendChild(el);
}

async function loadVoice(audio, url, mime) {
  try {
    const r = await fetch(url, { headers: { "x-client-id": clientId } });
    if (!r.ok) throw new Error("bad");
    const encBuf = await r.arrayBuffer();
    const decBuf = await decryptBuffer(encBuf);
    audio.src = URL.createObjectURL(new Blob([decBuf], { type: mime || "audio/webm" }));
  } catch (e) {
    const note = document.createElement("span");
    note.textContent = "Voice message unavailable";
    audio.replaceWith(note);
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function scrollToBottom() {
  const box = $("messages");
  box.scrollTop = box.scrollHeight;
}

$("sendBtn").addEventListener("click", sendText);
$("textInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") sendText();
});

async function sendText() {
  const text = $("textInput").value;
  if (!text.trim() || !cryptoKey) return;
  const payload = await encryptText(text.slice(0, 4000));
  socket.emit("chat:send", { roomId, payload });
  $("textInput").value = "";
}

// ---- Voice messages ----
let mediaRecorder = null;
let recordedChunks = [];

$("recordBtn").addEventListener("click", async () => {
  if (mediaRecorder && mediaRecorder.state === "recording") {
    mediaRecorder.stop();
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    recordedChunks = [];
    mediaRecorder = new MediaRecorder(stream);
    mediaRecorder.ondataavailable = (e) => recordedChunks.push(e.data);
    mediaRecorder.onstop = async () => {
      stream.getTracks().forEach((t) => t.stop());
      $("recordBtn").classList.remove("recording");
      const blob = new Blob(recordedChunks, { type: mediaRecorder.mimeType || "audio/webm" });
      const encryptedBuf = await encryptBuffer(await blob.arrayBuffer());
      const base64 = bufToBase64(encryptedBuf);
      socket.emit("voice:send", { roomId, audioBase64: base64, mime: blob.type });
    };
    mediaRecorder.start();
    $("recordBtn").classList.add("recording");
  } catch (e) {
    alert("Couldn't access your microphone.");
  }
});

// ---- Live voice calls (WebRTC) ----
let pc = null;
let localStream = null;
let isCaller = false;

const RTC_CONFIG = { iceServers: [{ urls: "stun:stun.l.google.com:19302" }] };

function setupCallHandlers() {
  socket.on("call:incoming", ({ from }) => {
    $("callStatus").textContent = `${from} is calling…`;
    $("callAcceptBtn").classList.remove("hidden");
    $("callDeclineBtn").classList.remove("hidden");
    $("callEndBtn").classList.add("hidden");
    $("callOverlay").classList.remove("hidden");
  });

  socket.on("call:accepted", async () => {
    $("callStatus").textContent = "Connecting…";
    await startLocalMedia();
    await createPeerConnection();
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    socket.emit("call:signal", { roomId, data: { sdp: offer } });
  });

  socket.on("call:declined", () => {
    endCallUi("They declined.");
  });

  socket.on("call:signal", async (data) => {
    if (!pc) {
      await startLocalMedia();
      await createPeerConnection();
    }
    if (data.sdp) {
      await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      if (data.sdp.type === "offer") {
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        socket.emit("call:signal", { roomId, data: { sdp: answer } });
      }
    } else if (data.candidate) {
      try {
        await pc.addIceCandidate(new RTCIceCandidate(data.candidate));
      } catch (e) {}
    }
  });

  socket.on("call:ended", () => {
    endCallUi("Call ended.");
  });
}

$("callBtn").addEventListener("click", () => {
  isCaller = true;
  $("callStatus").textContent = "Calling…";
  $("callAcceptBtn").classList.add("hidden");
  $("callDeclineBtn").classList.add("hidden");
  $("callEndBtn").classList.remove("hidden");
  $("callOverlay").classList.remove("hidden");
  socket.emit("call:invite", { roomId });
});

$("callAcceptBtn").addEventListener("click", async () => {
  isCaller = false;
  $("callStatus").textContent = "Connecting…";
  $("callAcceptBtn").classList.add("hidden");
  $("callDeclineBtn").classList.add("hidden");
  $("callEndBtn").classList.remove("hidden");
  socket.emit("call:accept", { roomId });
});

$("callDeclineBtn").addEventListener("click", () => {
  socket.emit("call:decline", { roomId });
  endCallUi();
});

$("callEndBtn").addEventListener("click", () => {
  socket.emit("call:end", { roomId });
  endCallUi();
});

async function startLocalMedia() {
  localStream = await navigator.mediaDevices.getUserMedia({ audio: true });
}

async function createPeerConnection() {
  pc = new RTCPeerConnection(RTC_CONFIG);
  localStream.getTracks().forEach((track) => pc.addTrack(track, localStream));
  pc.onicecandidate = (e) => {
    if (e.candidate) socket.emit("call:signal", { roomId, data: { candidate: e.candidate } });
  };
  pc.ontrack = (e) => {
    $("remoteAudio").srcObject = e.streams[0];
    $("callStatus").textContent = "On a call";
  };
}

function endCallUi(statusText) {
  if (pc) {
    pc.close();
    pc = null;
  }
  if (localStream) {
    localStream.getTracks().forEach((t) => t.stop());
    localStream = null;
  }
  if (statusText) {
    $("callStatus").textContent = statusText;
    setTimeout(() => $("callOverlay").classList.add("hidden"), 1200);
  } else {
    $("callOverlay").classList.add("hidden");
  }
}

init();
