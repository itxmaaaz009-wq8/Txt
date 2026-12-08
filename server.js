const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { Server } = require("socket.io");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1); // correct client IPs behind Render/Railway/Fly proxies
const server = http.createServer(app);

const MAX_VOICE_BYTES = 8 * 1024 * 1024;
const io = new Server(server, { maxHttpBufferSize: 12 * 1024 * 1024 });

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data"); // point at a persistent disk in production
const MEDIA_DIR = path.join(DATA_DIR, "media"); // NOT inside /public, so never served openly
fs.mkdirSync(MEDIA_DIR, { recursive: true });

// ---------- helpers ----------
const rand = (bytes) => crypto.randomBytes(bytes).toString("base64url");
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const ROOM_RE = /^[A-Za-z0-9_-]{40,50}$/; // 32 random bytes -> 43 chars
const CLIENT_RE = /^[a-f0-9]{64}$/;
const FILE_RE = /^[A-Za-z0-9_-]{10,40}\.bin$/; // voice files are opaque E2EE ciphertext now
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

const roomFile = (id) => path.join(DATA_DIR, `${id}.json`);
const roomExists = (id) => typeof id === "string" && ROOM_RE.test(id) && fs.existsSync(roomFile(id));
const loadRoom = (id) => JSON.parse(fs.readFileSync(roomFile(id), "utf8"));
function saveRoom(id, data) {
  const tmp = roomFile(id) + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(data));
  fs.renameSync(tmp, roomFile(id)); // atomic write
}

// Returns member key if this client is (or can become) one of the two members.
function authorize(room, clientId, allowClaim) {
  if (typeof clientId !== "string" || !CLIENT_RE.test(clientId)) return null;
  const key = sha(clientId);
  if (room.members.includes(key)) return key;
  if (allowClaim && room.members.length < 2) {
    room.members.push(key);
    return key;
  }
  return null;
}

// simple fixed-window rate limiter
function limiter(max, windowMs) {
  const hits = new Map();
  return (k) => {
    const now = Date.now();
    const rec = hits.get(k) || { n: 0, t: now };
    if (now - rec.t > windowMs) { rec.n = 0; rec.t = now; }
    rec.n++;
    hits.set(k, rec);
    if (hits.size > 5000) for (const [key, v] of hits) if (now - v.t > windowMs) hits.delete(key);
    return rec.n <= max;
  };
}
const roomCreateLimit = limiter(10, 60 * 60 * 1000); // 10 rooms/hour/IP
const mediaLimit = limiter(120, 60 * 1000);

// ---------- security headers ----------
app.use((req, res, next) => {
  res.set({
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; " +
      "font-src https://fonts.gstatic.com; img-src 'self' data:; media-src 'self' blob:; " +
      "connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer", // keeps the secret link out of Referer headers
    "Permissions-Policy": "microphone=(self), camera=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
  });
  next();
});

app.use(express.json({ limit: "1kb" }));
app.use(express.static(path.join(__dirname, "public"), { index: "index.html" }));

// ---------- routes ----------
// Every call creates a brand-new room with a fresh 256-bit random ID.
app.post("/api/room", (req, res) => {
  if (!roomCreateLimit(req.ip)) return res.status(429).json({ error: "rate_limited" });
  let id;
  do { id = rand(32); } while (fs.existsSync(roomFile(id))); // never reuse an ID
  saveRoom(id, { createdAt: Date.now(), members: [], messages: [] });
  fs.mkdirSync(path.join(MEDIA_DIR, id), { recursive: true });
  res.set("Cache-Control", "no-store").json({ roomId: id });
});

// ---------- numeric 8-digit join codes ----------
// The browser stretches the code with PBKDF2 and uses half the output as an opaque lookup id and
// half as a key that wraps the room's AES key. The server only holds that wrapped blob, for 15
// minutes, and deletes it as soon as it is claimed once.
const pairs = new Map(); // lookup -> { roomId, wrapped, exp }
const PAIR_TTL = 15 * 60 * 1000;
const pairClaimLimit = limiter(20, 10 * 60 * 1000); // per IP
const pairCreateLimit = limiter(60, 60 * 60 * 1000); // per IP
const pairClaimGlobal = limiter(300, 60 * 1000);
const purgePairs = () => { const now = Date.now(); for (const [k, v] of pairs) if (v.exp < now) pairs.delete(k); };

app.post("/api/pair", (req, res) => {
  const { lookup, roomId, wrapped } = req.body || {};
  if (!pairCreateLimit(req.ip)) return res.sendStatus(429);
  if (!CLIENT_RE.test(lookup || "") || !roomExists(roomId) || !wrapped || typeof wrapped !== "object") return res.sendStatus(400);
  const { iv, data } = wrapped;
  if (typeof iv !== "string" || typeof data !== "string" || iv.length > 32 || data.length > 128 || !B64URL_RE.test(iv) || !B64URL_RE.test(data)) return res.sendStatus(400);
  purgePairs();
  if (pairs.has(lookup)) return res.sendStatus(409); // code already in use: client picks another
  pairs.set(lookup, { roomId, wrapped: { iv, data }, exp: Date.now() + PAIR_TTL });
  res.set("Cache-Control", "no-store").json({ ok: true });
});

app.post("/api/pair/claim", (req, res) => {
  if (!pairClaimLimit(req.ip) || !pairClaimGlobal("all")) return res.sendStatus(429);
  const { lookup } = req.body || {};
  purgePairs();
  const rec = CLIENT_RE.test(lookup || "") && pairs.get(lookup);
  if (!rec) return res.sendStatus(404);
  pairs.delete(lookup); // single use
  res.set("Cache-Control", "no-store").json({ roomId: rec.roomId, wrapped: rec.wrapped });
});

app.get("/r/:id", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Voice files: only the room's two members (proven by client secret header) can fetch.
app.get("/media/:roomId/:file", (req, res) => {
  const { roomId, file } = req.params;
  if (!mediaLimit(req.ip) || !roomExists(roomId) || !FILE_RE.test(file)) return res.sendStatus(404);
  const room = loadRoom(roomId);
  if (!authorize(room, req.get("x-client-id"), false)) return res.sendStatus(404);
  res.set("Cache-Control", "private, no-store");
  res.sendFile(file, { root: path.join(MEDIA_DIR, roomId) }, (err) => { if (err && !res.headersSent) res.sendStatus(404); });
});

// ---------- realtime ----------
const live = new Map(); // roomId -> Map(memberKey -> socket)

const publicMsg = (m) => m; // stored messages already contain only safe fields

io.on("connection", (socket) => {
  let roomId = null;
  let me = null;
  let name = "Someone";
  const msgLimit = limiter(30, 10 * 1000);

  socket.on("join", (p) => {
    if (!p || typeof p !== "object" || !roomExists(p.roomId)) {
      return socket.emit("errorMsg", "This room doesn't exist.");
    }
    const room = loadRoom(p.roomId);
    const key = authorize(room, p.clientId, true);
    if (!key) {
      return socket.emit("errorMsg", "This room already belongs to two people. This link can't be used by anyone else.");
    }
    saveRoom(p.roomId, room); // persists a newly claimed seat

    roomId = p.roomId;
    me = key;
    name = String(p.name || "Someone").replace(/[\u0000-\u001f]/g, "").slice(0, 30) || "Someone";
    socket.data.name = name;

    const peers = live.get(roomId) || new Map();
    const old = peers.get(me);
    if (old && old.id !== socket.id) { old.emit("errorMsg", "Opened in another tab."); old.disconnect(true); }
    peers.set(me, socket);
    live.set(roomId, peers);

    socket.join(roomId);
    socket.emit("joined", { me: key.slice(0, 12) });
    socket.emit("history", room.messages.map(publicMsg));

    const other = [...peers.entries()].find(([k]) => k !== me);
    socket.emit("peerStatus", other ? { online: true, name: other[1].data.name } : { online: false });
    socket.to(roomId).emit("peerStatus", { online: true, name });
  });

  const guard = () => roomId && me && msgLimit(socket.id);

  // Text is end-to-end encrypted: the server only ever sees {iv, data} ciphertext,
  // never plaintext. The AES-GCM key lives in the room link's URL fragment, which
  // browsers never transmit, so it never reaches this server either.
  socket.on("chat:send", (p) => {
    if (!guard() || !p || typeof p.payload !== "object" || p.payload === null) return;
    const { iv, data } = p.payload;
    if (typeof iv !== "string" || typeof data !== "string") return;
    if (iv.length > 32 || data.length > 20000 || !B64URL_RE.test(iv) || !B64URL_RE.test(data)) return;
    const msg = { id: rand(6), type: "text", sender: name, senderKey: me.slice(0, 12), payload: { iv, data }, ts: Date.now() };
    const room = loadRoom(roomId);
    room.messages.push(msg);
    saveRoom(roomId, room);
    io.to(roomId).emit("chat:new", msg);
  });

  // Voice messages are encrypted client-side before upload (iv + AES-GCM ciphertext,
  // base64-encoded); the server stores and relays opaque bytes it can't decode. The
  // mime type travels unencrypted only so the recipient's browser knows how to play
  // the file back after decrypting it — it isn't otherwise sensitive.
  socket.on("voice:send", (p) => {
    if (!guard() || !p || typeof p.audioBase64 !== "string" || typeof p.mime !== "string") return;
    if (p.audioBase64.length > MAX_VOICE_BYTES * 1.4 || !/^[A-Za-z0-9+/=]+$/.test(p.audioBase64)) return;
    const buf = Buffer.from(p.audioBase64, "base64");
    if (buf.length > MAX_VOICE_BYTES || buf.length < 28) return; // 12-byte iv + 16-byte GCM tag minimum
    const fileName = `${rand(16)}.bin`;
    fs.writeFileSync(path.join(MEDIA_DIR, roomId, fileName), buf);
    const msg = { id: rand(6), type: "voice", sender: name, senderKey: me.slice(0, 12), url: `/media/${roomId}/${fileName}`, mime: p.mime.slice(0, 40), ts: Date.now() };
    const room = loadRoom(roomId);
    room.messages.push(msg);
    saveRoom(roomId, room);
    io.to(roomId).emit("chat:new", msg);
  });

  // ---- call signaling (relay only, members only) ----
  socket.on("call:invite", () => guard() && socket.to(roomId).emit("call:incoming", { from: name }));
  socket.on("call:accept", () => guard() && socket.to(roomId).emit("call:accepted"));
  socket.on("call:decline", () => guard() && socket.to(roomId).emit("call:declined"));
  socket.on("call:signal", (p) => {
    if (!guard() || !p || typeof p.data !== "object") return;
    if (JSON.stringify(p.data).length > 20000) return;
    socket.to(roomId).emit("call:signal", p.data);
  });
  socket.on("call:end", () => guard() && socket.to(roomId).emit("call:ended"));

  socket.on("disconnect", () => {
    if (!roomId) return;
    const peers = live.get(roomId);
    if (peers && peers.get(me) === socket) {
      peers.delete(me);
      if (!peers.size) live.delete(roomId);
      socket.to(roomId).emit("peerStatus", { online: false });
      socket.to(roomId).emit("call:ended");
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Tether running on port ${PORT}`));
