const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SESSION_COOKIE_NAME = "vely242_session";
const DEFAULT_USERNAME = "vely242";
// Exact 53-character server-side password.
const DEFAULT_PASSWORD_53 = "v3ly242#C0ntr0lPl4n3!9X8mK2qZ7wP5rT1nB6jH4sL0yD8fG2wQ";
const DEFAULT_WEBHOOK_URL =
  "https://discord.com/api/webhooks/1588189984152879136/sdxV2ys-gVXtnASiLeYRNRYWS22MJBq5NeWBIfwKJ9KkvfTbPrvYE4zoLDqO4UVxIObl";

const REDIS_STATE_KEY = "vely242:panel:state:v1";
const TMP_STATE_PATH = path.join(
  process.platform === "win32" ? process.env.TEMP || "C:\\Windows\\Temp" : "/tmp",
  "vely242-panel-state.json"
);
const MAX_LOGS = 250;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

function getExpectedUsername() {
  return (process.env.ADMIN_USERNAME || DEFAULT_USERNAME).trim();
}

function getExpectedPassword() {
  return process.env.ADMIN_PASSWORD || DEFAULT_PASSWORD_53;
}

function getSigningSecret() {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    return process.env.SESSION_SECRET;
  }
  return crypto
    .createHash("sha256")
    .update(`vely242-session-key::${getExpectedPassword()}`)
    .digest("hex");
}

function timingSafeEqualString(a, b) {
  const hashA = crypto.createHash("sha256").update(String(a || ""), "utf8").digest();
  const hashB = crypto.createHash("sha256").update(String(b || ""), "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyAdminCredentials(username, password) {
  return (
    timingSafeEqualString(String(username || "").trim(), getExpectedUsername()) &&
    timingSafeEqualString(String(password || ""), getExpectedPassword())
  );
}

function createSessionToken(username) {
  const payload = { user: username, exp: Date.now() + SESSION_TTL_MS };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", getSigningSecret()).update(encoded).digest("base64url");
  return `${encoded}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || !token.includes(".")) return null;
  const idx = token.indexOf(".");
  const encoded = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  if (!encoded || !sig) return null;

  const expectedSig = crypto.createHmac("sha256", getSigningSecret()).update(encoded).digest("base64url");
  if (!timingSafeEqualString(sig, expectedSig)) return null;

  try {
    const decoded = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    if (!decoded.user || typeof decoded.exp !== "number" || decoded.exp < Date.now()) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function getAdminSession(req) {
  const cookies = parseCookies(req);
  return verifySessionToken(cookies[SESSION_COOKIE_NAME]);
}

const DEFAULT_VAULT_PRIVATE_KEY_HEX =
  "a9f4c82e17d35b9064e2a1f8c3097d5e4b2a8f1c6d903e7a5b4c2d1e8f0a93b7";

function getVaultPrivateKeyBytes() {
  const raw = (process.env.VAULT_PRIVATE_KEY || DEFAULT_VAULT_PRIVATE_KEY_HEX).trim();
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  return Buffer.from(raw, "utf8");
}

function computeServerVaultShare(clientNonceHex, tlsBindHex, hwid) {
  if (!/^[0-9a-fA-F]{64}$/.test(clientNonceHex || "") || !/^[0-9a-fA-F]{64}$/.test(tlsBindHex || "")) {
    return "";
  }
  const privBytes = getVaultPrivateKeyBytes();
  const rootKey = crypto.createHmac("sha256", privBytes).update("MVAVLT-ROOT-V1", "utf8").digest();
  const maskHash = crypto
    .createHash("sha256")
    .update(Buffer.from(clientNonceHex, "hex"))
    .update(Buffer.from(tlsBindHex, "hex"))
    .update(String(hwid || ""), "utf8")
    .digest();

  const share = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    share[i] = rootKey[i] ^ maskHash[i];
  }
  return share.toString("hex");
}

function verifyLoaderApiKey(req) {
  const configured = (process.env.LOADER_API_KEY || "").trim();
  if (!configured) return true;
  const supplied = String(req.headers["x-vely-key"] || "").trim();
  return timingSafeEqualString(supplied, configured);
}

function extractClientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return xff.split(",")[0].trim().replace(/^::ffff:/, "");
  }
  const candidates = [
    req.headers["x-real-ip"],
    req.headers["x-vercel-forwarded-for"],
    req.headers["cf-connecting-ip"],
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) {
      return c.split(",")[0].trim().replace(/^::ffff:/, "");
    }
  }
  return "127.0.0.1";
}

function defaultState() {
  return {
    serverOn: true,
    updatedAt: new Date().toISOString(),
    bans: [],
    logs: [],
  };
}

function getRedisConfig() {
  const url = (process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || "")
    .trim()
    .replace(/\/+$/, "");
  const token = (process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || "").trim();
  if (!url || !token) return null;
  return { url, token };
}

function getTcpRedisUrl() {
  return (process.env.REDIS_URL || process.env.KV_URL || "").trim();
}

async function getTcpRedisClient() {
  const url = getTcpRedisUrl();
  if (!url) return null;
  try {
    if (!globalThis.__vely242TcpRedis) {
      const { createClient } = require("redis");
      const client = createClient({ url });
      client.on("error", () => {});
      await client.connect();
      globalThis.__vely242TcpRedis = client;
    } else if (!globalThis.__vely242TcpRedis.isOpen) {
      await globalThis.__vely242TcpRedis.connect();
    }
    return globalThis.__vely242TcpRedis;
  } catch {
    globalThis.__vely242TcpRedis = null;
    return null;
  }
}

function getStorageMode() {
  if (getTcpRedisUrl()) return "redis";
  return getRedisConfig() ? "redis" : "tmp-file";
}

function normalizeState(raw) {
  const base = defaultState();
  if (!raw || typeof raw !== "object") return base;
  return {
    serverOn: typeof raw.serverOn === "boolean" ? raw.serverOn : true,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : base.updatedAt,
    bans: Array.isArray(raw.bans) ? raw.bans : [],
    logs: Array.isArray(raw.logs) ? raw.logs.slice(0, MAX_LOGS) : [],
  };
}

async function readState() {
  const tcpRedis = await getTcpRedisClient();
  if (tcpRedis) {
    try {
      const raw = await tcpRedis.get(REDIS_STATE_KEY);
      if (typeof raw === "string" && raw.length > 0) {
        const normalized = normalizeState(JSON.parse(raw));
        globalThis.__vely242PanelState = normalized;
        return normalized;
      }
      return defaultState();
    } catch {
      // Fall through.
    }
  }

  const redis = getRedisConfig();
  if (redis) {
    try {
      const res = await fetch(`${redis.url}/get/${encodeURIComponent(REDIS_STATE_KEY)}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${redis.token}` },
        cache: "no-store",
      });
      if (res.ok) {
        const data = await res.json();
        if (typeof data.result === "string" && data.result.length > 0) {
          const normalized = normalizeState(JSON.parse(data.result));
          globalThis.__vely242PanelState = normalized;
          return normalized;
        }
        return defaultState();
      }
    } catch {
      // Fall through to local cache.
    }
  }

  if (globalThis.__vely242PanelState) {
    return normalizeState(globalThis.__vely242PanelState);
  }

  try {
    if (fs.existsSync(TMP_STATE_PATH)) {
      const normalized = normalizeState(JSON.parse(fs.readFileSync(TMP_STATE_PATH, "utf8")));
      globalThis.__vely242PanelState = normalized;
      return normalized;
    }
  } catch {
    // Ignore corrupt tmp file.
  }

  const init = defaultState();
  globalThis.__vely242PanelState = init;
  return init;
}

async function writeState(state) {
  const normalized = {
    serverOn: Boolean(state.serverOn),
    updatedAt: new Date().toISOString(),
    bans: Array.isArray(state.bans) ? state.bans : [],
    logs: Array.isArray(state.logs) ? state.logs.slice(0, MAX_LOGS) : [],
  };
  globalThis.__vely242PanelState = normalized;

  const tcpRedis = await getTcpRedisClient();
  if (tcpRedis) {
    try {
      await tcpRedis.set(REDIS_STATE_KEY, JSON.stringify(normalized));
    } catch {
      // Ignore transient Redis error.
    }
  }

  const redis = getRedisConfig();
  if (redis) {
    try {
      await fetch(`${redis.url}/set/${encodeURIComponent(REDIS_STATE_KEY)}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${redis.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(JSON.stringify(normalized)),
      });
    } catch {
      // Ignore transient Redis error.
    }
  }

  try {
    fs.writeFileSync(TMP_STATE_PATH, JSON.stringify(normalized, null, 2), "utf8");
  } catch {
    // Read-only FS fallback.
  }

  return normalized;
}

function appendLog(state, entry) {
  const full = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  return {
    ...state,
    logs: [full, ...state.logs].slice(0, MAX_LOGS),
  };
}

function norm(v) {
  return String(v || "").trim().toLowerCase();
}

function isRealValue(v) {
  const n = norm(v);
  return Boolean(n && n !== "unknown" && n !== "none" && n !== "-" && n !== "n/a");
}

function findMatchingBan(bans, identity) {
  const ip = norm(identity.ip);
  const dUser = norm(identity.discordUsername);
  const dId = norm(identity.discordId);
  const hwid = norm(identity.hwid);
  const vol = norm(identity.volumeId);
  const tpm = norm(identity.tpmHash);
  const key = norm(identity.licenseKey);

  return bans.find((b) => {
    if (isRealValue(b.ip) && isRealValue(ip) && norm(b.ip) === ip) return true;
    if (isRealValue(b.discordId) && isRealValue(dId) && norm(b.discordId) === dId) return true;
    if (isRealValue(b.discordUsername) && isRealValue(dUser) && norm(b.discordUsername) === dUser) return true;
    if (isRealValue(b.volumeId) && isRealValue(vol) && norm(b.volumeId) === vol) return true;
    if (isRealValue(b.tpmHash) && isRealValue(tpm) && norm(b.tpmHash) === tpm) return true;
    if (isRealValue(b.hwid) && isRealValue(hwid) && norm(b.hwid) === hwid) return true;
    if (isRealValue(b.licenseKey) && isRealValue(key) && norm(b.licenseKey) === key) return true;
    return false;
  });
}

function formatDiscordMention(discordId, discordUsername) {
  const cleanId = String(discordId || "").trim();
  const cleanName = String(discordUsername || "").trim();
  if (/^\d{16,22}$/.test(cleanId)) {
    return cleanName && cleanName !== "unknown" ? `<@${cleanId}> (\`${cleanName}\`)` : `<@${cleanId}>`;
  }
  if (cleanName && cleanName !== "unknown") {
    return `@${cleanName}`;
  }
  return "Unknown";
}

async function sendDiscordWebhook(payload) {
  const url = (process.env.DISCORD_WEBHOOK_URL || DEFAULT_WEBHOOK_URL).trim();
  if (!url) return;

  const mention = formatDiscordMention(payload.discordId, payload.discordUsername);
  const pingEvents = new Set(["LOGIN_OK", "LOGIN_FAIL", "BANNED_BLOCKED", "SERVER_OFF_KILLED"]);
  const content = pingEvents.has(payload.event)
    ? `**${payload.event}** | ${mention} | IP: \`${payload.ip}\` | Key: \`${payload.licenseKey || "N/A"}\``
    : undefined;

  const body = {
    username: "vely242 Control Plane",
    content,
    allowed_mentions: { parse: ["users"] },
    embeds: [
      {
        title: payload.title,
        color: payload.color,
        fields: [
          { name: "Discord", value: mention, inline: true },
          { name: "Client IP", value: `\`${payload.ip || "unknown"}\``, inline: true },
          { name: "Server State", value: payload.serverOn ? "🟢 SERVER_ON" : "🔴 SERVER_OFF", inline: true },
          { name: "License Key", value: `\`${payload.licenseKey || "N/A"}\``, inline: true },
          { name: "Volume ID", value: `\`${payload.volumeId || "N/A"}\``, inline: true },
          { name: "TPM Hash", value: `\`${payload.tpmHash || "N/A"}\``, inline: true },
          { name: "PC Name", value: `\`${payload.pcName || "N/A"}\``, inline: true },
          { name: "HWID", value: `\`${payload.hwid || "N/A"}\``, inline: true },
          ...(payload.details ? [{ name: "Details", value: payload.details, inline: false }] : []),
        ],
        footer: { text: "vely242 Control Plane" },
        timestamp: new Date().toISOString(),
      },
    ],
  };

  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    // Non-fatal.
  }
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") {
    return req.body;
  }
  if (typeof req.body === "string" && req.body.length > 0) {
    return JSON.parse(req.body);
  }
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

function sendJson(res, status, data) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(data));
}

function setSessionCookie(res, req, token, maxAgeSeconds) {
  const isProd = process.env.NODE_ENV === "production" || req.headers["x-forwarded-proto"] === "https";
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isProd) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

function resolveRoute(req) {
  const urlObj = new URL(req.url || "/", "http://localhost");
  const qRoute = req.query && req.query.route ? req.query.route : urlObj.searchParams.get("route");
  if (qRoute) {
    const joined = Array.isArray(qRoute) ? qRoute.join("/") : String(qRoute);
    return joined.replace(/^\/+|\/+$/g, "");
  }
  return urlObj.pathname.replace(/^\/api\/?/, "").replace(/^\/+|\/+$/g, "");
}

module.exports = async function handler(req, res) {
  const route = resolveRoute(req);
  const method = (req.method || "GET").toUpperCase();
  const urlObj = new URL(req.url || "/", "http://localhost");

  // --- Auth endpoints ---
  if (route === "auth/session" && method === "GET") {
    const session = getAdminSession(req);
    return sendJson(
      res,
      200,
      session ? { authenticated: true, username: session.user } : { authenticated: false }
    );
  }

  if (route === "auth/login" && method === "POST") {
    try {
      const body = await readJsonBody(req);
      const username = typeof body.username === "string" ? body.username : "";
      const password = typeof body.password === "string" ? body.password : "";
      if (!verifyAdminCredentials(username, password)) {
        return sendJson(res, 401, { ok: false, error: "Invalid operator credentials." });
      }
      const token = createSessionToken(username.trim());
      setSessionCookie(res, req, token, 12 * 60 * 60);
      return sendJson(res, 200, { ok: true, username: username.trim() });
    } catch {
      return sendJson(res, 400, { ok: false, error: "Invalid request body." });
    }
  }

  if (route === "auth/logout" && method === "POST") {
    setSessionCookie(res, req, "", 0);
    return sendJson(res, 200, { ok: true });
  }

  // --- Admin endpoints ---
  if (route.startsWith("admin/")) {
    const session = getAdminSession(req);
    if (!session) {
      return sendJson(res, 401, { ok: false, error: "Unauthorized" });
    }

    if (route === "admin/state" && method === "GET") {
      const state = await readState();
      return sendJson(res, 200, {
        ok: true,
        serverOn: state.serverOn,
        updatedAt: state.updatedAt,
        bans: state.bans,
        logs: state.logs,
        storageMode: getStorageMode(),
      });
    }

    if (route === "admin/server" && method === "POST") {
      try {
        const body = await readJsonBody(req);
        if (typeof body.serverOn !== "boolean") {
          return sendJson(res, 400, { ok: false, error: "serverOn boolean required." });
        }
        const current = await readState();
        const ip = extractClientIp(req);
        const updated = appendLog(
          { ...current, serverOn: body.serverOn },
          {
            event: "SERVER_TOGGLE",
            ip,
            discordUsername: session.user,
            discordId: "",
            licenseKey: "-",
            hwid: "-",
            volumeId: "-",
            tpmHash: "-",
            pcName: "CONSOLE",
            details: body.serverOn ? "Operator enabled server_on" : "Operator switched to server_off",
            serverOnSnapshot: body.serverOn,
            bannedSnapshot: false,
          }
        );
        const saved = await writeState(updated);

        await sendDiscordWebhook({
          title: body.serverOn ? "Control Plane: SERVER_ON" : "Control Plane: SERVER_OFF",
          color: body.serverOn ? 0xc084fc : 0xef4444,
          event: "SERVER_TOGGLE",
          ip,
          discordUsername: session.user,
          licenseKey: "OPERATOR",
          volumeId: "-",
          tpmHash: "-",
          pcName: "CONSOLE",
          hwid: "-",
          serverOn: saved.serverOn,
          details: body.serverOn
            ? "Loader gate opened (server_on). Clients can open key prompt."
            : "Loader gate locked (server_off). Clients attempting to launch will self-delete.",
        });

        return sendJson(res, 200, {
          ok: true,
          serverOn: saved.serverOn,
          updatedAt: saved.updatedAt,
          logs: saved.logs,
        });
      } catch {
        return sendJson(res, 400, { ok: false, error: "Invalid request." });
      }
    }

    if (route === "admin/bans" && method === "POST") {
      try {
        const body = await readJsonBody(req);
        const ip = String(body.ip || "").trim();
        const discordUsername = String(body.discordUsername || "").trim();
        const discordId = String(body.discordId || "").trim();
        const hwid = String(body.hwid || "").trim();
        const volumeId = String(body.volumeId || "").trim();
        const tpmHash = String(body.tpmHash || "").trim();
        const licenseKey = String(body.licenseKey || "").trim();
        const clientNonce = String(body.clientNonce || "").trim();
        const tlsBind = String(body.tlsBind || "").trim();

        if (!ip && !discordUsername && !discordId && !hwid && !volumeId && !tpmHash && !licenseKey) {
          return sendJson(res, 400, {
            ok: false,
            error: "Provide at least one identifier (IP, Discord, Volume ID, TPM Hash, HWID, or Key).",
          });
        }

        const newBan = {
          id: crypto.randomUUID(),
          ip,
          discordUsername,
          discordId,
          hwid,
          volumeId,
          tpmHash,
          licenseKey,
          reason: String(body.reason || "Banned by operator").trim(),
          createdAt: new Date().toISOString(),
        };

        const current = await readState();
        const nextState = appendLog(
          { ...current, bans: [newBan, ...current.bans] },
          {
            event: "BAN_ADDED",
            ip: ip || extractClientIp(req),
            discordUsername: discordUsername || "N/A",
            discordId,
            licenseKey: licenseKey || "N/A",
            hwid: hwid || "N/A",
            volumeId: volumeId || "N/A",
            tpmHash: tpmHash || "N/A",
            pcName: "CONSOLE",
            details: `Banned (Volume ID + TPM Hash blacklist): ${newBan.reason}`,
            serverOnSnapshot: current.serverOn,
            bannedSnapshot: true,
          }
        );
        const saved = await writeState(nextState);

        await sendDiscordWebhook({
          title: "Operator Hardware & Identity Ban Issued",
          color: 0xef4444,
          event: "BAN_ADDED",
          ip: ip || "N/A",
          discordId,
          discordUsername: discordUsername || "N/A",
          licenseKey: licenseKey || "N/A",
          hwid: hwid || "N/A",
          volumeId: volumeId || "N/A",
          tpmHash: tpmHash || "N/A",
          pcName: "CONSOLE",
          serverOn: saved.serverOn,
          details: `Reason: ${newBan.reason}`,
        });

        return sendJson(res, 200, { ok: true, ban: newBan, bans: saved.bans, logs: saved.logs });
      } catch {
        return sendJson(res, 400, { ok: false, error: "Invalid request." });
      }
    }

    if (route === "admin/bans" && method === "DELETE") {
      const id = String((req.query && req.query.id) || urlObj.searchParams.get("id") || "").trim();
      if (!id) return sendJson(res, 400, { ok: false, error: "Missing ban id." });

      const current = await readState();
      const target = current.bans.find((b) => b.id === id);
      if (!target) return sendJson(res, 404, { ok: false, error: "Ban entry not found." });

      const nextState = appendLog(
        { ...current, bans: current.bans.filter((b) => b.id !== id) },
        {
          event: "UNBAN",
          ip: target.ip || extractClientIp(req),
          discordUsername: target.discordUsername || "N/A",
          discordId: target.discordId || "",
          licenseKey: target.licenseKey || "N/A",
          hwid: target.hwid || "N/A",
          volumeId: target.volumeId || "N/A",
          tpmHash: target.tpmHash || "N/A",
          pcName: "CONSOLE",
          details: `Unbanned entry (${target.reason})`,
          serverOnSnapshot: current.serverOn,
          bannedSnapshot: false,
        }
      );
      const saved = await writeState(nextState);
      return sendJson(res, 200, { ok: true, bans: saved.bans, logs: saved.logs });
    }

    if (route === "admin/logs" && method === "DELETE") {
      const current = await readState();
      const saved = await writeState({ ...current, logs: [] });
      return sendJson(res, 200, { ok: true, logs: saved.logs });
    }

    return sendJson(res, 404, { ok: false, error: "Unknown admin route." });
  }

  // --- Loader endpoints ---
  if (route.startsWith("loader/")) {
    if (!verifyLoaderApiKey(req)) {
      return sendJson(res, 403, { allowed: false, error: "Forbidden" });
    }

    if (route === "loader/check" && method === "POST") {
      try {
        const body = await readJsonBody(req);
        const ip = extractClientIp(req);
        const action = String(body.action || "startup").trim();
        const hwid = String(body.hwid || "unknown").trim();
        const volumeId = String(body.volumeId || "unknown").trim();
        const tpmHash = String(body.tpmHash || "none").trim();
        const pcName = String(body.pcName || "unknown").trim();
        const discordUsername = String(body.discordUsername || "unknown").trim();
        const discordId = String(body.discordId || "").trim();
        const licenseKey = String(body.licenseKey || "").trim();
        const clientNonce = String(body.clientNonce || "").trim();
        const tlsBind = String(body.tlsBind || "").trim();

        let state = await readState();
        const ban = findMatchingBan(state.bans, {
          ip,
          discordUsername,
          discordId,
          hwid,
          volumeId,
          tpmHash,
          licenseKey,
        });

        if (!state.serverOn) {
          state = appendLog(state, {
            event: "SERVER_OFF_KILLED",
            ip,
            discordUsername,
            discordId,
            licenseKey: licenseKey || "-",
            hwid,
            volumeId,
            tpmHash,
            pcName,
            details: `Blocked on ${action}: server_off -> self-delete triggered`,
            serverOnSnapshot: false,
            bannedSnapshot: Boolean(ban),
          });
          await writeState(state);

          await sendDiscordWebhook({
            title: "Loader Blocked (SERVER_OFF -> Self-Delete)",
            color: 0xef4444,
            event: "SERVER_OFF_KILLED",
            ip,
            discordId,
            discordUsername,
            licenseKey: licenseKey || "-",
            hwid,
            volumeId,
            tpmHash,
            pcName,
            serverOn: false,
            details: `Client attempted ${action} while server_off. Loader deleted itself.`,
          });

          return sendJson(res, 200, {
            allowed: false,
            serverOn: false,
            banned: Boolean(ban),
            selfDelete: true,
            reason: "server_off",
          });
        }

        if (ban) {
          state = appendLog(state, {
            event: "BANNED_BLOCKED",
            ip,
            discordUsername,
            discordId,
            licenseKey: licenseKey || ban.licenseKey || "-",
            hwid,
            volumeId,
            tpmHash,
            pcName,
            details: `Banned client blocked (${ban.reason}) -> loader deleted itself`,
            serverOnSnapshot: true,
            bannedSnapshot: true,
          });
          await writeState(state);

          await sendDiscordWebhook({
            title: "Banned Client Blocked (Self-Deleted)",
            color: 0xef4444,
            event: "BANNED_BLOCKED",
            ip,
            discordId,
            discordUsername,
            licenseKey: licenseKey || ban.licenseKey || "-",
            hwid,
            volumeId,
            tpmHash,
            pcName,
            serverOn: true,
            details: `Matched ban: ${ban.reason}. Access blocked & loader deleted.`,
          });

          return sendJson(res, 200, {
            allowed: false,
            serverOn: true,
            banned: true,
            selfDelete: true,
            reason: ban.reason,
          });
        }

        if (action === "startup") {
          state = appendLog(state, {
            event: "LOADER_OPENED",
            ip,
            discordUsername,
            discordId,
            licenseKey: "-",
            hwid,
            volumeId,
            tpmHash,
            pcName,
            details: "Server ON gate passed, key UI allowed",
            serverOnSnapshot: true,
            bannedSnapshot: false,
          });
          await writeState(state);
        }

        const vaultShare = computeServerVaultShare(clientNonce, tlsBind, hwid);

        return sendJson(res, 200, {
          allowed: true,
          serverOn: true,
          banned: false,
          selfDelete: false,
          clientIp: ip,
          vaultShare,
        });
      } catch {
        return sendJson(res, 400, { allowed: false, error: "Invalid request" });
      }
    }

    if (route === "loader/login" && method === "POST") {
      try {
        const body = await readJsonBody(req);
        const ip = extractClientIp(req);
        const licenseKey = String(body.key || "-").trim();
        const keyauthUser = String(body.username || "").trim();
        const hwid = String(body.hwid || "unknown").trim();
        const volumeId = String(body.volumeId || "unknown").trim();
        const tpmHash = String(body.tpmHash || "none").trim();
        const pcName = String(body.pcName || "unknown").trim();
        const discordUsername = String(body.discordUsername || "unknown").trim();
        const discordId = String(body.discordId || "").trim();
        const success = Boolean(body.success);
        const message = String(body.message || "").trim();

        let state = await readState();
        const ban = findMatchingBan(state.bans, {
          ip,
          discordUsername,
          discordId,
          hwid,
          volumeId,
          tpmHash,
          licenseKey,
        });

        const eventType = !state.serverOn
          ? "SERVER_OFF_KILLED"
          : ban
            ? "BANNED_BLOCKED"
            : success
              ? "LOGIN_OK"
              : "LOGIN_FAIL";

        state = appendLog(state, {
          event: eventType,
          ip,
          discordUsername,
          discordId,
          licenseKey,
          hwid,
          volumeId,
          tpmHash,
          pcName,
          details: `${keyauthUser ? `User=${keyauthUser} | ` : ""}${message || (success ? "Authenticated" : "Failed")}`,
          serverOnSnapshot: state.serverOn,
          bannedSnapshot: Boolean(ban),
        });
        await writeState(state);

        await sendDiscordWebhook({
          title:
            eventType === "LOGIN_OK"
              ? "Loader Login Successful"
              : eventType === "LOGIN_FAIL"
                ? "Loader Login Failed"
                : eventType === "BANNED_BLOCKED"
                  ? "Banned User Login Attempt"
                  : "Server OFF Login Attempt",
          color: eventType === "LOGIN_OK" ? 0xc084fc : eventType === "LOGIN_FAIL" ? 0xf59e0b : 0xef4444,
          event: eventType,
          ip,
          discordId,
          discordUsername,
          licenseKey,
          hwid,
          volumeId,
          tpmHash,
          pcName,
          serverOn: state.serverOn,
          details: message || (success ? "Key verified via KeyAuth" : "Invalid key"),
        });

        if (!state.serverOn) {
          return sendJson(res, 200, {
            allowed: false,
            serverOn: false,
            banned: Boolean(ban),
            selfDelete: true,
          });
        }

        if (ban) {
          return sendJson(res, 200, {
            allowed: false,
            serverOn: true,
            banned: true,
            selfDelete: true,
            reason: ban.reason,
          });
        }

        const vaultShare = computeServerVaultShare(clientNonce, tlsBind, hwid);

        return sendJson(res, 200, {
          allowed: true,
          serverOn: true,
          banned: false,
          selfDelete: false,
          clientIp: ip,
          vaultShare,
        });
      } catch {
        return sendJson(res, 400, { allowed: false, error: "Invalid request" });
      }
    }

    return sendJson(res, 404, { ok: false, error: "Unknown loader route." });
  }

  return sendJson(res, 404, { ok: false, error: "Not found." });
};
