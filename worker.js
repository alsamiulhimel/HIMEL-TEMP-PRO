/**
 * HIMEL TEMP PRO — backend Worker (single file, no dependencies)
 *
 * Cloudflare Worker + D1 (binding: DB). Serves the extension API under
 * /api/v1/* and receives real mail through Cloudflare Email Routing
 * (catch-all or subdomain rule -> this Worker's email() handler).
 *
 * Env vars:
 *   MAIL_DOMAINS  Comma-separated verified domains, e.g. "alsamiulhimel.tech"
 *                 (default "alsamiulhimel.tech"). Only recipients on these
 *                 domains are accepted; mailboxes can only be created on them.
 *
 * Never fabricates mail: messages exist only if Email Routing delivered them.
 */

const VERSION = "1.0.0";
const SUPPORTED_EXPIRATIONS = [10, 30, 60, 360, 720, 1440];
const MAX_MAILBOXES_PER_CLIENT = 10;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MB decoded, per attachment
const MAX_BODY_CHARS = 512 * 1024;            // stored text/html cap per message
// Addresses that must never be claimable as temp mailboxes (owner's real mail).
const RESERVED_USERNAMES = new Set([
  "admin", "contact", "support", "info", "postmaster", "abuse", "webmaster",
  "hostmaster", "noc", "security", "hello", "mail", "root", "noreply", "no-reply"
]);
const BLOCKED_EXTENSIONS = new Set([
  "exe", "msi", "bat", "cmd", "com", "scr", "pif", "vbs", "js", "jse", "wsf",
  "wsh", "ps1", "sh", "jar", "apk", "dll", "reg", "hta", "lnk", "cpl", "inf"
]);

/* ------------------------------------------------------------------ utils */

function mailDomains(env) {
  const raw = (env && env.MAIL_DOMAINS) || "alsamiulhimel.tech";
  return raw.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allow = origin.startsWith("chrome-extension://") || origin.startsWith("moz-extension://")
    ? origin
    : "*";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin"
  };
}

function json(request, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(request) }
  });
}

function apiError(request, status, message, code) {
  return json(request, { error: message, code }, status);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const ADJECTIVES = ["swift", "bright", "calm", "happy", "brave", "clever", "gentle", "golden", "lucky", "merry", "noble", "proud", "quick", "royal", "smart", "sunny", "vivid", "witty", "zesty", "cosmic"];
const NOUNS = ["tiger", "river", "falcon", "panda", "ocean", "forest", "comet", "harbor", "meadow", "rocket", "sparrow", "willow", "zephyr", "badger", "cobalt", "dolphin", "ember", "glacier", "heron", "island"];

function randomUsername() {
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
  const num = 100 + Math.floor(Math.random() * 900);
  return `${pick(ADJECTIVES)}.${pick(NOUNS)}${num}`;
}

function validUsername(u) {
  return typeof u === "string" && /^[a-z0-9][a-z0-9._-]{2,29}$/.test(u) && !u.includes("..");
}

function iso(ms) {
  return new Date(ms).toISOString();
}

/* ------------------------------------------------------------- D1 helpers */

async function cleanupExpired(db, now) {
  // Lazy expiry: expired mailboxes and everything in them disappear.
  await db.batch([
    db.prepare(
      "DELETE FROM attachment_chunks WHERE attachment_id IN (SELECT a.id FROM attachments a JOIN messages m ON m.id = a.message_id JOIN mailboxes b ON b.id = m.mailbox_id WHERE b.expires_at <= ?)"
    ).bind(now),
    db.prepare(
      "DELETE FROM attachments WHERE message_id IN (SELECT m.id FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE b.expires_at <= ?)"
    ).bind(now),
    db.prepare(
      "DELETE FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE expires_at <= ?)"
    ).bind(now),
    db.prepare("DELETE FROM mailboxes WHERE expires_at <= ?").bind(now)
  ]);
}

async function authenticate(request, db) {
  const header = request.headers.get("Authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const hash = await sha256Hex(match[1].trim());
  return db.prepare("SELECT id, created_at FROM clients WHERE token_hash = ?").bind(hash).first();
}

function serializeMailbox(row) {
  return {
    id: row.id,
    email: row.email,
    username: row.username,
    domain: row.domain,
    label: row.label || "",
    favorite: Boolean(row.favorite),
    isFavorite: Boolean(row.favorite),
    ttlMinutes: Number(row.ttl_minutes),
    createdAt: iso(row.created_at),
    expiresAt: iso(row.expires_at),
    messageCount: Number(row.message_count || 0),
    unreadCount: Number(row.unread_count || 0)
  };
}

const MAILBOX_SELECT = `
  SELECT b.*,
    (SELECT COUNT(*) FROM messages m WHERE m.mailbox_id = b.id) AS message_count,
    (SELECT COUNT(*) FROM messages m WHERE m.mailbox_id = b.id AND m.is_read = 0) AS unread_count
  FROM mailboxes b`;

async function getOwnedMailbox(db, clientId, mailboxId) {
  return db.prepare(`${MAILBOX_SELECT} WHERE b.id = ? AND b.client_id = ?`)
    .bind(mailboxId, clientId).first();
}

function extractOtpCodes(subject, text) {
  const hay = `${subject || ""}\n${text || ""}`;
  const codes = [];
  const keywordRe = /(?:code|otp|verification|verify|pin|passcode)[^0-9]{0,40}(\d{4,8})\b/gi;
  let m;
  while ((m = keywordRe.exec(hay)) && codes.length < 5) {
    if (!codes.includes(m[1])) codes.push(m[1]);
  }
  if (!codes.length) {
    const six = hay.match(/\b(\d{6})\b/);
    if (six) codes.push(six[1]);
  }
  return codes;
}

function serializeMessage(row, attachments) {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    fromName: row.from_name || "",
    fromAddress: row.from_address || "",
    subject: row.subject || "",
    snippet: row.snippet || "",
    textBody: row.text_body || "",
    htmlBody: row.html_body || "",
    isRead: Boolean(row.is_read),
    hasOtp: Boolean(row.has_otp),
    otpCodes: extractOtpCodes(row.subject, row.text_body),
    receivedAt: iso(row.received_at),
    hasAttachments: attachments.length > 0,
    attachments
  };
}

async function attachmentMeta(db, messageIds) {
  const byMessage = new Map(messageIds.map((id) => [id, []]));
  if (!messageIds.length) return byMessage;
  const placeholders = messageIds.map(() => "?").join(",");
  const { results } = await db.prepare(
    `SELECT id, message_id, filename, content_type, size_bytes, blocked,
            EXISTS (SELECT 1 FROM attachment_chunks c WHERE c.attachment_id = attachments.id) AS has_data
     FROM attachments WHERE message_id IN (${placeholders})`
  ).bind(...messageIds).all();
  for (const a of results || []) {
    byMessage.get(a.message_id)?.push({
      id: a.id,
      filename: a.filename,
      contentType: a.content_type,
      sizeBytes: Number(a.size_bytes),
      size: Number(a.size_bytes),
      blocked: Boolean(a.blocked),
      available: !a.blocked && Boolean(a.has_data)
    });
  }
  return byMessage;
}

async function getOwnedMessage(db, clientId, messageId) {
  return db.prepare(
    `SELECT m.* FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
     WHERE m.id = ? AND b.client_id = ?`
  ).bind(messageId, clientId).first();
}

async function deleteMailboxCascade(db, mailboxId) {
  await db.batch([
    db.prepare("DELETE FROM attachment_chunks WHERE attachment_id IN (SELECT a.id FROM attachments a JOIN messages m ON m.id = a.message_id WHERE m.mailbox_id = ?)").bind(mailboxId),
    db.prepare("DELETE FROM attachments WHERE message_id IN (SELECT id FROM messages WHERE mailbox_id = ?)").bind(mailboxId),
    db.prepare("DELETE FROM messages WHERE mailbox_id = ?").bind(mailboxId),
    db.prepare("DELETE FROM mailboxes WHERE id = ?").bind(mailboxId)
  ]);
}

/* ------------------------------------------------------------------- API */

async function handleApi(request, env, url) {
  const db = env.DB;
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;
  const domains = mailDomains(env);

  if (method === "GET" && path === "/api/v1/capabilities") {
    return json(request, {
      configured: domains.length > 0,
      provider: "cloudflare-email-routing",
      verifiedDomains: domains,
      supportedExpirations: SUPPORTED_EXPIRATIONS,
      maxMailboxesPerClient: MAX_MAILBOXES_PER_CLIENT,
      maintenanceMode: false,
      maintenanceMessage: "",
      setupMessage: "",
      version: VERSION
    });
  }

  if (method === "POST" && path === "/api/v1/client/register") {
    const clientId = crypto.randomUUID();
    const token = randomToken();
    await db.prepare("INSERT INTO clients (id, token_hash, created_at) VALUES (?, ?, ?)")
      .bind(clientId, await sha256Hex(token), Date.now()).run();
    return json(request, { clientId, token });
  }

  const client = await authenticate(request, db);
  if (!client) return apiError(request, 401, "Invalid or missing client token.", "UNAUTHORIZED");

  const now = Date.now();
  await cleanupExpired(db, now);

  if (method === "GET" && path === "/api/v1/domains") {
    return json(request, { domains });
  }

  if (method === "GET" && path === "/api/v1/mailboxes") {
    const { results } = await db.prepare(
      `${MAILBOX_SELECT} WHERE b.client_id = ? ORDER BY b.created_at DESC`
    ).bind(client.id).all();
    return json(request, { mailboxes: (results || []).map(serializeMailbox) });
  }

  if (method === "POST" && path === "/api/v1/mailboxes") {
    const body = await request.json().catch(() => ({}));
    const domain = String(body.domain || domains[0] || "").toLowerCase();
    if (!domains.includes(domain)) {
      return apiError(request, 400, "Domain is not available.", "INVALID_DOMAIN");
    }
    const ttlMinutes = Number(body.ttlMinutes ?? 60);
    if (!SUPPORTED_EXPIRATIONS.includes(ttlMinutes)) {
      return apiError(request, 400, `ttlMinutes must be one of ${SUPPORTED_EXPIRATIONS.join(", ")}.`, "INVALID_TTL");
    }
    const countRow = await db.prepare(
      "SELECT COUNT(*) AS c FROM mailboxes WHERE client_id = ?"
    ).bind(client.id).first();
    if (Number(countRow.c) >= MAX_MAILBOXES_PER_CLIENT) {
      return apiError(request, 429, `Maximum ${MAX_MAILBOXES_PER_CLIENT} active mailboxes per client.`, "MAILBOX_LIMIT");
    }

    let username = String(body.username || "").trim().toLowerCase();
    const custom = Boolean(username);
    if (custom && !validUsername(username)) {
      return apiError(request, 400, "Username must be 3-30 characters: lowercase letters, digits, dot, underscore or hyphen.", "INVALID_USERNAME");
    }
    if (custom && RESERVED_USERNAMES.has(username)) {
      return apiError(request, 400, "That username is reserved.", "RESERVED_USERNAME");
    }

    for (let attempt = 0; attempt < 12; attempt++) {
      if (!custom) username = randomUsername();
      const email = `${username}@${domain}`;
      const id = crypto.randomUUID();
      try {
        await db.prepare(
          `INSERT INTO mailboxes (id, client_id, email, username, domain, label, favorite, ttl_minutes, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, '', 0, ?, ?, ?)`
        ).bind(id, client.id, email, username, domain, ttlMinutes, now, now + ttlMinutes * 60000).run();
        const row = await getOwnedMailbox(db, client.id, id);
        return json(request, { mailbox: serializeMailbox(row) }, 201);
      } catch (err) {
        if (String(err && err.message).includes("UNIQUE")) {
          if (custom) return apiError(request, 409, "That email address is already taken.", "EMAIL_TAKEN");
          continue; // random collision: try another name
        }
        throw err;
      }
    }
    return apiError(request, 503, "Could not allocate a mailbox, please retry.", "ALLOCATION_FAILED");
  }

  if (method === "POST" && path === "/api/v1/mailboxes/bulk-delete") {
    const body = await request.json().catch(() => ({}));
    const ids = Array.isArray(body.ids) ? body.ids.slice(0, 50) : [];
    let deleted = 0;
    for (const id of ids) {
      const box = await getOwnedMailbox(db, client.id, String(id));
      if (box) { await deleteMailboxCascade(db, box.id); deleted++; }
    }
    return json(request, { ok: true, deleted });
  }

  const mailboxMatch = path.match(/^\/api\/v1\/mailboxes\/([^/]+)$/);
  if (mailboxMatch && method === "PATCH") {
    const box = await getOwnedMailbox(db, client.id, decodeURIComponent(mailboxMatch[1]));
    if (!box) return apiError(request, 404, "Mailbox not found.", "NOT_FOUND");
    const body = await request.json().catch(() => ({}));
    const favorite = body.favorite !== undefined ? body.favorite
      : body.isFavorite !== undefined ? body.isFavorite : undefined;
    if (favorite !== undefined) {
      await db.prepare("UPDATE mailboxes SET favorite = ? WHERE id = ?")
        .bind(favorite ? 1 : 0, box.id).run();
    }
    if (typeof body.label === "string") {
      await db.prepare("UPDATE mailboxes SET label = ? WHERE id = ?")
        .bind(body.label.slice(0, 80), box.id).run();
    }
    if (body.ttlMinutes !== undefined) {
      const ttl = Number(body.ttlMinutes);
      if (!SUPPORTED_EXPIRATIONS.includes(ttl)) {
        return apiError(request, 400, `ttlMinutes must be one of ${SUPPORTED_EXPIRATIONS.join(", ")}.`, "INVALID_TTL");
      }
      await db.prepare("UPDATE mailboxes SET ttl_minutes = ?, expires_at = ? WHERE id = ?")
        .bind(ttl, now + ttl * 60000, box.id).run();
    } else if (body.expiresAt !== undefined) {
      const exp = Date.parse(body.expiresAt);
      if (!Number.isFinite(exp) || exp <= now || exp > now + 1440 * 60000) {
        return apiError(request, 400, "expiresAt must be within the next 24 hours.", "INVALID_EXPIRY");
      }
      await db.prepare("UPDATE mailboxes SET expires_at = ? WHERE id = ?").bind(exp, box.id).run();
    }
    const updated = await getOwnedMailbox(db, client.id, box.id);
    return json(request, { mailbox: serializeMailbox(updated) });
  }
  if (mailboxMatch && method === "DELETE") {
    const box = await getOwnedMailbox(db, client.id, decodeURIComponent(mailboxMatch[1]));
    if (!box) return apiError(request, 404, "Mailbox not found.", "NOT_FOUND");
    await deleteMailboxCascade(db, box.id);
    return json(request, { ok: true, deletedId: box.id });
  }

  const messagesMatch = path.match(/^\/api\/v1\/mailboxes\/([^/]+)\/messages$/);
  if (messagesMatch && method === "GET") {
    const box = await getOwnedMailbox(db, client.id, decodeURIComponent(messagesMatch[1]));
    if (!box) return apiError(request, 404, "Mailbox not found.", "NOT_FOUND");
    const q = (url.searchParams.get("q") || "").trim();
    const unreadOnly = url.searchParams.get("unread") === "true";
    const otpOnly = url.searchParams.get("otp") === "true";
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit")) || 50));
    let sql = "SELECT * FROM messages WHERE mailbox_id = ?";
    const binds = [box.id];
    if (unreadOnly) sql += " AND is_read = 0";
    if (otpOnly) sql += " AND has_otp = 1";
    if (q) {
      sql += " AND (subject LIKE ? OR from_name LIKE ? OR from_address LIKE ? OR snippet LIKE ? OR text_body LIKE ?)";
      const like = `%${q.replace(/[%_]/g, "")}%`;
      binds.push(like, like, like, like, like);
    }
    sql += " ORDER BY received_at DESC LIMIT ?";
    binds.push(limit);
    const { results } = await db.prepare(sql).bind(...binds).all();
    const rows = results || [];
    const meta = await attachmentMeta(db, rows.map((r) => r.id));
    return json(request, { messages: rows.map((r) => serializeMessage(r, meta.get(r.id) || [])) });
  }

  const attachmentMatch = path.match(/^\/api\/v1\/messages\/([^/]+)\/attachments\/([^/]+)$/);
  if (attachmentMatch && method === "GET") {
    const msg = await getOwnedMessage(db, client.id, decodeURIComponent(attachmentMatch[1]));
    if (!msg) return apiError(request, 404, "Message not found.", "NOT_FOUND");
    const att = await db.prepare(
      "SELECT * FROM attachments WHERE id = ? AND message_id = ?"
    ).bind(decodeURIComponent(attachmentMatch[2]), msg.id).first();
    if (!att) return apiError(request, 404, "Attachment not found.", "NOT_FOUND");
    const { results: chunks } = await db.prepare(
      "SELECT data_b64 FROM attachment_chunks WHERE attachment_id = ? ORDER BY idx"
    ).bind(att.id).all();
    if (att.blocked || !(chunks && chunks.length)) {
      return apiError(request, 403, "This attachment is not available for download.", "ATTACHMENT_BLOCKED");
    }
    const binary = atob(chunks.map((c) => c.data_b64).join(""));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const safeName = String(att.filename || "attachment").replace(/[^\w.\- ]+/g, "_");
    return new Response(bytes, {
      headers: {
        "Content-Type": att.content_type || "application/octet-stream",
        "Content-Disposition": `attachment; filename="${safeName}"`,
        ...corsHeaders(request)
      }
    });
  }

  const readMatch = path.match(/^\/api\/v1\/messages\/([^/]+)\/read$/);
  if (readMatch && method === "PATCH") {
    const msg = await getOwnedMessage(db, client.id, decodeURIComponent(readMatch[1]));
    if (!msg) return apiError(request, 404, "Message not found.", "NOT_FOUND");
    const body = await request.json().catch(() => ({}));
    await db.prepare("UPDATE messages SET is_read = ? WHERE id = ?")
      .bind(body.isRead ? 1 : 0, msg.id).run();
    const updated = await getOwnedMessage(db, client.id, msg.id);
    const meta = await attachmentMeta(db, [msg.id]);
    return json(request, { message: serializeMessage(updated, meta.get(msg.id) || []) });
  }

  const messageMatch = path.match(/^\/api\/v1\/messages\/([^/]+)$/);
  if (messageMatch && method === "GET") {
    const msg = await getOwnedMessage(db, client.id, decodeURIComponent(messageMatch[1]));
    if (!msg) return apiError(request, 404, "Message not found.", "NOT_FOUND");
    const meta = await attachmentMeta(db, [msg.id]);
    return json(request, { message: serializeMessage(msg, meta.get(msg.id) || []) });
  }
  if (messageMatch && method === "DELETE") {
    const msg = await getOwnedMessage(db, client.id, decodeURIComponent(messageMatch[1]));
    if (!msg) return apiError(request, 404, "Message not found.", "NOT_FOUND");
    await db.batch([
      db.prepare("DELETE FROM attachment_chunks WHERE attachment_id IN (SELECT id FROM attachments WHERE message_id = ?)").bind(msg.id),
      db.prepare("DELETE FROM attachments WHERE message_id = ?").bind(msg.id),
      db.prepare("DELETE FROM messages WHERE id = ?").bind(msg.id)
    ]);
    return json(request, { ok: true, deletedId: msg.id });
  }

  return apiError(request, 404, "Route not found.", "NOT_FOUND");
}

/* ------------------------------------------------------------- MIME parse */

function decodeEncodedWords(value) {
  if (!value) return "";
  // Adjacent encoded-words separated only by whitespace join without the space.
  const joined = value.replace(/(\?=)[ \t]+(=\?)/g, "$1$2");
  return joined.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_, charset, enc, text) => {
    try {
      let bytes;
      if (enc.toLowerCase() === "b") {
        const binary = atob(text);
        bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
      } else {
        bytes = qpToBytes(text.replace(/_/g, " "));
      }
      return new TextDecoder(charset.toLowerCase()).decode(bytes);
    } catch {
      return text;
    }
  });
}

function qpToBytes(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
      out.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 2;
    } else if (text[i] === "=" && (text[i + 1] === "\n" || text[i + 1] === "\r")) {
      while (text[i + 1] === "\r" || text[i + 1] === "\n") i++; // soft line break
    } else {
      out.push(text.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function parseHeaders(block) {
  const headers = {};
  let lastKey = null;
  for (const line of block.split(/\r\n|\n/)) {
    if (/^[ \t]/.test(line) && lastKey) {
      headers[lastKey] += " " + line.trim();
      continue;
    }
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    lastKey = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    headers[lastKey] = headers[lastKey] ? `${headers[lastKey]}, ${value}` : value;
  }
  return headers;
}

function splitHeadBody(raw) {
  const match = raw.match(/\r\n\r\n|\n\n|\r\r/);
  if (!match) return { headers: parseHeaders(raw), body: "" };
  return {
    headers: parseHeaders(raw.slice(0, match.index)),
    body: raw.slice(match.index + match[0].length)
  };
}

function headerParams(value) {
  const params = {};
  if (!value) return params;
  const re = /;\s*([a-zA-Z0-9\-*]+)\s*=\s*(?:"([^"]*)"|([^;]*))/g;
  let m;
  while ((m = re.exec(value))) {
    params[m[1].toLowerCase()] = (m[2] ?? m[3] ?? "").trim();
  }
  return params;
}

function decodeBodyBytes(body, encoding) {
  const enc = (encoding || "7bit").toLowerCase().trim();
  if (enc === "base64") {
    const clean = body.replace(/[^A-Za-z0-9+/=]/g, "");
    const binary = atob(clean);
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  }
  if (enc === "quoted-printable") return qpToBytes(body);
  return Uint8Array.from(body, (c) => c.charCodeAt(0) & 0xff);
}

function bytesToText(bytes, charset) {
  try {
    return new TextDecoder((charset || "utf-8").toLowerCase()).decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes);
  }
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/** Walk a MIME entity, collecting text/html bodies and attachments. */
function walkEntity(headers, body, out, depth = 0) {
  if (depth > 8) return;
  const contentTypeRaw = headers["content-type"] || "text/plain";
  const contentType = contentTypeRaw.split(";")[0].trim().toLowerCase();
  const params = headerParams(contentTypeRaw);
  const dispositionRaw = headers["content-disposition"] || "";
  const disposition = dispositionRaw.split(";")[0].trim().toLowerCase();
  const dispParams = headerParams(dispositionRaw);
  const filename = decodeEncodedWords(dispParams.filename || params.name || "");
  const encoding = headers["content-transfer-encoding"];

  if (contentType.startsWith("multipart/") && params.boundary) {
    const delimiter = `--${params.boundary}`;
    const parts = body.split(delimiter);
    for (const part of parts.slice(1)) {
      if (part.startsWith("--")) break; // closing delimiter
      const cleaned = part.replace(/^\r\n|^\n/, "").replace(/\r\n$|\n$/, "");
      const { headers: partHeaders, body: partBody } = splitHeadBody(cleaned);
      walkEntity(partHeaders, partBody, out, depth + 1);
    }
    return;
  }

  const isAttachment = disposition === "attachment" ||
    (filename && contentType !== "text/plain" && contentType !== "text/html");

  if (isAttachment) {
    let bytes;
    try {
      bytes = decodeBodyBytes(body, encoding);
    } catch {
      out.notes.push(`Attachment "${filename || "unnamed"}" could not be decoded and was skipped.`);
      return;
    }
    const name = filename || "attachment";
    const ext = (name.split(".").pop() || "").toLowerCase();
    const blocked = BLOCKED_EXTENSIONS.has(ext);
    if (bytes.length > MAX_ATTACHMENT_BYTES) {
      out.notes.push(`Attachment "${name}" (${Math.round(bytes.length / 1024)} KB) exceeded the 5 MB limit and was not stored.`);
      out.attachments.push({ filename: name, contentType, sizeBytes: bytes.length, blocked: false, dataB64: null });
      return;
    }
    out.attachments.push({
      filename: name,
      contentType,
      sizeBytes: bytes.length,
      blocked,
      dataB64: blocked ? null : bytesToBase64(bytes)
    });
    return;
  }

  let text = "";
  try {
    text = bytesToText(decodeBodyBytes(body, encoding), params.charset);
  } catch {
    text = body;
  }
  if (contentType === "text/html") {
    if (text.length > out.html.length) out.html = text;
  } else if (contentType === "text/plain" || contentType.startsWith("text/")) {
    if (text.length > out.text.length) out.text = text;
  }
}

function htmlToText(html) {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/p>/gi, "\n\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"').replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function parseFrom(value) {
  const decoded = decodeEncodedWords(value || "");
  const angle = decoded.match(/^(.*?)<([^>]+)>\s*$/);
  if (angle) {
    return {
      name: angle[1].trim().replace(/^"|"$/g, ""),
      address: angle[2].trim().toLowerCase()
    };
  }
  const bare = decoded.trim();
  return { name: "", address: bare.toLowerCase() };
}

async function handleEmail(message, env) {
  const db = env.DB;
  const recipient = String(message.to || "").trim().toLowerCase();
  const domain = recipient.split("@")[1] || "";
  if (!mailDomains(env).includes(domain)) {
    message.setReject("This domain does not accept mail here.");
    return;
  }
  const now = Date.now();
  await cleanupExpired(db, now);
  const box = await db.prepare(
    "SELECT * FROM mailboxes WHERE email = ? AND expires_at > ?"
  ).bind(recipient, now).first();
  if (!box) {
    message.setReject("This temporary mailbox does not exist or has expired.");
    return;
  }

  const raw = await new Response(message.raw).text();
  const { headers, body } = splitHeadBody(raw);
  const out = { text: "", html: "", attachments: [], notes: [] };
  walkEntity(headers, body, out);

  let textBody = out.text.trim();
  const htmlBody = out.html.slice(0, MAX_BODY_CHARS);
  if (!textBody && htmlBody) textBody = htmlToText(htmlBody);
  if (out.notes.length) {
    textBody = `${textBody}\n\n[${out.notes.join(" ")}]`.trim();
  }
  textBody = textBody.slice(0, MAX_BODY_CHARS);

  const from = parseFrom(headers.from || message.from || "");
  const subject = decodeEncodedWords(headers.subject || "").trim() || "(No Subject)";
  const snippet = textBody.replace(/\s+/g, " ").trim().slice(0, 140);
  const hasOtp = extractOtpCodes(subject, textBody).length > 0 ? 1 : 0;
  const messageId = crypto.randomUUID();

  const statements = [
    db.prepare(
      `INSERT INTO messages (id, mailbox_id, from_name, from_address, subject, snippet, text_body, html_body, is_read, has_otp, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
    ).bind(messageId, box.id, from.name, from.address, subject, snippet, textBody, htmlBody, hasOtp, now)
  ];
  for (const att of out.attachments) {
    const attId = crypto.randomUUID();
    statements.push(
      db.prepare(
        `INSERT INTO attachments (id, message_id, filename, content_type, size_bytes, blocked)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).bind(attId, messageId, att.filename, att.contentType, att.sizeBytes, att.blocked ? 1 : 0)
    );
    if (att.dataB64) {
      const CHUNK = 1000000; // chars per row, safely under D1's 2 MB value cap
      for (let i = 0, idx = 0; i < att.dataB64.length; i += CHUNK, idx++) {
        statements.push(
          db.prepare("INSERT INTO attachment_chunks (attachment_id, idx, data_b64) VALUES (?, ?, ?)")
            .bind(attId, idx, att.dataB64.slice(i, i + CHUNK))
        );
      }
    }
  }
  await db.batch(statements);
}

/* ------------------------------------------------------------ public pages */

const PRIVACY_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HIMEL TEMP PRO — Privacy Policy</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.65;color:#14213d}h1{color:#0b3d91}</style>
</head><body>
<h1>HIMEL TEMP PRO — Privacy Policy</h1>
<p><strong>Operator:</strong> AL Samiul Himel<br>
<strong>Contact:</strong> <a href="mailto:admin@alsamiulhimel.tech">admin@alsamiulhimel.tech</a></p>
<p>HIMEL TEMP PRO provides temporary, disposable email addresses. You generate an
address, receive mail and verification codes at it for a short time, and the
address and its messages are automatically deleted when it expires
(10 minutes to 24 hours, as you choose).</p>
<h2>What we store</h2>
<ul>
<li>An anonymous client ID and a hashed access token for your extension install.
We do not ask for your name, phone number, or any account.</li>
<li>The temporary addresses you create and the messages delivered to them,
including attachments up to 5 MB, until the address expires or you delete it.</li>
</ul>
<h2>What we do not do</h2>
<ul>
<li>We do not sell, rent, or share your data with advertisers or third parties.</li>
<li>We do not read your mail for advertising or profiling.</li>
<li>We do not keep expired mailboxes or their messages; deletion is automatic.</li>
</ul>
<h2>Security</h2>
<p>Access to a mailbox requires the token issued to your extension install.
Tokens are stored only as cryptographic hashes. Received HTML mail is shown in
the extension with scripts and remote tracking blocked by default.</p>
<h2>Your control</h2>
<p>You can delete any mailbox or message at any time from the extension;
deletion removes it from our database immediately. For questions or deletion
requests, contact <a href="mailto:admin@alsamiulhimel.tech">admin@alsamiulhimel.tech</a>.</p>
</body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }
    try {
      if (url.pathname === "/" && request.method === "GET") {
        return json(request, {
          service: "HIMEL TEMP PRO",
          status: "ok",
          version: VERSION,
          provider: "cloudflare-email-routing",
          domains: mailDomains(env)
        });
      }
      if (url.pathname === "/privacy" && request.method === "GET") {
        return new Response(PRIVACY_HTML, {
          headers: { "Content-Type": "text/html; charset=utf-8", ...corsHeaders(request) }
        });
      }
      if (url.pathname.startsWith("/api/v1/")) {
        return await handleApi(request, env, url);
      }
      return apiError(request, 404, "Not found.", "NOT_FOUND");
    } catch (err) {
      return apiError(request, 500, "Internal server error.", "INTERNAL_ERROR");
    }
  },

  async email(message, env) {
    await handleEmail(message, env);
  }
};
