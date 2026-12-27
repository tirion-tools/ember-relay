// Tirion Ember — Zero-Knowledge Family Status Relay (Cloudflare Worker)
// Deployed at: https://ember.tirion.tools (or self-hosted anywhere)
//
// Zero-knowledge guarantees:
//   - Stores only an anonymous 32-hex mailbox ID (HMAC-SHA256 of device_id under the user's
//     private Circle Key), an optional SHA-256 hash of a device-local write token (TOFU), and
//     an opaque AES-256-GCM ciphertext envelope (<= 16 KiB).
//   - Automatically expires every entry after 7 days (604,800 s).
//   - Zero accounts, zero IP logging, zero analytics, strictly read-only GET surface.

const MAX_BYTES = 16384;
const TTL_SECS = 604800; // 7 days

const SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
};

function isValidEnvelope(obj, expectedMailbox) {
  if (!obj || typeof obj !== "object") return false;
  if (obj.v !== 1) return false;
  if (obj.mailbox_id !== expectedMailbox) return false;
  if (typeof obj.nonce_b64 !== "string" || obj.nonce_b64.length < 12 || obj.nonce_b64.length > 32) {
    return false;
  }
  if (
    typeof obj.ciphertext_b64 !== "string" ||
    obj.ciphertext_b64.length < 24 ||
    obj.ciphertext_b64.length > 22000
  ) {
    return false;
  }
  return true;
}

function isValidWriteToken(tok) {
  return typeof tok === "string" && /^[A-Za-z0-9_-]{32,128}$/.test(tok);
}

async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function parseStoredRecord(raw) {
  if (!raw) return null;
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj === "object" && obj.envelope) {
      return {
        write_hash: typeof obj.write_hash === "string" ? obj.write_hash : null,
        envelope: obj.envelope,
      };
    }
    // Legacy bare envelope stored directly in KV.
    if (obj && typeof obj === "object" && obj.v === 1 && obj.mailbox_id) {
      return { write_hash: null, envelope: obj };
    }
  } catch {
    return null;
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return new Response(
        JSON.stringify({ ok: true, service: "ember-relay", zero_knowledge: true }),
        {
          status: 200,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
        }
      );
    }

    const match = url.pathname.match(/^\/v1\/box\/([0-9a-f]{32})$/);
    if (!match) {
      return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
    }
    const mailboxId = match[1];

    if (request.method === "PUT") {
      const contentLen = Number(request.headers.get("content-length") || "0");
      if (contentLen > MAX_BYTES) {
        return new Response("Payload Too Large", { status: 413, headers: SECURITY_HEADERS });
      }
      const raw = await request.text();
      if (raw.length === 0 || raw.length > MAX_BYTES) {
        return new Response("Invalid Payload Size", { status: 413, headers: SECURITY_HEADERS });
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return new Response("Invalid JSON", { status: 400, headers: SECURITY_HEADERS });
      }
      if (!isValidEnvelope(parsed, mailboxId)) {
        return new Response("Invalid Envelope", { status: 400, headers: SECURITY_HEADERS });
      }

      const writeTokHeader = request.headers.get("x-write-token");
      if (writeTokHeader !== null && !isValidWriteToken(writeTokHeader)) {
        return new Response("Invalid Write Token", { status: 400, headers: SECURITY_HEADERS });
      }
      const incomingHash = writeTokHeader ? await sha256Hex(writeTokHeader) : null;

      // Enforce TOFU write-token lock when the slot already has one so read-only helpers
      // (who know mailbox_id but never receive write_token) cannot overwrite the beacon.
      const existing = parseStoredRecord(await env.BOXES.get(mailboxId));
      if (existing && existing.write_hash) {
        if (!incomingHash || !constantTimeEqualHex(existing.write_hash, incomingHash)) {
          return new Response("Forbidden", { status: 403, headers: SECURITY_HEADERS });
        }
      }

      const cleanEnvelope = {
        v: 1,
        mailbox_id: mailboxId,
        nonce_b64: parsed.nonce_b64,
        ciphertext_b64: parsed.ciphertext_b64,
      };
      const record = {
        write_hash: existing?.write_hash ?? incomingHash,
        envelope: cleanEnvelope,
      };
      await env.BOXES.put(mailboxId, JSON.stringify(record), { expirationTtl: TTL_SECS });
      return new Response("OK", { status: 200, headers: SECURITY_HEADERS });
    }

    if (request.method === "DELETE") {
      const writeTokHeader = request.headers.get("x-write-token");
      if (!isValidWriteToken(writeTokHeader)) {
        return new Response("Forbidden", { status: 403, headers: SECURITY_HEADERS });
      }
      const existing = parseStoredRecord(await env.BOXES.get(mailboxId));
      if (!existing) {
        return new Response(null, { status: 204, headers: SECURITY_HEADERS });
      }
      if (!existing.write_hash) {
        return new Response("Forbidden", { status: 403, headers: SECURITY_HEADERS });
      }
      const incomingHash = await sha256Hex(writeTokHeader);
      if (!constantTimeEqualHex(existing.write_hash, incomingHash)) {
        return new Response("Forbidden", { status: 403, headers: SECURITY_HEADERS });
      }
      await env.BOXES.delete(mailboxId);
      return new Response(null, { status: 204, headers: SECURITY_HEADERS });
    }

    if (request.method === "GET") {
      const existing = parseStoredRecord(await env.BOXES.get(mailboxId));
      if (!existing) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      // Return only the 4-field ciphertext envelope; never expose write_hash.
      return new Response(JSON.stringify(existing.envelope), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
      });
    }

    return new Response("Method Not Allowed", { status: 405, headers: SECURITY_HEADERS });
  },
};
