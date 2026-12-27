// Tirion Ember — Zero-Knowledge Family Status Relay (Cloudflare Worker)
// Deployed at: https://ember.tirion.tools (or self-hosted anywhere)
//
// Zero-knowledge guarantees:
//   - Stores only an anonymous 32-hex mailbox ID (HMAC-SHA256 of device_id under the user's
//     private Circle Key), an optional SHA-256 hash of a device-local write token (TOFU), and
//     an opaque AES-256-GCM ciphertext envelope (<= 16 KiB).
//   - Optional content-free doorbell push (/v1/push/<mailbox_id>): stores opaque push targets
//     (UnifiedPush HTTPS endpoint, APNs token, or FCM token) per mailbox_id and sends a
//     content-free wake-up ping containing ONLY `mailbox_id` when a publisher sets
//     `X-Ember-Urgent: 1` on PUT. Neither the relay nor Apple/Google/UnifiedPush ever sees
//     keys, device names, or alert contents.
//   - Automatically expires beacons after 7 days (604,800 s) and push subscriptions after 30 days.
//   - Zero accounts, zero IP logging, zero analytics, strictly read-only GET surface.

const MAX_BYTES = 16384;
const MAX_PUSH_BODY_BYTES = 2048;
const MAX_PUSH_SUBS_PER_BOX = 8;
const TTL_SECS = 604800; // 7 days
const PUSH_TTL_SECS = 2592000; // 30 days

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

function isValidSubId(id) {
  return typeof id === "string" && /^[0-9a-f]{16,64}$/.test(id);
}

function isPrivateOrLocalHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "::1" ||
    h === "0.0.0.0"
  ) {
    return true;
  }
  // IPv4 literal check (reject RFC1918, loopback, link-local, metadata 169.254.169.254, CGNAT)
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  // IPv6 ULA / link-local
  if (h.includes(":")) {
    if (h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:") || h.startsWith("::ffff:")) {
      return true;
    }
  }
  return false;
}

function validatePushSubscription(obj) {
  if (!obj || typeof obj !== "object") return null;
  if (!isValidSubId(obj.sub_id)) return null;

  if (obj.kind === "unifiedpush") {
    if (typeof obj.endpoint !== "string" || obj.endpoint.length < 12 || obj.endpoint.length > 512) {
      return null;
    }
    let parsed;
    try {
      parsed = new URL(obj.endpoint);
    } catch {
      return null;
    }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (!parsed.hostname || isPrivateOrLocalHost(parsed.hostname)) return null;
    return { sub_id: obj.sub_id, kind: "unifiedpush", endpoint: parsed.toString() };
  }

  if (obj.kind === "apns") {
    if (typeof obj.token !== "string" || !/^[0-9a-fA-F]{64,256}$/.test(obj.token)) {
      return null;
    }
    return { sub_id: obj.sub_id, kind: "apns", token: obj.token.toLowerCase() };
  }

  if (obj.kind === "fcm") {
    if (typeof obj.token !== "string" || !/^[A-Za-z0-9_:\-]{32,512}$/.test(obj.token)) {
      return null;
    }
    return { sub_id: obj.sub_id, kind: "fcm", token: obj.token };
  }

  return null;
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
    if (obj && typeof obj === "object" && obj.v === 1 && obj.mailbox_id) {
      return { write_hash: null, envelope: obj };
    }
  } catch {
    return null;
  }
  return null;
}

function parsePushSubs(raw) {
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function signApnsJwt(env) {
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID })));
  const claims = base64UrlEncode(
    new TextEncoder().encode(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: Math.floor(Date.now() / 1000) }))
  );
  const signingInput = `${header}.${claims}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(env.APNS_KEY_PEM),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

async function getFcmAccessToken(env, fetchImpl) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        iss: env.FCM_CLIENT_EMAIL,
        scope: "https://www.googleapis.com/auth/firebase.messaging",
        aud: "https://oauth2.googleapis.com/token",
        iat: now,
        exp: now + 3600,
      })
    )
  );
  const signingInput = `${header}.${claims}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(env.FCM_PRIVATE_KEY_PEM),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
  const res = await fetchImpl("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${assertion}`,
  });
  if (!res.ok) return null;
  const json = await res.json();
  return typeof json?.access_token === "string" ? json.access_token : null;
}

async function dispatchDoorbell(mailboxId, env) {
  const pushKey = `push:${mailboxId}`;
  const subs = parsePushSubs(await env.BOXES.get(pushKey));
  if (subs.length === 0) return;

  const fetchImpl = env._fetch || fetch;
  const bodyPayload = JSON.stringify({ v: 1, mailbox_id: mailboxId });
  const deadIds = new Set();

  let apnsJwt = null;
  let fcmToken = null;

  for (const sub of subs) {
    try {
      if (sub.kind === "unifiedpush" && sub.endpoint) {
        const res = await fetchImpl(sub.endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            TTL: "300",
            Urgency: "high",
            Priority: "urgent",
          },
          body: bodyPayload,
        });
        if (res.status === 404 || res.status === 410) {
          deadIds.add(sub.sub_id);
        }
      } else if (
        sub.kind === "apns" &&
        sub.token &&
        env.APNS_KEY_PEM &&
        env.APNS_KEY_ID &&
        env.APNS_TEAM_ID &&
        env.APNS_BUNDLE_ID
      ) {
        if (!apnsJwt) apnsJwt = await signApnsJwt(env);
        const host = env.APNS_SANDBOX === "1" ? "api.sandbox.push.apple.com" : "api.push.apple.com";
        const res = await fetchImpl(`https://${host}/3/device/${sub.token}`, {
          method: "POST",
          headers: {
            Authorization: `bearer ${apnsJwt}`,
            "apns-topic": env.APNS_BUNDLE_ID,
            "apns-push-type": "alert",
            "apns-priority": "10",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            aps: {
              "mutable-content": 1,
              "content-available": 1,
              sound: "default",
              alert: {
                title: "Family Status",
                body: "New alert",
              },
            },
            v: 1,
            mailbox_id: mailboxId,
          }),
        });
        if (res.status === 410) deadIds.add(sub.sub_id);
      } else if (
        sub.kind === "fcm" &&
        sub.token &&
        env.FCM_PROJECT_ID &&
        env.FCM_CLIENT_EMAIL &&
        env.FCM_PRIVATE_KEY_PEM
      ) {
        if (!fcmToken) fcmToken = await getFcmAccessToken(env, fetchImpl);
        if (fcmToken) {
          const res = await fetchImpl(
            `https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,
            {
              method: "POST",
              headers: {
                Authorization: `Bearer ${fcmToken}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                message: {
                  token: sub.token,
                  android: { priority: "HIGH" },
                  data: { v: "1", mailbox_id: mailboxId },
                },
              }),
            }
          );
          if (res.status === 404 || res.status === 410) deadIds.add(sub.sub_id);
        }
      }
    } catch {
      // Best-effort doorbell delivery; never fail the status PUT.
    }
  }

  if (deadIds.size > 0) {
    const alive = subs.filter((s) => !deadIds.has(s.sub_id));
    if (alive.length === 0) {
      await env.BOXES.delete(pushKey);
    } else {
      await env.BOXES.put(pushKey, JSON.stringify(alive), { expirationTtl: PUSH_TTL_SECS });
    }
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return new Response(
        JSON.stringify({ ok: true, service: "ember-relay", zero_knowledge: true, doorbell_push: true }),
        {
          status: 200,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
        }
      );
    }

    // Content-free doorbell push registration: POST /v1/push/<mailbox_id>
    const pushMatch = url.pathname.match(/^\/v1\/push\/([0-9a-f]{32})$/);
    if (pushMatch) {
      const mailboxId = pushMatch[1];
      if (request.method !== "POST") {
        return new Response("Method Not Allowed", { status: 405, headers: SECURITY_HEADERS });
      }
      const contentLen = Number(request.headers.get("content-length") || "0");
      if (contentLen > MAX_PUSH_BODY_BYTES) {
        return new Response("Payload Too Large", { status: 413, headers: SECURITY_HEADERS });
      }
      const raw = await request.text();
      if (raw.length === 0 || raw.length > MAX_PUSH_BODY_BYTES) {
        return new Response("Invalid Payload Size", { status: 413, headers: SECURITY_HEADERS });
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return new Response("Invalid JSON", { status: 400, headers: SECURITY_HEADERS });
      }
      const cleanSub = validatePushSubscription(parsed);
      if (!cleanSub) {
        return new Response("Invalid Push Subscription", { status: 400, headers: SECURITY_HEADERS });
      }
      const pushKey = `push:${mailboxId}`;
      const existing = parsePushSubs(await env.BOXES.get(pushKey)).filter((s) => s.sub_id !== cleanSub.sub_id);
      existing.push(cleanSub);
      while (existing.length > MAX_PUSH_SUBS_PER_BOX) existing.shift();
      await env.BOXES.put(pushKey, JSON.stringify(existing), { expirationTtl: PUSH_TTL_SECS });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
      });
    }

    // Unregister a doorbell push target: DELETE /v1/push/<mailbox_id>/<sub_id>
    const pushDelMatch = url.pathname.match(/^\/v1\/push\/([0-9a-f]{32})\/([0-9a-f]{16,64})$/);
    if (pushDelMatch) {
      if (request.method !== "DELETE") {
        return new Response("Method Not Allowed", { status: 405, headers: SECURITY_HEADERS });
      }
      const pushKey = `push:${pushDelMatch[1]}`;
      const subId = pushDelMatch[2];
      const remaining = parsePushSubs(await env.BOXES.get(pushKey)).filter((s) => s.sub_id !== subId);
      if (remaining.length === 0) {
        await env.BOXES.delete(pushKey);
      } else {
        await env.BOXES.put(pushKey, JSON.stringify(remaining), { expirationTtl: PUSH_TTL_SECS });
      }
      return new Response(null, { status: 204, headers: SECURITY_HEADERS });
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

      // Content-free doorbell wake-up push when publisher marks this update urgent.
      if (request.headers.get("x-ember-urgent") === "1") {
        const pushWork = dispatchDoorbell(mailboxId, env);
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(pushWork);
        } else {
          await pushWork;
        }
      }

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
      await env.BOXES.delete(`push:${mailboxId}`);
      return new Response(null, { status: 204, headers: SECURITY_HEADERS });
    }

    if (request.method === "GET") {
      const existing = parseStoredRecord(await env.BOXES.get(mailboxId));
      if (!existing) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      // Return only the 4-field ciphertext envelope; never expose write_hash or push targets.
      return new Response(JSON.stringify(existing.envelope), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
      });
    }

    return new Response("Method Not Allowed", { status: 405, headers: SECURITY_HEADERS });
  },
};
