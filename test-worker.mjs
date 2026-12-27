// Unit tests for the Tirion Ember zero-knowledge Cloudflare Worker relay (`worker.js`).
import assert from "node:assert/strict";
import worker from "./worker.js";

function makeEnv() {
  const map = new Map();
  const outbound = [];
  let nextPushStatus = 200;
  return {
    BOXES: {
      async put(k, v, opts) {
        map.set(k, { v, opts });
      },
      async get(k) {
        return map.get(k)?.v ?? null;
      },
      async delete(k) {
        map.delete(k);
      },
    },
    async _fetch(url, init) {
      outbound.push({ url, init });
      return new Response("ok", { status: nextPushStatus });
    },
    _setPushStatus(s) {
      nextPushStatus = s;
    },
    _outbound: outbound,
    _map: map,
  };
}

const env = makeEnv();
const box = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const writeToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const wrongToken = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

const validEnvelope = (extra = {}) =>
  JSON.stringify({
    v: 1,
    mailbox_id: box,
    nonce_b64: "ABCDEFGHIJKLMNOP",
    ciphertext_b64: "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
    ...extra,
  });

// 1. Health check
{
  const res = await worker.fetch(new Request("https://ember.tirion.tools/health"), env);
  assert.equal(res.status, 200);
  const j = await res.json();
  assert.equal(j.service, "ember-relay");
  assert.equal(j.zero_knowledge, true);
  assert.equal(j.doorbell_push, true);
}

// 2. Unknown mailbox -> 404
{
  const res = await worker.fetch(new Request(`https://ember.tirion.tools/v1/box/${box}`), env);
  assert.equal(res.status, 404);
}

// 3. Reject invalid mailbox ID format
{
  const res = await worker.fetch(new Request("https://ember.tirion.tools/v1/box/not-hex"), env);
  assert.equal(res.status, 404);
}

// 4. Reject oversized payload (> 16 KiB)
{
  const res = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken },
      body: "x".repeat(17000),
    }),
    env
  );
  assert.equal(res.status, 413);
}

// 5. Reject mismatched mailbox_id inside JSON envelope
{
  const res = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken },
      body: JSON.stringify({
        v: 1,
        mailbox_id: "00000000000000000000000000000000",
        nonce_b64: "ABCDEFGHIJKLMNOP",
        ciphertext_b64: "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
      }),
    }),
    env
  );
  assert.equal(res.status, 400);
}

// 6. Valid PUT with TOFU X-Write-Token + GET strips extra fields and hides write_hash
{
  const putRes = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken },
      body: validEnvelope({ extra_junk: "should_be_stripped" }),
    }),
    env
  );
  assert.equal(putRes.status, 200);
  assert.equal(env._map.get(box).opts.expirationTtl, 604800);

  const getRes = await worker.fetch(new Request(`https://ember.tirion.tools/v1/box/${box}`), env);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.headers.get("cache-control"), "no-store");
  const body = await getRes.json();
  assert.deepEqual(Object.keys(body).sort(), ["ciphertext_b64", "mailbox_id", "nonce_b64", "v"]);
  assert.equal(body.mailbox_id, box);
}

// 7. Subsequent PUT without token or with wrong token -> 403; matching token -> 200
{
  const noTok = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(noTok.status, 403);

  const badTok = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": wrongToken },
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(badTok.status, 403);

  const okTok = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken },
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(okTok.status, 200);
}

// 8. Doorbell push registration rejects SSRF / private hosts / non-HTTPS
{
  for (const badEndpoint of [
    "http://ntfy.sh/test",
    "https://127.0.0.1/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.1/push",
    "https://user:pass@ntfy.sh/test",
  ]) {
    const res = await worker.fetch(
      new Request(`https://ember.tirion.tools/v1/push/${box}`, {
        method: "POST",
        body: JSON.stringify({
          sub_id: "0123456789abcdef",
          kind: "unifiedpush",
          endpoint: badEndpoint,
        }),
      }),
      env
    );
    assert.equal(res.status, 400, `should reject ${badEndpoint}`);
  }
}

// 9. Register UnifiedPush doorbell -> non-urgent PUT does NOT ring; X-Ember-Urgent: 1 rings with content-free mailbox_id only
{
  const reg = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/push/${box}`, {
      method: "POST",
      body: JSON.stringify({
        sub_id: "0123456789abcdef",
        kind: "unifiedpush",
        endpoint: "https://ntfy.sh/up-ember-test-12345",
      }),
    }),
    env
  );
  assert.equal(reg.status, 200);

  // Normal (non-urgent) check-in: zero outbound doorbell calls
  env._outbound.length = 0;
  const calmPut = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken },
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(calmPut.status, 200);
  assert.equal(env._outbound.length, 0);

  // Urgent check-in: content-free doorbell fires immediately with ONLY { v: 1, mailbox_id }
  const urgentPut = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken, "X-Ember-Urgent": "1" },
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(urgentPut.status, 200);
  assert.equal(env._outbound.length, 1);
  assert.equal(env._outbound[0].url, "https://ntfy.sh/up-ember-test-12345");
  const ping = JSON.parse(env._outbound[0].init.body);
  assert.deepEqual(ping, { v: 1, mailbox_id: box });

  // Expired push endpoint (410 Gone) is auto-pruned
  env._outbound.length = 0;
  env._setPushStatus(410);
  await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      headers: { "X-Write-Token": writeToken, "X-Ember-Urgent": "1" },
      body: validEnvelope(),
    }),
    env
  );
  assert.equal(env._map.has(`push:${box}`), false);
  env._setPushStatus(200);
}

// 10. Explicit DELETE /v1/push/<box>/<sub_id> unregisters cleanly
{
  await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/push/${box}`, {
      method: "POST",
      body: JSON.stringify({
        sub_id: "fedcba9876543210",
        kind: "unifiedpush",
        endpoint: "https://ntfy.sh/up-ember-del",
      }),
    }),
    env
  );
  assert.equal(env._map.has(`push:${box}`), true);
  const delPush = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/push/${box}/fedcba9876543210`, { method: "DELETE" }),
    env
  );
  assert.equal(delPush.status, 204);
  assert.equal(env._map.has(`push:${box}`), false);
}

// 11. DELETE box requires matching write token and also clears push subscriptions
{
  const badDel = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "DELETE",
      headers: { "X-Write-Token": wrongToken },
    }),
    env
  );
  assert.equal(badDel.status, 403);

  const okDel = await worker.fetch(
    new Request(`https://ember.tirion.tools/v1/box/${box}`, {
      method: "DELETE",
      headers: { "X-Write-Token": writeToken },
    }),
    env
  );
  assert.equal(okDel.status, 204);

  const afterDel = await worker.fetch(new Request(`https://ember.tirion.tools/v1/box/${box}`), env);
  assert.equal(afterDel.status, 404);
}

console.log("PASS: ember-relay Cloudflare Worker tests");
