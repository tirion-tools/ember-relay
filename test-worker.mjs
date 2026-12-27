// Unit tests for the Tirion Ember zero-knowledge Cloudflare Worker relay (`worker.js`).
import assert from "node:assert/strict";
import worker from "./worker.js";

function makeEnv() {
  const map = new Map();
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

// 8. DELETE requires matching write token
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
