# ember-relay

Stateless, zero-knowledge Cloudflare Worker relay for Tirion's Ember family status protocol ([`libember`](https://github.com/tirion-tools/libember)), shared by Tirion Hearth and Graphein.

Default endpoint: `https://ember.tirion.tools`

## What it stores

- An anonymous 32-hex `mailbox_id` (`HMAC-SHA256` of `device_id` under the user's private Circle Key).
- An opaque `AES-256-GCM` ciphertext envelope (`<= 16 KiB`), expiring automatically after 7 days (`604,800 s`).
- A SHA-256 hash of the device-local `X-Write-Token` (TOFU on first `PUT`), enforcing read-only helpers at the relay without accounts or keys. `GET` never exposes the token hash.

Zero accounts, zero IP logging, zero analytics.

## API

- `GET /health` — service status.
- `PUT /v1/box/<32-hex>` — store/update validated 4-field envelope (`X-Write-Token` header).
- `GET /v1/box/<32-hex>` — fetch latest ciphertext envelope (`404` if none / expired).
- `DELETE /v1/box/<32-hex>` — clear slot (requires matching `X-Write-Token`).

## Deploy

```sh
npx wrangler kv namespace create BOXES
# Put the returned KV namespace id into wrangler.jsonc
npx wrangler deploy
```

## Test

```sh
node test-worker.mjs
```

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)).
