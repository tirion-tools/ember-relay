# ember-relay

Stateless, zero-knowledge Cloudflare Worker relay for Tirion's Ember family status protocol ([`libember`](https://github.com/tirion-tools/libember)), shared by Tirion Hearth and Graphein.

Default endpoint: `https://ember.tirion.tools`

## What it stores

- An anonymous 32-hex `mailbox_id` (`HMAC-SHA256` of `device_id` under the user's private Circle Key).
- An opaque `AES-256-GCM` ciphertext envelope (`<= 16 KiB`), expiring automatically after 7 days (`604,800 s`).
- A SHA-256 hash of the device-local `X-Write-Token` (TOFU on first `PUT`), enforcing read-only helpers at the relay without accounts or keys. `GET` never exposes the token hash.
- Optional content-free doorbell push targets (`UnifiedPush` HTTPS endpoint, `APNs` token, or `FCM` token) stored per `mailbox_id` for 30 days. When a publisher sends `X-Ember-Urgent: 1` on `PUT`, the relay sends a content-free wake-up ping carrying only `mailbox_id` so mobile helpers fetch and decrypt locally in 1–2 seconds.

Zero accounts, zero IP logging, zero analytics.

## API

- `GET /health` — service status.
- `PUT /v1/box/<32-hex>` — store/update validated 4-field envelope (`X-Write-Token` header; optional `X-Ember-Urgent: 1` to ring registered mobile doorbells).
- `GET /v1/box/<32-hex>` — fetch latest ciphertext envelope (`404` if none / expired).
- `DELETE /v1/box/<32-hex>` — clear slot and push subscriptions (requires matching `X-Write-Token`).
- `POST /v1/push/<32-hex>` — register a content-free doorbell target (`unifiedpush`, `apns`, or `fcm`).
- `DELETE /v1/push/<32-hex>/<sub_id>` — unregister a doorbell target.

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
