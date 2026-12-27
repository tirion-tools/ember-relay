# ember-relay

Ultra-lean, `#![forbid(unsafe_code)]` Rust HTTP relay for Tirion's Ember zero-knowledge family status protocol ([`libember`](https://github.com/tirion-tools/libember)), shared by Tirion Hearth, Graphein, and [`ember-mobile`](https://github.com/tirion-tools/ember-mobile).

Default endpoint: `https://ember.tirion.tools`

## What it stores

- An anonymous 32-hex `mailbox_id` (`HMAC-SHA256` of `device_id` under the user's private Circle Key).
- An opaque `AES-256-GCM` ciphertext envelope (`<= 16 KiB`), expiring automatically after 7 days (`604,800 s`).
- A SHA-256 hash of the device-local `X-Write-Token` (TOFU on first `PUT`), enforcing read-only helpers at the relay without accounts or keys. `GET` never exposes the token hash.
- Optional content-free doorbell push targets (`UnifiedPush` HTTPS endpoint or `APNs` token, up to 8 per mailbox, 30-day TTL). When a publisher sets `X-Ember-Urgent: 1` on `PUT`, the relay sends a content-free wake-up ping carrying only `mailbox_id` so mobile helpers fetch and decrypt locally in 1–2 seconds.

Zero accounts, zero IP logging, zero analytics, zero JavaScript.

## API

- `GET /health` — service status JSON.
- `PUT /v1/box/<32-hex>` — store/update validated 4-field envelope (requires `X-Write-Token` TOFU header; `X-Push-Hash` binds SHA-256 of the Circle-Key-derived `X-Push-Token`; optional `X-Ember-Urgent: 1` rings registered mobile doorbells).
- `GET /v1/box/<32-hex>` — fetch latest ciphertext envelope (`404` if none / expired).
- `DELETE /v1/box/<32-hex>` — clear slot and push subscriptions (requires matching `X-Write-Token`).
- `POST /v1/push/<32-hex>` — register a content-free doorbell target (`unifiedpush` or `apns`); requires existing mailbox and matching `X-Push-Token`.
- `DELETE /v1/push/<32-hex>/<sub_id>` — unregister a doorbell target (requires matching `X-Push-Token`).

## Threat model boundary

The relay never sees Circle Keys, device names, email contents, or alert text. Like any non-mixnet relay, the relay operator can observe client IP addresses, check-in cadence, when an anonymous mailbox sends `X-Ember-Urgent: 1`, and registered push targets (UnifiedPush host or APNs token). Self-host `ember-relay` if you want that metadata under your own control.

## Build & Run

```sh
cargo build --release --locked
./target/release/ember-relay --listen 127.0.0.1:8091 --data-dir /var/lib/ember-relay
```

Put behind Caddy or nginx terminating TLS for `ember.tirion.tools` (a hardened systemd unit is included in [`packaging/ember-relay.service`](packaging/ember-relay.service)).

### Optional APNs doorbell environment variables

To deliver instant iOS doorbell wake-ups (`mutable-content: 1` + `mailbox_id`), set:
- `EMBER_APNS_KEY_PEM` (PKCS#8 EC P-256 `.p8` key contents)
- `EMBER_APNS_KEY_ID`
- `EMBER_APNS_TEAM_ID`
- `EMBER_APNS_BUNDLE_ID` (default `tools.tirion.ember`)
- `EMBER_APNS_SANDBOX=1` (optional, for sandbox APNs testing)

UnifiedPush (Android via `ntfy`, `NextPush`, `Sunup`) requires zero server credentials.

## Test

```sh
cargo test --locked
```

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)).
