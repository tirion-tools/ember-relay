#![forbid(unsafe_code)]

//! Pure-Rust zero-knowledge HTTP relay and content-free doorbell push service for Tirion Ember.
//!
//! Security invariants:
//! - Stores only opaque 32-hex `mailbox_id`, SHA-256 hash of device-local `X-Write-Token` (TOFU),
//!   and validated 4-field `AES-256-GCM` ciphertext envelopes (`<= 16 KiB`, 7-day TTL).
//! - `GET /v1/box/<mailbox_id>` returns only the 4-field envelope; never exposes `write_hash` or
//!   doorbell push subscriptions.
//! - `POST /v1/push/<mailbox_id>` validates HTTPS + SSRF-safe public hosts (and checks resolved
//!   IP addresses before outbound connections) and dispatches strictly content-free wake-up pings
//!   carrying only `mailbox_id` when a publisher sets `X-Ember-Urgent: 1`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
pub const MAX_PUSH_BODY_BYTES: usize = 2048;
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_PUSH_SUBS_PER_BOX: usize = 8;
pub const BOX_TTL_SECS: u64 = 604_800; // 7 days
pub const PUSH_TTL_SECS: u64 = 2_592_000; // 30 days
pub const PUSH_COOLDOWN_SECS: u64 = 60; // Max 1 doorbell ping per mailbox per minute
pub const MAX_PUSH_PER_HOST_PER_MIN: u32 = 30; // Anti-reflection cap per outbound UnifiedPush host
pub const APNS_JWT_TTL_SECS: u64 = 2_700; // 45 min (Apple permits up to 60 min)
pub const PUSH_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_PUSH_WORKERS: usize = 4;
pub const DEFAULT_MAX_BOXES: usize = 100_000;
pub const DEFAULT_WORKERS: usize = 32;

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);
const PUSH_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub mailbox_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredBox {
    write_hash: Option<String>,
    #[serde(default)]
    push_hash: Option<String>,
    expires_at: u64,
    envelope: Envelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PushTarget {
    Unifiedpush { endpoint: String },
    Apns { token: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscription {
    pub sub_id: String,
    #[serde(flatten)]
    pub target: PushTarget,
    pub expires_at: u64,
}

#[derive(Debug, Deserialize)]
struct PushRegisterRequest {
    sub_id: String,
    kind: String,
    endpoint: Option<String>,
    token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApnsConfig {
    pub key_pem: String,
    pub key_id: String,
    pub team_id: String,
    pub bundle_id: String,
    pub sandbox: bool,
}

impl ApnsConfig {
    pub fn from_env() -> Option<Self> {
        let key_pem = std::env::var("EMBER_APNS_KEY_PEM").ok()?;
        let key_id = std::env::var("EMBER_APNS_KEY_ID").ok()?;
        let team_id = std::env::var("EMBER_APNS_TEAM_ID").ok()?;
        if key_pem.trim().is_empty() || key_id.trim().is_empty() || team_id.trim().is_empty() {
            return None;
        }
        let bundle_id = std::env::var("EMBER_APNS_BUNDLE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "tools.tirion.ember".to_string());
        let sandbox = std::env::var("EMBER_APNS_SANDBOX")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Some(Self {
            key_pem,
            key_id,
            team_id,
            bundle_id,
            sandbox,
        })
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn is_valid_mailbox_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_sub_id(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_write_token(tok: &str) -> bool {
    (32..=128).contains(&tok.len())
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_valid_sha256_hex(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_envelope(env: &Envelope, expected_mailbox: &str) -> bool {
    env.v == 1
        && env.mailbox_id == expected_mailbox
        && (12..=32).contains(&env.nonce_b64.len())
        && (24..=22_000).contains(&env.ciphertext_b64.len())
}

fn sha256_hex(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    hex::encode(hasher.finalize())
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
        || (a == 192 && b == 0)
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || a >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
}

pub fn validate_unifiedpush_endpoint(raw: &str) -> Result<String, &'static str> {
    if raw.len() < 12 || raw.len() > 512 {
        return Err("invalid endpoint length");
    }
    let parsed = Url::parse(raw).map_err(|_| "invalid endpoint URL")?;
    if parsed.scheme() != "https" {
        return Err("endpoint must use https");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("endpoint must not include credentials");
    }
    let host = parsed
        .host_str()
        .ok_or("endpoint missing host")?
        .to_ascii_lowercase();
    let trimmed_host = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed_host == "localhost"
        || trimmed_host.ends_with(".localhost")
        || trimmed_host.ends_with(".local")
        || trimmed_host.ends_with(".internal")
    {
        return Err("private or local host rejected");
    }
    if let Ok(ip) = trimmed_host.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err("private or local IP rejected");
    }
    Ok(parsed.to_string())
}

fn validate_push_request(
    req: PushRegisterRequest,
    now: u64,
) -> Result<PushSubscription, &'static str> {
    if !is_valid_sub_id(&req.sub_id) {
        return Err("invalid sub_id");
    }
    let target = match req.kind.as_str() {
        "unifiedpush" => {
            let ep = req.endpoint.as_deref().ok_or("missing endpoint")?;
            let clean = validate_unifiedpush_endpoint(ep)?;
            PushTarget::Unifiedpush { endpoint: clean }
        }
        "apns" => {
            let tok = req.token.as_deref().ok_or("missing token")?;
            if !(64..=256).contains(&tok.len()) || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid APNs token");
            }
            PushTarget::Apns {
                token: tok.to_ascii_lowercase(),
            }
        }
        _ => return Err("unsupported push kind"),
    };
    Ok(PushSubscription {
        sub_id: req.sub_id,
        target,
        expires_at: now.saturating_add(PUSH_TTL_SECS),
    })
}

/// Result of dispatching one doorbell ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Delivered,
    Gone,
    Failed,
}

pub trait PushDispatcher: Send + Sync {
    fn send_doorbell(&self, mailbox_id: &str, target: &PushTarget) -> PushOutcome;
}

/// Resolve `host:port` once and return validated public `SocketAddr`s, rejecting the entire
/// host if ANY resolved address is private, loopback, link-local, CGNAT, or reserved.
pub fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, &'static str> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|_| "dns resolution failed")?;
    let mut out = Vec::new();
    for sa in addrs {
        if is_forbidden_ip(sa.ip()) {
            return Err("resolved to private or forbidden IP");
        }
        out.push(sa);
    }
    if out.is_empty() {
        return Err("no addresses resolved");
    }
    Ok(out)
}

/// Custom DNS resolver for `reqwest` that resolves once and rejects any host whose DNS
/// answer contains a private, loopback, link-local, CGNAT, or reserved IP address.
struct PublicOnlyDnsResolver;

impl Resolve for PublicOnlyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host, 0).map_err(|e| {
                Box::new(std::io::Error::other(e)) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub struct LivePushDispatcher {
    apns: Option<ApnsConfig>,
    /// Shared HTTP/1.1+2 client for UnifiedPush with custom `PublicOnlyDnsResolver` (zero per-request
    /// Tokio runtime / TLS root allocation AND immune to DNS-rebinding TOCTOU).
    up_client: Option<reqwest::blocking::Client>,
    /// Persistent HTTP/2 client reused for Apple APNs (`api.push.apple.com` requires HTTP/2).
    apns_client: Option<reqwest::blocking::Client>,
    /// Cached `(issued_at_unix, jwt)` rotated every 45 minutes per Apple APNs guidelines.
    apns_jwt_cache: Mutex<Option<(u64, String)>>,
    /// Per-host UnifiedPush outbound rate limit `(window_start_unix, count)`.
    host_rate: Mutex<HashMap<String, (u64, u32)>>,
}

impl LivePushDispatcher {
    pub fn new(apns: Option<ApnsConfig>) -> Self {
        let up_client = reqwest::blocking::Client::builder()
            .timeout(PUSH_HTTP_TIMEOUT)
            .redirect(RedirectPolicy::none())
            .dns_resolver(Arc::new(PublicOnlyDnsResolver))
            .build()
            .ok();
        let apns_client = if apns.is_some() {
            reqwest::blocking::Client::builder()
                .timeout(PUSH_HTTP_TIMEOUT)
                .redirect(RedirectPolicy::none())
                .http2_adaptive_window(true)
                .build()
                .ok()
        } else {
            None
        };
        Self {
            apns,
            up_client,
            apns_client,
            apns_jwt_cache: Mutex::new(None),
            host_rate: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow_host_push(&self, host: &str, now: u64) -> bool {
        let Ok(mut map) = self.host_rate.lock() else {
            return false;
        };
        if map.len() > 4096 {
            let cutoff = now.saturating_sub(120);
            map.retain(|_, (ts, _)| *ts >= cutoff);
        }
        let entry = map.entry(host.to_ascii_lowercase()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60 {
            *entry = (now, 1);
            true
        } else if entry.1 < MAX_PUSH_PER_HOST_PER_MIN {
            entry.1 += 1;
            true
        } else {
            false
        }
    }

    pub fn sign_apns_jwt(cfg: &ApnsConfig, now: u64) -> Result<String, String> {
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::json!({ "alg": "ES256", "kid": cfg.key_id })
                .to_string()
                .as_bytes(),
        );
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::json!({ "iss": cfg.team_id, "iat": now })
                .to_string()
                .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let b64: String = cfg
            .key_pem
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = STANDARD.decode(b64).map_err(|e| e.to_string())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|e| e.to_string())?;
        let rng = SystemRandom::new();
        let sig = key
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| e.to_string())?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Return a cached ES256 APNs JWT if issued within the last 45 minutes, otherwise mint a fresh one.
    pub fn get_or_mint_apns_jwt(&self, cfg: &ApnsConfig, now: u64) -> Result<String, String> {
        if let Ok(mut guard) = self.apns_jwt_cache.lock() {
            if let Some((issued_at, ref tok)) = *guard
                && now.saturating_sub(issued_at) < APNS_JWT_TTL_SECS
            {
                return Ok(tok.clone());
            }
            let fresh = Self::sign_apns_jwt(cfg, now)?;
            *guard = Some((now, fresh.clone()));
            return Ok(fresh);
        }
        Self::sign_apns_jwt(cfg, now)
    }
}

impl PushDispatcher for LivePushDispatcher {
    fn send_doorbell(&self, mailbox_id: &str, target: &PushTarget) -> PushOutcome {
        match target {
            PushTarget::Unifiedpush { endpoint } => {
                // Uses one shared client backed by `PublicOnlyDnsResolver` so every connect-time
                // DNS resolution is validated against private/loopback/reserved IPs with zero
                // per-request Tokio runtime allocation and zero DNS-rebinding TOCTOU.
                let Some(client) = &self.up_client else {
                    return PushOutcome::Failed;
                };
                let Ok(parsed) = Url::parse(endpoint) else {
                    return PushOutcome::Failed;
                };
                if parsed.scheme() != "https" {
                    return PushOutcome::Failed;
                }
                let Some(host) = parsed.host_str() else {
                    return PushOutcome::Failed;
                };
                if !self.allow_host_push(host, now_unix_secs()) {
                    return PushOutcome::Failed;
                }

                let body = serde_json::json!({ "v": 1, "mailbox_id": mailbox_id }).to_string();
                match client
                    .post(endpoint)
                    .header("Content-Type", "application/json")
                    .header("TTL", "300")
                    .header("Urgency", "high")
                    .header("Priority", "urgent")
                    .body(body)
                    .send()
                {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        if code == 404 || code == 410 {
                            PushOutcome::Gone
                        } else if (200..300).contains(&code) {
                            PushOutcome::Delivered
                        } else {
                            PushOutcome::Failed
                        }
                    }
                    Err(_) => PushOutcome::Failed,
                }
            }
            PushTarget::Apns { token } => {
                let (Some(cfg), Some(client)) = (&self.apns, &self.apns_client) else {
                    return PushOutcome::Failed;
                };
                let Ok(jwt) = self.get_or_mint_apns_jwt(cfg, now_unix_secs()) else {
                    return PushOutcome::Failed;
                };
                let host = if cfg.sandbox {
                    "api.sandbox.push.apple.com"
                } else {
                    "api.push.apple.com"
                };
                let url = format!("https://{host}/3/device/{token}");
                let body = serde_json::json!({
                    "aps": {
                        "mutable-content": 1,
                        "content-available": 1,
                        "sound": "default",
                        "alert": { "title": "Family Status", "body": "New alert" }
                    },
                    "v": 1,
                    "mailbox_id": mailbox_id
                })
                .to_string();
                match client
                    .post(&url)
                    .header("authorization", format!("bearer {jwt}"))
                    .header("apns-topic", &cfg.bundle_id)
                    .header("apns-push-type", "alert")
                    .header("apns-priority", "10")
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        if code == 410 {
                            PushOutcome::Gone
                        } else if (200..300).contains(&code) {
                            PushOutcome::Delivered
                        } else {
                            PushOutcome::Failed
                        }
                    }
                    Err(_) => PushOutcome::Failed,
                }
            }
        }
    }
}

struct StoreIndex {
    box_ids: HashSet<String>,
    push_ids: HashSet<String>,
}

/// Atomic file-per-mailbox storage with strict TTL enforcement and O(1) disk caps on both
/// mailbox envelopes and push subscription files.
pub struct FileStore {
    boxes_dir: PathBuf,
    push_dir: PathBuf,
    max_boxes: usize,
    index: Mutex<StoreIndex>,
}

impl FileStore {
    fn scan_dir_ids(dir: &Path) -> HashSet<String> {
        let mut set = HashSet::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                if let Some(name) = e.file_name().to_str()
                    && let Some(id) = name.strip_suffix(".json")
                    && is_valid_mailbox_id(id)
                {
                    set.insert(id.to_string());
                }
            }
        }
        set
    }

    pub fn open(data_dir: &Path, max_boxes: usize) -> std::io::Result<Self> {
        let boxes_dir = data_dir.join("boxes");
        let push_dir = data_dir.join("push");
        fs::create_dir_all(&boxes_dir)?;
        fs::create_dir_all(&push_dir)?;
        let box_ids = Self::scan_dir_ids(&boxes_dir);
        let push_ids = Self::scan_dir_ids(&push_dir);
        Ok(Self {
            boxes_dir,
            push_dir,
            max_boxes: max_boxes.max(1),
            index: Mutex::new(StoreIndex { box_ids, push_ids }),
        })
    }

    fn box_path(&self, mailbox_id: &str) -> PathBuf {
        self.boxes_dir.join(format!("{mailbox_id}.json"))
    }

    fn push_path(&self, mailbox_id: &str) -> PathBuf {
        self.push_dir.join(format!("{mailbox_id}.json"))
    }

    fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn read_box_unlocked(
        &self,
        idx: &mut StoreIndex,
        mailbox_id: &str,
        now: u64,
    ) -> Option<StoredBox> {
        let path = self.box_path(mailbox_id);
        let raw = fs::read(&path).ok()?;
        let rec: StoredBox = serde_json::from_slice(&raw).ok()?;
        if rec.expires_at <= now {
            let _ = fs::remove_file(&path);
            idx.box_ids.remove(mailbox_id);
            return None;
        }
        Some(rec)
    }

    fn read_push_unlocked(&self, mailbox_id: &str, now: u64) -> Vec<PushSubscription> {
        let path = self.push_path(mailbox_id);
        let Ok(raw) = fs::read(&path) else {
            return Vec::new();
        };
        let Ok(list) = serde_json::from_slice::<Vec<PushSubscription>>(&raw) else {
            return Vec::new();
        };
        list.into_iter().filter(|s| s.expires_at > now).collect()
    }

    pub fn get_envelope(&self, mailbox_id: &str, now: u64) -> Option<Envelope> {
        let mut idx = self.index.lock().ok()?;
        self.read_box_unlocked(&mut idx, mailbox_id, now)
            .map(|r| r.envelope)
    }

    pub fn put_envelope(
        &self,
        mailbox_id: &str,
        envelope: Envelope,
        write_token: &str,
        push_hash: Option<&str>,
        now: u64,
    ) -> Result<(), (u16, &'static str)> {
        let mut idx = self.index.lock().map_err(|_| (500, "Internal Error"))?;
        let incoming_hash = sha256_hex(write_token);
        let existing = self.read_box_unlocked(&mut idx, mailbox_id, now);
        if let Some(ref ex) = existing {
            if let Some(ref lock_hash) = ex.write_hash {
                if !constant_time_eq_str(lock_hash, &incoming_hash) {
                    return Err((403, "Forbidden"));
                }
            } else {
                // Legacy tokenless slot cannot be silently hijacked; reject until expiry.
                return Err((403, "Forbidden"));
            }
        } else if idx.box_ids.len() >= self.max_boxes {
            return Err((507, "Relay Storage Full"));
        }

        let existing_write = existing.as_ref().and_then(|e| e.write_hash.clone());
        let existing_push = existing.as_ref().and_then(|e| e.push_hash.clone());
        let record = StoredBox {
            write_hash: Some(existing_write.unwrap_or(incoming_hash)),
            push_hash: existing_push.or_else(|| push_hash.map(str::to_string)),
            expires_at: now.saturating_add(BOX_TTL_SECS),
            envelope,
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| (500, "Serialization Error"))?;
        Self::write_atomic(&self.box_path(mailbox_id), &bytes)
            .map_err(|_| (500, "Storage Write Error"))?;
        idx.box_ids.insert(mailbox_id.to_string());
        Ok(())
    }

    fn verify_push_auth_unlocked(
        &self,
        idx: &mut StoreIndex,
        mailbox_id: &str,
        push_token: &str,
        now: u64,
    ) -> Result<(), (u16, &'static str)> {
        let Some(existing) = self.read_box_unlocked(idx, mailbox_id, now) else {
            return Err((404, "Mailbox Not Found"));
        };
        let Some(ref expected_hash) = existing.push_hash else {
            return Err((403, "Forbidden"));
        };
        let incoming_hash = sha256_hex(push_token);
        if !constant_time_eq_str(expected_hash, &incoming_hash) {
            return Err((403, "Forbidden"));
        }
        Ok(())
    }

    pub fn delete_box(
        &self,
        mailbox_id: &str,
        write_token: &str,
        now: u64,
    ) -> Result<(), (u16, &'static str)> {
        let mut idx = self.index.lock().map_err(|_| (500, "Internal Error"))?;
        let Some(existing) = self.read_box_unlocked(&mut idx, mailbox_id, now) else {
            let _ = fs::remove_file(self.push_path(mailbox_id));
            idx.push_ids.remove(mailbox_id);
            return Ok(());
        };
        let Some(lock_hash) = existing.write_hash else {
            return Err((403, "Forbidden"));
        };
        let incoming_hash = sha256_hex(write_token);
        if !constant_time_eq_str(&lock_hash, &incoming_hash) {
            return Err((403, "Forbidden"));
        }
        let _ = fs::remove_file(self.box_path(mailbox_id));
        let _ = fs::remove_file(self.push_path(mailbox_id));
        idx.box_ids.remove(mailbox_id);
        idx.push_ids.remove(mailbox_id);
        Ok(())
    }

    pub fn register_push(
        &self,
        mailbox_id: &str,
        push_token: &str,
        sub: PushSubscription,
        now: u64,
    ) -> Result<(), (u16, &'static str)> {
        let mut idx = self.index.lock().map_err(|_| (500, "Internal Error"))?;
        self.verify_push_auth_unlocked(&mut idx, mailbox_id, push_token, now)?;
        if !idx.push_ids.contains(mailbox_id) && idx.push_ids.len() >= self.max_boxes {
            return Err((507, "Relay Storage Full"));
        }
        let mut subs = self.read_push_unlocked(mailbox_id, now);
        subs.retain(|s| s.sub_id != sub.sub_id);
        subs.push(sub);
        while subs.len() > MAX_PUSH_SUBS_PER_BOX {
            subs.remove(0);
        }
        let bytes = serde_json::to_vec(&subs).map_err(|_| (500, "Serialization Error"))?;
        Self::write_atomic(&self.push_path(mailbox_id), &bytes)
            .map_err(|_| (500, "Storage Write Error"))?;
        idx.push_ids.insert(mailbox_id.to_string());
        Ok(())
    }

    pub fn unregister_push(
        &self,
        mailbox_id: &str,
        push_token: &str,
        sub_id: &str,
        now: u64,
    ) -> Result<(), (u16, &'static str)> {
        let mut idx = self.index.lock().map_err(|_| (500, "Internal Error"))?;
        self.verify_push_auth_unlocked(&mut idx, mailbox_id, push_token, now)?;
        let mut subs = self.read_push_unlocked(mailbox_id, now);
        subs.retain(|s| s.sub_id != sub_id);
        let path = self.push_path(mailbox_id);
        if subs.is_empty() {
            let _ = fs::remove_file(path);
            idx.push_ids.remove(mailbox_id);
        } else if let Ok(bytes) = serde_json::to_vec(&subs) {
            let _ = Self::write_atomic(&path, &bytes);
        }
        Ok(())
    }

    pub fn list_push(&self, mailbox_id: &str, now: u64) -> Vec<PushSubscription> {
        let Ok(_idx) = self.index.lock() else {
            return Vec::new();
        };
        self.read_push_unlocked(mailbox_id, now)
    }

    pub fn prune_push_ids(&self, mailbox_id: &str, dead: &HashSet<String>, now: u64) {
        if dead.is_empty() {
            return;
        }
        let Ok(mut idx) = self.index.lock() else {
            return;
        };
        let mut subs = self.read_push_unlocked(mailbox_id, now);
        subs.retain(|s| !dead.contains(&s.sub_id));
        let path = self.push_path(mailbox_id);
        if subs.is_empty() {
            let _ = fs::remove_file(path);
            idx.push_ids.remove(mailbox_id);
        } else if let Ok(bytes) = serde_json::to_vec(&subs) {
            let _ = Self::write_atomic(&path, &bytes);
        }
    }

    pub fn sweep_expired(&self, now: u64) -> usize {
        let Ok(mut idx) = self.index.lock() else {
            return 0;
        };
        let mut removed = 0usize;
        if let Ok(entries) = fs::read_dir(&self.boxes_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(raw) = fs::read(&p)
                    && let Ok(rec) = serde_json::from_slice::<StoredBox>(&raw)
                    && rec.expires_at <= now
                    && fs::remove_file(&p).is_ok()
                {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        idx.box_ids.remove(stem);
                    }
                    removed += 1;
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&self.push_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(raw) = fs::read(&p)
                    && let Ok(subs) = serde_json::from_slice::<Vec<PushSubscription>>(&raw)
                {
                    let alive: Vec<_> = subs.into_iter().filter(|s| s.expires_at > now).collect();
                    if alive.is_empty() {
                        if fs::remove_file(&p).is_ok() {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                idx.push_ids.remove(stem);
                            }
                            removed += 1;
                        }
                    } else if let Ok(bytes) = serde_json::to_vec(&alive) {
                        let _ = Self::write_atomic(&p, &bytes);
                    }
                }
            }
        }
        removed
    }
}

pub struct RelayState {
    pub store: Arc<FileStore>,
    pub dispatcher: Arc<dyn PushDispatcher>,
    /// Optional bounded async doorbell queue so outbound push timeouts never block HTTP workers.
    push_tx: Option<mpsc::SyncSender<(String, u64)>>,
    /// Per-mailbox last doorbell dispatch timestamp (enforces `push_cooldown_secs`).
    last_push_by_box: Mutex<HashMap<String, u64>>,
    pub push_cooldown_secs: u64,
}

impl RelayState {
    /// Construct synchronous-dispatch `RelayState` (ideal for deterministic unit tests).
    pub fn new(store: FileStore, dispatcher: Arc<dyn PushDispatcher>) -> Self {
        Self {
            store: Arc::new(store),
            dispatcher,
            push_tx: None,
            last_push_by_box: Mutex::new(HashMap::new()),
            push_cooldown_secs: PUSH_COOLDOWN_SECS,
        }
    }

    /// Construct production `RelayState` backed by a bounded background push worker pool so
    /// slow or tarpitted UnifiedPush/APNs endpoints can never exhaust HTTP request threads.
    pub fn with_async_push(
        store: FileStore,
        dispatcher: Arc<dyn PushDispatcher>,
        push_workers: usize,
    ) -> Self {
        let store = Arc::new(store);
        let (tx, rx) = mpsc::sync_channel::<(String, u64)>(PUSH_QUEUE_CAPACITY);
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..push_workers.clamp(1, 32) {
            let rx = Arc::clone(&rx);
            let st = Arc::clone(&store);
            let disp = Arc::clone(&dispatcher);
            thread::spawn(move || {
                loop {
                    let next = match rx.lock() {
                        Ok(g) => g.recv(),
                        Err(_) => break,
                    };
                    match next {
                        Ok((mailbox_id, now)) => {
                            dispatch_doorbells_for_box(&st, disp.as_ref(), &mailbox_id, now);
                        }
                        Err(_) => break,
                    }
                }
            });
        }
        Self {
            store,
            dispatcher,
            push_tx: Some(tx),
            last_push_by_box: Mutex::new(HashMap::new()),
            push_cooldown_secs: PUSH_COOLDOWN_SECS,
        }
    }

    fn allow_doorbell_and_record(&self, mailbox_id: &str, now: u64) -> bool {
        let Ok(mut map) = self.last_push_by_box.lock() else {
            return true;
        };
        if let Some(&last) = map.get(mailbox_id)
            && now.saturating_sub(last) < self.push_cooldown_secs
        {
            return false;
        }
        map.insert(mailbox_id.to_string(), now);
        true
    }

    /// Sweep expired boxes, subscriptions, and stale cooldown entries.
    pub fn sweep_expired(&self, now: u64) -> usize {
        if let Ok(mut map) = self.last_push_by_box.lock() {
            let cutoff = now.saturating_sub(self.push_cooldown_secs.saturating_mul(2));
            map.retain(|_, &mut ts| ts >= cutoff);
        }
        self.store.sweep_expired(now)
    }
}

fn dispatch_doorbells_for_box(
    store: &FileStore,
    dispatcher: &dyn PushDispatcher,
    mailbox_id: &str,
    now: u64,
) {
    let subs = store.list_push(mailbox_id, now);
    if subs.is_empty() {
        return;
    }
    let mut dead = HashSet::new();
    for sub in subs {
        if dispatcher.send_doorbell(mailbox_id, &sub.target) == PushOutcome::Gone {
            dead.insert(sub.sub_id);
        }
    }
    store.prune_push_ids(mailbox_id, &dead, now);
}

pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn text(status: u16, reason: &'static str, body: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: "text/plain; charset=utf-8",
            body: body.as_bytes().to_vec(),
        }
    }

    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            content_type: "text/plain; charset=utf-8",
            body: Vec::new(),
        }
    }

    fn write_to(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
             Referrer-Policy: no-referrer\r\n\
             Connection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        stream.write_all(head.as_bytes())?;
        if !self.body.is_empty() && self.status != 204 {
            stream.write_all(&self.body)?;
        }
        stream.flush()
    }
}

pub fn handle_request(
    state: &RelayState,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    now: u64,
) -> HttpResponse {
    let header_val = |want: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(want))
            .map(|(_, v)| v.trim())
    };

    let clean_path = path.split('?').next().unwrap_or(path);

    if method == "GET" && clean_path == "/health" {
        return HttpResponse::json(
            200,
            "OK",
            serde_json::json!({
                "ok": true,
                "service": "ember-relay",
                "zero_knowledge": true,
                "doorbell_push": true
            })
            .to_string(),
        );
    }

    // /v1/push/<mailbox_id> or /v1/push/<mailbox_id>/<sub_id>
    if let Some(rest) = clean_path.strip_prefix("/v1/push/") {
        if let Some((mailbox_id, sub_id)) = rest.split_once('/') {
            if !is_valid_mailbox_id(mailbox_id) || !is_valid_sub_id(sub_id) {
                return HttpResponse::text(404, "Not Found", "Not Found");
            }
            if method != "DELETE" {
                return HttpResponse::text(405, "Method Not Allowed", "Method Not Allowed");
            }
            let Some(push_tok) = header_val("x-push-token") else {
                return HttpResponse::text(403, "Forbidden", "Missing Push Token");
            };
            if !is_valid_write_token(push_tok) {
                return HttpResponse::text(403, "Forbidden", "Invalid Push Token");
            }
            return match state
                .store
                .unregister_push(mailbox_id, push_tok, sub_id, now)
            {
                Ok(()) => HttpResponse::no_content(),
                Err((code, msg)) => HttpResponse::text(code, msg, msg),
            };
        }
        if !is_valid_mailbox_id(rest) {
            return HttpResponse::text(404, "Not Found", "Not Found");
        }
        if method != "POST" {
            return HttpResponse::text(405, "Method Not Allowed", "Method Not Allowed");
        }
        let Some(push_tok) = header_val("x-push-token") else {
            return HttpResponse::text(403, "Forbidden", "Missing Push Token");
        };
        if !is_valid_write_token(push_tok) {
            return HttpResponse::text(403, "Forbidden", "Invalid Push Token");
        }
        if body.is_empty() || body.len() > MAX_PUSH_BODY_BYTES {
            return HttpResponse::text(413, "Payload Too Large", "Invalid Payload Size");
        }
        let parsed: PushRegisterRequest = match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(_) => return HttpResponse::text(400, "Bad Request", "Invalid JSON"),
        };
        let sub = match validate_push_request(parsed, now) {
            Ok(s) => s,
            Err(_) => return HttpResponse::text(400, "Bad Request", "Invalid Push Subscription"),
        };
        return match state.store.register_push(rest, push_tok, sub, now) {
            Ok(()) => HttpResponse::json(200, "OK", r#"{"ok":true}"#.to_string()),
            Err((code, msg)) => HttpResponse::text(code, msg, msg),
        };
    }

    // /v1/box/<mailbox_id>
    let Some(mailbox_id) = clean_path.strip_prefix("/v1/box/") else {
        return HttpResponse::text(404, "Not Found", "Not Found");
    };
    if !is_valid_mailbox_id(mailbox_id) {
        return HttpResponse::text(404, "Not Found", "Not Found");
    }

    match method {
        "PUT" => {
            if body.is_empty() || body.len() > MAX_ENVELOPE_BYTES {
                return HttpResponse::text(413, "Payload Too Large", "Invalid Payload Size");
            }
            let Some(write_tok) = header_val("x-write-token") else {
                return HttpResponse::text(403, "Forbidden", "Missing Write Token");
            };
            if !is_valid_write_token(write_tok) {
                return HttpResponse::text(400, "Bad Request", "Invalid Write Token");
            }
            let push_hash = header_val("x-push-hash");
            if let Some(ph) = push_hash
                && !is_valid_sha256_hex(ph)
            {
                return HttpResponse::text(400, "Bad Request", "Invalid Push Hash");
            }
            let parsed: Envelope = match serde_json::from_slice(body) {
                Ok(e) => e,
                Err(_) => return HttpResponse::text(400, "Bad Request", "Invalid JSON"),
            };
            if !is_valid_envelope(&parsed, mailbox_id) {
                return HttpResponse::text(400, "Bad Request", "Invalid Envelope");
            }
            let clean_env = Envelope {
                v: 1,
                mailbox_id: mailbox_id.to_string(),
                nonce_b64: parsed.nonce_b64,
                ciphertext_b64: parsed.ciphertext_b64,
            };
            if let Err((code, msg)) = state
                .store
                .put_envelope(mailbox_id, clean_env, write_tok, push_hash, now)
            {
                return HttpResponse::text(code, msg, msg);
            }

            if header_val("x-ember-urgent") == Some("1")
                && state.allow_doorbell_and_record(mailbox_id, now)
            {
                if let Some(ref tx) = state.push_tx {
                    // Non-blocking enqueue onto dedicated push worker pool; never stalls HTTP workers.
                    let _ = tx.try_send((mailbox_id.to_string(), now));
                } else {
                    dispatch_doorbells_for_box(
                        &state.store,
                        state.dispatcher.as_ref(),
                        mailbox_id,
                        now,
                    );
                }
            }
            HttpResponse::text(200, "OK", "OK")
        }
        "DELETE" => {
            let Some(tok) = header_val("x-write-token") else {
                return HttpResponse::text(403, "Forbidden", "Forbidden");
            };
            if !is_valid_write_token(tok) {
                return HttpResponse::text(403, "Forbidden", "Forbidden");
            }
            match state.store.delete_box(mailbox_id, tok, now) {
                Ok(()) => HttpResponse::no_content(),
                Err((code, msg)) => HttpResponse::text(code, msg, msg),
            }
        }
        "GET" => match state.store.get_envelope(mailbox_id, now) {
            Some(env) => match serde_json::to_string(&env) {
                Ok(j) => HttpResponse::json(200, "OK", j),
                Err(_) => HttpResponse::text(500, "Internal Server Error", "Serialization Error"),
            },
            None => HttpResponse::text(404, "Not Found", "Not Found"),
        },
        _ => HttpResponse::text(405, "Method Not Allowed", "Method Not Allowed"),
    }
}

fn handle_connection(mut stream: TcpStream, state: &RelayState) {
    let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));

    let max_total = MAX_HEADER_BYTES + MAX_ENVELOPE_BYTES + 256;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut head_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ =
                HttpResponse::text(408, "Request Timeout", "Request Timeout").write_to(&mut stream);
            return;
        }
        let _ = stream.set_read_timeout(Some(remaining));

        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                if let Some(he) = head_end
                    && buf.len() < he + content_length
                {
                    let _ = HttpResponse::text(400, "Bad Request", "Truncated Body")
                        .write_to(&mut stream);
                    return;
                }
                break;
            }
            Ok(n) => n,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                let _ = HttpResponse::text(408, "Request Timeout", "Request Timeout")
                    .write_to(&mut stream);
                return;
            }
            Err(_) => return,
        };
        if buf.len() + n > max_total {
            let _ = HttpResponse::text(413, "Payload Too Large", "Payload Too Large")
                .write_to(&mut stream);
            return;
        }
        buf.extend_from_slice(&chunk[..n]);

        if head_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = Some(pos + 4);
                let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut req = httparse::Request::new(&mut hdrs);
                if req.parse(&buf[..pos + 4]).is_err() {
                    let _ =
                        HttpResponse::text(400, "Bad Request", "Bad Request").write_to(&mut stream);
                    return;
                }
                let mut saw_content_length = false;
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("content-length") {
                        if saw_content_length {
                            let _ =
                                HttpResponse::text(400, "Bad Request", "Duplicate Content-Length")
                                    .write_to(&mut stream);
                            return;
                        }
                        saw_content_length = true;
                        let Ok(s) = std::str::from_utf8(h.value) else {
                            let _ = HttpResponse::text(400, "Bad Request", "Bad Content-Length")
                                .write_to(&mut stream);
                            return;
                        };
                        let Ok(len) = s.trim().parse::<usize>() else {
                            let _ = HttpResponse::text(400, "Bad Request", "Bad Content-Length")
                                .write_to(&mut stream);
                            return;
                        };
                        if len > MAX_ENVELOPE_BYTES {
                            let _ =
                                HttpResponse::text(413, "Payload Too Large", "Payload Too Large")
                                    .write_to(&mut stream);
                            return;
                        }
                        content_length = len;
                    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        let _ = HttpResponse::text(
                            411,
                            "Length Required",
                            "Chunked encoding unsupported",
                        )
                        .write_to(&mut stream);
                        return;
                    }
                }
            } else if buf.len() > MAX_HEADER_BYTES {
                let _ =
                    HttpResponse::text(431, "Request Header Fields Too Large", "Headers Too Large")
                        .write_to(&mut stream);
                return;
            }
        }

        if let Some(he) = head_end
            && buf.len() >= he + content_length
        {
            break;
        }
    }

    let Some(he) = head_end else { return };
    let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hdrs);
    if !matches!(req.parse(&buf[..he]), Ok(httparse::Status::Complete(_))) {
        let _ = HttpResponse::text(400, "Bad Request", "Bad Request").write_to(&mut stream);
        return;
    }
    let Some(method) = req.method else { return };
    let Some(path) = req.path else { return };
    let headers: Vec<(String, String)> = req
        .headers
        .iter()
        .filter_map(|h| {
            std::str::from_utf8(h.value)
                .ok()
                .map(|v| (h.name.to_string(), v.to_string()))
        })
        .collect();
    let body_end = (he + content_length).min(buf.len());
    let resp = handle_request(
        state,
        method,
        path,
        &headers,
        &buf[he..body_end],
        now_unix_secs(),
    );
    let _ = resp.write_to(&mut stream);
}

pub fn serve(
    listener: TcpListener,
    state: Arc<RelayState>,
    workers: usize,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let worker_count = workers.clamp(1, 256);
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(worker_count * 4);
    let rx = Arc::new(Mutex::new(rx));

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let rx = Arc::clone(&rx);
        let st = Arc::clone(&state);
        handles.push(thread::spawn(move || {
            loop {
                let next = match rx.lock() {
                    Ok(g) => g.recv(),
                    Err(_) => break,
                };
                match next {
                    Ok(stream) => handle_connection(stream, &st),
                    Err(_) => break,
                }
            }
        }));
    }

    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                if tx.try_send(stream).is_err() {
                    // Saturated: drop gracefully rather than exhausting threads/RAM.
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

pub fn bind_listener(addr: &str) -> std::io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct MockPush {
        sent: Mutex<Vec<(String, PushTarget)>>,
        next_outcome: Mutex<PushOutcome>,
    }

    impl MockPush {
        fn new() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                next_outcome: Mutex::new(PushOutcome::Delivered),
            }
        }
    }

    impl PushDispatcher for MockPush {
        fn send_doorbell(&self, mailbox_id: &str, target: &PushTarget) -> PushOutcome {
            self.sent
                .lock()
                .unwrap()
                .push((mailbox_id.to_string(), target.clone()));
            *self.next_outcome.lock().unwrap()
        }
    }

    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ember-relay-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn valid_env(box_id: &str) -> Vec<u8> {
        serde_json::json!({
            "v": 1,
            "mailbox_id": box_id,
            "nonce_b64": "ABCDEFGHIJKLMNOP",
            "ciphertext_b64": "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
            "extra_junk": "stripped"
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn health_tofu_doorbell_ssrf_and_expiry() {
        let dir = temp_dir();
        let mock = Arc::new(MockPush::new());
        let state = RelayState::new(FileStore::open(&dir, 100).unwrap(), mock.clone());
        let box_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let write_tok = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let wrong_tok = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let push_tok = "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP";
        let wrong_push_tok = "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";
        let push_hash = sha256_hex(push_tok);
        let now = 1_800_000_000u64;

        // 0. PUT without X-Write-Token is rejected unconditionally (no lockless slot hijacking)
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &[],
                &valid_env(box_id),
                now
            )
            .status,
            403
        );

        // 0b. Push registration for nonexistent mailbox or without X-Push-Token is rejected
        let reg_body = serde_json::json!({
            "sub_id": "0123456789abcdef",
            "kind": "unifiedpush",
            "endpoint": "https://ntfy.sh/up-ember-rust-test"
        })
        .to_string();
        assert_eq!(
            handle_request(
                &state,
                "POST",
                &format!("/v1/push/{box_id}"),
                &[],
                reg_body.as_bytes(),
                now
            )
            .status,
            403
        );
        let push_hdrs = vec![("X-Push-Token".to_string(), push_tok.to_string())];
        assert_eq!(
            handle_request(
                &state,
                "POST",
                &format!("/v1/push/{box_id}"),
                &push_hdrs,
                reg_body.as_bytes(),
                now
            )
            .status,
            404
        );

        // 1. Health
        let r = handle_request(&state, "GET", "/health", &[], &[], now);
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&r.body).contains("\"zero_knowledge\":true"));

        // 2. Unknown box -> 404
        assert_eq!(
            handle_request(&state, "GET", &format!("/v1/box/{box_id}"), &[], &[], now).status,
            404
        );

        // 3. Oversized payload -> 413
        let big = vec![b'x'; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(
            handle_request(&state, "PUT", &format!("/v1/box/{box_id}"), &[], &big, now).status,
            413
        );

        // 4. PUT with TOFU token + X-Push-Hash + GET returns clean 4-field envelope only
        let hdrs = vec![
            ("X-Write-Token".to_string(), write_tok.to_string()),
            ("X-Push-Hash".to_string(), push_hash.clone()),
        ];
        let r = handle_request(
            &state,
            "PUT",
            &format!("/v1/box/{box_id}"),
            &hdrs,
            &valid_env(box_id),
            now,
        );
        assert_eq!(r.status, 200);

        let g = handle_request(&state, "GET", &format!("/v1/box/{box_id}"), &[], &[], now);
        assert_eq!(g.status, 200);
        let body_str = String::from_utf8(g.body).unwrap();
        assert!(!body_str.contains("extra_junk"));
        assert!(!body_str.contains("write_hash"));
        assert!(!body_str.contains("push_hash"));

        // 5. Wrong/missing token rejected with 403
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &[],
                &valid_env(box_id),
                now
            )
            .status,
            403
        );
        let bad_hdrs = vec![("X-Write-Token".to_string(), wrong_tok.to_string())];
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &bad_hdrs,
                &valid_env(box_id),
                now
            )
            .status,
            403
        );

        // 6. SSRF rejection on push registration (even with valid X-Push-Token)
        for bad_ep in [
            "http://ntfy.sh/test",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/push",
            "https://[::1]/push",
            "https://user:pass@ntfy.sh/test",
        ] {
            let pbody = serde_json::json!({
                "sub_id": "0123456789abcdef",
                "kind": "unifiedpush",
                "endpoint": bad_ep
            })
            .to_string();
            let pr = handle_request(
                &state,
                "POST",
                &format!("/v1/push/{box_id}"),
                &push_hdrs,
                pbody.as_bytes(),
                now,
            );
            assert_eq!(pr.status, 400, "should reject {bad_ep}");
        }

        // 6b. Wrong X-Push-Token cannot register or evict legitimate helper subscriptions
        let bad_push_hdrs = vec![("X-Push-Token".to_string(), wrong_push_tok.to_string())];
        assert_eq!(
            handle_request(
                &state,
                "POST",
                &format!("/v1/push/{box_id}"),
                &bad_push_hdrs,
                reg_body.as_bytes(),
                now
            )
            .status,
            403
        );

        // 7. Register UnifiedPush doorbell with valid X-Push-Token -> calm PUT does NOT ring, urgent PUT rings
        assert_eq!(
            handle_request(
                &state,
                "POST",
                &format!("/v1/push/{box_id}"),
                &push_hdrs,
                reg_body.as_bytes(),
                now
            )
            .status,
            200
        );
        // Attacker with wrong X-Push-Token cannot delete helper subscription either
        assert_eq!(
            handle_request(
                &state,
                "DELETE",
                &format!("/v1/push/{box_id}/0123456789abcdef"),
                &bad_push_hdrs,
                &[],
                now
            )
            .status,
            403
        );

        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &hdrs,
                &valid_env(box_id),
                now
            )
            .status,
            200
        );
        assert_eq!(mock.sent.lock().unwrap().len(), 0);

        let urgent_hdrs = vec![
            ("X-Write-Token".to_string(), write_tok.to_string()),
            ("X-Ember-Urgent".to_string(), "1".to_string()),
        ];
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &urgent_hdrs,
                &valid_env(box_id),
                now
            )
            .status,
            200
        );
        assert_eq!(mock.sent.lock().unwrap().len(), 1);
        assert_eq!(mock.sent.lock().unwrap()[0].0, box_id);

        // 7b. Per-mailbox cooldown suppresses rapid repeated doorbell pings within 60s
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &urgent_hdrs,
                &valid_env(box_id),
                now + 10
            )
            .status,
            200
        );
        assert_eq!(
            mock.sent.lock().unwrap().len(),
            1,
            "cooldown must suppress rapid repeat push within 60s"
        );

        // 8. After cooldown, 410 Gone prunes subscription
        *mock.next_outcome.lock().unwrap() = PushOutcome::Gone;
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &urgent_hdrs,
                &valid_env(box_id),
                now + PUSH_COOLDOWN_SECS + 1
            )
            .status,
            200
        );
        assert!(
            state
                .store
                .list_push(box_id, now + PUSH_COOLDOWN_SECS + 1)
                .is_empty()
        );

        // 9. TTL expiry removes stale boxes
        assert_eq!(
            handle_request(
                &state,
                "GET",
                &format!("/v1/box/{box_id}"),
                &[],
                &[],
                now + PUSH_COOLDOWN_SECS + BOX_TTL_SECS + 2
            )
            .status,
            404
        );

        // 10. DELETE requires matching write token
        assert_eq!(
            handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &hdrs,
                &valid_env(box_id),
                now
            )
            .status,
            200
        );
        assert_eq!(
            handle_request(
                &state,
                "DELETE",
                &format!("/v1/box/{box_id}"),
                &bad_hdrs,
                &[],
                now
            )
            .status,
            403
        );
        assert_eq!(
            handle_request(
                &state,
                "DELETE",
                &format!("/v1/box/{box_id}"),
                &hdrs,
                &[],
                now
            )
            .status,
            204
        );
        assert_eq!(
            handle_request(&state, "GET", &format!("/v1/box/{box_id}"), &[], &[], now).status,
            404
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_tcp_http_roundtrip() {
        let dir = temp_dir();
        let state = Arc::new(RelayState::with_async_push(
            FileStore::open(&dir, 100).unwrap(),
            Arc::new(MockPush::new()),
            2,
        ));
        let (listener, addr) = bind_listener("127.0.0.1:0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::clone(&state);
        let srv = thread::spawn(move || {
            let _ = serve(listener, st_bg, 4, stop_bg);
        });

        let base = format!("http://{addr}");
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let h = agent.get(&format!("{base}/health")).call().unwrap();
        assert_eq!(h.status().as_u16(), 200);

        let box_id = "00112233445566778899aabbccddeeff";
        let tok = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let put = agent
            .put(&format!("{base}/v1/box/{box_id}"))
            .header("Content-Type", "application/json")
            .header("X-Write-Token", tok)
            .send(&valid_env(box_id)[..])
            .unwrap();
        assert_eq!(put.status().as_u16(), 200);

        let mut get = agent
            .get(&format!("{base}/v1/box/{box_id}"))
            .call()
            .unwrap();
        assert_eq!(get.status().as_u16(), 200);
        let body = get.body_mut().read_to_string().unwrap();
        assert!(body.contains(box_id));

        // Duplicate Content-Length must be rejected with 400 (request-smuggling defense)
        {
            let mut raw_sock = TcpStream::connect(addr).unwrap();
            let bad_req = format!(
                "PUT /v1/box/{box_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{{}}"
            );
            raw_sock.write_all(bad_req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = raw_sock.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 400 "),
                "duplicate Content-Length must return 400, got: {resp}"
            );
        }

        // Requests with >32 proxy headers (e.g. 40 headers behind Cloudflare/Nginx) must succeed
        {
            let mut raw_sock = TcpStream::connect(addr).unwrap();
            let mut req = String::from("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n");
            for i in 0..40 {
                req.push_str(&format!("X-Proxy-Header-{i}: val\r\n"));
            }
            req.push_str("\r\n");
            raw_sock.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = raw_sock.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 200 "),
                "40 reverse-proxy headers must succeed, got: {resp}"
            );
        }

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_registration_enforces_storage_cap_and_per_host_rate_limit() {
        let dir = temp_dir();
        let mock = Arc::new(MockPush::new());
        let state = RelayState::new(FileStore::open(&dir, 2).unwrap(), mock);
        let now = 1_800_000_000u64;
        let write_tok = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let push_tok = "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP";
        let push_hash = sha256_hex(push_tok);
        let put_hdrs = vec![
            ("X-Write-Token".to_string(), write_tok.to_string()),
            ("X-Push-Hash".to_string(), push_hash),
        ];
        let push_hdrs = vec![("X-Push-Token".to_string(), push_tok.to_string())];

        for (idx, box_id) in [
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "33333333333333333333333333333333",
        ]
        .iter()
        .enumerate()
        {
            let pr_put = handle_request(
                &state,
                "PUT",
                &format!("/v1/box/{box_id}"),
                &put_hdrs,
                &valid_env(box_id),
                now,
            );
            if idx < 2 {
                assert_eq!(pr_put.status, 200);
                let reg_body = serde_json::json!({
                    "sub_id": "0123456789abcdef",
                    "kind": "unifiedpush",
                    "endpoint": "https://ntfy.sh/up-cap-test"
                })
                .to_string();
                let r = handle_request(
                    &state,
                    "POST",
                    &format!("/v1/push/{box_id}"),
                    &push_hdrs,
                    reg_body.as_bytes(),
                    now,
                );
                assert_eq!(r.status, 200);
            } else {
                assert_eq!(pr_put.status, 507, "3rd mailbox must hit max_boxes cap");
                // Push for non-existent 3rd mailbox is rejected with 404 (cannot bypass cap)
                let reg_body = serde_json::json!({
                    "sub_id": "0123456789abcdef",
                    "kind": "unifiedpush",
                    "endpoint": "https://ntfy.sh/up-cap-test"
                })
                .to_string();
                let r = handle_request(
                    &state,
                    "POST",
                    &format!("/v1/push/{box_id}"),
                    &push_hdrs,
                    reg_body.as_bytes(),
                    now,
                );
                assert_eq!(r.status, 404);
            }
        }

        // Per-host outbound UnifiedPush reflection cap
        let live = LivePushDispatcher::new(None);
        for _ in 0..MAX_PUSH_PER_HOST_PER_MIN {
            assert!(live.allow_host_push("ntfy.sh", now));
        }
        assert!(
            !live.allow_host_push("ntfy.sh", now + 5),
            "exceeding per-host cap must be throttled"
        );
        assert!(
            live.allow_host_push("ntfy.sh", now + 61),
            "window resets after 60s"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_body_returns_400() {
        let dir = temp_dir();
        let state = Arc::new(RelayState::new(
            FileStore::open(&dir, 10).unwrap(),
            Arc::new(MockPush::new()),
        ));
        let (listener, addr) = bind_listener("127.0.0.1:0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::clone(&state);
        let srv = thread::spawn(move || {
            let _ = serve(listener, st_bg, 2, stop_bg);
        });

        let mut sock = TcpStream::connect(addr).unwrap();
        let partial = "PUT /v1/box/00112233445566778899aabbccddeeff HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{";
        sock.write_all(partial.as_bytes()).unwrap();
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "truncated body must return 400, got: {resp}"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_public_addrs_rejects_loopback() {
        assert!(resolve_public_addrs("127.0.0.1", 443).is_err());
        assert!(resolve_public_addrs("localhost", 443).is_err());
    }
}
