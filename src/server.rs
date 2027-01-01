use crate::backoff::FibonacciBackoff;
use crate::config::ServerConfig;
use crate::mux::{spawn_mux_session, CompatYamuxStream};
use crate::protocol::{
    configure_tunnel_socket, create_tunnel_tls_client_config, extract_host, is_sensitive_ollama_op,
    read_frame, write_frame, ProxyHelloChallenge, ServerAuthRegister, TunnelEstablished,
};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, HOST};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};
use yamux::Mode;

type BoxHttpBody = BoxBody<Bytes, hyper::Error>;

fn full_body<T: Into<Bytes>>(chunk: T) -> BoxHttpBody {
    Full::new(chunk.into()).map_err(|e| match e {}).boxed()
}

/// Main entry point for `olp-server`. Maintains a persistent Yamux reverse tunnel
/// over TLS 1.3 to `olp-proxy` with Fibonacci reconnection backoff.
pub async fn run_server_with_shutdown(
    mut config: ServerConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if config.server.olp_server_id.is_empty() {
        config.server.olp_server_id = crate::config::generate_random_server_id();
        let cfg_path = match std::env::var("OLP_CONFIG") {
            Ok(p) => std::path::PathBuf::from(p),
            Err(_) => match crate::config::olp_home_dir() {
                Ok(h) => h.join("server.toml"),
                Err(_) => std::path::PathBuf::from("server.toml"),
            },
        };
        let _ = config.save_to_path(&cfg_path);
    }

    let verify_ca = config.server.should_verify_ca();
    if verify_ca {
        info!("TLS certificate verification enabled (Mozilla WebPKI CA roots)");
    } else {
        info!("TLS certificate verification skipped (self-signed / internal / local tunnel)");
    }
    let tls_client_cfg = create_tunnel_tls_client_config(verify_ca)?;
    let connector = TlsConnector::from(tls_client_cfg);

    let mut backoff = FibonacciBackoff::new(
        config.reconnect.initial_delay_sec,
        config.reconnect.max_delay_sec,
    );

    loop {
        if *shutdown_rx.borrow() {
            info!("olp-server shutdown signal received");
            return Ok(());
        }

        let session_start = Instant::now();
        let res = run_single_tunnel_session(&mut config, &connector, &mut shutdown_rx).await;

        if *shutdown_rx.borrow() {
            info!("olp-server shutting down cleanly");
            return Ok(());
        }

        // If the tunnel stayed alive for at least 30s, reset Fibonacci sequence
        if session_start.elapsed() >= Duration::from_secs(30) {
            backoff.reset();
        }

        let wait_dur = backoff.next_backoff();
        match res {
            Ok(()) => {
                warn!(
                    "Tunnel disconnected; reconnecting in {:.1}s (Fibonacci attempt #{})",
                    wait_dur.as_secs_f64(),
                    backoff.attempt()
                );
            }
            Err(e) => {
                let err_str = e.to_string();
                if err_str.contains("CRITICAL CONFIG CONFLICT")
                    || err_str.contains("CRITICAL CONFIG ERROR")
                {
                    error!(
                        "\n================================================================================\n\
                         [CRITICAL CONFIG CONFLICT] Tunnel registration rejected!\n\
                         {}\n\
                         ================================================================================",
                        err_str
                    );
                    return Err(e);
                } else if (err_str.contains("ERR_UNAUTHORIZED_KEY")
                    || err_str.contains("ERR_INVALID_AUTH_TOKEN"))
                    && (backoff.attempt() == 1 || backoff.attempt().is_multiple_of(5))
                {
                    error!(
                        "\n================================================================================\n\
                         [AUTH ERROR] Proxy rejected your olp_api_key!\n\
                         Please check that [server].olp_api_key in ~/.olp/server.toml is a valid\n\
                         user API key recognized by the proxy.\n\
                         ================================================================================"
                    );
                } else if (err_str.contains("TLS 1.3 handshake failed")
                    || err_str.contains("certificate"))
                    && (backoff.attempt() == 1 || backoff.attempt().is_multiple_of(5))
                {
                    error!(
                        "\n================================================================================\n\
                         [TLS ERROR] TLS 1.3 handshake failed connecting to {}!\n\
                         CA verification: {}\n\
                         Broken, missing, or self-signed TLS certificates on the proxy are rejected by\n\
                         Mozilla WebPKI CA roots to prevent MITM attacks.\n\
                         Solutions:\n\
                         1. On olp-proxy: Generate a valid Let's Encrypt certificate (run ./renew-tls.sh).\n\
                         2. For testing/internal environments: Add `tls_verify = false` under [server] in\n\
                            ~/.olp/server.toml to bypass CA verification.\n\
                         ================================================================================",
                        config.server.proxy_addr,
                        if verify_ca { "ENABLED (enforced for domain names)" } else { "DISABLED" }
                    );
                }
                warn!(
                    "Tunnel error ({}); retrying in {:.1}s (Fibonacci attempt #{})",
                    e,
                    wait_dur.as_secs_f64(),
                    backoff.attempt()
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(wait_dur) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

/// Runs a single outbound tunnel session to `olp-proxy`.
pub async fn run_single_tunnel_session(
    config: &mut ServerConfig,
    connector: &TlsConnector,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    probe_cache().record_state_change();
    info!(
        "Connecting to olp-proxy at {} (TLS 1.3)...",
        config.server.proxy_addr
    );

    let tcp_stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&config.server.proxy_addr),
    )
    .await
    .context("Timed out connecting to olp-proxy")?
    .context("TCP connection to olp-proxy failed")?;

    configure_tunnel_socket(&tcp_stream)?;

    let host = extract_host(&config.server.proxy_addr);
    let server_name = ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("olp-tunnel.internal".to_string()).unwrap());
    let mut tls_stream = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, tcp_stream),
    )
    .await
    .context("TLS 1.3 handshake timed out")?
    .context("TLS 1.3 handshake failed")?;

    // Step 1: Read ProxyHelloChallenge
    let challenge: ProxyHelloChallenge =
        tokio::time::timeout(Duration::from_secs(10), read_frame(&mut tls_stream))
            .await
            .context("Timed out waiting for ProxyHelloChallenge")??;

    // Step 2: Send ServerAuthRegister with auth token computed from olp_api_key and optional policy override
    let mut reg_keys = std::collections::HashMap::new();
    for (label, kcfg) in &config.server.keys {
        reg_keys.insert(
            label.clone(),
            crate::protocol::ScopedKeyRegistration {
                passkey: kcfg.passkey.clone(),
                hash: kcfg.hash.clone(),
                scope: kcfg.scope.to_string(),
            },
        );
    }
    let register = ServerAuthRegister::with_full_details(
        &config.server.olp_api_key,
        &config.server.olp_server_id,
        config.server.remote_port,
        &config.server.passkey_user,
        &challenge.proxy_nonce,
        config.server.read_only,
        reg_keys,
        Some(config.server.max_num_ctx),
        Some(config.maintenance.auto_git_pull),
        Some(config.metrics.enabled),
    );

    tokio::time::timeout(
        Duration::from_secs(10),
        write_frame(&mut tls_stream, &register),
    )
    .await
    .context("Timed out sending ServerAuthRegister")??;

    // Step 3: Read TunnelEstablished confirmation
    let established: TunnelEstablished =
        tokio::time::timeout(Duration::from_secs(10), read_frame(&mut tls_stream))
            .await
            .context("Timed out waiting for TunnelEstablished")??;

    if !established.accepted {
        return Err(anyhow!(
            "olp-proxy rejected tunnel registration: {}",
            established.message
        ));
    }

    info!(
        "TLS 1.3 tunnel established! Exposing local Ollama ({}) on remote port :{} (server_id: {})",
        config.server.ollama_addr, established.assigned_port, config.server.olp_server_id
    );

    // Save assigned_port back into server config if different
    if config.server.remote_port != Some(established.assigned_port) {
        config.server.remote_port = Some(established.assigned_port);
        let cfg_path = match std::env::var("OLP_CONFIG") {
            Ok(p) => std::path::PathBuf::from(p),
            Err(_) => match crate::config::olp_home_dir() {
                Ok(h) => h.join("server.toml"),
                Err(_) => std::path::PathBuf::from("server.toml"),
            },
        };
        if let Err(e) = config.save_to_path(&cfg_path) {
            warn!(
                "Failed to persist assigned port to {}: {}",
                cfg_path.display(),
                e
            );
        }
    }

    // Upgrade connection to Yamux multiplexer
    let (mux_handle, mut inbound_rx) = spawn_mux_session(tls_stream, Mode::Client, 128);

    let hb_interval = Duration::from_secs(config.reconnect.heartbeat_interval_sec.max(1));
    let hb_timeout = Duration::from_secs(config.reconnect.heartbeat_timeout_sec.max(1));
    let ollama_addr = config.server.ollama_addr.clone();
    let model_tracker = Arc::new(ActiveModelTracker::new(ollama_addr.clone()));
    let metrics_collector = Arc::new(crate::metrics::MetricsCollector::new(
        config.server.olp_server_id.clone(),
        ollama_addr.clone(),
    ));
    let cfg_arc = Arc::new(tokio::sync::RwLock::new(config.clone()));

    let mut ticker = tokio::time::interval(hb_interval);
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            maybe_stream = inbound_rx.recv() => {
                match maybe_stream {
                    Some(yamux_stream) => {
                        let cfg = cfg_arc.clone();
                        let tracker = model_tracker.clone();
                        let collector = metrics_collector.clone();
                        tokio::spawn(async move {
                            serve_proxied_ollama_stream(yamux_stream, cfg, tracker, collector).await;
                        });
                    }
                    None => {
                        return Err(anyhow!("Tunnel multiplexer closed by peer"));
                    }
                }
            }
            _ = ticker.tick() => {
                let ping_res = tokio::time::timeout(hb_timeout, async {
                    let mut stream = mux_handle.open_stream().await?;
                    stream.write_all(b"PING\n").await?;
                    stream.flush().await?;
                    let mut reader = TokioBufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).await?;
                    if line.trim() == "PONG" {
                        Ok::<(), anyhow::Error>(())
                    } else {
                        Err(anyhow!("Unexpected heartbeat response"))
                    }
                }).await;

                match ping_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return Err(anyhow!("Heartbeat ping failed: {}", e));
                    }
                    Err(_) => {
                        return Err(anyhow!("Heartbeat ping timed out after {:?}", hb_timeout));
                    }
                }
            }
        }
    }
}

type ModelCache = Arc<tokio::sync::RwLock<Option<(Option<String>, Instant)>>>;

/// Tracks the active loaded model on local Ollama with a short TTL cache.
/// When any client sends a request specifying any model name (e.g. `llama3.1`, `auto`, etc.),
/// olp-server rewrites the JSON model field to whatever is currently loaded in Ollama.
#[derive(Clone)]
pub struct ActiveModelTracker {
    pub ollama_addr: String,
    cache: ModelCache,
    ctx_aliases: Arc<tokio::sync::RwLock<std::collections::HashMap<(String, usize), String>>>,
    ttl: Duration,
}

impl ActiveModelTracker {
    pub fn new(ollama_addr: String) -> Self {
        Self {
            ollama_addr,
            cache: Arc::new(tokio::sync::RwLock::new(None)),
            ctx_aliases: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            ttl: Duration::from_secs(3),
        }
    }

    /// Ensures a local Ollama alias model exists with `PARAMETER num_ctx <num_ctx>`
    /// so `/v1/chat/completions` and `/v1/completions` (which ignore `options.num_ctx` in Ollama)
    /// honor `max_num_ctx` automatically without manual `OLLAMA_CONTEXT_LENGTH` edits.
    pub async fn ensure_ctx_alias(&self, base_model: &str, num_ctx: usize) -> Option<String> {
        let base = base_model.trim();
        if base.is_empty() || base.starts_with("olp-ctx-") {
            return None;
        }
        let key = (base.to_string(), num_ctx);
        {
            let guard = self.ctx_aliases.read().await;
            if let Some(existing) = guard.get(&key) {
                return Some(existing.clone());
            }
        }

        let sanitized: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let alias = format!("olp-ctx-{}:{}", sanitized, num_ctx);
        let payload = serde_json::json!({
            "model": alias,
            "from": base,
            "parameters": { "num_ctx": num_ctx },
            "stream": false
        });

        let connect_res = tokio::time::timeout(
            Duration::from_millis(1200),
            TcpStream::connect(&self.ollama_addr),
        )
        .await
        .ok()?
        .ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(connect_res))
            .await
            .ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/create")
            .header(HOST, &self.ollama_addr)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(full_body(serde_json::to_string(&payload).ok()?))
            .ok()?;

        let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .ok()?
            .ok()?;
        if resp.status() != StatusCode::OK {
            return None;
        }
        let body = resp.into_body().collect().await.ok()?.to_bytes();
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        if val.get("status").and_then(|s| s.as_str()) != Some("success") {
            return None;
        }

        info!(
            "[CONTEXT] Created/verified Ollama ctx alias '{}' -> '{}' (num_ctx={})",
            alias, base, num_ctx
        );
        let mut guard = self.ctx_aliases.write().await;
        guard.insert(key, alias.clone());
        Some(alias)
    }

    /// Resolves the model to use:
    /// 1. If any model is currently loaded in VRAM (/api/ps), return that model name.
    /// 2. If nothing is currently loaded in /api/ps, check installed models (/api/tags) and return the first one.
    /// 3. Otherwise return None.
    pub async fn resolve_active_model(&self) -> Option<String> {
        // Fast path: cached resolution within TTL
        {
            let guard = self.cache.read().await;
            if let Some((ref maybe_model, ref timestamp)) = *guard {
                if timestamp.elapsed() < self.ttl {
                    return maybe_model.clone();
                }
            }
        }

        // Slow path: query local Ollama
        let discovered = self.query_ollama_for_active_model().await;
        let mut guard = self.cache.write().await;
        *guard = Some((discovered.clone(), Instant::now()));
        discovered
    }

    /// Returns the loaded `context_length` from Ollama `/api/ps` for `model_name` if currently loaded.
    pub async fn loaded_context_length(&self, model_name: &str) -> Option<usize> {
        let val = query_ollama_json(&self.ollama_addr, "/api/ps").await.ok()?;
        let models = val.get("models")?.as_array()?;
        let target = model_name.trim();
        for item in models {
            let n1 = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let n2 = item
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if n1 == target
                || n2 == target
                || n1 == format!("{}:latest", target)
                || n2 == format!("{}:latest", target)
            {
                if let Some(ctx) = item.get("context_length").and_then(|v| v.as_u64()) {
                    return Some(ctx as usize);
                }
            }
        }
        None
    }

    /// Resolves the default model:
    /// If `configured_default` is non-empty (and not "auto"/"default"), return it directly.
    /// Otherwise return the largest model currently loaded in Ollama (or largest installed).
    pub async fn resolve_default_model(&self, configured_default: &str) -> Option<String> {
        let trimmed = configured_default.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("auto")
            && !trimmed.eq_ignore_ascii_case("default")
        {
            return Some(trimmed.to_string());
        }
        self.resolve_active_model().await
    }

    async fn query_ollama_for_active_model(&self) -> Option<String> {
        fn pick_largest_model(models: &[serde_json::Value], prefer_vram: bool) -> Option<String> {
            let mut best: Option<(u64, String)> = None;
            for item in models {
                let name = item
                    .get("name")
                    .or_else(|| item.get("model"))
                    .and_then(|n| n.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(name_str) = name else { continue };
                let size_vram = item.get("size_vram").and_then(|v| v.as_u64()).unwrap_or(0);
                let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                let score = if prefer_vram && size_vram > 0 {
                    size_vram
                } else {
                    size
                };
                match &best {
                    Some((best_score, _)) if score <= *best_score => {}
                    _ => best = Some((score, name_str.to_string())),
                }
            }
            best.map(|(_, n)| n)
        }

        // 1. Try /api/ps (models loaded in VRAM) - pick largest loaded model
        if let Ok(val) = query_ollama_json(&self.ollama_addr, "/api/ps").await {
            if let Some(models) = val.get("models").and_then(|m| m.as_array()) {
                if let Some(largest) = pick_largest_model(models, true) {
                    return Some(largest);
                }
            }
        }

        // 2. Fall back to /api/tags (installed models on disk) - pick largest installed model
        if let Ok(val) = query_ollama_json(&self.ollama_addr, "/api/tags").await {
            if let Some(models) = val.get("models").and_then(|m| m.as_array()) {
                if let Some(largest) = pick_largest_model(models, false) {
                    return Some(largest);
                }
            }
        }

        None
    }
}

pub async fn query_ollama_json(ollama_addr: &str, path: &str) -> Result<serde_json::Value> {
    let connect_res =
        tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(ollama_addr))
            .await
            .context("Connection timed out")?
            .context("Failed to connect to local Ollama")?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(connect_res))
        .await
        .context("Handshake with local Ollama failed")?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, ollama_addr)
        .body(full_body(Bytes::new()))
        .context("Failed to build request")?;

    let resp = tokio::time::timeout(Duration::from_millis(800), sender.send_request(req))
        .await
        .context("Request timed out")?
        .context("Failed to receive response from local Ollama")?;

    let body_bytes = tokio::time::timeout(Duration::from_millis(800), resp.into_body().collect())
        .await
        .context("Body read timed out")?
        .context("Failed to read response body")?
        .to_bytes();

    let json: serde_json::Value =
        serde_json::from_slice(&body_bytes).context("Failed to parse JSON response from Ollama")?;

    Ok(json)
}

async fn serve_proxied_ollama_stream(
    yamux_stream: CompatYamuxStream,
    config: Arc<tokio::sync::RwLock<ServerConfig>>,
    model_tracker: Arc<ActiveModelTracker>,
    metrics_collector: Arc<crate::metrics::MetricsCollector>,
) {
    let service = service_fn(move |req: Request<Incoming>| {
        let cfg = config.clone();
        let tracker = model_tracker.clone();
        let collector = metrics_collector.clone();
        async move { forward_to_local_ollama(req, cfg, tracker, collector).await }
    });

    let _ = server_http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(yamux_stream), service)
        .await;
}

/// Checks whether an olp-server cronjob is installed in the user's crontab.
fn check_cron_installed_on_host() -> bool {
    if let Ok(output) = std::process::Command::new("crontab").arg("-l").output() {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout);
            return s.contains("start-server.sh") || s.contains("olp-server");
        }
    }
    false
}

/// Attempts to locate `start-server.sh` script on the host system.
fn find_start_server_script() -> Option<std::path::PathBuf> {
    // 1. Current working directory
    if let Ok(cwd) = std::env::current_dir() {
        let script = cwd.join("start-server.sh");
        if script.is_file() {
            return Some(script);
        }
    }

    // 2. Ancestor directories of the running binary (e.g. repo_root/target/release/olp-server)
    if let Ok(exe) = std::env::current_exe() {
        let mut curr = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = curr {
                let script = dir.join("start-server.sh");
                if script.is_file() {
                    return Some(script);
                }
                curr = dir.parent();
            } else {
                break;
            }
        }
    }

    // 3. Inspect crontab for managed marker comment: # olp-server-managed:<path>
    if let Ok(output) = std::process::Command::new("crontab").arg("-l").output() {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout);
            for line in s.lines() {
                if let Some(idx) = line.find("# olp-server-managed:") {
                    let dir_str = line[idx + "# olp-server-managed:".len()..].trim();
                    let path = std::path::PathBuf::from(dir_str).join("start-server.sh");
                    if path.is_file() {
                        return Some(path);
                    }
                }
            }
        }
    }

    None
}

const CACHE_COOLDOWN_AFTER_STATE_CHANGE: Duration = Duration::from_secs(120);
const CACHE_ENTRY_TTL: Duration = Duration::from_secs(60);

struct CachedHttpResponse {
    status: StatusCode,
    content_type: Option<String>,
    body: Bytes,
    cached_at: std::time::Instant,
}

struct ProbeCacheInner {
    last_state_change: std::time::Instant,
    entries: std::collections::HashMap<String, CachedHttpResponse>,
}

pub struct ProbeResponseCache {
    inner: std::sync::Mutex<ProbeCacheInner>,
}

impl ProbeResponseCache {
    fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(ProbeCacheInner {
                last_state_change: std::time::Instant::now(),
                entries: std::collections::HashMap::new(),
            }),
        }
    }

    pub fn record_state_change(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_state_change = std::time::Instant::now();
            guard.entries.clear();
        }
    }

    pub fn is_caching_allowed(&self) -> bool {
        if let Ok(guard) = self.inner.lock() {
            guard.last_state_change.elapsed() >= CACHE_COOLDOWN_AFTER_STATE_CHANGE
        } else {
            false
        }
    }

    fn get(&self, key: &str) -> Option<(StatusCode, Option<String>, Bytes)> {
        let mut guard = self.inner.lock().ok()?;
        if guard.last_state_change.elapsed() < CACHE_COOLDOWN_AFTER_STATE_CHANGE {
            return None;
        }
        if let Some(entry) = guard.entries.get(key) {
            if entry.cached_at.elapsed() < CACHE_ENTRY_TTL {
                return Some((entry.status, entry.content_type.clone(), entry.body.clone()));
            }
        }
        guard.entries.remove(key);
        None
    }

    fn put(&self, key: String, status: StatusCode, content_type: Option<String>, body: Bytes) {
        if status != StatusCode::OK || body.len() > 256 * 1024 {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            if guard.last_state_change.elapsed() < CACHE_COOLDOWN_AFTER_STATE_CHANGE {
                return;
            }
            if guard.entries.len() >= 64 {
                guard
                    .entries
                    .retain(|_, v| v.cached_at.elapsed() < CACHE_ENTRY_TTL);
                if guard.entries.len() >= 64 {
                    guard.entries.clear();
                }
            }
            guard.entries.insert(
                key,
                CachedHttpResponse {
                    status,
                    content_type,
                    body,
                    cached_at: std::time::Instant::now(),
                },
            );
        }
    }
}

static PROBE_CACHE: std::sync::OnceLock<ProbeResponseCache> = std::sync::OnceLock::new();

pub fn probe_cache() -> &'static ProbeResponseCache {
    PROBE_CACHE.get_or_init(ProbeResponseCache::new)
}

/// Detects tiny 1-token non-streaming liveness/benchmark probes (e.g. "hi" with num_predict=1).
pub fn is_liveness_probe_request(clean_path: &str, body_bytes: &[u8]) -> bool {
    if !matches!(
        clean_path,
        "/api/chat" | "/api/generate" | "/v1/chat/completions" | "/v1/completions"
    ) {
        return false;
    }
    if body_bytes.is_empty() || body_bytes.len() > 512 {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body_bytes) else {
        return false;
    };
    if val.get("stream").and_then(|v| v.as_bool()) == Some(true) {
        return false;
    }
    let num_predict = val
        .get("options")
        .and_then(|o| o.get("num_predict"))
        .and_then(|v| v.as_u64())
        .or_else(|| val.get("max_tokens").and_then(|v| v.as_u64()))
        .or_else(|| val.get("max_completion_tokens").and_then(|v| v.as_u64()));
    num_predict == Some(1)
}

fn is_cacheable_metadata_request(method: &Method, clean_path: &str) -> bool {
    (*method == Method::GET
        && matches!(
            clean_path,
            "/api/tags" | "/api/ps" | "/v1/models" | "/api/version"
        ))
        || (*method == Method::POST && clean_path == "/api/show")
}

/// Checks whether an HTTP request path triggers LLM inference compute on the GPU.
pub fn is_llm_inference_path(path: &str) -> bool {
    matches!(
        path,
        "/api/generate"
            | "/api/chat"
            | "/api/embed"
            | "/api/embeddings"
            | "/v1/chat/completions"
            | "/v1/completions"
            | "/v1/embeddings"
    )
}

struct RequestCounterGuard;

impl RequestCounterGuard {
    fn new() -> Self {
        crate::metrics::ACTIVE_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        crate::metrics::TOTAL_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self
    }
}

impl Drop for RequestCounterGuard {
    fn drop(&mut self) {
        crate::metrics::ACTIVE_REQUESTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn forward_to_local_ollama(
    req: Request<Incoming>,
    config_lock: Arc<tokio::sync::RwLock<ServerConfig>>,
    model_tracker: Arc<ActiveModelTracker>,
    metrics_collector: Arc<crate::metrics::MetricsCollector>,
) -> std::result::Result<Response<BoxHttpBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let mut resp = Response::new(full_body(r#"{"error":"CONNECT method is forbidden"}"#));
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        return Ok(resp);
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    let clean_path = path_and_query.split('?').next().unwrap_or(&path_and_query);

    // Only count active/total requests for operations that execute LLM compute on the GPU.
    // Internal olp telemetry, health checks, and metadata endpoints (e.g. /api/tags, /api/version)
    // are ignored so reported traffic counters strictly reflect queries hitting the GPU.
    let mut _llm_guard: Option<RequestCounterGuard> = None;

    // Intercept internal olp metrics endpoint (/api/olp/metrics)
    if clean_path == "/api/olp/metrics" {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            let enabled = {
                let cfg_guard = config_lock.read().await;
                cfg_guard.metrics.enabled
            };
            let telemetry = metrics_collector.collect(enabled).await;
            let mut resp = Response::new(full_body(serde_json::to_string(&telemetry).unwrap()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            return Ok(resp);
        } else if req.method() == Method::POST || req.method() == Method::PUT {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => return Err(e),
            };
            let parse_res: Result<serde_json::Value, _> = serde_json::from_slice(&body_bytes);
            let requested_enabled = parse_res
                .ok()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            match requested_enabled {
                Some(enabled) => {
                    let mut cfg_guard = config_lock.write().await;
                    cfg_guard.metrics.enabled = enabled;
                    let cfg_path = match std::env::var("OLP_CONFIG") {
                        Ok(p) => std::path::PathBuf::from(p),
                        Err(_) => match crate::config::olp_home_dir() {
                            Ok(h) => h.join("server.toml"),
                            Err(_) => std::path::PathBuf::from("server.toml"),
                        },
                    };
                    let persisted = cfg_guard.save_to_path(&cfg_path).is_ok();
                    info!(
                        "[METRICS] Updated olp-server telemetry enabled to {} (persisted: {})",
                        enabled, persisted
                    );
                    let body = serde_json::json!({
                        "success": true,
                        "server_id": cfg_guard.server.olp_server_id,
                        "enabled": enabled,
                        "server_updated": true,
                        "persisted": persisted,
                        "message": format!("Server telemetry reporting is now {}", if enabled { "enabled" } else { "disabled" })
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
                None => {
                    let body = serde_json::json!({
                        "success": false,
                        "error": "Invalid request: missing boolean field 'enabled'"
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
            }
        }
    }

    // Intercept internal olp maintenance / auto-update endpoint (/api/olp/maintenance)
    if clean_path == "/api/olp/maintenance"
        || clean_path == "/api/olp/maintenance/update"
        || clean_path == "/api/olp/update"
        || clean_path == "/api/olp/restart"
    {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            let cfg_guard = config_lock.read().await;
            let cron_installed = check_cron_installed_on_host();
            let body = serde_json::json!({
                "status": "ok",
                "server_id": cfg_guard.server.olp_server_id,
                "auto_git_pull": cfg_guard.maintenance.auto_git_pull,
                "cron_installed": cron_installed,
                "autoupdate_schedule": "every 15 minutes (watchdog)",
                "source": "olp-server"
            });
            let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            return Ok(resp);
        } else if req.method() == Method::POST || req.method() == Method::PUT {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => return Err(e),
            };
            let parse_res: Result<serde_json::Value, _> = serde_json::from_slice(&body_bytes);

            let requested_action = parse_res
                .as_ref()
                .ok()
                .and_then(|v| v.get("action").and_then(|a| a.as_str()))
                .unwrap_or("");

            let is_update_action = clean_path.ends_with("/update")
                || requested_action == "update"
                || parse_res
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("update").and_then(|b| b.as_bool()))
                    .unwrap_or(false);

            let is_restart_action = clean_path.ends_with("/restart")
                || requested_action == "restart"
                || parse_res
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("restart").and_then(|b| b.as_bool()))
                    .unwrap_or(false);

            if is_update_action || is_restart_action {
                let action_verb = if is_update_action {
                    "update"
                } else {
                    "restart"
                };
                let script_path = find_start_server_script();
                match script_path {
                    Some(script) => {
                        let script_dir = script.parent().unwrap().to_path_buf();
                        let cfg_guard = config_lock.read().await;
                        let server_id = cfg_guard.server.olp_server_id.clone();
                        drop(cfg_guard);

                        info!(
                            "[MAINTENANCE] On-demand {} triggered for server '{}'. Spawning detached background updater...",
                            action_verb, server_id
                        );

                        // Spawn detached updater process with a slight delay so HTTP response is cleanly sent
                        tokio::spawn(async move {
                            tokio::time::sleep(tokio::time::Duration::from_millis(800)).await;
                            let cmd_str = format!(
                                "cd \"{}\" && nohup ./start-server.sh {} >> ~/.olp/server.log 2>&1 &",
                                script_dir.display(),
                                action_verb
                            );
                            let _ = std::process::Command::new("sh")
                                .arg("-c")
                                .arg(&cmd_str)
                                .spawn();
                        });

                        let body = serde_json::json!({
                            "success": true,
                            "server_id": server_id,
                            "action": action_verb,
                            "status": "executing",
                            "message": format!(
                                "On-demand {} initiated. olp-server is {} in the background and will reconnect in a few moments.",
                                action_verb,
                                if is_update_action { "pulling latest code from git, recompiling release binary, and restarting" } else { "restarting" }
                            )
                        });
                        let mut resp =
                            Response::new(full_body(serde_json::to_string(&body).unwrap()));
                        *resp.status_mut() = StatusCode::OK;
                        resp.headers_mut().insert(
                            hyper::header::CONTENT_TYPE,
                            hyper::header::HeaderValue::from_static("application/json"),
                        );
                        return Ok(resp);
                    }
                    None => {
                        let cfg_guard = config_lock.read().await;
                        let server_id = cfg_guard.server.olp_server_id.clone();
                        let body = serde_json::json!({
                            "success": false,
                            "server_id": server_id,
                            "error": "Cannot trigger remote update: 'start-server.sh' was not found on host. Ensure olp-server is running from git repository."
                        });
                        let mut resp =
                            Response::new(full_body(serde_json::to_string(&body).unwrap()));
                        *resp.status_mut() = StatusCode::BAD_REQUEST;
                        resp.headers_mut().insert(
                            hyper::header::CONTENT_TYPE,
                            hyper::header::HeaderValue::from_static("application/json"),
                        );
                        return Ok(resp);
                    }
                }
            }

            let requested_pull = parse_res.ok().and_then(|v| {
                v.get("auto_git_pull")
                    .or_else(|| v.get("autoupdate"))
                    .and_then(|b| b.as_bool())
            });
            match requested_pull {
                Some(pull_enabled) => {
                    let mut cfg_guard = config_lock.write().await;
                    cfg_guard.maintenance.auto_git_pull = pull_enabled;
                    let cfg_path = match std::env::var("OLP_CONFIG") {
                        Ok(p) => std::path::PathBuf::from(p),
                        Err(_) => match crate::config::olp_home_dir() {
                            Ok(h) => h.join("server.toml"),
                            Err(_) => std::path::PathBuf::from("server.toml"),
                        },
                    };
                    let persisted = cfg_guard.save_to_path(&cfg_path).is_ok();
                    let cron_installed = check_cron_installed_on_host();
                    info!(
                        "[MAINTENANCE] Updated olp-server auto_git_pull to {} (persisted: {})",
                        pull_enabled, persisted
                    );
                    let body = serde_json::json!({
                        "success": true,
                        "server_id": cfg_guard.server.olp_server_id,
                        "auto_git_pull": pull_enabled,
                        "cron_installed": cron_installed,
                        "server_updated": true,
                        "persisted": persisted,
                        "message": format!(
                            "Auto-update is now {}. {}",
                            if pull_enabled { "enabled" } else { "disabled" },
                            if pull_enabled && !cron_installed {
                                "Note: Cronjob was not detected on host. Run './start-server.sh cron' to activate automated 15-min watchdog."
                            } else {
                                ""
                            }
                        )
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
                None => {
                    let body = serde_json::json!({
                        "success": false,
                        "error": "Invalid request: missing boolean field 'auto_git_pull' or action 'update'"
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
            }
        }
    }

    // Intercept internal olp context management endpoints (/api/olp/context or /api/olp/ctx)
    if clean_path == "/api/olp/context" || clean_path == "/api/olp/ctx" {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            let cfg_guard = config_lock.read().await;
            let body = serde_json::json!({
                "status": "ok",
                "server_id": cfg_guard.server.olp_server_id,
                "num_ctx": cfg_guard.server.max_num_ctx,
                "max_num_ctx": cfg_guard.server.max_num_ctx,
                "read_only": cfg_guard.server.read_only.unwrap_or(false),
                "source": "olp-server"
            });
            let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            return Ok(resp);
        } else if req.method() == Method::POST || req.method() == Method::PUT {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => return Err(e),
            };
            let parse_res: Result<serde_json::Value, _> = serde_json::from_slice(&body_bytes);
            let requested_ctx = parse_res.ok().and_then(|v| {
                v.get("num_ctx")
                    .or_else(|| v.get("max_num_ctx"))
                    .and_then(|c| c.as_u64())
                    .map(|n| n as usize)
            });
            match requested_ctx {
                Some(n) if (512..=1_048_576).contains(&n) => {
                    let mut cfg_guard = config_lock.write().await;
                    cfg_guard.server.max_num_ctx = n;
                    probe_cache().record_state_change();
                    let cfg_path = match std::env::var("OLP_CONFIG") {
                        Ok(p) => std::path::PathBuf::from(p),
                        Err(_) => match crate::config::olp_home_dir() {
                            Ok(h) => h.join("server.toml"),
                            Err(_) => std::path::PathBuf::from("server.toml"),
                        },
                    };
                    let persisted = cfg_guard.save_to_path(&cfg_path).is_ok();
                    info!(
                        "[CONTEXT] Updated olp-server context window to {} tokens (persisted: {})",
                        n, persisted
                    );
                    let body = serde_json::json!({
                        "success": true,
                        "server_id": cfg_guard.server.olp_server_id,
                        "num_ctx": n,
                        "max_num_ctx": n,
                        "server_updated": true,
                        "persisted": persisted,
                        "message": format!("Context window updated to {} tokens on olp-server", n)
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
                _ => {
                    let body = serde_json::json!({
                        "success": false,
                        "error": "Invalid context window size: must be a positive integer between 512 and 1048576 tokens"
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
            }
        }
    }

    // Intercept internal olp default-model management endpoint (/api/olp/default-model)
    if clean_path == "/api/olp/default-model" {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            let cfg_guard = config_lock.read().await;
            let configured = cfg_guard.server.default_model.clone();
            let sid = cfg_guard.server.olp_server_id.clone();
            let ollama_addr = cfg_guard.server.ollama_addr.clone();
            drop(cfg_guard);

            let resolved = model_tracker.resolve_default_model(&configured).await;
            let mut loaded_models: Vec<serde_json::Value> = Vec::new();
            if let Ok(ps_val) = query_ollama_json(&ollama_addr, "/api/ps").await {
                if let Some(arr) = ps_val.get("models").and_then(|m| m.as_array()) {
                    for item in arr {
                        if let Some(name) = item
                            .get("name")
                            .or_else(|| item.get("model"))
                            .and_then(|v| v.as_str())
                        {
                            loaded_models.push(serde_json::json!({
                                "name": name,
                                "size": item.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                                "size_vram": item.get("size_vram").and_then(|v| v.as_u64()).unwrap_or(0),
                            }));
                        }
                    }
                }
            }
            let mut available_models: Vec<serde_json::Value> = Vec::new();
            if let Ok(tags_val) = query_ollama_json(&ollama_addr, "/api/tags").await {
                if let Some(arr) = tags_val.get("models").and_then(|m| m.as_array()) {
                    for item in arr {
                        if let Some(name) = item
                            .get("name")
                            .or_else(|| item.get("model"))
                            .and_then(|v| v.as_str())
                        {
                            available_models.push(serde_json::json!({
                                "name": name,
                                "size": item.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                            }));
                        }
                    }
                }
            }
            let mode =
                if configured.trim().is_empty() || configured.trim().eq_ignore_ascii_case("auto") {
                    "auto_largest"
                } else {
                    "manual"
                };
            let body = serde_json::json!({
                "status": "ok",
                "server_id": sid,
                "configured_default_model": configured,
                "resolved_default_model": resolved,
                "mode": mode,
                "loaded_models": loaded_models,
                "available_models": available_models,
            });
            let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            return Ok(resp);
        } else if req.method() == Method::POST || req.method() == Method::PUT {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => return Err(e),
            };
            let parse_res: Result<serde_json::Value, _> = serde_json::from_slice(&body_bytes);
            let requested_model = parse_res.ok().and_then(|v| {
                v.get("default_model")
                    .and_then(|m| m.as_str())
                    .map(|s| s.trim().to_string())
            });
            match requested_model {
                Some(mut m) => {
                    if m.eq_ignore_ascii_case("auto") {
                        m.clear();
                    }
                    if m.eq_ignore_ascii_case("default") || m.eq_ignore_ascii_case("default:latest")
                    {
                        let body = serde_json::json!({
                            "success": false,
                            "error": "Default model cannot alias to 'default' itself"
                        });
                        let mut resp =
                            Response::new(full_body(serde_json::to_string(&body).unwrap()));
                        *resp.status_mut() = StatusCode::BAD_REQUEST;
                        resp.headers_mut().insert(
                            hyper::header::CONTENT_TYPE,
                            hyper::header::HeaderValue::from_static("application/json"),
                        );
                        return Ok(resp);
                    }
                    let mut cfg_guard = config_lock.write().await;
                    cfg_guard.server.default_model = m.clone();
                    let sid = cfg_guard.server.olp_server_id.clone();
                    probe_cache().record_state_change();
                    let cfg_path = match std::env::var("OLP_CONFIG") {
                        Ok(p) => std::path::PathBuf::from(p),
                        Err(_) => match crate::config::olp_home_dir() {
                            Ok(h) => h.join("server.toml"),
                            Err(_) => std::path::PathBuf::from("server.toml"),
                        },
                    };
                    let persisted = cfg_guard.save_to_path(&cfg_path).is_ok();
                    drop(cfg_guard);

                    let resolved = model_tracker.resolve_default_model(&m).await;
                    let mode = if m.is_empty() {
                        "auto_largest"
                    } else {
                        "manual"
                    };
                    info!(
                        "[DEFAULT-MODEL] Updated default_model='{}' (resolved: {:?}, mode: {}, persisted: {})",
                        m, resolved, mode, persisted
                    );
                    let body = serde_json::json!({
                        "success": true,
                        "server_id": sid,
                        "configured_default_model": m,
                        "resolved_default_model": resolved,
                        "mode": mode,
                        "persisted": persisted,
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
                None => {
                    let body = serde_json::json!({
                        "success": false,
                        "error": "Missing 'default_model' string field"
                    });
                    let mut resp = Response::new(full_body(serde_json::to_string(&body).unwrap()));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp.headers_mut().insert(
                        hyper::header::CONTENT_TYPE,
                        hyper::header::HeaderValue::from_static("application/json"),
                    );
                    return Ok(resp);
                }
            }
        }
    }

    let config_snapshot = {
        let guard = config_lock.read().await;
        guard.clone()
    };
    let config = &config_snapshot;

    // Stricter-wins determination of inference scope:
    // 1. If server config specifies read_only = true, authoritative defense-in-depth enforces inference scope.
    // 2. Otherwise check x-olp-scope header from proxy.
    // 3. If x-olp-scope is "manage", check if server's configured keys allow manage for x-olp-key-label.
    let server_read_only = config.server.read_only.unwrap_or(false);
    let proxy_scope_header = req
        .headers()
        .get("x-olp-scope")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("inference");
    let key_label_header = req
        .headers()
        .get("x-olp-key-label")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("default");

    let is_inference_scope = if server_read_only || proxy_scope_header != "manage" {
        true
    } else if let Some(key_cfg) = config.server.keys.get(key_label_header) {
        key_cfg.scope == crate::config::KeyScope::Inference
    } else {
        false
    };

    if is_inference_scope && is_sensitive_ollama_op(req.method(), &path_and_query) {
        let (err_json, reason) =
            crate::protocol::format_read_only_error(&path_and_query, req.method());
        warn!(
            "[POLICY BLOCKED] Blocked sensitive Ollama operation '{} {}' on server (read-only mode active: {})",
            req.method(),
            clean_path,
            reason
        );
        let mut resp = Response::new(full_body(err_json));
        *resp.status_mut() = StatusCode::FORBIDDEN;
        resp.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
        resp.headers_mut().insert(
            hyper::header::ACCESS_CONTROL_ALLOW_ORIGIN,
            hyper::header::HeaderValue::from_static("*"),
        );
        return Ok(resp);
    }

    let is_debug_req = req
        .headers()
        .get("x-olp-debug")
        .and_then(|h| h.to_str().ok())
        == Some("1");

    let (mut parts, incoming_body) = req.into_parts();

    if let Ok(clean_uri) = Uri::builder().path_and_query(&path_and_query).build() {
        parts.uri = clean_uri;
    }

    parts.headers.remove(AUTHORIZATION);
    parts.headers.remove("x-olp-scope");
    parts.headers.remove("x-olp-key-label");
    parts.headers.remove("x-olp-debug");
    let ollama_addr = &config.server.ollama_addr;
    if let Ok(host_val) = hyper::header::HeaderValue::from_str(ollama_addr) {
        parts.headers.insert(HOST, host_val);
    }

    // Determine outgoing request body. For inference requests, normalize options, keep_alive, and model.
    let (outgoing_bytes, _has_body): (Bytes, bool) = if parts.method == Method::GET
        || parts.method == Method::HEAD
    {
        (Bytes::new(), false)
    } else {
        let body_bytes = match incoming_body.collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => return Err(e),
        };

        let mut final_bytes = body_bytes.clone();
        if is_debug_req {
            let preview_len = body_bytes.len().min(2048);
            let preview = String::from_utf8_lossy(&body_bytes[..preview_len]);
            info!(
                "[DEBUG-LLM] {} {} bytes={} preview={}",
                parts.method,
                path_and_query,
                body_bytes.len(),
                preview
            );
        }
        if let Ok(mut json_val) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
            if let Some(obj) = json_val.as_object_mut() {
                // Perform body normalization if in inference scope:
                if is_inference_scope {
                    // 1. keep_alive: clamp to range [keep_alive_min, keep_alive_max], never forward 0 or negative
                    let min_secs =
                        crate::config::parse_duration_seconds(&config.server.keep_alive_min)
                            .unwrap_or(60)
                            .max(1);
                    let max_secs =
                        crate::config::parse_duration_seconds(&config.server.keep_alive_max)
                            .unwrap_or(1800)
                            .max(min_secs);

                    if let Some(ka) = obj.get_mut("keep_alive") {
                        if let Some(num) = ka.as_i64() {
                            if num < 0 {
                                *ka = serde_json::json!(max_secs);
                            } else if num == 0 || num < min_secs {
                                *ka = serde_json::json!(min_secs);
                            } else if num > max_secs {
                                *ka = serde_json::json!(max_secs);
                            }
                        } else if let Some(s) = ka.as_str() {
                            if s == "-1" || s.starts_with('-') {
                                *ka = serde_json::json!(config.server.keep_alive_max);
                            } else {
                                let parsed = crate::config::parse_duration_seconds(s).unwrap_or(0);
                                if parsed == 0 || parsed < min_secs {
                                    *ka = serde_json::json!(config.server.keep_alive_min);
                                } else if parsed > max_secs {
                                    *ka = serde_json::json!(config.server.keep_alive_max);
                                }
                            }
                        }
                    }

                    // 2. options: cap num_ctx and num_predict, strip hardware placement options
                    let max_ctx = config.server.max_num_ctx;
                    let max_predict = config.server.max_num_predict;

                    const HARDWARE_OPTS: &[&str] = &[
                        "num_gpu",
                        "main_gpu",
                        "num_thread",
                        "use_mmap",
                        "use_mlock",
                        "low_vram",
                        "numa",
                    ];
                    for hw in HARDWARE_OPTS {
                        obj.remove(*hw);
                    }

                    let options = obj
                        .entry("options")
                        .or_insert_with(|| serde_json::json!({}))
                        .as_object_mut();
                    if let Some(options) = options {
                        for hw in HARDWARE_OPTS {
                            options.remove(*hw);
                        }
                        if let Some(ctx) = options.get_mut("num_ctx") {
                            if let Some(c) = ctx.as_u64() {
                                if c > max_ctx as u64 {
                                    *ctx = serde_json::json!(max_ctx);
                                }
                            }
                        } else {
                            options.insert("num_ctx".to_string(), serde_json::json!(max_ctx));
                        }
                        if let Some(predict) = options.get_mut("num_predict") {
                            if let Some(p) = predict.as_i64() {
                                if p == -1 || p > max_predict as i64 {
                                    *predict = serde_json::json!(max_predict);
                                }
                            }
                        }
                    }

                    // Cap /v1 max_tokens and max_completion_tokens
                    if clean_path.starts_with("/v1/chat/completions")
                        || clean_path.starts_with("/v1/completions")
                    {
                        if let Some(mt) = obj.get_mut("max_tokens") {
                            if mt.is_null() {
                                *mt = serde_json::json!(max_predict);
                            } else if let Some(p) = mt.as_i64() {
                                if p == -1 || p > max_predict as i64 {
                                    *mt = serde_json::json!(max_predict);
                                }
                            }
                        } else {
                            obj.insert("max_tokens".to_string(), serde_json::json!(max_predict));
                        }

                        if let Some(mct) = obj.get_mut("max_completion_tokens") {
                            if let Some(p) = mct.as_i64() {
                                if p == -1 || p > max_predict as i64 {
                                    *mct = serde_json::json!(max_predict);
                                }
                            }
                        }
                    }
                }

                // 3. Model selection & rewriting
                let allowed = &config.server.allowed_models;
                let default_model = &config.server.default_model;

                let is_default_alias = |m: &str| -> bool {
                    let t = m.trim();
                    t.eq_ignore_ascii_case("default")
                        || t.eq_ignore_ascii_case("default:latest")
                        || t.eq_ignore_ascii_case("olp/default")
                };

                if !allowed.is_empty() {
                    // Explicit allowed_models list
                    let req_model = obj.get("model").and_then(|v| v.as_str()).unwrap_or("");
                    let is_allowed = !is_default_alias(req_model)
                        && allowed
                            .iter()
                            .any(|m| m == req_model || m == &format!("{}:latest", req_model));
                    if !is_allowed {
                        let fallback = if !default_model.is_empty() {
                            default_model.clone()
                        } else if let Some(loaded) = model_tracker.resolve_active_model().await {
                            loaded
                        } else {
                            allowed[0].clone()
                        };
                        info!(
                            "[Model-Filter] Model '{}' rewritten to fallback '{}' for {}",
                            req_model, fallback, path_and_query
                        );
                        obj.insert("model".to_string(), serde_json::Value::String(fallback));
                    }

                    if clean_path.starts_with("/api/show") {
                        let req_name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let is_allowed_name = !is_default_alias(req_name)
                            && allowed
                                .iter()
                                .any(|m| m == req_name || m == &format!("{}:latest", req_name));
                        if !is_allowed_name {
                            let fallback = if !default_model.is_empty() {
                                default_model.clone()
                            } else if let Some(loaded) = model_tracker.resolve_active_model().await
                            {
                                loaded
                            } else {
                                allowed[0].clone()
                            };
                            obj.insert("name".to_string(), serde_json::Value::String(fallback));
                        }
                    }
                } else {
                    // allowed_models is empty: resolve 'default' alias or auto-map to active/default model
                    if let Some(active_model) =
                        model_tracker.resolve_default_model(&default_model).await
                    {
                        if let Some(model_entry) = obj.get_mut("model") {
                            let current_requested = model_entry.as_str().unwrap_or_default();
                            if is_default_alias(current_requested)
                                || current_requested != active_model
                            {
                                info!(
                                    "[Auto-Model] Rewriting requested model '{}' -> '{}' for {}",
                                    current_requested, active_model, path_and_query
                                );
                                *model_entry = serde_json::Value::String(active_model.clone());
                            }
                        } else if clean_path.starts_with("/api/chat")
                            || clean_path.starts_with("/api/generate")
                            || clean_path.starts_with("/api/embeddings")
                            || clean_path.starts_with("/api/embed")
                            || clean_path.starts_with("/v1/chat/completions")
                            || clean_path.starts_with("/v1/completions")
                            || clean_path.starts_with("/v1/embeddings")
                        {
                            info!(
                                "[Auto-Model] Injecting default model '{}' into request for {}",
                                active_model, path_and_query
                            );
                            obj.insert(
                                "model".to_string(),
                                serde_json::Value::String(active_model.clone()),
                            );
                        }

                        if clean_path.starts_with("/api/show") {
                            if let Some(name_entry) = obj.get_mut("name") {
                                let current_name = name_entry.as_str().unwrap_or_default();
                                if is_default_alias(current_name) || current_name != active_model {
                                    *name_entry = serde_json::Value::String(active_model.clone());
                                }
                            }
                        }
                    }
                }

                // Ensure Ollama honors max_ctx on /v1/* via a zero-copy alias with PARAMETER num_ctx
                // (must run AFTER default/auto-model resolution so we alias the real target model)
                if (clean_path.starts_with("/v1/chat/completions")
                    || clean_path.starts_with("/v1/completions"))
                    && config.server.max_num_ctx > 4096
                {
                    let cur_model = obj
                        .get("model")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !cur_model.is_empty() {
                        if let Some(alias) = model_tracker
                            .ensure_ctx_alias(&cur_model, config.server.max_num_ctx)
                            .await
                        {
                            obj.insert("model".to_string(), serde_json::Value::String(alias));
                        }
                    }
                }

                if let Ok(serialized) = serde_json::to_vec(&json_val) {
                    final_bytes = Bytes::from(serialized);
                }
            }
        }

        parts.headers.insert(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from(final_bytes.len()),
        );
        (final_bytes, true)
    };

    if crate::protocol::is_sensitive_ollama_op(&parts.method, clean_path) {
        probe_cache().record_state_change();
    }

    let is_probe = is_liveness_probe_request(clean_path, &outgoing_bytes);
    let is_cacheable_meta = is_cacheable_metadata_request(&parts.method, clean_path);
    let cache_key = if is_probe || is_cacheable_meta {
        Some(format!(
            "{}:{}:{}",
            parts.method,
            path_and_query,
            String::from_utf8_lossy(&outgoing_bytes)
        ))
    } else {
        None
    };

    if let Some(ref key) = cache_key {
        if let Some((cached_status, cached_ct, cached_body)) = probe_cache().get(key) {
            let mut resp = Response::new(full_body(cached_body.clone()));
            *resp.status_mut() = cached_status;
            if let Some(ct) = cached_ct {
                if let Ok(hv) = hyper::header::HeaderValue::from_str(&ct) {
                    resp.headers_mut().insert(hyper::header::CONTENT_TYPE, hv);
                }
            }
            resp.headers_mut().insert(
                hyper::header::CONTENT_LENGTH,
                hyper::header::HeaderValue::from(cached_body.len()),
            );
            resp.headers_mut().insert(
                "x-olp-cache",
                hyper::header::HeaderValue::from_static("hit"),
            );
            if is_probe {
                resp.headers_mut()
                    .insert("x-olp-probe", hyper::header::HeaderValue::from_static("1"));
            }
            return Ok(resp);
        }
    }

    if !is_probe && is_llm_inference_path(clean_path) {
        if let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(&outgoing_bytes) {
            let mut total_chars: usize = 0;
            if let Some(p) = req_json.get("prompt").and_then(|v| v.as_str()) {
                total_chars += p.len();
            }
            if let Some(msgs) = req_json.get("messages").and_then(|v| v.as_array()) {
                for m in msgs {
                    if let Some(c) = m.get("content") {
                        if let Some(s) = c.as_str() {
                            total_chars += s.len();
                        } else if let Some(arr) = c.as_array() {
                            for part in arr {
                                if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                    total_chars += t.len();
                                }
                            }
                        }
                    }
                }
            }
            let est_tokens = ((total_chars as f64) / 3.5).ceil() as usize;
            let target_model = req_json
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let max_ctx = config_snapshot.server.max_num_ctx;
            let is_v1 = clean_path.starts_with("/v1/chat/completions")
                || clean_path.starts_with("/v1/completions");
            let effective_ctx = if is_v1 && est_tokens > 4096 && est_tokens <= max_ctx {
                if !target_model.is_empty() {
                    if let Some(loaded_ctx) =
                        model_tracker.loaded_context_length(&target_model).await
                    {
                        loaded_ctx.min(max_ctx)
                    } else {
                        max_ctx
                    }
                } else {
                    max_ctx
                }
            } else if is_v1 {
                max_ctx
            } else {
                req_json
                    .get("options")
                    .and_then(|o| o.get("num_ctx"))
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).min(max_ctx))
                    .unwrap_or(max_ctx)
            };

            if est_tokens > effective_ctx {
                let hint = if is_v1 && effective_ctx < max_ctx {
                    format!(
                        " Ollama's /v1 endpoint ignores options.num_ctx and loaded '{}' with context_length={}. Set OLLAMA_CONTEXT_LENGTH={} on Ollama or use /api/chat with options.num_ctx.",
                        target_model, effective_ctx, max_ctx
                    )
                } else {
                    String::new()
                };
                warn!(
                    "[CONTEXT] Rejecting oversized prompt (~{} tokens > effective {} tokens) for '{}' on {}",
                    est_tokens, effective_ctx, target_model, clean_path
                );
                let err_body = serde_json::json!({
                    "error": {
                        "message": format!(
                            "Prompt (~{} tokens) exceeds effective context window ({} tokens) for model '{}'.{}",
                            est_tokens, effective_ctx, target_model, hint
                        ),
                        "type": "invalid_request_error",
                        "code": "context_length_exceeded"
                    }
                });
                let mut resp = Response::new(full_body(serde_json::to_string(&err_body).unwrap()));
                *resp.status_mut() = StatusCode::BAD_REQUEST;
                resp.headers_mut().insert(
                    hyper::header::CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static("application/json"),
                );
                return Ok(resp);
            }
        }
        _llm_guard = Some(RequestCounterGuard::new());
    }

    let outgoing_req = Request::from_parts(parts, full_body(outgoing_bytes));

    let upstream_tcp =
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(ollama_addr)).await {
            Ok(Ok(s)) => s,
            _ => {
                probe_cache().record_state_change();
                let msg = format!(
                    r#"{{"error":"local ollama service unreachable at {}"}}"#,
                    ollama_addr
                );
                let mut resp = Response::new(full_body(msg));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Ok(resp);
            }
        };

    let (mut client_sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(upstream_tcp)).await {
            Ok(pair) => pair,
            Err(_) => {
                let mut resp = Response::new(full_body(
                    r#"{"error":"failed HTTP handshake with local ollama"}"#,
                ));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Ok(resp);
            }
        };

    tokio::spawn(async move {
        let _ = conn.await;
    });

    match client_sender.send_request(outgoing_req).await {
        Ok(upstream_resp) => {
            let (mut u_parts, u_body) = upstream_resp.into_parts();
            if u_parts.status.is_server_error() {
                probe_cache().record_state_change();
            }
            if is_probe {
                u_parts
                    .headers
                    .insert("x-olp-probe", hyper::header::HeaderValue::from_static("1"));
            }
            // Check if discovery filtering or context clamping is required
            if (clean_path == "/api/tags" || clean_path == "/api/ps")
                && !config.server.allowed_models.is_empty()
            {
                match u_body.collect().await {
                    Ok(resp_bytes) => {
                        let mut b = resp_bytes.to_bytes();
                        if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&b) {
                            if let Some(models) =
                                json.get_mut("models").and_then(|v| v.as_array_mut())
                            {
                                models.retain(|m| {
                                    let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                    let model =
                                        m.get("model").and_then(|v| v.as_str()).unwrap_or("");
                                    config
                                        .server
                                        .allowed_models
                                        .iter()
                                        .any(|am| am == name || am == model)
                                });
                            }
                            if let Ok(s) = serde_json::to_vec(&json) {
                                b = Bytes::from(s);
                            }
                        }
                        u_parts.headers.remove(hyper::header::TRANSFER_ENCODING);
                        u_parts.headers.insert(
                            hyper::header::CONTENT_LENGTH,
                            hyper::header::HeaderValue::from(b.len()),
                        );
                        Ok(Response::from_parts(u_parts, full_body(b)))
                    }
                    Err(e) => Err(e),
                }
            } else if clean_path == "/v1/models" && !config.server.allowed_models.is_empty() {
                match u_body.collect().await {
                    Ok(resp_bytes) => {
                        let mut b = resp_bytes.to_bytes();
                        if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&b) {
                            if let Some(data) = json.get_mut("data").and_then(|v| v.as_array_mut())
                            {
                                data.retain(|m| {
                                    let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("");
                                    config.server.allowed_models.iter().any(|am| am == id)
                                });
                            }
                            if let Ok(s) = serde_json::to_vec(&json) {
                                b = Bytes::from(s);
                            }
                        }
                        u_parts.headers.remove(hyper::header::TRANSFER_ENCODING);
                        u_parts.headers.insert(
                            hyper::header::CONTENT_LENGTH,
                            hyper::header::HeaderValue::from(b.len()),
                        );
                        Ok(Response::from_parts(u_parts, full_body(b)))
                    }
                    Err(e) => Err(e),
                }
            } else if clean_path == "/api/show" {
                match u_body.collect().await {
                    Ok(resp_bytes) => {
                        let mut b = resp_bytes.to_bytes();
                        if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&b) {
                            let max_ctx = config.server.max_num_ctx;
                            if let Some(model_info) =
                                json.get_mut("model_info").and_then(|v| v.as_object_mut())
                            {
                                for (k, v) in model_info.iter_mut() {
                                    if k.ends_with(".context_length") {
                                        if let Some(num) = v.as_u64() {
                                            if num > max_ctx as u64 {
                                                *v = serde_json::json!(max_ctx);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(details) =
                                json.get_mut("details").and_then(|v| v.as_object_mut())
                            {
                                if let Some(v) = details.get_mut("context_length") {
                                    if let Some(num) = v.as_u64() {
                                        if num > max_ctx as u64 {
                                            *v = serde_json::json!(max_ctx);
                                        }
                                    }
                                }
                            }
                            if let Ok(s) = serde_json::to_vec(&json) {
                                b = Bytes::from(s);
                            }
                        }
                        if let Some(ref key) = cache_key {
                            if u_parts.status == StatusCode::OK {
                                let ct = u_parts
                                    .headers
                                    .get(hyper::header::CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .map(|s| s.to_string());
                                probe_cache().put(key.clone(), u_parts.status, ct, b.clone());
                            }
                        }
                        u_parts.headers.remove(hyper::header::TRANSFER_ENCODING);
                        u_parts.headers.insert(
                            hyper::header::CONTENT_LENGTH,
                            hyper::header::HeaderValue::from(b.len()),
                        );
                        Ok(Response::from_parts(u_parts, full_body(b)))
                    }
                    Err(e) => Err(e),
                }
            } else if clean_path == "/api/tags" || clean_path == "/v1/models" {
                if u_parts.status == StatusCode::OK {
                    let mut buf = bytes::BytesMut::new();
                    let mut body_stream = u_body;
                    let mut stream_err = None;
                    while let Some(frame_res) = body_stream.frame().await {
                        match frame_res {
                            Ok(frame) => {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                }
                            }
                            Err(e) => {
                                stream_err = Some(e);
                                break;
                            }
                        }
                    }
                    if buf.is_empty() {
                        if let Some(e) = stream_err {
                            return Err(e);
                        }
                    }
                    let resolved_default = model_tracker
                        .resolve_default_model(&config_snapshot.server.default_model)
                        .await;
                    let mut b = buf.freeze();
                    if let Ok(mut json_val) = serde_json::from_slice::<serde_json::Value>(&b) {
                        if clean_path == "/api/tags" {
                            if let Some(arr) =
                                json_val.get_mut("models").and_then(|m| m.as_array_mut())
                            {
                                let has_default = arr.iter().any(|item| {
                                    item.get("name").and_then(|v| v.as_str()) == Some("default")
                                        || item.get("model").and_then(|v| v.as_str())
                                            == Some("default")
                                });
                                if !has_default {
                                    let template_item =
                                        resolved_default.as_deref().and_then(|target| {
                                            arr.iter()
                                                .find(|item| {
                                                    item.get("name").and_then(|v| v.as_str())
                                                        == Some(target)
                                                        || item
                                                            .get("model")
                                                            .and_then(|v| v.as_str())
                                                            == Some(target)
                                                })
                                                .cloned()
                                        });
                                    let mut default_entry =
                                        template_item.unwrap_or_else(|| serde_json::json!({}));
                                    if let Some(obj) = default_entry.as_object_mut() {
                                        obj.insert(
                                            "name".to_string(),
                                            serde_json::Value::String("default".to_string()),
                                        );
                                        obj.insert(
                                            "model".to_string(),
                                            serde_json::Value::String("default".to_string()),
                                        );
                                    }
                                    arr.insert(0, default_entry);
                                    if let Ok(new_bytes) = serde_json::to_vec(&json_val) {
                                        b = Bytes::from(new_bytes);
                                    }
                                }
                            }
                        } else if clean_path == "/v1/models" {
                            if let Some(arr) =
                                json_val.get_mut("data").and_then(|m| m.as_array_mut())
                            {
                                let has_default = arr.iter().any(|item| {
                                    item.get("id").and_then(|v| v.as_str()) == Some("default")
                                });
                                if !has_default {
                                    let template_item =
                                        resolved_default.as_deref().and_then(|target| {
                                            arr.iter()
                                                .find(|item| {
                                                    item.get("id").and_then(|v| v.as_str())
                                                        == Some(target)
                                                })
                                                .cloned()
                                        });
                                    let mut default_entry = template_item.unwrap_or_else(|| {
                                        serde_json::json!({
                                            "object": "model",
                                            "created": 0,
                                            "owned_by": "olp"
                                        })
                                    });
                                    if let Some(obj) = default_entry.as_object_mut() {
                                        obj.insert(
                                            "id".to_string(),
                                            serde_json::Value::String("default".to_string()),
                                        );
                                    }
                                    arr.insert(0, default_entry);
                                    if let Ok(new_bytes) = serde_json::to_vec(&json_val) {
                                        b = Bytes::from(new_bytes);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(ref key) = cache_key {
                        if probe_cache().is_caching_allowed() && stream_err.is_none() {
                            let ct = u_parts
                                .headers
                                .get(hyper::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string());
                            probe_cache().put(key.clone(), u_parts.status, ct, b.clone());
                        }
                    }
                    u_parts.headers.remove(hyper::header::TRANSFER_ENCODING);
                    u_parts.headers.insert(
                        hyper::header::CONTENT_LENGTH,
                        hyper::header::HeaderValue::from(b.len()),
                    );
                    Ok(Response::from_parts(u_parts, full_body(b)))
                } else {
                    let boxed_body = u_body.map_err(|e| e).boxed();
                    Ok(Response::from_parts(u_parts, boxed_body))
                }
            } else if let Some(ref key) = cache_key {
                if u_parts.status == StatusCode::OK && probe_cache().is_caching_allowed() {
                    match u_body.collect().await {
                        Ok(resp_bytes) => {
                            let b = resp_bytes.to_bytes();
                            let ct = u_parts
                                .headers
                                .get(hyper::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string());
                            probe_cache().put(key.clone(), u_parts.status, ct, b.clone());
                            u_parts.headers.remove(hyper::header::TRANSFER_ENCODING);
                            u_parts.headers.insert(
                                hyper::header::CONTENT_LENGTH,
                                hyper::header::HeaderValue::from(b.len()),
                            );
                            Ok(Response::from_parts(u_parts, full_body(b)))
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let boxed_body = u_body.map_err(|e| e).boxed();
                    Ok(Response::from_parts(u_parts, boxed_body))
                }
            } else {
                let boxed_body = u_body.map_err(|e| e).boxed();
                Ok(Response::from_parts(u_parts, boxed_body))
            }
        }
        Err(_) => {
            let mut resp = Response::new(full_body(
                r#"{"error":"local ollama stream terminated prematurely"}"#,
            ));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            Ok(resp)
        }
    }
}
