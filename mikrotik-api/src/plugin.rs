use crate::dns_log;
use crate::mikrotik_api::{AddOutcome, PipelineEntry, RosClient, SetEntry};
use crate::smartdns::*;
use std::collections::HashMap;
use std::error::Error;
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::thread;
use tokio::runtime::Builder;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::time::{sleep, Duration, Instant};

const IPV4_PATH: &str = "/ip/firewall/address-list";
const IPV6_PATH: &str = "/ipv6/firewall/address-list";
const DEFAULT_PORT: u16 = 8728;
const DEFAULT_SSL_PORT: u16 = 8729;
const QUEUE_CAPACITY: usize = 65536;
const FLUSH_INTERVAL_MS: u64 = 50;
const PIPELINE_SIZE: usize = 64;
const RECONNECT_MIN_DELAY_SECS: u64 = 1;
const RECONNECT_MAX_DELAY_SECS: u64 = 30;
const LOCAL_CACHE_MAX_ENTRIES: usize = 100_000;
const CACHE_CLEANUP_INTERVAL_SECS: u64 = 30;
/// Minimum TTL to add an entry. Entries with TTL below this are skipped
/// because they'd expire almost immediately and create unnecessary churn.
const MIN_TTL_SECS: u32 = 3;

/// Last state confirmed in MikroTik. The key is (group, ip); the value records
/// only RouterOS `.id` and the timeout baseline. Domain is carried by jobs,
/// since multiple domains may resolve to the same (group, ip).
#[derive(Clone, Debug)]
struct CacheEntry {
    ttl: u32,
    added_at: Instant,
    entry_id: Option<String>,
}

impl CacheEntry {
    fn remaining_ttl(&self) -> u32 {
        self.ttl
            .saturating_sub(self.added_at.elapsed().as_secs() as u32)
    }
}

type LocalCache = Arc<StdMutex<HashMap<(String, String), CacheEntry>>>;

/// Resolved result — IP and TTL are looked up from cache on the C callback thread.
#[derive(Clone, Debug)]
struct ResolvedJob {
    domain: String,
    group: String,
    ip: String,
    ttl: u32,
    qtype: i32,
}

#[derive(Clone, Debug)]
struct AddJob {
    key: (String, String),
    ttl: u32,
    qtype: i32,
    domain: String,
}

#[derive(Clone, Debug)]
struct SetJob {
    key: (String, String),
    ttl: u32,
    qtype: i32,
    domain: String,
    // None means the entry already exists in MikroTik but its .id is unknown;
    // the set worker must resolve it with find before issuing set.
    entry_id: Option<String>,
}

pub struct MikrotikPluginConfig {
    pub address: String,
    pub username: String,
    pub password: String,
    pub ssl: bool,
}

impl Default for MikrotikPluginConfig {
    fn default() -> Self {
        MikrotikPluginConfig {
            address: String::new(),
            username: String::new(),
            password: String::new(),
            ssl: false,
        }
    }
}

pub struct MikrotikPlugin {
    config: StdMutex<MikrotikPluginConfig>,
    tx: StdMutex<Option<mpsc::Sender<ResolvedJob>>>,
    runtime: Arc<Runtime>,
    rx: StdMutex<Option<mpsc::Receiver<ResolvedJob>>>,
    local_cache: LocalCache,
    stopped: AtomicBool,
}

impl MikrotikPlugin {
    pub fn new() -> Arc<Self> {
        let rt = Builder::new_multi_thread()
            .enable_all()
            .thread_name("mikrotik-api")
            .thread_keep_alive(Duration::from_secs(30))
            .build()
            .unwrap();

        let (tx, rx) = mpsc::channel::<ResolvedJob>(QUEUE_CAPACITY);

        let plugin = Arc::new(MikrotikPlugin {
            config: StdMutex::new(MikrotikPluginConfig::default()),
            tx: StdMutex::new(Some(tx)),
            runtime: Arc::new(rt),
            rx: StdMutex::new(Some(rx)),
            local_cache: Arc::new(StdMutex::new(HashMap::new())),
            stopped: AtomicBool::new(false),
        });

        plugin
    }

    fn load_config(&self) -> Result<(), Box<dyn Error>> {
        let mut config = self.config.lock().unwrap();
        if let Some(addr) = Plugin::dns_conf_plugin_config("mikrotik-api.address") {
            config.address = addr;
        }
        if let Some(user) = Plugin::dns_conf_plugin_config("mikrotik-api.username") {
            config.username = user;
        }
        if let Some(pass) = Plugin::dns_conf_plugin_config("mikrotik-api.password") {
            config.password = pass;
        }
        if let Some(ssl_val) = Plugin::dns_conf_plugin_config("mikrotik-api.ssl") {
            config.ssl = ssl_val.eq_ignore_ascii_case("yes")
                || ssl_val == "1"
                || ssl_val.eq_ignore_ascii_case("true");
        }
        Ok(())
    }

    fn validate_config(&self) -> Result<(), String> {
        let cfg = self.config.lock().unwrap();
        if cfg.address.is_empty() {
            return Err("mikrotik-api.address is not configured".into());
        }
        if cfg.username.is_empty() {
            return Err("mikrotik-api.username is not configured".into());
        }
        if cfg.password.is_empty() {
            return Err("mikrotik-api.password is not configured".into());
        }
        Ok(())
    }

    pub fn start(&self, _args: &Vec<String>) -> Result<(), Box<dyn Error>> {
        self.load_config()?;
        self.validate_config()?;

        let (host, port, username, password) = {
            let cfg = self.config.lock().unwrap();
            let (h, p) = parse_address(&cfg.address, cfg.ssl);
            (h, p, cfg.username.clone(), cfg.password.clone())
        };

        let rx = self.rx.lock().unwrap().take();
        if let Some(rx) = rx {
            let local_cache = self.local_cache.clone();
            let (add_tx, add_rx) = mpsc::channel::<AddJob>(QUEUE_CAPACITY);
            let (set_tx, set_rx) = mpsc::channel::<SetJob>(QUEUE_CAPACITY);

            let add_host = host.clone();
            let add_user = username.clone();
            let add_pass = password.clone();
            let add_cache = local_cache.clone();
            let duplicate_set_tx = set_tx.clone();
            thread::Builder::new()
                .name("mikrotik-add".into())
                .spawn(move || {
                    let rt = Builder::new_current_thread().enable_all().build().unwrap();
                    rt.block_on(add_worker(
                        add_rx,
                        duplicate_set_tx,
                        add_host,
                        port,
                        add_user,
                        add_pass,
                        add_cache,
                    ));
                })?;

            let set_host = host.clone();
            let set_user = username.clone();
            let set_pass = password.clone();
            let set_cache = local_cache.clone();
            thread::Builder::new()
                .name("mikrotik-set".into())
                .spawn(move || {
                    let rt = Builder::new_current_thread().enable_all().build().unwrap();
                    rt.block_on(set_worker(set_rx, set_host, port, set_user, set_pass, set_cache));
                })?;

            let cleanup_cache = local_cache.clone();
            self.runtime.spawn(async move {
                loop {
                    sleep(Duration::from_secs(CACHE_CLEANUP_INTERVAL_SECS)).await;
                    let removed = prune_local_cache(&cleanup_cache);
                    if removed > 0 {
                        let (before_capacity, after_capacity) = {
                            let mut cache = cleanup_cache.lock().unwrap();
                            let before_capacity = cache.capacity();
                            cache.shrink_to_fit();
                            (before_capacity, cache.capacity())
                        };
                        dns_log!(
                            LogLevel::INFO,
                            "mikrotik-api: cleaned {} expired local cache entries, capacity {} -> {}",
                            removed,
                            before_capacity,
                            after_capacity
                        );
                    }
                }
            });

            self.runtime.spawn(async move {
                dispatch_jobs(rx, add_tx, set_tx, local_cache).await;
            });
        }

        Ok(())
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        // Drop the sender to close the channel, causing the dispatch task to
        // exit; dropping its add/set senders then closes both worker channels.
        self.tx.lock().unwrap().take();
    }

    /// Called from the smartdns C callback thread.
    /// IMPORTANT: dns_cache_lookup MUST be called here (on the C callback thread),
    /// NOT from the tokio worker. Calling it from another thread causes
    /// severe lock contention and can crash smartdns.
    pub fn query_complete(self: &Arc<Self>, request: Box<dyn DnsRequest>) {
        // Fast path: skip everything if stopped (atomic read, no mutex)
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }

        let group_name = request.get_group_name();
        let domain = request.get_domain();
        let qtype = request.get_qtype() as i32;

        if group_name.is_empty() || group_name == "default" {
            return;
        }
        if qtype != DNS_T_A && qtype != DNS_T_AAAA {
            return;
        }

        // Look up cache result RIGHT HERE on the C callback thread.
        let c_domain = match CString::new(domain.as_bytes()) {
            Ok(c) => c,
            Err(_) => return,
        };
        let c_group = match CString::new(group_name.as_bytes()) {
            Ok(c) => c,
            Err(_) => return,
        };

        let result = match lookup_cache_result(&c_domain, qtype, &c_group) {
            Some(r) => r,
            None => return,
        };

        if !is_valid_ip(&result.ip) {
            return;
        }

        // Briefly lock to access sender; mutex held for only the try_send call.
        // The stopped flag ensures we never reach here after stop().
        if let Some(tx) = self.tx.lock().unwrap().as_ref() {
            let _ = tx.try_send(ResolvedJob {
                domain,
                group: group_name,
                ip: result.ip,
                ttl: result.ttl,
                qtype,
            });
        }
    }
}

/// Collect resolved jobs, deduplicate them, and classify each key strictly from
/// the local cache:
/// - no cache entry -> add
/// - enough remaining TTL -> skip
/// - cached entry with insufficient TTL -> set by cached RouterOS `.id`
async fn dispatch_jobs(
    mut rx: mpsc::Receiver<ResolvedJob>,
    add_tx: mpsc::Sender<AddJob>,
    set_tx: mpsc::Sender<SetJob>,
    local_cache: LocalCache,
) {
    loop {
        let mut batch: HashMap<(String, String), (u32, i32, String)> = HashMap::new();
        let deadline = Instant::now() + Duration::from_millis(FLUSH_INTERVAL_MS);

        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(job)) => {
                    let key = (job.group, job.ip);
                    match batch.get_mut(&key) {
                        Some((ttl, _, domain)) if job.ttl > *ttl => {
                            *ttl = job.ttl;
                            *domain = job.domain;
                        }
                        Some(_) => {}
                        None => {
                            batch.insert(key, (job.ttl, job.qtype, job.domain));
                        }
                    }
                }
                Ok(None) => return,
                Err(_) => break,
            }
        }

        if batch.is_empty() {
            continue;
        }

        let mut add_jobs = HashMap::new();
        let mut set_jobs = HashMap::new();

        {
            let mut cache = local_cache.lock().unwrap();
            for (key, (ttl, qtype, domain)) in batch {
                if ttl < MIN_TTL_SECS {
                    continue;
                }

                let cached = cache
                    .get(&key)
                    .map(|entry| (entry.remaining_ttl(), entry.entry_id.clone()));

                match cached {
                    Some((remaining, entry_id)) => {
                        if remaining == 0 {
                            cache.remove(&key);
                            add_jobs.insert(
                                key.clone(),
                                AddJob {
                                    key,
                                    ttl,
                                    qtype,
                                    domain,
                                },
                            );
                            continue;
                        }
                        // Multiple domains may share the same (group, ip).
                        // Keeping the longer timeout means a shorter-TTL domain
                        // never shortens an already cached entry.
                        if remaining >= ttl {
                            continue;
                        }

                        match entry_id {
                            Some(entry_id) => {
                                set_jobs.insert(
                                    key.clone(),
                                    SetJob {
                                        key,
                                        ttl,
                                        qtype,
                                        domain,
                                        entry_id: Some(entry_id),
                                    },
                                );
                            }
                            None => {
                                add_jobs.insert(
                                    key.clone(),
                                    AddJob {
                                        key,
                                        ttl,
                                        qtype,
                                        domain,
                                    },
                                );
                            }
                        }
                    }
                    None => {
                        add_jobs.insert(
                            key.clone(),
                            AddJob {
                                key,
                                ttl,
                                qtype,
                                domain,
                            },
                        );
                    }
                }
            }
        }

        let send_adds = async {
            for job in add_jobs.into_values() {
                if add_tx.send(job).await.is_err() {
                    return false;
                }
            }
            true
        };
        let send_sets = async {
            for job in set_jobs.into_values() {
                if set_tx.send(job).await.is_err() {
                    return false;
                }
            }
            true
        };
        let (adds_ok, sets_ok) = tokio::join!(send_adds, send_sets);
        if !adds_ok || !sets_ok {
            return;
        }
    }
}

async fn collect_add_batch(rx: &mut mpsc::Receiver<AddJob>) -> Option<Vec<AddJob>> {
    let first = rx.recv().await?;
    let mut jobs = Vec::with_capacity(PIPELINE_SIZE);
    jobs.push(first);
    while jobs.len() < PIPELINE_SIZE {
        match rx.try_recv() {
            Ok(job) => jobs.push(job),
            Err(_) => break,
        }
    }
    Some(jobs)
}

async fn collect_set_batch(rx: &mut mpsc::Receiver<SetJob>) -> Option<Vec<SetJob>> {
    let first = rx.recv().await?;
    let mut jobs = Vec::with_capacity(PIPELINE_SIZE);
    jobs.push(first);
    while jobs.len() < PIPELINE_SIZE {
        match rx.try_recv() {
            Ok(job) => jobs.push(job),
            Err(_) => break,
        }
    }
    Some(jobs)
}

/// Dedicated add worker. Owns its own RouterOS connection.
async fn add_worker(
    mut rx: mpsc::Receiver<AddJob>,
    set_tx: mpsc::Sender<SetJob>,
    host: String,
    port: u16,
    username: String,
    password: String,
    local_cache: LocalCache,
) {
    let mut client: Option<RosClient> = None;
    let mut reconnect_delay = RECONNECT_MIN_DELAY_SECS;

    while let Some(jobs) = collect_add_batch(&mut rx).await {
        if client.is_none() {
            match RosClient::connect_and_login(&host, port, &username, &password).await {
                Ok(c) => {
                    client = Some(c);
                    reconnect_delay = RECONNECT_MIN_DELAY_SECS;
                }
                Err(e) => {
                    dns_log!(LogLevel::ERROR, "mikrotik-api: add worker connect failed: {}", e);
                    sleep(Duration::from_secs(reconnect_delay)).await;
                    reconnect_delay = (reconnect_delay * 2).min(RECONNECT_MAX_DELAY_SECS);
                    continue;
                }
            }
        }

        let pipeline_entries: Vec<PipelineEntry<'_>> = jobs
            .iter()
            .map(|job| PipelineEntry {
                ip_path: ip_path(job.qtype),
                list: &job.key.0,
                address: &job.key.1,
                domain: &job.domain,
                ttl: job.ttl,
            })
            .collect();

        let results = client.as_ref().unwrap().pipeline_add(&pipeline_entries).await;
        let now = Instant::now();
        let mut connection_ok = true;

        for (job, result) in jobs.iter().zip(results.iter()) {
            match result {
                Ok(AddOutcome::Added { entry_id }) => {
                    local_cache.lock().unwrap().insert(
                        job.key.clone(),
                        CacheEntry {
                            ttl: job.ttl,
                            added_at: now,
                            entry_id: entry_id.clone(),
                        },
                    );
                }
                Ok(AddOutcome::Duplicate) => {
                    // Do not spend add-worker time on find/set. Hand the duplicate
                    // to the set worker, which resolves the id and refreshes TTL.
                    let set_job = SetJob {
                        key: job.key.clone(),
                        ttl: job.ttl,
                        qtype: job.qtype,
                        domain: job.domain.clone(),
                        entry_id: None,
                    };
                    match set_tx.try_send(set_job) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            dns_log!(
                                LogLevel::DEBUG,
                                "mikrotik-api: set queue full, duplicate handoff dropped for {}/{}",
                                job.key.0,
                                job.key.1
                            );
                            local_cache.lock().unwrap().insert(
                                job.key.clone(),
                                CacheEntry {
                                    ttl: job.ttl,
                                    added_at: now,
                                    entry_id: None,
                                },
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            dns_log!(
                                LogLevel::ERROR,
                                "mikrotik-api: set queue closed, duplicate handoff dropped for {}/{}",
                                job.key.0,
                                job.key.1
                            );
                            local_cache.lock().unwrap().insert(
                                job.key.clone(),
                                CacheEntry {
                                    ttl: job.ttl,
                                    added_at: now,
                                    entry_id: None,
                                },
                            );
                        }
                    }
                }
                Err(e) => {
                    if is_command_rejection(&e) {
                        dns_log!(
                            LogLevel::DEBUG,
                            "mikrotik-api: add rejected for {}/{}: {}",
                            job.key.0,
                            job.key.1,
                            e
                        );
                    } else {
                        dns_log!(
                            LogLevel::DEBUG,
                            "mikrotik-api: add failed for {}/{}: {}",
                            job.key.0,
                            job.key.1,
                            e
                        );
                        connection_ok = false;
                    }
                }
            }
        }

        if connection_ok {
            let removed = prune_local_cache(&local_cache);
            if removed > 0 {
                dns_log!(LogLevel::INFO, "mikrotik-api: add worker evicted {} cache entries", removed);
            }
            reconnect_delay = RECONNECT_MIN_DELAY_SECS;
        } else {
            dns_log!(LogLevel::DEBUG, "mikrotik-api: add worker connection error, will reconnect");
            client = None;
            sleep(Duration::from_secs(reconnect_delay)).await;
            reconnect_delay = (reconnect_delay * 2).min(RECONNECT_MAX_DELAY_SECS);
        }
    }
}

/// Dedicated set worker. Owns its own RouterOS connection. Jobs with a cached
/// `.id` go straight to `set`; jobs without one are resolved with `find` here.
async fn set_worker(
    mut rx: mpsc::Receiver<SetJob>,
    host: String,
    port: u16,
    username: String,
    password: String,
    local_cache: LocalCache,
) {
    let mut client: Option<RosClient> = None;
    let mut reconnect_delay = RECONNECT_MIN_DELAY_SECS;

    while let Some(jobs) = collect_set_batch(&mut rx).await {
        if client.is_none() {
            match RosClient::connect_and_login(&host, port, &username, &password).await {
                Ok(c) => {
                    client = Some(c);
                    reconnect_delay = RECONNECT_MIN_DELAY_SECS;
                }
                Err(e) => {
                    dns_log!(LogLevel::ERROR, "mikrotik-api: set worker connect failed: {}", e);
                    sleep(Duration::from_secs(reconnect_delay)).await;
                    reconnect_delay = (reconnect_delay * 2).min(RECONNECT_MAX_DELAY_SECS);
                    continue;
                }
            }
        }

        let now = Instant::now();
        let mut resolved: Vec<(SetJob, String)> = Vec::with_capacity(jobs.len());
        let mut connection_ok = true;
        let mut updates = Vec::new();
        let mut removals = Vec::new();

        for job in jobs {
            match job.entry_id.clone() {
                Some(id) => {
                    let usable = local_cache
                        .lock()
                        .unwrap()
                        .get(&job.key)
                        .map(|entry| {
                            entry.remaining_ttl() > 0
                                && entry.entry_id.as_deref() == Some(id.as_str())
                        })
                        .unwrap_or(false);
                    if usable {
                        resolved.push((job, id));
                    } else {
                        dns_log!(
                            LogLevel::DEBUG,
                            "mikrotik-api: cached entry expired, skip set for {}/{}",
                            job.key.0,
                            job.key.1
                        );
                        removals.push(job.key.clone());
                    }
                }
                None => {
                    let path = ip_path(job.qtype);
                    match client.as_ref().unwrap().find_entry_id(path, &job.key.0, &job.key.1).await {
                        Ok(Some(id)) => resolved.push((job, id)),
                        Ok(None) => {
                            dns_log!(
                                LogLevel::DEBUG,
                                "mikrotik-api: duplicate entry not found for {}/{}",
                                job.key.0,
                                job.key.1
                            );
                            // Remember the duplicate without an id for this TTL so
                            // queries do not repeatedly trigger add + find.
                            local_cache.lock().unwrap().insert(
                                job.key.clone(),
                                CacheEntry {
                                    ttl: job.ttl,
                                    added_at: now,
                                    entry_id: None,
                                },
                            );
                        }
                        Err(e) => {
                            if is_command_rejection(&e) {
                                dns_log!(
                                    LogLevel::DEBUG,
                                    "mikrotik-api: find rejected for {}/{}: {}",
                                    job.key.0,
                                    job.key.1,
                                    e
                                );
                            } else {
                                dns_log!(
                                    LogLevel::DEBUG,
                                    "mikrotik-api: find failed for {}/{}: {}",
                                    job.key.0,
                                    job.key.1,
                                    e
                                );
                                connection_ok = false;
                            }
                            removals.push(job.key.clone());
                        }
                    }
                }
            }
        }

        if !resolved.is_empty() {
            let entries: Vec<SetEntry<'_>> = resolved
                .iter()
                .map(|(job, id)| SetEntry {
                    ip_path: ip_path(job.qtype),
                    entry_id: id.as_str(),
                    domain: &job.domain,
                    ttl: job.ttl,
                })
                .collect();

            let results = client.as_ref().unwrap().pipeline_set(&entries).await;

            for ((job, id), result) in resolved.iter().zip(results.iter()) {
                match result {
                    Ok(()) => updates.push((job.key.clone(), job.ttl, id.clone())),
                    Err(e) => {
                        if is_command_rejection(&e) {
                            dns_log!(
                                LogLevel::DEBUG,
                                "mikrotik-api: set rejected for {}/{}: {}",
                                job.key.0,
                                job.key.1,
                                e
                            );
                        } else {
                            dns_log!(
                                LogLevel::DEBUG,
                                "mikrotik-api: set failed for {}/{}: {}",
                                job.key.0,
                                job.key.1,
                                e
                            );
                            connection_ok = false;
                        }
                        removals.push(job.key.clone());
                    }
                }
            }
        }

        {
            let mut cache = local_cache.lock().unwrap();
            for key in removals {
                cache.remove(&key);
            }
            for (key, ttl, entry_id) in updates {
                cache.insert(
                    key,
                    CacheEntry {
                        ttl,
                        added_at: now,
                        entry_id: Some(entry_id),
                    },
                );
            }
        }

        if connection_ok {
            let removed = prune_local_cache(&local_cache);
            if removed > 0 {
                dns_log!(LogLevel::INFO, "mikrotik-api: set worker evicted {} cache entries", removed);
            }
            reconnect_delay = RECONNECT_MIN_DELAY_SECS;
        } else {
            dns_log!(LogLevel::DEBUG, "mikrotik-api: set worker connection error, will reconnect");
            client = None;
            sleep(Duration::from_secs(reconnect_delay)).await;
            reconnect_delay = (reconnect_delay * 2).min(RECONNECT_MAX_DELAY_SECS);
        }
    }
}

fn is_command_rejection(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidInput
}

fn ip_path(qtype: i32) -> &'static str {
    if qtype == DNS_T_A {
        IPV4_PATH
    } else {
        IPV6_PATH
    }
}

fn prune_local_cache(cache: &LocalCache) -> usize {
    let mut cache = cache.lock().unwrap();
    let before = cache.len();
    cache.retain(|_, entry| entry.remaining_ttl() > 0);
    let mut removed = before.saturating_sub(cache.len());
    if cache.len() > LOCAL_CACHE_MAX_ENTRIES {
        removed += cache.len();
        cache.clear();
    }
    removed
}

fn is_valid_ip(ip: &str) -> bool {
    if let Ok(ipv4) = ip.parse::<Ipv4Addr>() {
        if ipv4.is_unspecified() || ipv4.is_loopback() || ipv4.is_multicast() || ipv4.is_broadcast()
        {
            return false;
        }
        let o = ipv4.octets();
        if o[0] == 0 || o[0] == 100 {
            return false;
        }
        if o[0] == 169 && o[1] == 254 {
            return false;
        }
        if o[0] == 192 && o[1] == 0 && o[2] == 2 {
            return false;
        }
        if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
            return false;
        }
        if o[0] == 198 && o[1] == 51 && o[2] == 100 {
            return false;
        }
        if o[0] == 203 && o[1] == 0 && o[2] == 113 {
            return false;
        }
        if o[0] >= 240 {
            return false;
        }
        return true;
    }
    if let Ok(ipv6) = ip.parse::<Ipv6Addr>() {
        if ipv6.is_unspecified() || ipv6.is_loopback() || ipv6.is_multicast() {
            return false;
        }
        let s = ipv6.segments();
        if s[0] & 0xffc0 == 0xfe80 {
            return false;
        }
        return true;
    }
    false
}

fn parse_address(address: &str, ssl: bool) -> (String, u16) {
    let dp = if ssl {
        DEFAULT_SSL_PORT
    } else {
        DEFAULT_PORT
    };
    if let Some(ci) = address.rfind(':') {
        if let Some(bi) = address.rfind(']') {
            if bi < ci {
                if let Ok(p) = address[ci + 1..].parse() {
                    return (address[1..bi].into(), p);
                }
            }
        }
        let before = &address[..ci];
        if !before.contains(':') {
            if let Ok(p) = address[ci + 1..].parse() {
                return (before.into(), p);
            }
        }
    }
    (address.into(), dp)
}

pub struct MikrotikPluginImpl {
    plugin: Arc<MikrotikPlugin>,
}

impl MikrotikPluginImpl {
    pub fn new() -> Self {
        MikrotikPluginImpl {
            plugin: MikrotikPlugin::new(),
        }
    }
}

impl SmartdnsOperations for MikrotikPluginImpl {
    fn server_query_complete(&self, request: Box<dyn DnsRequest>) {
        self.plugin.query_complete(request);
    }

    fn server_init(&mut self, args: &Vec<String>) -> Result<(), Box<dyn Error>> {
        self.plugin.start(args)
    }

    fn server_exit(&mut self) {
        self.plugin.stop();
    }
}
