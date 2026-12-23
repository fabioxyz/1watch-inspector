use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Manager, State};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const MAX_TIMELINE: usize = 40;
const MAX_HISTORY: usize = 40;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Zero-dependency RFC 4648 Base64 encoder for safely passing UTF-8 paths to PowerShell.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub signed: Option<bool>,
    pub signer: String,
    pub proto: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub country: String,
    pub risk_level: String,
    pub risk_score: u8,
    pub reasons: Vec<String>,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub total_connections: usize,
    pub outbound_active: usize,
    pub listening_ports: usize,
    pub unique_apps: usize,
    pub unique_remote_ips: usize,
    pub high_risk_count: usize,
    pub medium_risk_count: usize,
    pub trusted_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEvent {
    pub kind: String,
    pub process_name: String,
    pub remote: String,
    pub message: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPoint {
    pub at: u64,
    pub outbound: usize,
    pub high_risk: usize,
    pub medium_risk: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub generated_at: u64,
    pub mode: String,
    pub summary: Summary,
    pub connections: Vec<Connection>,
    pub timeline: Vec<TimelineEvent>,
    pub history: Vec<HistoryPoint>,
    pub whitelist: Vec<String>,
    pub webhook_enabled: bool,
}

#[derive(Default)]
struct InnerState {
    demo: bool,
    tick: u32,
    initialized: bool,
    seen_keys: HashSet<String>,
    timeline: Vec<TimelineEvent>,
    history: Vec<HistoryPoint>,
    whitelist: HashSet<String>,
    path_cache: HashMap<u32, String>,
    sig_cache: HashMap<String, (Option<bool>, String)>,
    rdns_cache: HashMap<String, Vec<String>>,
    last_path_ms: u64,
    last_sig_ms: u64,
    last_snapshot: Option<Snapshot>,
}

pub struct AppState(Arc<Mutex<InnerState>>);

fn whitelist_file() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("onewatch").join("whitelist.json"))
}

fn load_whitelist() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Some(path) = whitelist_file() {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(items) = serde_json::from_str::<Vec<String>>(&raw) {
                for item in items {
                    let norm = item.trim().to_lowercase();
                    if !norm.is_empty() {
                        set.insert(norm);
                    }
                }
            }
        }
    }
    set
}

fn save_whitelist(set: &HashSet<String>) {
    if let Some(path) = whitelist_file() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut sorted: Vec<String> = set.iter().cloned().collect();
        sorted.sort();
        if let Ok(json) = serde_json::to_string_pretty(&sorted) {
            let _ = std::fs::write(path, json);
        }
    }
}

pub fn is_local_address(addr: &str) -> bool {
    let mut clean = addr.trim().trim_matches(|c| c == '[' || c == ']').to_lowercase();
    if let Some(pos) = clean.find('%') {
        clean.truncate(pos);
    }
    if let Some(rest) = clean.strip_prefix("::ffff:") {
        clean = rest.to_string();
    }
    if clean.is_empty() || clean == "0.0.0.0" || clean == "::" || clean == "::1" || clean == "*" {
        return true;
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() == 4 {
        if let (Ok(a), Ok(b)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>()) {
            if a == 0 || a == 10 || a == 127 || a >= 224 {
                return true;
            }
            if a == 169 && b == 254 {
                return true;
            }
            if a == 172 && (16..=31).contains(&b) {
                return true;
            }
            if a == 192 && b == 168 {
                return true;
            }
            if a == 100 && (64..=127).contains(&b) {
                return true;
            }
            return false;
        }
    }
    if clean.contains(':') {
        if clean.starts_with("fc") || clean.starts_with("fd") || clean.starts_with("ff") {
            return true;
        }
        if clean.starts_with("fe8")
            || clean.starts_with("fe9")
            || clean.starts_with("fea")
            || clean.starts_with("feb")
        {
            return true;
        }
    }
    false
}

fn is_outbound_state(state: &str) -> bool {
    state == "Established" || state == "SynSent"
}

fn run_hidden(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

pub fn parse_endpoint(ep: &str) -> (String, u16) {
    let s = ep.trim();
    if s.starts_with('[') {
        if let Some(idx) = s.rfind(']') {
            let addr = s[1..idx].to_string();
            let port = s.get(idx + 2..).and_then(|p| p.parse::<u16>().ok()).unwrap_or(0);
            return (addr, port);
        }
    }
    if let Some(idx) = s.rfind(':') {
        let addr = s[..idx].to_string();
        let port = s[idx + 1..].parse::<u16>().unwrap_or(0);
        return (addr, port);
    }
    (s.to_string(), 0)
}

fn map_state(raw: &str) -> String {
    match raw.to_uppercase().as_str() {
        "ESTABLISHED" => "Established".to_string(),
        "LISTENING" | "LISTEN" => "Listen".to_string(),
        "SYN_SENT" => "SynSent".to_string(),
        "SYN_RECEIVED" => "SynReceived".to_string(),
        "TIME_WAIT" => "TimeWait".to_string(),
        "CLOSE_WAIT" => "CloseWait".to_string(),
        "FIN_WAIT_1" => "FinWait1".to_string(),
        "FIN_WAIT_2" => "FinWait2".to_string(),
        "CLOSING" => "Closing".to_string(),
        "LAST_ACK" => "LastAck".to_string(),
        other => other.to_string(),
    }
}

pub fn parse_tasklist(csv: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    map.insert(0, "System Idle".to_string());
    map.insert(4, "System".to_string());
    for line in csv.lines() {
        if !line.starts_with('"') {
            continue;
        }
        let mut parts = line.split("\",\"");
        if let (Some(name_part), Some(pid_part)) = (parts.next(), parts.next()) {
            let name = name_part.trim_start_matches('"');
            let pid_str = pid_part.trim_end_matches('"');
            if let Ok(pid) = pid_str.parse::<u32>() {
                map.insert(pid, name.to_string());
            }
        }
    }
    map
}

fn collect_live(st: &mut InnerState, shared: &Arc<Mutex<InnerState>>) -> Vec<Connection> {
    let tcp4 = run_hidden("netstat.exe", &["-ano", "-p", "TCP"]);
    let tcp6 = run_hidden("netstat.exe", &["-ano", "-p", "TCPv6"]);
    let tasks = run_hidden("tasklist.exe", &["/FO", "CSV", "/NH"]);
    let names = parse_tasklist(&tasks);

    let mut raw = Vec::new();
    for src in [&tcp4, &tcp6] {
        for line in src.lines() {
            let t = line.trim();
            if !t.starts_with("TCP") {
                continue;
            }
            let cols: Vec<&str> = t.split_whitespace().collect();
            if cols.len() < 5 {
                continue;
            }
            let (local_address, local_port) = parse_endpoint(cols[1]);
            let (remote_address, remote_port) = parse_endpoint(cols[2]);
            let state = map_state(cols[3]);
            let Ok(pid) = cols[4].parse::<u32>() else {
                continue;
            };
            raw.push((pid, local_address, local_port, remote_address, remote_port, state));
        }
    }

    // Kick off PowerShell path + Authenticode signature enrichment in the background
    // so the very first scan renders in <150ms without ever hanging the UI!
    let now = now_ms();
    let need_paths = now.saturating_sub(st.last_path_ms) >= 10_000
        && raw.iter().any(|r| r.0 > 4 && !st.path_cache.contains_key(&r.0));
    if need_paths {
        st.last_path_ms = now;
        let bg = shared.clone();
        std::thread::spawn(move || {
            let out = run_hidden(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-Process | ForEach-Object { try { if ($_.Path) { \"$($_.Id)|$($_.Path)\" } } catch {} }",
                ],
            );
            let mut found = Vec::new();
            for line in out.lines() {
                if let Some((pid_s, path_s)) = line.split_once('|') {
                    if let Ok(pid) = pid_s.trim().parse::<u32>() {
                        let p = path_s.trim().to_string();
                        if !p.is_empty() {
                            found.push((pid, p));
                        }
                    }
                }
            }
            if let Ok(mut guard) = bg.lock() {
                if guard.path_cache.len() > 1500 {
                    guard.path_cache.clear();
                }
                for (pid, p) in found {
                    guard.path_cache.insert(pid, p);
                }
            }
        });
    }

    let missing_sigs: Vec<String> = raw
        .iter()
        .filter(|r| is_outbound_state(&r.5))
        .filter_map(|r| st.path_cache.get(&r.0).cloned())
        .filter(|p| !p.is_empty() && !st.sig_cache.contains_key(p))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(15)
        .collect();
    if !missing_sigs.is_empty() && now.saturating_sub(st.last_sig_ms) >= 8_000 {
        st.last_sig_ms = now;
        let bg = shared.clone();
        std::thread::spawn(move || {
            let Ok(json) = serde_json::to_string(&missing_sigs) else {
                return;
            };
            let b64 = base64_encode(json.as_bytes());
            let script = format!(
                "$paths = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')) | ConvertFrom-Json; foreach ($p in $paths) {{ try {{ $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; $ok = ($s.Status -eq 'Valid'); $cn = if ($s.SignerCertificate) {{ (($s.SignerCertificate.Subject -split ',')[0] -replace '^CN=','').Trim('\"') }} else {{ '' }}; \"$p|$ok|$cn\" }} catch {{ \"$p|null|\" }} }}"
            );
            let out = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &script]);
            let mut results = Vec::new();
            for line in out.lines() {
                let parts: Vec<&str> = line.split('|').collect();
                if parts.len() >= 3 {
                    let p = parts[0].to_string();
                    let signer = parts[2..].join("|").trim().trim_matches('"').to_string();
                    let val = match parts[1].trim().to_lowercase().as_str() {
                        "true" => (Some(true), if signer.is_empty() { "Verified".into() } else { signer }),
                        "false" => (Some(false), "Unsigned".into()),
                        _ => (None, String::new()),
                    };
                    results.push((p, val));
                }
            }
            if let Ok(mut guard) = bg.lock() {
                if guard.sig_cache.len() > 1000 {
                    guard.sig_cache.clear();
                }
                for (p, val) in results {
                    guard.sig_cache.insert(p, val);
                }
            }
        });
    }

    raw.into_iter()
        .map(|(pid, local_address, local_port, remote_address, remote_port, state)| {
            let process_name = names.get(&pid).cloned().unwrap_or_else(|| "unknown".into());
            let process_path = st.path_cache.get(&pid).cloned().unwrap_or_default();
            let (signed, signer) = st
                .sig_cache
                .get(&process_path)
                .cloned()
                .unwrap_or((None, String::new()));
            Connection {
                pid,
                process_name,
                process_path,
                signed,
                signer,
                proto: "TCP".into(),
                local_address,
                local_port,
                remote_address,
                remote_port,
                state,
                country: "Live".into(),
                risk_level: "low".into(),
                risk_score: 0,
                reasons: Vec::new(),
                trusted: false,
            }
        })
        .collect()
}

fn collect_demo(tick: u32) -> Vec<Connection> {
    let mk = |pid: u32, name: &str, path: &str, signed: bool, signer: &str, lport: u16, rip: &str, rport: u16, state: &str, country: &str| Connection {
        pid,
        process_name: name.into(),
        process_path: path.into(),
        signed: Some(signed),
        signer: signer.into(),
        proto: "TCP".into(),
        local_address: "127.0.0.1".into(),
        local_port: if state == "Listen" { lport } else { lport + (tick as u16 % 7) },
        remote_address: rip.into(),
        remote_port: rport,
        state: state.into(),
        country: country.into(),
        risk_level: "low".into(),
        risk_score: 0,
        reasons: Vec::new(),
        trusted: false,
    };

    vec![
        mk(4120, "chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", true, "Google LLC", 54120, "203.0.113.45", 443, "Established", "US · Cloud"),
        mk(6380, "Discord.exe", "C:\\Users\\DemoUser\\AppData\\Local\\Discord\\app\\Discord.exe", true, "Discord Inc.", 55002, "192.0.2.77", 443, "Established", "US · Voice"),
        mk(8912, "steam.exe", "C:\\Program Files (x86)\\Steam\\steam.exe", true, "Valve Corp.", 55310, "198.51.100.88", 27015, "Established", "EU · Game"),
        mk(2204, "Code.exe", "C:\\Users\\DemoUser\\AppData\\Local\\Programs\\VS Code\\Code.exe", true, "Microsoft Corp.", 56044, "203.0.113.19", 443, "Established", "US · Git"),
        mk(7400, "node.exe", "C:\\Program Files\\nodejs\\node.exe", true, "OpenJS Foundation", 3000, "0.0.0.0", 0, "Listen", "Local"),
        mk(9418, "updater_svc.exe", "C:\\Users\\DemoUser\\AppData\\Local\\Temp\\updater_svc.exe", false, "Unsigned", 58901, "198.51.100.203", 4444, "Established", "Unknown"),
        mk(9742, "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", true, "Microsoft Windows", 59122, "203.0.113.199", 1337, "Established", "Unknown"),
        mk(8814, "free_nitro_tool.exe", "C:\\Users\\DemoUser\\Downloads\\free_nitro_tool.exe", false, "Unsigned", 59204, "192.0.2.211", 8443, "Established", "Unknown"),
    ]
}

pub fn score_connections(conns: &mut [Connection], whitelist: &HashSet<String>) {
    let high_ports: HashSet<u16> = [4444, 5555, 6667, 1337, 31337, 9001, 9050, 8081, 4443].into_iter().collect();
    let std_ports: HashSet<u16> = [80, 443, 53, 123, 8080, 8443, 22, 587, 993, 995, 27015, 27036, 5228, 3478].into_iter().collect();
    let mut counts: HashMap<u32, usize> = HashMap::new();
    for c in conns.iter() {
        if is_outbound_state(&c.state) && !is_local_address(&c.remote_address) {
            *counts.entry(c.pid).or_insert(0) += 1;
        }
    }

    for c in conns.iter_mut() {
        let mut score: u16 = 0;
        let mut reasons = Vec::new();
        let is_out = is_outbound_state(&c.state) && !is_local_address(&c.remote_address);
        let p_low = c.process_path.to_lowercase();
        let bad_path = p_low.contains("\\appdata\\local\\temp\\")
            || p_low.contains("\\windows\\temp\\")
            || p_low.contains("\\downloads\\")
            || p_low.contains("\\users\\public\\");

        if is_out && bad_path {
            score += 55;
            reasons.push("Runs from a temporary, Downloads, or Public folder".into());
        }
        if is_out && high_ports.contains(&c.remote_port) {
            score += 50;
            reasons.push(format!("Connects to uncommon/high-risk port {}", c.remote_port));
        } else if is_out && c.remote_port > 0 && !std_ports.contains(&c.remote_port) && c.remote_port < 49152 && bad_path {
            score += 20;
            reasons.push(format!("Non-standard outbound port {}", c.remote_port));
        }
        if is_out && c.signed == Some(false) {
            score += 30;
            reasons.push("Executable appears unsigned".into());
        }
        let n_low = c.process_name.to_lowercase();
        if is_out
            && matches!(
                n_low.as_str(),
                "powershell.exe" | "pwsh.exe" | "cmd.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe" | "rundll32.exe"
            )
        {
            score += 45;
            reasons.push("Scripting/system host making external connection".into());
        }
        let burst = *counts.get(&c.pid).unwrap_or(&0);
        let normal_signed = c.signed == Some(true) && std_ports.contains(&c.remote_port);
        if is_out && burst >= 20 && !normal_signed {
            score += 25;
            reasons.push(format!("High connection burst ({burst} active sockets)"));
        }

        c.risk_score = score.min(100) as u8;
        c.risk_level = if c.risk_score >= 50 {
            "high"
        } else if c.risk_score >= 25 {
            "medium"
        } else {
            "low"
        }
        .into();
        c.reasons = reasons;
        c.trusted = whitelist.contains(&n_low);
    }

    conns.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "high" => 0,
            "medium" => 1,
            _ => 2,
        };
        rank(&a.risk_level)
            .cmp(&rank(&b.risk_level))
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
}

fn build_snapshot(st: &mut InnerState, shared: &Arc<Mutex<InnerState>>) -> Snapshot {
    st.tick = st.tick.wrapping_add(1);
    let mut conns = if st.demo { collect_demo(st.tick) } else { collect_live(st, shared) };
    score_connections(&mut conns, &st.whitelist);

    let now = now_ms();
    let mut current_keys = HashSet::new();
    for c in &conns {
        if is_outbound_state(&c.state) && !is_local_address(&c.remote_address) {
            let key = format!("{}|{}|{}:{}", c.pid, c.process_name, c.remote_address, c.remote_port);
            if !st.seen_keys.contains(&key) {
                if c.risk_level == "high" && !c.trusted {
                    st.timeline.insert(
                        0,
                        TimelineEvent {
                            kind: "high_risk".into(),
                            process_name: c.process_name.clone(),
                            remote: format!("{}:{}", c.remote_address, c.remote_port),
                            message: format!("{} opened HIGH-RISK connection to {}:{}", c.process_name, c.remote_address, c.remote_port),
                            at: now,
                        },
                    );
                } else if st.initialized {
                    st.timeline.insert(
                        0,
                        TimelineEvent {
                            kind: "new_outbound".into(),
                            process_name: c.process_name.clone(),
                            remote: format!("{}:{}", c.remote_address, c.remote_port),
                            message: format!("{} connected to {}:{}", c.process_name, c.remote_address, c.remote_port),
                            at: now,
                        },
                    );
                }
            }
            current_keys.insert(key);
        }
    }

    // Emit closed events for outbound sockets that disappeared
    if st.initialized {
        let old_keys: Vec<String> = st.seen_keys.iter().cloned().collect();
        for old_key in old_keys {
            if !current_keys.contains(&old_key) {
                let mut parts = old_key.split('|');
                let _pid = parts.next();
                let proc = parts.next().unwrap_or("unknown");
                let remote = parts.next().unwrap_or("");
                st.timeline.insert(
                    0,
                    TimelineEvent {
                        kind: "closed".into(),
                        process_name: proc.into(),
                        remote: remote.into(),
                        message: format!("{proc} closed connection to {remote}"),
                        at: now,
                    },
                );
            }
        }
    }

    st.timeline.truncate(MAX_TIMELINE);
    st.seen_keys = current_keys;
    st.initialized = true;

    let outbound_active = conns.iter().filter(|c| is_outbound_state(&c.state) && !is_local_address(&c.remote_address)).count();
    let listening_ports = conns.iter().filter(|c| c.state == "Listen").count();
    let high_risk_count = conns.iter().filter(|c| !c.trusted && c.risk_level == "high").count();
    let medium_risk_count = conns.iter().filter(|c| !c.trusted && c.risk_level == "medium").count();
    let trusted_count = conns.iter().filter(|c| c.trusted).count();
    let unique_apps: HashSet<&str> = conns.iter().map(|c| c.process_name.as_str()).filter(|n| *n != "unknown").collect();
    let unique_remote_ips: HashSet<&str> = conns
        .iter()
        .filter(|c| is_outbound_state(&c.state) && !is_local_address(&c.remote_address))
        .map(|c| c.remote_address.as_str())
        .collect();

    st.history.push(HistoryPoint {
        at: now,
        outbound: outbound_active,
        high_risk: high_risk_count,
        medium_risk: medium_risk_count,
    });
    if st.history.len() > MAX_HISTORY {
        st.history.remove(0);
    }

    let mut wl: Vec<String> = st.whitelist.iter().cloned().collect();
    wl.sort();

    let snap = Snapshot {
        generated_at: now,
        mode: if st.demo { "demo".into() } else { "live".into() },
        summary: Summary {
            total_connections: conns.len(),
            outbound_active,
            listening_ports,
            unique_apps: unique_apps.len(),
            unique_remote_ips: unique_remote_ips.len(),
            high_risk_count,
            medium_risk_count,
            trusted_count,
        },
        connections: conns,
        timeline: st.timeline.clone(),
        history: st.history.clone(),
        whitelist: wl,
        webhook_enabled: false,
    };
    st.last_snapshot = Some(snap.clone());
    snap
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let shared = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut st = shared.lock().map_err(|_| "State lock poisoned".to_string())?;
        Ok(build_snapshot(&mut st, &shared))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_mode(state: State<'_, AppState>, demo: bool) -> Result<Snapshot, String> {
    let shared = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut st = shared.lock().map_err(|_| "State lock poisoned".to_string())?;
        st.demo = demo;
        st.seen_keys.clear();
        st.timeline.clear();
        st.history.clear();
        st.initialized = false;
        Ok(build_snapshot(&mut st, &shared))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_whitelist(state: State<'_, AppState>, process_name: String, action: String) -> Result<Snapshot, String> {
    let shared = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut st = shared.lock().map_err(|_| "State lock poisoned".to_string())?;
        let norm = process_name.trim().to_lowercase();
        if !norm.is_empty() && norm.len() <= 120 {
            if action == "remove" {
                st.whitelist.remove(&norm);
            } else {
                st.whitelist.insert(norm);
            }
            save_whitelist(&st.whitelist);
        }
        Ok(build_snapshot(&mut st, &shared))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn lookup_rdns(state: State<'_, AppState>, ip: String) -> Result<Vec<String>, String> {
    let shared = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (demo, cached) = {
            let st = shared.lock().map_err(|_| "State lock poisoned".to_string())?;
            (st.demo, st.rdns_cache.get(&ip).cloned())
        };
        if let Some(hit) = cached {
            return Ok(hit);
        }
        if demo {
            let res = match ip.as_str() {
                "203.0.113.45" => vec!["edge-cloud.example.net".into()],
                "198.51.100.14" => vec!["cdn-eu-01.example.net".into()],
                "192.0.2.77" => vec!["voice-gateway.example.net".into()],
                "198.51.100.88" => vec!["game-eu.example.net".into()],
                "203.0.113.19" => vec!["git-sync.example.net".into()],
                "198.51.100.203" => vec!["unverified-host.example.invalid".into()],
                "203.0.113.199" => vec!["suspicious-relay.example.invalid".into()],
                "192.0.2.211" => vec!["unknown-drop.example.invalid".into()],
                _ => vec!["demo-host.example.net".into()],
            };
            if let Ok(mut st) = shared.lock() {
                st.rdns_cache.insert(ip, res.clone());
            }
            return Ok(res);
        }
        if is_local_address(&ip) {
            return Ok(vec!["localhost / private".into()]);
        }
        // Strict IpAddr validation prevents any shell/PowerShell injection
        let Ok(parsed_ip) = ip.parse::<IpAddr>() else {
            return Ok(vec![]);
        };
        let safe_ip = parsed_ip.to_string();
        let script = format!(
            "try {{ [System.Net.Dns]::GetHostEntry('{safe_ip}').HostName }} catch {{ '' }}"
        );
        let host = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &script])
            .trim()
            .to_string();
        let res = if !host.is_empty() && host != safe_ip {
            vec![host]
        } else {
            vec![]
        };
        if let Ok(mut st) = shared.lock() {
            if st.rdns_cache.len() > 500 {
                st.rdns_cache.clear();
            }
            st.rdns_cache.insert(safe_ip, res.clone());
        }
        Ok(res)
    })
    .await
    .map_err(|e| e.to_string())?
}

const APP_JS: &str = include_str!("../../public/app.js");

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let start_demo = std::env::args().any(|a| a == "--demo");
    let shared = Arc::new(Mutex::new(InnerState {
        demo: start_demo,
        whitelist: load_whitelist(),
        ..Default::default()
    }));
    let bg_shared = shared.clone();

    tauri::Builder::default()
        .manage(AppState(shared))
        .setup(move |app| {
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(600));
                let mut injected = false;
                loop {
                    let snap = {
                        match bg_shared.lock() {
                            Ok(mut st) => build_snapshot(&mut st, &bg_shared),
                            Err(_) => break,
                        }
                    };
                    if let Ok(json) = serde_json::to_string(&snap) {
                        if let Some(win) = handle.get_webview_window("main") {
                            if !injected {
                                let _ = win.eval(&format!(
                                    "if (typeof window.__onRustSnapshot !== 'function') {{ {APP_JS} }}"
                                ));
                                injected = true;
                            }
                            let js = format!(
                                "if (typeof window.__onRustSnapshot === 'function') window.__onRustSnapshot({json});"
                            );
                            let _ = win.eval(&js);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            set_mode,
            update_whitelist,
            lookup_rdns
        ])
        .run(tauri::generate_context!())
        .expect("error while running +1WATCH desktop app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_cover_ipv4_and_ipv6() {
        assert!(is_local_address("127.0.0.1"));
        assert!(is_local_address("192.168.0.1"));
        assert!(is_local_address("100.64.0.1"));
        assert!(is_local_address("224.0.0.251"));
        assert!(is_local_address("[fe80::1%12]"));
        assert!(is_local_address("fd12::1"));
        assert!(is_local_address("::ffff:127.0.0.1"));
        assert!(!is_local_address("198.51.100.203"));
        assert!(!is_local_address("2606:4700:4700::1111"));
    }

    #[test]
    fn parse_endpoint_ipv4_and_ipv6() {
        assert_eq!(parse_endpoint("127.0.0.1:3050"), ("127.0.0.1".into(), 3050));
        assert_eq!(parse_endpoint("[fe80::1%12]:443"), ("fe80::1%12".into(), 443));
    }

    #[test]
    fn base64_encodes_utf8_cleanly() {
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(b"C:\\Temp\\a.exe"), "QzpcVGVtcFxhLmV4ZQ==");
    }

    #[test]
    fn scoring_distinguishes_signed_browser_from_unsigned_temp_exe() {
        let mut conns = collect_demo(0);
        let wl = HashSet::new();
        score_connections(&mut conns, &wl);
        let high_count = conns.iter().filter(|c| c.risk_level == "high").count();
        assert_eq!(high_count, 3);
        let chrome = conns.iter().find(|c| c.process_name == "chrome.exe").unwrap();
        assert_eq!(chrome.risk_level, "low");
    }

    #[test]
    fn live_snapshot_returns_immediately() {
        let shared = Arc::new(Mutex::new(InnerState::default()));
        let t0 = std::time::Instant::now();
        let snap = {
            let mut st = shared.lock().unwrap();
            build_snapshot(&mut st, &shared)
        };
        assert!(snap.summary.total_connections > 0, "expected active Windows TCP connections");
        assert!(t0.elapsed().as_millis() < 2000, "first scan should be fast");
    }
}
