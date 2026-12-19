//! Companion mode — issue #47.
//! Headless scans for OS-native schedulers (launchd / systemd timers / Windows
//! Task Scheduler). The scheduler launches the app binary as a short-lived
//! process: `network-scanner --scan [--subnet 192.168.1] [--ports 22,80,443]
//! [--timeout-ms 150] [--concurrency 32]`. It runs ONE scan reusing the exact
//! GUI probe semantics (crate::scan_host + shared validation), prints a JSON
//! report on stdout and exits 0/1 so the OS supervisor owns retry/backoff.
//! Never touches ScanState or progress events — those belong to the in-app
//! scheduler (issue #40/#58), which stays untouched.

use crate::HostInfo;
use std::net::Ipv4Addr;

/// Three-way outcome of parsing the command line (issue #75). The old
/// `Option<CompanionArgs>` conflated "GUI startup" with "malformed arguments":
/// a scheduler launch with a typo'd flag silently opened a GUI and exited 0,
/// invisible to launchd/systemd. Every variant is now unambiguous.
#[derive(Debug)]
pub struct CompanionArgs {
    pub subnet: Option<String>,
    pub ports: Option<Vec<u16>>,
    pub timeout_ms: Option<u64>,
    pub concurrency: Option<usize>,
}

#[derive(Debug)]
pub enum CompanionLaunch {
    /// No `--scan` flag anywhere: normal GUI startup.
    Gui,
    /// Valid `--scan …` request: run exactly one headless scan.
    Scan(CompanionArgs),
    /// Malformed arguments plus the reason: callers must NOT fall back to the
    /// GUI — they report the reason and exit non-zero so the OS supervisor
    /// owns retry/backoff.
    Invalid(String),
}

pub fn companion_args(argv: impl Iterator<Item = String>) -> CompanionLaunch {
    let argv: Vec<String> = argv.collect();
    if !argv.iter().any(|a| a == "--scan") {
        return CompanionLaunch::Gui; // not a scan request: GUI path
    }

    let mut args = CompanionArgs {
        subnet: None,
        ports: None,
        timeout_ms: None,
        concurrency: None,
    };

    // Index walk instead of iterator peek: --scan takes NO value, so a bare
    // `--scan 192.168.1` keeps the positional subnet intact. Value-taking flags
    // consume the next token only when that token is itself a plain argument
    // (not another flag). Unknown flags are rejected loudly — never ignored,
    // never silently launching a GUI.
    let mut i = 0;
    while i < argv.len() {
        let flag = argv[i].clone();
        match flag.as_str() {
            "--scan" => i += 1,
            "--subnet" | "--ports" | "--timeout-ms" | "--concurrency" => {
                // Value must be the next token and must not look like a flag.
                if i + 1 >= argv.len() || argv[i + 1].starts_with("--") {
                    return CompanionLaunch::Invalid(format!("'{flag}' requires a value"));
                }
                i += 1;
                let value = argv[i].clone();
                match flag.as_str() {
                    "--subnet" => args.subnet = Some(value),
                    "--ports" => {
                        let parsed: Result<Vec<u16>, _> = value
                            .split(',')
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| s.trim().parse::<u16>())
                            .collect();
                        match parsed {
                            Ok(list) => args.ports = Some(list),
                            Err(_) => {
                                return CompanionLaunch::Invalid(format!(
                                    "invalid --ports value '{value}'"
                                ));
                            }
                        }
                    }
                    "--timeout-ms" => match value.parse::<u64>() {
                        Ok(v) => args.timeout_ms = Some(v),
                        Err(_) => {
                            return CompanionLaunch::Invalid(format!(
                                "invalid --timeout-ms value '{value}'"
                            ));
                        }
                    },
                    _ => match value.parse::<usize>() {
                        Ok(v) => args.concurrency = Some(v),
                        Err(_) => {
                            return CompanionLaunch::Invalid(format!(
                                "invalid --concurrency value '{value}'"
                            ));
                        }
                    },
                }
                i += 1;
            }
            other => {
                let other = other.to_string();
                // Bare token after --scan = positional subnet (CLI-friendly);
                // anything else is an unknown flag: refuse rather than guess.
                if args.subnet.is_none() && !other.starts_with("--") {
                    args.subnet = Some(other);
                    i += 1;
                } else {
                    return CompanionLaunch::Invalid(format!("unknown flag '{other}'"));
                }
            }
        }
    }
    CompanionLaunch::Scan(args)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Run one bounded headless scan and print its JSON report. Returns the exit
/// code the OS supervisor observes: 0 on success, 1 on any failure.
pub async fn run_companion_entry(args: CompanionArgs) -> Result<i32, String> {
    let started_at = unix_now();
    let started = std::time::Instant::now();

    // Issue #70 dedup: OS schedulers may relaunch the companion right after a
    // wake or app restart. When NSR_WAKE_SLOT_MS/NSR_LAST_RUN_MS are provided,
    // skip a run whose slot already completed — no catch-up bursts. Absent vars
    // (manual invocation, tests) disable the guard.
    if let (Some(slot), Some(last)) = (
        std::env::var("NSR_WAKE_SLOT_MS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok()),
        std::env::var("NSR_LAST_RUN_MS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok()),
    ) {
        let now = unix_now() * 1000;
        if !crate::scheduler::should_run_wake(Some(last), slot, now, 60_000) {
            println!("{{\"skipped\":true,\"reason\":\"slot already ran\"}}");
            return Ok(0);
        }
    }

    // Same validation the GUI enforces: bad CLI values fail with the same
    // messages the UI shows, so scheduler configs stay consistent.
    let ports = crate::validate_ports(args.ports)?;
    let (timeout_ms, parallel) = crate::validate_scan_limits(args.timeout_ms, args.concurrency)?;
    let local_ip = match crate::get_local_ip(None) {
        Some(ip) => ip,
        None => return Err("Could not identify local network adapter".to_string()),
    };
    let prefix = crate::parse_subnet_prefix(args.subnet.as_deref(), local_ip)?;

    let mut hosts: Vec<Ipv4Addr> = Vec::with_capacity(254);
    for i in 1..=254u8 {
        hosts.push(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], i));
    }

    let mut tasks = tokio::task::JoinSet::new();
    let host_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(parallel));
    for ip in hosts {
        if ip == local_ip {
            continue; // never probe our own adapter address
        }
        let ports = ports.clone();
        let host_limit = std::sync::Arc::clone(&host_limit);
        tasks.spawn(async move {
            let _permit = host_limit
                .acquire_owned()
                .await
                .expect("companion semaphore remains open");
            crate::scan_host(ip, &ports, timeout_ms).await
        });
    }

    let mut found: Vec<(String, HostInfo)> = Vec::new();
    while !tasks.is_empty() {
        if let Some(Ok(Some(pair))) = tasks.join_next().await {
            found.push(pair);
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));

    let report = companion_report(
        &format!("{}.{}.{}.0/24", prefix[0], prefix[1], prefix[2]),
        &found,
        started_at,
        started.elapsed().as_millis(),
    );
    println!(
        "{}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    Ok(0)
}

/// Build the JSON report an OS scheduler receives on stdout. Pure function so
/// the exact wire format stays regression-testable without running a scan.
pub fn companion_report(
    subnet: &str,
    hosts: &[(String, HostInfo)],
    started_at_unix: i64,
    duration_ms: u128,
) -> serde_json::Value {
    use serde_json::{Value, json};
    let entries: Vec<Value> = hosts
        .iter()
        .map(|(ip, info)| json!({ "ip": ip, "open_ports": info.open_ports }))
        .collect();
    json!({
        "ok": true,
        "subnet": subnet,
        "hostCount": hosts.len(),
        "startedAtUnix": started_at_unix,
        "durationMs": duration_ms,
        "hosts": entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_flags_means_gui_startup() {
        assert!(matches!(
            companion_args(vec!["--foo".to_string()].into_iter()),
            CompanionLaunch::Gui
        ));
        assert!(matches!(
            companion_args(Vec::<String>::new().into_iter()),
            CompanionLaunch::Gui
        ));
    }

    #[test]
    fn scan_trigger_parsed_with_defaults() {
        let args = match companion_args(vec!["--scan".to_string()].into_iter()) {
            CompanionLaunch::Scan(args) => args,
            other => panic!("expected Scan, got {other:?}"),
        };
        assert_eq!(args.subnet, None);
        assert_eq!(args.ports, None);
        assert_eq!(args.timeout_ms, None);
        assert_eq!(args.concurrency, None);
    }

    #[test]
    fn full_flag_set_parsed() {
        let argv = vec![
            "--scan".to_string(),
            "--subnet".to_string(),
            "192.168.1".to_string(),
            "--ports".to_string(),
            "22,80,443".to_string(),
            "--timeout-ms".to_string(),
            "200".to_string(),
            "--concurrency".to_string(),
            "16".to_string(),
        ];
        let args = match companion_args(argv.into_iter()) {
            CompanionLaunch::Scan(args) => args,
            other => panic!("expected Scan, got {other:?}"),
        };
        assert_eq!(args.subnet.as_deref(), Some("192.168.1"));
        assert_eq!(args.ports, Some(vec![22, 80, 443]));
        assert_eq!(args.timeout_ms, Some(200));
        assert_eq!(args.concurrency, Some(16));
    }

    #[test]
    fn unknown_flag_refuses_instead_of_launching_gui() {
        assert!(matches!(
            companion_args(vec!["--scan".to_string(), "--bogus".to_string()].into_iter()),
            CompanionLaunch::Invalid(_)
        ));
    }

    #[test]
    fn malformed_launch_is_invalid_never_gui() {
        // A missing value after a value-taking flag …
        assert!(matches!(
            companion_args(
                vec!["--scan".to_string(), "--subnet".to_string()].into_iter()
            ),
            CompanionLaunch::Invalid(msg) if msg.contains("--subnet")
        ));
        // … a flag-shaped value …
        assert!(matches!(
            companion_args(
                vec![
                    "--scan".to_string(),
                    "--ports".to_string(),
                    "--timeout-ms".to_string()
                ]
                .into_iter()
            ),
            CompanionLaunch::Invalid(_)
        ));
        // … or an unparseable value must never fall back to GUI mode.
        assert!(matches!(
            companion_args(
                vec![
                    "--scan".to_string(),
                    "--timeout-ms".to_string(),
                    "abc".to_string()
                ]
                .into_iter()
            ),
            CompanionLaunch::Invalid(msg) if msg.contains("--timeout-ms")
        ));
    }

    #[test]
    fn report_format_is_stable() {
        let info = HostInfo {
            open_ports: vec![22, 80],
            services: Default::default(),
            hostname: None,
            mac: None,
            tls: None,
            latency_ms: Some(3),
            vendor: None,
        };
        let report = companion_report(
            "192.168.1.0/24",
            &[("192.168.1.5".to_string(), info)],
            1_700_000_000,
            1234,
        );
        assert_eq!(report["ok"], serde_json::json!(true));
        assert_eq!(report["subnet"], serde_json::json!("192.168.1.0/24"));
        assert_eq!(report["hostCount"], serde_json::json!(1));
        assert_eq!(report["startedAtUnix"], serde_json::json!(1_700_000_000i64));
        assert_eq!(report["durationMs"], serde_json::json!(1234u128));
        assert_eq!(report["hosts"][0]["ip"], serde_json::json!("192.168.1.5"));
        assert_eq!(
            report["hosts"][0]["open_ports"],
            serde_json::json!([22, 80])
        );
    }
}
