// OS-native background scheduling (issue #70, remainder of #47).
//
// The desktop app registers itself with the platform scheduler so scheduled
// scans run even when the window is closed: launchd on macOS, a systemd user
// timer on Linux, Task Scheduler on Windows. Everything here is pure text
// generation or argument-vector construction — this module never spawns a
// process — so the exact wire format stays regression-testable and CI can
// exercise all three platforms from any host. lib.rs owns the Command calls.

#[cfg(target_os = "macos")]
use std::path::Path;

// Shared names referenced by platform-gated generators below; each host
// compiles only some of them, so allow(dead_code) keeps clippy honest
// without splitting the constants per platform.
#[allow(dead_code)]
pub const TIMER_NAME: &str = "network-scanner-schedule";
#[allow(dead_code)]
pub const LAUNCHD_LABEL: &str = "com.networkscanner.schedule";
// Used by the Linux systemd registration path; unreferenced on other targets.
#[allow(dead_code)]
pub const SYSTEMD_SERVICE_UNIT: &str = "network-scanner-scan.service";
#[allow(dead_code)]
pub const SYSTEMD_TIMER_UNIT: &str = "network-scanner-scan.timer";

// ---- Pure policy helpers (unit-testable on every host) ----

/// Restart/refresh policy: re-registration replaces the existing entry unless
/// the requested local time is unchanged — identical re-registers are no-ops
/// that keep the OS entry untouched (idempotent enable).
pub fn should_refresh_registration(existing: Option<(u8, u8)>, requested: (u8, u8)) -> bool {
    match existing {
        None => true,                // nothing registered yet -> register
        Some(hm) => hm != requested, // time drifted -> replace; same -> no-op
    }
}

/// Wake-run deduplication (no catch-up bursts): a scheduled run fires only
/// inside its minute window and at most once per slot. After an OS wake or
/// app restart the runner consults the last completed run: slots that started
/// before it are skipped instead of replayed.
pub fn should_run_wake(
    last_run_ms: Option<i64>,
    slot_start_ms: i64,
    now_ms: i64,
    window_ms: i64,
) -> bool {
    // Outside the minute window? Never fire.
    if now_ms < slot_start_ms || now_ms - slot_start_ms >= window_ms {
        return false;
    }
    // A newer or same-slot run already happened? Skip — no burst replay.
    match last_run_ms {
        Some(last) => last < slot_start_ms,
        None => true,
    }
}

/// What the OS scheduler launches: the binary path plus companion flags.
#[derive(Debug, Clone)]
pub struct CompanionInvocation {
    pub exe: String,
    /// Companion args after `--scan` (subnet/ports/timeout/concurrency).
    pub args: Vec<String>,
}

/// A validated schedule definition crossing the IPC boundary as JSON: one
/// daily slot ("HH:MM", local wall-clock) plus companion scan flags. Weekly
/// schedules stay on the portable in-app path (launchd weekday semantics are
/// uneven and schtasks weekly needs /mo parameters we do not register).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SchedulerConfig {
    pub time: String,
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub concurrency: Option<usize>,
}

/// Strict "HH:MM" parse shared by every platform generator and the CLI entry.
pub fn parse_time(raw: &str) -> Result<(u8, u8), String> {
    let (hh_s, mm_s) = raw
        .split_once(':')
        .ok_or_else(|| format!("invalid time '{raw}', expected HH:MM"))?;
    // Strict HH:MM shape: exactly two digits on each side ("3:0" refused).
    if hh_s.len() != 2
        || mm_s.len() != 2
        || !hh_s.bytes().all(|b| b.is_ascii_digit())
        || !mm_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid time '{raw}', expected HH:MM"));
    }
    let hh: u8 = hh_s
        .parse()
        .map_err(|_| format!("invalid hour in '{raw}'"))?;
    let mm: u8 = mm_s
        .parse()
        .map_err(|_| format!("invalid minute in '{raw}'"))?;
    if hh > 23 || mm > 59 {
        return Err(format!("invalid time '{raw}', expected HH:MM"));
    }
    Ok((hh, mm))
}

/// Companion arguments (`--scan …`) built from a config. Every value passes
/// through the same validators the GUI and companion mode use, so a schedule
/// registered at install time cannot smuggle limits past runtime checks.
pub fn companion_args_for(config: &SchedulerConfig) -> Result<Vec<String>, String> {
    let (hh, mm) = parse_time(&config.time)?;
    let mut args = vec!["--scan".to_string()];
    if let Some(subnet) = config
        .subnet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        crate::parse_subnet_prefix(Some(subnet), std::net::Ipv4Addr::UNSPECIFIED)
            .map_err(|e| format!("invalid subnet '{subnet}': {e}"))?;
        args.push(subnet.to_string());
    }
    if let Some(ports) = &config.ports {
        crate::validate_ports(Some(ports.clone()))?;
        let joined = ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        args.extend(["--ports".to_string(), joined]);
    }
    if let Some(timeout) = config.timeout_ms {
        crate::validate_scan_limits(Some(timeout), None)?;
        args.extend(["--timeout-ms".to_string(), timeout.to_string()]);
    }
    if let Some(concurrency) = config.concurrency {
        let (_, parallel) = crate::validate_scan_limits(None, Some(concurrency))?;
        args.extend(["--concurrency".to_string(), parallel.to_string()]);
    }
    // The parsed clock only matters to the platform unit's cadence; the
    // companion invocation itself carries no time flag.
    let _ = (hh, mm);
    Ok(args)
}

// ---- macOS launchd ----

/// ~/Library/LaunchAgents/com.networkscanner.schedule.plist. StartCalendarInterval
/// fires at the daily wall-clock slot; launchd also re-fires missed single slots
/// on wake, which is exactly the sleep/wake policy issue #47 asks for (one run,
/// never a catch-up burst). Path escaping follows the plist XML rules.
#[cfg(target_os = "macos")]
pub fn launchd_plist(invocation: &CompanionInvocation, hh: u8, mm: u8) -> String {
    let mut args_xml = String::new();
    for arg in &invocation.args {
        args_xml.push_str("        <string>");
        args_xml.push_str(&xml_escape(arg));
        args_xml.push_str("</string>\n");
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>{LAUNCHD_LABEL}</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>{exe}</string>\n{args}    </array>\n    <key>RunAtLoad</key>\n    <false/>\n    <key>StartCalendarInterval</key>\n    <dict>\n        <key>Hour</key>\n        <integer>{hh}</integer>\n        <key>Minute</key>\n        <integer>{mm}</integer>\n    </dict>\n</dict>\n</plist>\n",
        exe = xml_escape(&invocation.exe),
        args = args_xml,
    )
}

/// `launchctl bootstrap gui/<uid> <plist>` — load the agent.
#[cfg(target_os = "macos")]
pub fn launchctl_bootstrap_cmd(uid: u32, plist_path: &Path) -> Vec<String> {
    vec![
        "launchctl".into(),
        "bootstrap".into(),
        format!("gui/{uid}"),
        plist_path.display().to_string(),
    ]
}

/// `launchctl bootout gui/<uid>/<label>` — unload the agent.
#[cfg(target_os = "macos")]
pub fn launchctl_bootout_cmd(uid: u32) -> Vec<String> {
    vec![
        "launchctl".into(),
        "bootout".into(),
        format!("gui/{uid}/{LAUNCHD_LABEL}"),
    ]
}

/// `launchctl print gui/<uid>/<label>` — query the agent's real load state
/// (#74). Exits 0 only when the agent is loaded in the GUI domain.
#[cfg(target_os = "macos")]
pub fn launchctl_print_cmd(uid: u32) -> Vec<String> {
    vec![
        "launchctl".into(),
        "print".into(),
        format!("gui/{uid}/{LAUNCHD_LABEL}"),
    ]
}

/// #74 registration policy: state comes from launchd itself, never from the
/// registration file's existence. A completed `launchctl print` run exits 0
/// only for a loaded agent; any other exit (absent agent, signal-killed run)
/// means "not registered". Spawn failures are errors the caller propagates.
// Only the macOS branch of lib.rs calls this; other hosts compile it out of
// use, so allow(dead_code) keeps clippy honest (same pattern as the constants).
#[allow(dead_code)]
pub fn launchd_registered(exit_code: Option<i32>) -> bool {
    exit_code.is_some_and(|c| c == 0)
}

// ---- Linux systemd user units ----

#[cfg(target_os = "linux")]
pub fn systemd_service_unit(invocation: &CompanionInvocation) -> Result<String, String> {
    let mut exec = String::new();
    for arg in &invocation.args {
        exec.push(' ');
        exec.push_str(&shell_quote_exec(arg)?);
    }
    Ok(format!(
        "[Unit]\nDescription=Network Scanner scheduled companion scan\nAfter=network.target\n\n[Service]\nType=oneshot\nExecStart={exe}{extra}\n\n[Install]\nWantedBy=default.target\n",
        exe = shell_quote_exec(&invocation.exe)?,
        extra = if exec.is_empty() { String::new() } else { exec },
    ))
}

// Written by the Linux systemd registration path only.
#[allow(dead_code)]
pub fn systemd_timer_unit(hh: u8, mm: u8) -> String {
    format!(
        "[Unit]\nDescription=Network Scanner daily scan timer\n\n[Timer]\nOnCalendar=*-*-* {hh:02}:{mm:02}:00\nPersistent=true\nUnit=network-scanner-scan.service\n\n[Install]\nWantedBy=timers.target\n",
    )
}

/// systemctl --user lifecycle verbs. enable+start installs and activates;
/// stop+disable pauses without removing files (the UI toggle keeps both states).
// Used by the Linux systemd register/unregister paths only.
#[allow(dead_code)]
pub fn systemctl_cmd(args: &[&str]) -> Vec<String> {
    let mut cmd = vec!["systemctl".into(), "--user".into()];
    for a in args {
        cmd.push((*a).to_string());
    }
    cmd
}

// ---- Windows Task Scheduler ----

/// One schtasks command line: program path first, then each argument. Quotes
/// keep paths with spaces intact ("Network Scanner.app"); embedded quotes are
/// refused rather than mangled because schtasks has no reliable escaping story;
/// control characters are refused too (they survive argv-direct spawn and would
/// corrupt the stored task definition). Each quoted segment survives the spawn.
// Wired through the Windows schtasks path (and its tests); unreferenced elsewhere.
#[allow(dead_code)]
pub fn task_command_line(invocation: &CompanionInvocation) -> Result<String, String> {
    let parts =
        std::iter::once(invocation.exe.as_str()).chain(invocation.args.iter().map(|s| s.as_str()));
    let mut out = String::new();
    for (i, part) in parts.enumerate() {
        if part.contains('"') || part.is_empty() {
            return Err("task command part contains a quote or is empty".to_string());
        }
        if part.chars().any(|c| c.is_control()) {
            return Err("task command part contains a control character".to_string());
        }
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("\"{part}\""));
    }
    Ok(out)
}

/// schtasks /create /tn <name> /tr "<cmd>" /sc DAILY /st HH:MM /f — idempotent
/// registration; /f overwrites the previous task instead of erroring.
#[cfg(target_os = "windows")]
pub fn schtasks_create_cmd(
    invocation: &CompanionInvocation,
    hh: u8,
    mm: u8,
) -> Result<Vec<String>, String> {
    let target = task_command_line(invocation)?;
    Ok(vec![
        "schtasks".into(),
        "/create".into(),
        "/tn".into(),
        TIMER_NAME.into(),
        "/tr".into(),
        target,
        "/sc".into(),
        "DAILY".into(),
        "/st".into(),
        format!("{hh:02}:{mm:02}"),
        "/f".into(),
    ])
}

/// schtasks /query probe. Exit status non-zero ⇒ not registered.
#[cfg(target_os = "windows")]
pub fn schtasks_query_cmd() -> Vec<String> {
    vec![
        "schtasks".into(),
        "/query".into(),
        "/tn".into(),
        TIMER_NAME.into(),
        "/fo".into(),
        "LIST".into(),
    ]
}

#[cfg(target_os = "windows")]
pub fn schtasks_delete_cmd() -> Vec<String> {
    vec![
        "schtasks".into(),
        "/delete".into(),
        "/tn".into(),
        TIMER_NAME.into(),
        "/f".into(),
    ]
}

// ---- small helpers ----

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// systemd ExecStart: absolute-path token quoting per unit-file rules — quote
/// when the value contains whitespace; values containing inner quotes or
/// newlines return Err (systemd cannot represent them in an ExecStart line,
/// issue #85 — the old code passed such values through unquoted despite its
/// own comment claiming refusal, corrupting the unit line).
#[cfg(target_os = "linux")]
fn shell_quote_exec(s: &str) -> Result<String, String> {
    if s.contains('"') || s.contains('\n') {
        return Err(format!("value cannot be represented in ExecStart: {s:?}"));
    }
    // '%' introduces systemd percent-specifiers inside ExecStart (#111): refuse
    // rather than emit '%%' — double-percent rules differ across systemd
    // versions and quoting contexts, so refusal keeps behaviour predictable.
    if s.contains('%') {
        return Err(format!(
            "value contains '%', which systemd treats as a percent-specifier introducer in ExecStart: {s:?}"
        ));
    }
    if s.chars().any(|c| c.is_whitespace()) {
        Ok(format!("\"{s}\""))
    } else {
        Ok(s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv() -> CompanionInvocation {
        CompanionInvocation {
            exe: "/usr/local/bin/network-scanner".into(),
            args: vec![
                "--scan".into(),
                "192.168.1.0/24".into(),
                "--ports".into(),
                "22,80,443".into(),
            ],
        }
    }

    #[test]
    fn parse_time_accepts_and_rejects() {
        assert_eq!(parse_time("03:00").unwrap(), (3, 0));
        assert_eq!(parse_time("23:59").unwrap(), (23, 59));
        assert!(parse_time("24:00").is_err());
        assert!(parse_time("7:60").is_err());
        assert!(parse_time("abc").is_err());
        assert!(parse_time("3:0").is_err());
        assert!(parse_time("").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_quote_exec_quotes_spaces_and_refuses_unrepresentable_values() {
        assert_eq!(
            shell_quote_exec("/opt/my app/bin").unwrap(),
            "\"/opt/my app/bin\""
        );
        assert_eq!(shell_quote_exec("plain").unwrap(), "plain");
        assert!(shell_quote_exec("bad \"quote\"").is_err());
        assert!(shell_quote_exec("new\nline").is_err());
        assert!(shell_quote_exec("/opt/app%dir/bin").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_unit_quotes_exe_with_spaces_and_propagates_errors() {
        let mut inv = inv();
        inv.exe = "/opt/Network Scanner/network-scanner".into();
        let unit = systemd_service_unit(&inv).unwrap();
        assert!(unit.contains("ExecStart=\"/opt/Network Scanner/network-scanner\""));
        let bad = CompanionInvocation {
            exe: "/usr/local/bin/network-scanner".into(),
            args: vec!["--scan".into(), "a\"b".into()],
        };
        assert!(systemd_service_unit(&bad).is_err());
    }

    #[test]
    fn task_command_line_quotes_spaced_paths_and_refuses_bad_parts() {
        let mut inv = inv();
        inv.exe = r"C:\Program Files\Scanner\app.exe".into();
        inv.args = vec!["--scan".into(), "10.0.0.0/24".into()];
        let line = task_command_line(&inv).unwrap();
        assert_eq!(
            line,
            r#""C:\Program Files\Scanner\app.exe" "--scan" "10.0.0.0/24""#
        );
        inv.exe = r#"C:\bad"part.exe"#.into();
        assert!(task_command_line(&inv).is_err());
        inv.exe = "C:\\ctrl\u{7}x.exe".into();
        assert!(task_command_line(&inv).is_err());
        inv.exe = String::new();
        assert!(task_command_line(&inv).is_err());
    }

    #[test]
    fn companion_args_wire_stability() {
        let cfg = SchedulerConfig {
            time: "03:00".into(),
            subnet: Some("192.168.1.0/24".into()),
            ports: Some(vec![22, 80, 443]),
            timeout_ms: Some(200),
            concurrency: Some(16),
        };
        let args = companion_args_for(&cfg).unwrap();
        assert_eq!(
            args,
            vec![
                "--scan",
                "192.168.1.0/24",
                "--ports",
                "22,80,443",
                "--timeout-ms",
                "200",
                "--concurrency",
                "16"
            ]
        );
    }

    #[test]
    fn companion_args_validates_inputs() {
        let mut cfg = SchedulerConfig {
            time: "03:00".into(),
            subnet: None,
            ports: None,
            timeout_ms: None,
            concurrency: None,
        };
        cfg.timeout_ms = Some(1);
        assert!(companion_args_for(&cfg).is_err());
        cfg.timeout_ms = None;
        cfg.concurrency = Some(0);
        assert!(companion_args_for(&cfg).is_err());
        cfg.concurrency = None;
        cfg.subnet = Some("not/a/subnet".into());
        assert!(companion_args_for(&cfg).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_plist_shape() {
        let plist = launchd_plist(&inv(), 3, 0);
        assert!(plist.contains("<key>Label</key>"));
        assert!(plist.contains(LAUNCHD_LABEL));
        assert!(plist.contains("<key>Hour</key>\n        <integer>3</integer>"));
        assert!(plist.contains("/usr/local/bin/network-scanner"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <false/>"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_plist_escapes_xml() {
        let bad = CompanionInvocation {
            exe: "/tmp/a<b&c".into(),
            args: vec![],
        };
        let plist = launchd_plist(&bad, 1, 2);
        assert!(plist.contains("/tmp/a&lt;b&amp;c"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchctl_cmds() {
        assert_eq!(
            launchctl_bootstrap_cmd(501, Path::new("/Users/m/Library/LaunchAgents/x.plist")),
            vec![
                "launchctl",
                "bootstrap",
                "gui/501",
                "/Users/m/Library/LaunchAgents/x.plist"
            ]
        );
        assert_eq!(
            launchctl_bootout_cmd(501),
            vec![
                "launchctl".into(),
                "bootout".into(),
                format!("gui/501/{LAUNCHD_LABEL}")
            ]
        );
        assert_eq!(
            launchctl_print_cmd(501),
            vec![
                "launchctl".into(),
                "print".into(),
                format!("gui/501/{LAUNCHD_LABEL}")
            ]
        );
    }

    #[test]
    fn launchd_registered_policy() {
        // #74: exit 0 → registered; anything else (agent absent, killed by
        // signal) → not registered. No file-existence fallback anywhere.
        assert!(launchd_registered(Some(0)));
        assert!(!launchd_registered(Some(36)));
        assert!(!launchd_registered(Some(1)));
        assert!(!launchd_registered(None));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_units_shape() {
        let svc = systemd_service_unit(&inv()).unwrap();
        assert!(svc.contains("[Service]"));
        assert!(svc.contains("Type=oneshot"));
        assert!(svc.contains(
            "ExecStart=/usr/local/bin/network-scanner --scan 192.168.1.0/24 --ports 22,80,443"
        ));
        let tmr = systemd_timer_unit(3, 5);
        assert!(tmr.contains("OnCalendar=*-*-* 03:05:00"));
        assert!(tmr.contains("Persistent=true"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_space_paths_get_quoted() {
        let spaced = CompanionInvocation {
            exe: "/Applications/Network Scanner.app/Contents/MacOS/net".into(),
            args: vec![],
        };
        let svc = systemd_service_unit(&spaced).unwrap();
        assert!(svc.contains("ExecStart=\"/Applications/Network Scanner.app/Contents/MacOS/net\""));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn schtasks_create_and_delete() {
        let cmd = schtasks_create_cmd(&inv(), 3, 0).unwrap();
        assert_eq!(cmd[0], "schtasks");
        assert!(cmd.contains(&"/create".to_string()));
        assert!(cmd.contains(&TIMER_NAME.to_string()));
        assert!(cmd.contains(&"/st".to_string()));
        assert!(cmd.contains(&"03:00".to_string()));
        assert!(cmd.iter().any(|c| c.starts_with('"')));
        assert_eq!(
            schtasks_delete_cmd(),
            vec!["schtasks", "/delete", "/tn", TIMER_NAME, "/f"]
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn task_command_line_refuses_inner_quotes() {
        let bad = CompanionInvocation {
            exe: "we\"ird".into(),
            args: vec![],
        };
        assert!(task_command_line(&bad).is_err());
    }

    #[test]
    fn refresh_registration_policy_idempotent() {
        // Nothing registered -> always register.
        assert!(should_refresh_registration(None, (3, 0)));
        // Same local time -> no-op keeps the OS entry untouched.
        assert!(!should_refresh_registration(Some((3, 0)), (3, 0)));
        // Drifted time -> replace.
        assert!(should_refresh_registration(Some((3, 0)), (7, 30)));
        assert!(should_refresh_registration(Some((7, 30)), (3, 0)));
    }

    #[test]
    fn wake_dedup_no_catchup_bursts() {
        const WINDOW: i64 = 60_000;
        let slot = 1_000_000_000_000i64;
        // Inside the window, never ran -> fire once.
        assert!(should_run_wake(None, slot, slot + 10_000, WINDOW));
        // Already ran this slot -> skip (no replay after wake/restart).
        assert!(!should_run_wake(Some(slot), slot, slot + 10_000, WINDOW));
        // A newer run happened -> skip older slots too.
        assert!(!should_run_wake(
            Some(slot + WINDOW),
            slot,
            slot + 10_000,
            WINDOW
        ));
        // Outside the window (before start / window expired) -> never.
        assert!(!should_run_wake(None, slot, slot - 1, WINDOW));
        assert!(!should_run_wake(None, slot, slot + WINDOW, WINDOW));
    }
}
