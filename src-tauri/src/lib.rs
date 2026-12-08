// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tauri::{AppHandle, Emitter, State};

const PORTS_TO_SCAN: &[u16] = &[22, 80, 443, 445, 3389, 8080];
const STATE_FILE: &str = "network_state.json";

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct HostInfo {
    pub open_ports: Vec<u16>,
    pub services: HashMap<String, String>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub current: usize,
    pub total: usize,
    pub current_ip: String,
    pub is_scanning: bool,
    pub start_time: u64,
    pub end_time: Option<u64>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub hosts: HashMap<String, HostInfo>,
    pub scan_time: u64,
    pub total_scanned: usize,
    pub subnet: String,
    pub local_ip: String,
}

struct ScanState {
    is_scanning: bool,
    should_stop: bool,
}

impl Default for ScanState {
    fn default() -> Self {
        Self {
            is_scanning: false,
            should_stop: false,
        }
    }
}

type ScanStateMutex = Arc<Mutex<ScanState>>;

fn get_local_ip() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ipv4) => Some(ipv4),
        _ => None,
    }
}

fn parse_banner_details(port: u16, raw_str: &str) -> String {
    if raw_str.contains("SSH-") {
        return raw_str.lines().next().unwrap_or("SSH Daemon").trim().to_string();
    }
    if raw_str.contains("HTTP/") {
        for line in raw_str.lines() {
            if line.to_lowercase().starts_with("server:") {
                return line["server:".len()..].trim().to_string();
            }
        }
        return "Generic Web Server (HTTP Headers Returned)".to_string();
    }
    match port {
        445 => "Microsoft-DS (SMB File Sharing Server)".to_string(),
        3389 => "MS-RDP (Remote Desktop Protocol Server)".to_string(),
        _ => "Unclassified active listener protocol".to_string(),
    }
}

async fn scan_host(ip: Ipv4Addr) -> Option<(String, HostInfo)> {
    let mut open_ports = vec![];
    let mut services = HashMap::new();

    for &port in PORTS_TO_SCAN {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);

        if let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(&addr)).await {
            open_ports.push(port);

            // Probe HTTP ports for a banner. Request lines must be CRLF-terminated;
            // the previous literal-newline form embedded source indentation into the
            // request, and 443 is TLS so a plaintext HEAD there yields garbage.
            if port == 80 || port == 8080 {
                let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n").await;
            }

            let mut banner_buffer = [0u8; 128];
            if let Ok(Ok(bytes_read)) = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut banner_buffer)).await {
                if bytes_read > 0 {
                    let raw_banner = String::from_utf8_lossy(&banner_buffer[..bytes_read]);
                    let clean_banner = parse_banner_details(port, &raw_banner);
                    services.insert(port.to_string(), clean_banner);
                } else {
                    services.insert(port.to_string(), "Connected (No structural banner returned)".to_string());
                }
            } else {
                services.insert(port.to_string(), "Connected (Probe response timeout)".to_string());
            }
        }
    }

    if !open_ports.is_empty() {
        Some((ip.to_string(), HostInfo { open_ports, services }))
    } else {
        None
    }
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, ScanStateMutex>,
) -> Result<ScanResult, String> {
    let mut scan_state = state.lock().map_err(|e| e.to_string())?;
    
    if scan_state.is_scanning {
        return Err("Scan already in progress".to_string());
    }
    
    scan_state.is_scanning = true;
    scan_state.should_stop = false;
    drop(scan_state);

    // Every early return below MUST clear is_scanning, otherwise a failed scan
    // leaves the app permanently stuck on "Scan already in progress".
    let local_ip = match get_local_ip() {
        Some(ip) => ip,
        None => {
            if let Ok(mut st) = state.lock() { st.is_scanning = false; }
            return Err("Could not identify local network adapter".to_string());
        }
    };

    let octets = local_ip.octets();
    let subnet = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
    let start_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let mut tasks = vec![];
    for i in 1..=254 {
        if i == octets[3] { continue; }
        let target_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], i);
        tasks.push(tokio::spawn(scan_host(target_ip)));
    }

    let total_hosts = tasks.len();
    let mut current_state: HashMap<String, HostInfo> = HashMap::new();
    let results = futures::future::join_all(tasks).await;

    for (idx, res) in results.into_iter().enumerate() {
        let scan_state = state.lock().map_err(|e| e.to_string())?;
        if scan_state.should_stop {
            break;
        }
        drop(scan_state);

        if let Ok(Some((ip, host_info))) = res {
            current_state.insert(ip.clone(), host_info);
        }

        // Emit progress
        let progress = ScanProgress {
            current: idx + 1,
            total: total_hosts,
            current_ip: format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], idx + 1),
            is_scanning: true,
            start_time,
            end_time: None,
        };
        let _ = app.emit("scan-progress", progress);
    }

    let scan_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64 - start_time;

    // Save state
    let updated_json = match serde_json::to_string_pretty(&current_state) {
        Ok(j) => j,
        Err(e) => {
            if let Ok(mut st) = state.lock() { st.is_scanning = false; }
            return Err(e.to_string());
        }
    };
    if let Err(e) = std::fs::write(STATE_FILE, updated_json) {
        if let Ok(mut st) = state.lock() { st.is_scanning = false; }
        return Err(format!("Failed to save scan state: {e}"));
    }

    // Final progress
    let final_progress = ScanProgress {
        current: total_hosts,
        total: total_hosts,
        current_ip: "Complete".to_string(),
        is_scanning: false,
        start_time,
        end_time: Some(start_time + scan_time),
    };
    let _ = app.emit("scan-progress", final_progress);

    let mut scan_state = state.lock().map_err(|e| e.to_string())?;
    scan_state.is_scanning = false;
    drop(scan_state);

    Ok(ScanResult {
        hosts: current_state,
        scan_time,
        total_scanned: total_hosts,
        subnet,
        local_ip: local_ip.to_string(),
    })
}

#[tauri::command]
async fn stop_scan(state: State<'_, ScanStateMutex>) -> Result<(), String> {
    let mut scan_state = state.lock().map_err(|e| e.to_string())?;
    scan_state.should_stop = true;
    Ok(())
}

#[tauri::command]
fn get_saved_state() -> Result<HashMap<String, HostInfo>, String> {
    let state_path = Path::new(STATE_FILE);
    if state_path.exists() {
        let content = std::fs::read_to_string(state_path).map_err(|e| e.to_string())?;
        let state: HashMap<String, HostInfo> = serde_json::from_str(&content).unwrap_or_default();
        Ok(state)
    } else {
        Ok(HashMap::new())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_shell::init())
        .manage(ScanStateMutex::default())
        .invoke_handler(tauri::generate_handler![
            start_scan,
            stop_scan,
            get_saved_state
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
