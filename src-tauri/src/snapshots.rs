// Timestamped inventory snapshots (issue #15).
//
// Every completed (or cancelled / failed) scan is stored as an immutable
// snapshot in the app-data directory so any two past scans can be compared
// later. Retention is bounded and configurable; a missed schedule never
// produces catch-up writes because snapshots are only written by real scans.

use crate::HostInfo;
use std::collections::HashMap;
use std::path::PathBuf;

/// Whether a scan finished normally, was stopped early, or errored out.
/// Only `Complete` snapshots may be used as a diff baseline for removals —
/// a cancelled scan must never look like mass device loss.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotStatus {
    Complete,
    Cancelled,
    Failed,
}

/// One persisted scan result.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct Snapshot {
    pub id: String,
    pub timestamp: u64, // unix millis
    pub subnet: String,
    pub duration_ms: u64,
    pub status: SnapshotStatus,
    pub host_count: usize,
    pub hosts: HashMap<String, HostInfo>,
}

/// Header shown in the snapshot list without transferring full host maps.
#[derive(serde::Serialize, Clone, Debug)]
pub struct SnapshotSummary {
    pub id: String,
    pub timestamp: u64,
    pub subnet: String,
    pub duration_ms: u64,
    pub status: SnapshotStatus,
    pub host_count: usize,
}

impl Snapshot {
    pub fn summary(&self) -> SnapshotSummary {
        SnapshotSummary {
            id: self.id.clone(),
            timestamp: self.timestamp,
            subnet: self.subnet.clone(),
            duration_ms: self.duration_ms,
            status: self.status,
            host_count: self.host_count,
        }
    }
}

pub const DEFAULT_RETENTION: usize = 20;
pub const MAX_RETENTION: usize = 200;
pub const MIN_RETENTION: usize = 1;

/// Validate snapshot identifiers before they are ever used as path components.
/// Current IDs are generated as "scan-<timestamp>-<random>", but the backend
/// must not trust renderer-provided JSON or IPC arguments.
pub fn snapshot_path(dir: &std::path::Path, id: &str) -> Result<PathBuf, String> {
    let valid = !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err("Invalid snapshot ID".to_string());
    }
    Ok(dir.join(format!("{id}.json")))
}

/// Where snapshots live: <app-data>/snapshots/<id>.json.
pub fn snapshots_dir(app: &tauri::AppHandle) -> PathBuf {
    // #127: shared with state/scheduler paths — when the app-data resolver
    // fails, the cwd fallback is logged loudly instead of silent.
    crate::persistent_base_dir(app).join("snapshots")
}

/// Apply the retention cap: newest-first snapshots beyond the cap are dropped.
/// Pure so the edge cases (over-cap, exact-cap, empty, invalid cap) are tested.
pub fn apply_retention(
    mut summaries: Vec<SnapshotSummary>,
    retention: usize,
) -> (Vec<SnapshotSummary>, Vec<String>) {
    let retention = retention.clamp(MIN_RETENTION, MAX_RETENTION);
    summaries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    if summaries.len() <= retention {
        return (summaries, vec![]);
    }
    let keep: Vec<SnapshotSummary> = summaries.drain(retention..).collect();
    (summaries, keep.into_iter().map(|s| s.id).collect())
}

/// Per-device first/last appearance across snapshots (oldest -> newest).
/// Used by the UI's device timeline view.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct DeviceTimeline {
    pub ip: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub appearances: usize,
}

/// Incrementally aggregates device appearances without retaining full
/// snapshots. Timestamps are min/max so callers may process files in any order.
#[derive(Default)]
pub struct DeviceTimelineAccumulator {
    map: HashMap<String, DeviceTimeline>,
}

impl DeviceTimelineAccumulator {
    pub fn observe(&mut self, snapshot: &Snapshot) {
        for ip in snapshot.hosts.keys() {
            let entry = self.map.entry(ip.clone()).or_insert(DeviceTimeline {
                ip: ip.clone(),
                first_seen: snapshot.timestamp,
                last_seen: snapshot.timestamp,
                appearances: 0,
            });
            entry.first_seen = entry.first_seen.min(snapshot.timestamp);
            entry.last_seen = entry.last_seen.max(snapshot.timestamp);
            entry.appearances += 1;
        }
    }

    pub fn finish(self) -> Vec<DeviceTimeline> {
        let mut out: Vec<DeviceTimeline> = self.map.into_values().collect();
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }
}

/// Compute appearance timelines from snapshot history. Cancelled snapshots
/// count as observations; callers need not keep all full snapshots in RAM.
// Production snapshots stream via DeviceTimelineAccumulator; helper kept for
// whole-history callers and tests.
#[allow(dead_code)]
pub fn device_timelines(snapshots: &[Snapshot]) -> Vec<DeviceTimeline> {
    let mut accumulator = DeviceTimelineAccumulator::default();
    for snapshot in snapshots {
        accumulator.observe(snapshot);
    }
    accumulator.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: &str, ts: u64) -> SnapshotSummary {
        SnapshotSummary {
            id: id.to_string(),
            timestamp: ts,
            subnet: "192.168.1.0/24".to_string(),
            duration_ms: 100,
            status: SnapshotStatus::Complete,
            host_count: 1,
        }
    }

    fn snapshot(id: &str, ts: u64, ips: &[&str]) -> Snapshot {
        let mut hosts = HashMap::new();
        for ip in ips {
            hosts.insert(
                ip.to_string(),
                HostInfo {
                    open_ports: vec![],
                    services: HashMap::new(),
                    hostname: None,
                    mac: None,
                    tls: None,
                    latency_ms: None,
                    vendor: None,
                },
            );
        }
        Snapshot {
            id: id.to_string(),
            timestamp: ts,
            subnet: "s".to_string(),
            duration_ms: 1,
            status: SnapshotStatus::Complete,
            host_count: hosts.len(),
            hosts,
        }
    }

    #[test]
    fn snapshot_paths_reject_traversal_and_accept_generated_ids() {
        let dir = std::path::Path::new("/tmp/snapshots");
        assert_eq!(
            snapshot_path(dir, "scan-1760000000000-a1b2c3").unwrap(),
            dir.join("scan-1760000000000-a1b2c3.json")
        );
        for bad in [
            "",
            "../outside",
            "a/b",
            r"a\\b",
            ".",
            "..",
            "/tmp/file",
            "a.b",
        ] {
            assert!(
                snapshot_path(dir, bad).is_err(),
                "accepted unsafe ID: {bad}"
            );
        }
        assert!(snapshot_path(dir, &"a".repeat(81)).is_err());
    }

    #[test]
    fn retention_keeps_newest_and_drops_oldest() {
        let summaries = vec![summary("a", 100), summary("b", 300), summary("c", 200)];
        let (kept, dropped) = apply_retention(summaries, 2);
        // Newest-first: b (300) and c (200) survive; a (100) is dropped.
        assert_eq!(
            kept.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            ["b", "c"]
        );
        assert_eq!(dropped, vec!["a".to_string()]);
    }

    #[test]
    fn retention_edges() {
        // Empty history.
        let (kept, dropped) = apply_retention(vec![], 5);
        assert!(kept.is_empty() && dropped.is_empty());
        // Exact cap keeps everything.
        let summaries = vec![summary("a", 1), summary("b", 2)];
        let (kept, dropped) = apply_retention(summaries, 2);
        assert_eq!(kept.len(), 2);
        assert!(dropped.is_empty());
        // Zero retention clamps to the minimum of 1, never deletes everything.
        let summaries = vec![summary("a", 1), summary("b", 2)];
        let (kept, dropped) = apply_retention(summaries, 0);
        assert_eq!(kept.len(), 1);
        assert_eq!(dropped.len(), 1);
    }

    #[test]
    fn timelines_track_first_and_last_appearance() {
        let old = snapshot("old", 100, &["192.168.1.10", "192.168.1.11"]);
        let mid = snapshot("mid", 200, &["192.168.1.10"]);
        let new = snapshot("new", 300, &["192.168.1.10", "192.168.1.99"]);
        let timelines = device_timelines(&[old, mid, new]);

        let ten = timelines.iter().find(|t| t.ip == "192.168.1.10").unwrap();
        assert_eq!(
            (ten.first_seen, ten.last_seen, ten.appearances),
            (100, 300, 3)
        );

        // Only ever seen once, then gone.
        let eleven = timelines.iter().find(|t| t.ip == "192.168.1.11").unwrap();
        assert_eq!(
            (eleven.first_seen, eleven.last_seen, eleven.appearances),
            (100, 100, 1)
        );

        // New device appearing only in the newest snapshot.
        let ninety_nine = timelines.iter().find(|t| t.ip == "192.168.1.99").unwrap();
        assert_eq!((ninety_nine.first_seen, ninety_nine.last_seen), (300, 300));
        assert_eq!(timelines.len(), 3, "sorted by ip");
    }

    #[test]
    fn timeline_accumulator_handles_out_of_order_snapshots() {
        let old = snapshot("old", 100, &["192.168.1.10"]);
        let new = snapshot("new", 300, &["192.168.1.10"]);
        let mid = snapshot("mid", 200, &["192.168.1.10"]);
        let mut accumulator = DeviceTimelineAccumulator::default();
        accumulator.observe(&new);
        accumulator.observe(&old);
        accumulator.observe(&mid);
        let timelines = accumulator.finish();
        assert_eq!(
            (
                timelines[0].first_seen,
                timelines[0].last_seen,
                timelines[0].appearances
            ),
            (100, 300, 3)
        );
    }

    #[test]
    fn status_round_trips_through_json() {
        let snap = snapshot("x", 1, &["192.168.1.1"]);
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"status\":\"complete\""));
        let back: Snapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back.status, SnapshotStatus::Complete);
        let cancelled: Snapshot =
            serde_json::from_str(r#"{"id":"y","timestamp":2,"subnet":"s","duration_ms":5,"status":"cancelled","host_count":0,"hosts":{}}"#).unwrap();
        assert_eq!(cancelled.status, SnapshotStatus::Cancelled);
    }
}
