//! A review list, never an executable deletion plan. File timestamps,
//! readability and open descriptors are observations, not a lock on a writer.
use super::{Inventory, Options, Output, ReadOptions, Window, clock};
use anyhow::{Result, ensure};
use clap::Args;
use serde_json::json;
use std::{collections::HashSet, fs, os::unix::fs::MetadataExt, path::PathBuf};

#[derive(Args)]
pub struct Cleanup {
    /// Directory containing captures (kept read-only)
    path: PathBuf,
    #[arg(short, long)]
    recursive: bool,
    #[arg(long, default_value = "local", allow_hyphen_values = true)]
    tz: String,
    #[arg(long, allow_negative_numbers = true)]
    keep_from: String,
    #[arg(long, allow_negative_numbers = true)]
    keep_to: String,
    /// Protect files with recent write OR metadata changes
    #[arg(long,default_value="24h",value_parser=clock::duration)]
    min_age: i64,
}

type Identity = (u64, u64);

#[derive(Default)]
struct OpenFiles {
    seen: HashSet<Identity>,
    available: bool,
    inaccessible: usize,
}
impl OpenFiles {
    // Check descriptor identities only. Inaccessible processes and a race
    // with a future open preclude making any guarantee of a closed file.
    #[cfg(target_os = "linux")]
    fn inspect() -> Self {
        let mut result = Self::default();
        let Ok(proc) = fs::read_dir("/proc") else {
            return result;
        };
        result.available = true;
        for item in proc {
            let Ok(dir) = item else {
                result.inaccessible += 1;
                continue;
            };
            if !dir
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            let Ok(descriptors) = fs::read_dir(dir.path().join("fd")) else {
                result.inaccessible += 1;
                continue;
            };
            for file in descriptors {
                if let Ok(meta) = file.and_then(|f| fs::metadata(f.path())) {
                    if meta.is_file() {
                        result.seen.insert((meta.dev(), meta.ino()));
                    }
                } else {
                    result.inaccessible += 1;
                }
            }
        }
        result
    }
    #[cfg(not(target_os = "linux"))]
    fn inspect() -> Self {
        Self::default()
    }
}

impl Cleanup {
    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        let tz = clock::zone(&self.tz)?;
        let window = Window::between(
            clock::parse(&tz, &self.keep_from)?,
            clock::parse(&tz, &self.keep_to)?,
        )?;
        let root = fs::canonicalize(&self.path)?;
        ensure!(root.is_dir(), "cleanup preview requires a directory");
        let read = ReadOptions {
            tz: self.tz.clone(),
            recursive: self.recursive,
            allow_partial: false,
            allow_tail: false,
            require_coverage: false,
            include_derived: false,
        };
        let mut inv = Inventory::build(root, &read, opts)?;
        let counts = inv.select(None, true, None)?;
        let open = OpenFiles::inspect();
        let cutoff = jiff::Timestamp::now().as_nanosecond() - i128::from(self.min_age);
        let mut inspected = Vec::with_capacity(inv.rows.len());
        for row in &inv.rows {
            let meta = fs::symlink_metadata(&row.path)?;
            let table = &row.entry.table;
            let mut reasons = vec![];
            if inv.errors > 0 {
                reasons.push("unreadable_inputs");
            }
            let name = row.path.file_name().unwrap_or_default().as_encoded_bytes();
            if name.last().is_some_and(u8::is_ascii_digit) {
                reasons.push("possible_rotation_slot");
            }
            if meta.nlink() != 1 {
                reasons.push("shared_inode");
            }
            if open.seen.contains(&(meta.dev(), meta.ino())) {
                reasons.push("open_descriptor");
            }
            let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
            if ns(meta.mtime(), meta.mtime_nsec()).max(ns(meta.ctime(), meta.ctime_nsec()))
                >= cutoff
            {
                reasons.push("recent_change");
            }
            if table.span.is_none() {
                reasons.push("unknown_time");
            }
            if table.span.is_some_and(|s| s.intersects(window)) {
                reasons.push("keep_window");
            }
            if table.incomplete {
                reasons.push("incomplete_tail");
            }
            if table.missing != 0 {
                reasons.push("missing_timestamps");
            }
            if table.backwards != 0 {
                reasons.push("out_of_order");
            }
            if table.shortened != 0 {
                reasons.push("short_capture");
            }
            inspected.push(reasons);
        }
        inv.verify(true)?;
        inv.cache.save(inv.rows.iter().map(|r| r.entry.as_ref()))?;
        let (mut review, mut bytes) = (0usize, 0u64);
        for (row, mut reasons) in inv.rows.iter().zip(inspected) {
            if row.growing() {
                reasons.push("growing");
            }
            let decision = if reasons.is_empty() {
                review += 1;
                bytes += row.entry.size();
                "review"
            } else {
                "protect"
            };
            out.row(
                "cleanup_file",
                json!({"path":row.path.to_string_lossy(),"size":row.entry.size(),
                "span":row.entry.table.span,"decision":decision,"reasons":reasons}),
                format_args!(
                    "{} {} bytes={} {}",
                    decision,
                    row.path.display(),
                    row.entry.size(),
                    reasons.join(",")
                ),
            )?;
        }
        out.row("cleanup_summary",json!({
            "preview_only":true,"keep":window,"files":inv.rows.len(),"protected":inv.rows.len()-review,
            "review":review,"review_bytes":bytes,"min_age_ns":self.min_age,"deleted":0,
            "errors":inv.errors,"partial":counts.partial,"ignored":inv.ignored,"derived_skipped":inv.cache.derived,
            "proc_available":open.available,"inaccessible_entries":open.inaccessible
        }),format_args!("preview only, no files moved or deleted. protected={} review={review} review_bytes={bytes} errors={} proc_available={} inaccessible_entries={} (closed state unverified)",
            inv.rows.len()-review,inv.errors,open.available,open.inaccessible))?;
        ensure!(
            inv.errors == 0,
            "incomplete scan, no files recommended for review"
        );
        Ok(())
    }
}
