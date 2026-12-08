//! Bounded local event export. Serialization and compression run on the writer thread.

use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
struct Policy {
    queue: usize,
    rotate_bytes: usize,
    retain_bytes: u64,
    retain_chunks: usize,
    rotate_time: Duration,
    legacy_metrics: bool,
}

const LEGACY: Policy = Policy {
    queue: 16_384,
    rotate_bytes: 64 << 20,
    retain_bytes: 8 << 30,
    retain_chunks: usize::MAX,
    rotate_time: Duration::from_secs(300),
    legacy_metrics: true,
};

const OBSERVER: Policy = Policy {
    queue: 32,
    rotate_bytes: 1 << 20,
    retain_bytes: 16 << 20,
    retain_chunks: 1024,
    rotate_time: Duration::from_secs(300),
    legacy_metrics: false,
};

const OBSERVER_RUN_PREFIX: &str = "observer-merge-";
const OBSERVER_RUNS: usize = 4;
const STATUS_INTERVAL: Duration = Duration::from_secs(10);
const CLASS_COUNT: usize = 4;

#[derive(Clone, Copy, Debug)]
pub(in crate::pq) enum Class {
    Receipt,
    Validation,
    Work,
    Status,
}

impl Class {
    pub(in crate::pq) fn label(self) -> &'static str {
        match self {
            Self::Receipt => "receipt",
            Self::Validation => "validation",
            Self::Work => "work",
            Self::Status => "status",
        }
    }
}

#[derive(Serialize)]
pub(in crate::pq) struct Record {
    pub kind: &'static str,
    pub wall_ns: u64,
    pub mono_ns: u64,
    #[serde(flatten)]
    pub fields: Value,
}

#[derive(Default)]
struct Health {
    legacy_metrics: bool,
    failed: AtomicBool,
    next_seq: AtomicU64,
    drops: [AtomicU64; CLASS_COUNT],
    dropped_first: AtomicU64,
    dropped_last: AtomicU64,
    drop_wall_first: AtomicU64,
    drop_wall_last: AtomicU64,
}

impl Health {
    fn status(&self) -> Value {
        let first = self.dropped_first.load(Ordering::Relaxed);
        json!({
            "disk_failed": self.failed.load(Ordering::Relaxed),
            "dropped": {
                "receipt": self.drops[Class::Receipt as usize].load(Ordering::Relaxed),
                "validation": self.drops[Class::Validation as usize].load(Ordering::Relaxed),
                "work": self.drops[Class::Work as usize].load(Ordering::Relaxed),
                "status": self.drops[Class::Status as usize].load(Ordering::Relaxed),
            },
            "first_dropped_sequence": (first != 0).then_some(first),
            "last_dropped_sequence": self.dropped_last.load(Ordering::Relaxed),
            "submitted_sequence": self.next_seq.load(Ordering::Relaxed),
            "first_dropped_wall_ns": self.drop_wall_first.load(Ordering::Relaxed),
            "last_dropped_wall_ns": self.drop_wall_last.load(Ordering::Relaxed),
        })
    }

    fn drop_event(&self, seq: u64, wall: u64, class: Class) {
        let _ = self
            .dropped_first
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |first| {
                Some(if first == 0 { seq } else { first.min(seq) })
            });
        self.dropped_last.fetch_max(seq, Ordering::Relaxed);
        let _ = self
            .drop_wall_first
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |first| {
                Some(if first == 0 { wall } else { first.min(wall) })
            });
        self.drop_wall_last.fetch_max(wall, Ordering::Relaxed);
        self.drops[class as usize].fetch_add(1, Ordering::Relaxed);
        if self.legacy_metrics {
            crate::metrics::inc_counter_vec(&super::RECORDER_EVENTS, &[class.label(), "dropped"]);
        }
    }
}

#[derive(Serialize)]
struct Envelope {
    seq: u64,
    #[serde(flatten)]
    record: Record,
}

pub(in crate::pq) struct Recorder {
    sender: Option<SyncSender<Envelope>>,
    thread: Option<thread::JoinHandle<()>>,
    health: Arc<Health>,
    _output_lock: Option<File>,
}

impl Recorder {
    pub(in crate::pq) fn open(root: &Path, id: &str, metadata: Value) -> Result<Self, String> {
        Self::open_with_policy(root, id, metadata, LEGACY, None)
    }

    pub(in crate::pq) fn open_observer(
        root: &Path,
        started_ns: u64,
        mut metadata: Value,
    ) -> Result<Self, String> {
        fs::create_dir_all(root).map_err(|error| format!("PQ observer merge output: {error}"))?;
        // Hold one directory-wide writer lock until the last flush finishes. Keep the
        // lock file in place so a stale inode cannot let two processes prune each other.
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(".observer-merge.lock"))
            .map_err(|error| format!("PQ observer merge lock: {error}"))?;
        lock.try_lock()
            .map_err(|error| format!("PQ observer merge output already in use: {error}"))?;
        let id = format!(
            "{OBSERVER_RUN_PREFIX}{started_ns:020}-{:010}-{:016x}",
            std::process::id(),
            rand::random::<u64>(),
        );
        let evicted = prune_observer_runs(root)
            .map_err(|error| format!("PQ observer merge retention: {error}"))?;
        metadata["run_id"] = json!(id);
        metadata["retention"] = json!({
            "max_runs": OBSERVER_RUNS,
            "chunk_rotation_uncompressed_bytes": OBSERVER.rotate_bytes,
            "target_chunk_seconds": OBSERVER.rotate_time.as_secs(),
            "max_finalized_bytes_per_run": OBSERVER.retain_bytes,
            "max_finalized_chunks_per_run": OBSERVER.retain_chunks,
            "queue_capacity": OBSERVER.queue,
            "evicted_prior_runs": evicted,
        });
        Self::open_with_policy(root, &id, metadata, OBSERVER, Some(lock))
    }

    fn open_with_policy(
        root: &Path,
        id: &str,
        mut metadata: Value,
        policy: Policy,
        output_lock: Option<File>,
    ) -> Result<Self, String> {
        let path = root.join(id);
        fs::create_dir_all(root).map_err(|error| format!("PQ timing output: {error}"))?;
        fs::create_dir(&path).map_err(|error| format!("PQ timing run directory: {error}"))?;
        let health = Arc::new(Health {
            legacy_metrics: policy.legacy_metrics,
            ..Health::default()
        });
        metadata["recorder_status"] = health.status();
        metadata["chunks"] = json!([]);
        write_metadata(&path, &metadata)
            .map_err(|error| format!("PQ timing run metadata: {error}"))?;
        tracing::info!(run_dir = %path.display(), "Recording PQ timing locally");
        let (sender, receiver) = sync_channel(policy.queue);
        let reporter = Arc::clone(&health);
        let thread = thread::Builder::new()
            .name("pq-timing-writer".to_string())
            .spawn(move || {
                if let Err(error) = write_events(&path, &receiver, &reporter, &mut metadata, policy)
                {
                    reporter.failed.store(true, Ordering::Release);
                    if policy.legacy_metrics {
                        crate::metrics::inc_counter_vec(
                            &super::RECORDER_EVENTS,
                            &["status", "disk_error"],
                        );
                    }
                    tracing::error!(?error, run_dir = %path.display(), "PQ timing export disabled after a writer error");
                    metadata["recorder_status"] = reporter.status();
                    if let Err(error) = write_metadata(&path, &metadata) {
                        tracing::warn!(?error, "Unable to record PQ timing export failure");
                    }
                }
            })
            .map_err(|error| format!("PQ timing writer: {error}"))?;
        Ok(Self {
            sender: Some(sender),
            thread: Some(thread),
            health,
            _output_lock: output_lock,
        })
    }

    pub(in crate::pq) fn healthy(&self) -> bool {
        !self.health.failed.load(Ordering::Acquire)
    }

    pub(in crate::pq) fn emit(&self, class: Class, record: Record) {
        let seq = self
            .health
            .next_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if let Some(sender) = &self.sender {
            match sender.try_send(Envelope { seq, record }) {
                Ok(()) => {}
                Err(TrySendError::Full(event) | TrySendError::Disconnected(event)) => {
                    self.health.drop_event(seq, event.record.wall_ns, class);
                }
            }
        }
    }
}

fn prune_observer_runs(root: &Path) -> io::Result<u64> {
    let mut runs = VecDeque::new();
    let mut evicted = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let matching = name
            .to_str()
            .and_then(|name| name.strip_prefix(OBSERVER_RUN_PREFIX))
            .is_some_and(|suffix| {
                let parts: Vec<_> = suffix.split('-').collect();
                matches!(
                    parts.as_slice(),
                    [started, pid, random] if started.len() == 20
                        && started.bytes().all(|b| b.is_ascii_digit())
                        && pid.len() == 10 && pid.bytes().all(|b| b.is_ascii_digit())
                        && random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit())
                )
            });
        if matching && entry.file_type()?.is_dir() {
            let index = runs.partition_point(|(older, _)| *older < name);
            runs.insert(index, (name, entry.path()));
            if runs.len() >= OBSERVER_RUNS
                && let Some((_, path)) = runs.pop_front()
            {
                fs::remove_dir_all(path)?;
                evicted += 1;
            }
        }
    }
    Ok(evicted)
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Chunk {
    temporary: PathBuf,
    name: String,
    stream: zstd::stream::write::Encoder<'static, BufWriter<File>>,
    started: Instant,
    bytes: usize,
    first: u64,
    last: u64,
}

impl Chunk {
    fn new(path: &Path, number: u64) -> io::Result<Self> {
        let name = format!("events-{number:06}.jsonl.zst");
        let temporary = path.join(format!("{name}.partial"));
        let stream =
            zstd::stream::write::Encoder::new(BufWriter::new(File::create(&temporary)?), 1)?;
        Ok(Self {
            temporary,
            name,
            stream,
            started: Instant::now(),
            bytes: 0,
            first: u64::MAX,
            last: 0,
        })
    }

    fn write(&mut self, event: &Envelope, buffer: &mut Vec<u8>) -> io::Result<()> {
        buffer.clear();
        serde_json::to_writer(&mut *buffer, event)?;
        buffer.push(b'\n');
        self.stream.write_all(buffer)?;
        self.bytes = self.bytes.saturating_add(buffer.len());
        self.first = self.first.min(event.seq);
        self.last = self.last.max(event.seq);
        Ok(())
    }

    fn finish(self, path: &Path) -> io::Result<ChunkInfo> {
        let mut file = self.stream.finish()?;
        file.flush()?;
        let bytes = file.get_ref().metadata()?.len();
        fs::rename(&self.temporary, path.join(&self.name))?;
        Ok(ChunkInfo {
            name: self.name,
            bytes,
            first: self.first,
            last: self.last,
        })
    }
}

#[derive(Serialize)]
struct ChunkInfo {
    name: String,
    bytes: u64,
    first: u64,
    last: u64,
}

fn write_metadata(path: &Path, metadata: &Value) -> io::Result<()> {
    let temp = path.join("run.json.partial");
    let mut file = BufWriter::new(File::create(&temp)?);
    serde_json::to_writer_pretty(&mut file, metadata)?;
    file.write_all(b"\n")?;
    file.flush()?;
    fs::rename(temp, path.join("run.json"))
}

fn write_events(
    path: &Path,
    receiver: &Receiver<Envelope>,
    health: &Health,
    metadata: &mut Value,
    policy: Policy,
) -> io::Result<()> {
    let mut current = None::<Chunk>;
    let mut number = 0u64;
    let mut retained = VecDeque::<ChunkInfo>::new();
    let mut retained_bytes = 0u64;
    let mut evicted_chunks = 0u64;
    let mut evicted_first = u64::MAX;
    let mut evicted_last = 0u64;
    let mut buffer = Vec::new();
    let mut last_status = Instant::now();
    loop {
        let closing = match receiver.recv_timeout(STATUS_INTERVAL) {
            Ok(event) => {
                if current.is_none() {
                    number = number.saturating_add(1);
                    current = Some(Chunk::new(path, number)?);
                }
                if let Some(chunk) = current.as_mut() {
                    chunk.write(&event, &mut buffer)?;
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        let rotate = current.as_ref().is_some_and(|chunk| {
            closing
                || chunk.bytes >= policy.rotate_bytes
                || chunk.started.elapsed() >= policy.rotate_time
        });
        if rotate && let Some(chunk) = current.take() {
            let chunk = chunk.finish(path)?;
            retained_bytes = retained_bytes.saturating_add(chunk.bytes);
            retained.push_back(chunk);
            while (retained_bytes > policy.retain_bytes || retained.len() > policy.retain_chunks)
                && retained.len() > 1
            {
                if let Some(old) = retained.pop_front() {
                    fs::remove_file(path.join(&old.name))?;
                    retained_bytes = retained_bytes.saturating_sub(old.bytes);
                    evicted_chunks = evicted_chunks.saturating_add(1);
                    evicted_first = evicted_first.min(old.first);
                    evicted_last = evicted_last.max(old.last);
                }
            }
        }
        if rotate || closing || last_status.elapsed() >= STATUS_INTERVAL {
            metadata["chunks"] = json!(retained);
            metadata["recorder_status"] = health.status();
            metadata["recorder_status"]["evicted_chunks"] = json!(evicted_chunks);
            metadata["recorder_status"]["evicted_sequence_bounds"] =
                json!((evicted_chunks != 0).then_some([evicted_first, evicted_last]));
            metadata["recorder_status"]["checked_unix_ns"] = json!(super::wall_now_ns());
            if closing {
                metadata["ended_unix_ns"] = json!(super::wall_now_ns());
            }
            write_metadata(path, metadata)?;
            last_status = Instant::now();
        }
        if closing {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_retention_is_bounded_and_keeps_other_streams() {
        let output = tempfile::tempdir().unwrap();
        let legacy = output.path().join("unrelated-legacy-run");
        fs::create_dir(&legacy).unwrap();
        for started in 1..=6 {
            let recorder = Recorder::open_observer(
                output.path(),
                started,
                json!({
                    "schema_version": 1, "experiment": "sixteen_live_committee_proofs",
                }),
            )
            .unwrap();
            assert!(Recorder::open_observer(output.path(), started, json!({})).is_err());
            recorder.emit(
                Class::Work,
                Record {
                    kind: "window",
                    wall_ns: started,
                    mono_ns: 1,
                    fields: json!({"outcome": "insufficient_canonical_coverage"}),
                },
            );
            drop(recorder);
        }
        let mut runs = fs::read_dir(output.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(OBSERVER_RUN_PREFIX)
            })
            .collect::<Vec<_>>();
        runs.sort_unstable();
        assert_eq!(runs.len(), OBSERVER_RUNS);
        assert!(legacy.is_dir());
        let newest = runs.last().unwrap();
        let manifest: Value =
            serde_json::from_reader(File::open(newest.join("run.json")).unwrap()).unwrap();
        assert_eq!(manifest["recorder_status"]["submitted_sequence"], 1);
        assert_eq!(manifest["retention"]["evicted_prior_runs"], 1);
        let chunk = manifest["chunks"][0]["name"].as_str().unwrap();
        let rows = zstd::stream::decode_all(File::open(newest.join(chunk)).unwrap()).unwrap();
        let row: Value = serde_json::from_slice(&rows).unwrap();
        assert_eq!(row["kind"], "window");
        assert_eq!(row["outcome"], "insufficient_canonical_coverage");
    }

    #[test]
    fn observer_writer_error_disables_capture() {
        let output = tempfile::tempdir().unwrap();
        let recorder = Recorder::open_observer(output.path(), 1, json!({})).unwrap();
        let run = fs::read_dir(output.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap();
        fs::create_dir(run.join("events-000001.jsonl.zst.partial")).unwrap();
        recorder.emit(
            Class::Work,
            Record {
                kind: "window",
                wall_ns: 1,
                mono_ns: 1,
                fields: json!({"outcome": "test"}),
            },
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while recorder.healthy() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!recorder.healthy());
        drop(recorder);
        let manifest: Value =
            serde_json::from_reader(File::open(run.join("run.json")).unwrap()).unwrap();
        assert_eq!(manifest["recorder_status"]["disk_failed"], true);
        assert_eq!(manifest["chunks"], json!([]));
    }

    #[test]
    fn closing_export_finalizes_a_readable_chunk() {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(root.path(), "test", json!({"schema_version": 1})).unwrap();
        recorder.emit(
            Class::Status,
            Record {
                kind: "proposal_snapshot",
                wall_ns: 9,
                mono_ns: 8,
                fields: json!({"round": 2}),
            },
        );
        drop(recorder);
        let run = root.path().join("test");
        let metadata: Value =
            serde_json::from_reader(File::open(run.join("run.json")).unwrap()).unwrap();
        assert!(metadata["ended_unix_ns"].is_number());
        let name = metadata["chunks"][0]["name"].as_str().unwrap();
        let bytes = zstd::stream::decode_all(File::open(run.join(name)).unwrap()).unwrap();
        let event: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(event["round"], 2);
        assert_eq!(event["seq"], 1);
    }

    #[test]
    fn saturated_export_accounts_for_gaps_without_waiting() {
        let (sender, receiver) = sync_channel(1);
        let recorder = Recorder {
            sender: Some(sender),
            thread: None,
            health: Arc::default(),
            _output_lock: None,
        };
        for _ in 0..3 {
            recorder.emit(
                Class::Receipt,
                Record {
                    kind: "message_received",
                    wall_ns: 1,
                    mono_ns: 2,
                    fields: json!({}),
                },
            );
        }
        assert_eq!(receiver.try_recv().unwrap().seq, 1);
        assert_eq!(recorder.health.status()["dropped"]["receipt"], 2);
        assert_eq!(recorder.health.status()["first_dropped_sequence"], 2);
        assert_eq!(recorder.health.status()["last_dropped_sequence"], 3);
    }
}
