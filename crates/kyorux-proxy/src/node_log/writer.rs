use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

const RECORDS: usize = 256;
pub(super) const MAX_LINE: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(50);

static NEXT_WORKER: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static WORKER: usize = NEXT_WORKER.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Debug)]
pub(super) enum Destination {
    Stdout,
    Stderr,
    File {
        path: PathBuf,
        logs_dir: Option<PathBuf>,
    },
}

impl Destination {
    pub(super) fn parse(prefix: &Path, path: &str) -> Self {
        match path {
            "/dev/stdout" => Self::Stdout,
            "/dev/stderr" => Self::Stderr,
            _ => Self::File {
                path: prefix.join(path),
                logs_dir: Path::new(path)
                    .starts_with("logs")
                    .then(|| prefix.join("logs")),
            },
        }
    }

    fn open(&self) -> io::Result<File> {
        match self {
            Self::Stdout => io::stdout().as_fd().try_clone_to_owned().map(File::from),
            Self::Stderr => io::stderr().as_fd().try_clone_to_owned().map(File::from),
            Self::File { path, logs_dir } => {
                if let Some(dir) = logs_dir {
                    std::fs::create_dir_all(dir)?;
                }
                OpenOptions::new().append(true).create(true).open(path)
            }
        }
        .map_err(|error| io::Error::new(error.kind(), format!("{self:?}: {error}")))
    }
}

#[derive(Default)]
pub(super) struct Rotation(AtomicU64);

impl Rotation {
    pub(super) fn reopen(&self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

#[derive(Default)]
struct Counters {
    pending: AtomicUsize,
    dropped: AtomicU64,
}

struct Queues {
    senders: Vec<SyncSender<Vec<u8>>>,
    counters: Arc<Counters>,
}

#[derive(Clone, Default)]
pub struct Sink(Option<Arc<Queues>>);

impl Sink {
    pub(super) fn open(
        destination: Destination,
        rotation: Arc<Rotation>,
        workers: usize,
    ) -> io::Result<Self> {
        let counters = Arc::new(Counters::default());
        let mut senders = Vec::with_capacity(workers);
        for _ in 0..workers {
            let file = destination.open()?;
            let (send, receive) = mpsc::sync_channel(RECORDS);
            let dest = destination.clone();
            let rotation = rotation.clone();
            let stats = counters.clone();
            std::thread::Builder::new()
                .name("kyorux-node-log".into())
                .spawn(move || write_records(file, dest, rotation, stats, receive))?;
            senders.push(send);
        }
        Ok(Self(Some(Arc::new(Queues { senders, counters }))))
    }

    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }

    pub fn submit(&self, line: Vec<u8>) {
        let Some(queue) = &self.0 else {
            return;
        };
        if line.len() > MAX_LINE {
            queue.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let index = WORKER.with(|index| index % queue.senders.len());
        queue.counters.pending.fetch_add(1, Ordering::Relaxed);
        if queue.senders[index].try_send(line).is_err() {
            queue.counters.dropped.fetch_add(1, Ordering::Relaxed);
            queue.counters.pending.fetch_sub(1, Ordering::Release);
        }
    }

    pub fn dropped(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |queue| queue.counters.dropped.load(Ordering::Relaxed))
    }

    pub(super) fn flush(&self, until: Instant) {
        if let Some(queue) = &self.0 {
            while queue.counters.pending.load(Ordering::Acquire) > 0 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn write_records(
    file: File,
    destination: Destination,
    rotation: Arc<Rotation>,
    stats: Arc<Counters>,
    receive: Receiver<Vec<u8>>,
) {
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut generation = 0;
    loop {
        let first = receive.recv_timeout(POLL);
        let requested = rotation.0.load(Ordering::Acquire);
        if requested != generation && matches!(destination, Destination::File { .. }) {
            generation = requested;
            match destination.open() {
                Ok(file) => writer = BufWriter::with_capacity(64 * 1024, file),
                Err(error) => tracing::error!(%error, "could not reopen node log"),
            }
        }
        let line = match first {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Bound each batch so a busy writer also observes rotation requests.
        let mut count = 0;
        let mut lost = 0;
        for line in std::iter::once(line).chain(receive.try_iter().take(RECORDS - 1)) {
            count += 1;
            if writer.write_all(&line).is_err() {
                lost += 1;
            }
        }
        if writer.flush().is_err() {
            lost = count;
            // Discard the failed buffer so later batches can recover.
            let (file, _) = writer.into_parts();
            writer = BufWriter::with_capacity(64 * 1024, file);
        }
        stats.dropped.fetch_add(lost, Ordering::Relaxed);
        stats.pending.fetch_sub(count as usize, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overload_drops_without_waiting_for_consumer() {
        let counters = Arc::new(Counters::default());
        let (send, _recv) = mpsc::sync_channel(1);
        let sink = Sink(Some(Arc::new(Queues {
            senders: vec![send],
            counters,
        })));
        sink.submit(b"first\n".to_vec());
        sink.submit(b"second\n".to_vec());
        sink.submit(vec![0; MAX_LINE + 1]);
        assert_eq!(sink.dropped(), 2);
    }
}
