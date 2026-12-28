//! Prefix-local gateway lifecycle control.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use pingora_core::server::{ShutdownSignal, ShutdownSignalWatch, ShutdownWatch};
use pingora_core::services::background::BackgroundService;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{Mutex, mpsc};

use crate::reload::Reload;

const DIRECTORY: &str = ".kyorux";
const SOCKET: &str = "control";
const IO_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_DRAIN_TTL: u64 = 2_147_483;

#[derive(Deserialize, Serialize)]
pub enum ProcessCommand {
    Health,
    /// Path of the node configuration, or an empty string without one.
    Conf,
    Reload {
        conf: Option<PathBuf>,
    },
    Drain {
        ttl: u64,
        resume: bool,
    },
    Stop,
    Quit {
        wait: Duration,
        timeout: Duration,
    },
}

type Reply = std::result::Result<String, String>;

impl ProcessCommand {
    pub fn send(&self, prefix: &Path) -> Result<String> {
        let mut stream = UnixStream::connect(prefix.join(DIRECTORY).join(SOCKET))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let read_timeout = match self {
            Self::Quit { wait, timeout } => wait
                .checked_add(*timeout)
                .and_then(|total| total.checked_add(IO_TIMEOUT))
                .context("quit delay is too large")?,
            Self::Reload { .. } => Duration::from_secs(60),
            _ => IO_TIMEOUT,
        };
        stream.set_read_timeout(Some(read_timeout))?;
        serde_json::to_writer(&mut stream, self)?;
        stream.write_all(b"\n")?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line)?;
        let reply = serde_json::from_str::<Reply>(&line)?.map_err(anyhow::Error::msg)?;
        if matches!(self, Self::Quit { .. }) {
            line.clear();
            stream.read_line(&mut line)?;
            if line == "forced\n" {
                return Ok("Timeout, Kong stopped forcefully".into());
            }
        }
        Ok(reply)
    }
}

pub struct ProcessControl {
    listener: UnixListener,
    path: PathBuf,
    _lock: File,
    conf: Option<PathBuf>,
}

impl ProcessControl {
    pub fn bind(prefix: &Path, conf: Option<PathBuf>) -> Result<Self> {
        fs::create_dir_all(prefix)?;
        let dir = prefix.join(DIRECTORY);
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(&dir)?;
        ensure!(
            metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
            "{} must be a private directory",
            dir.display()
        );
        let lock = OpenOptions::new()
            .mode(0o600)
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                bail!("Kong is already running in {}", prefix.display())
            }
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let path = dir.join(SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => bail!("{} must be a socket", path.display()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path,
            _lock: lock,
            conf,
        })
    }

    pub(crate) fn service(
        &self,
        reload: Arc<Reload>,
        shutdown: mpsc::Sender<ShutdownSignal>,
        status: bool,
    ) -> Result<ProcessService> {
        Ok(ProcessService {
            listener: self.listener.try_clone()?,
            state: Arc::new(ProcessState {
                reload,
                shutdown,
                status,
                conf: self.conf.clone(),
            }),
        })
    }
}

/// Whether a gateway holds the prefix, including one that is shutting down.
pub fn is_running(prefix: &Path) -> bool {
    File::open(prefix.join(DIRECTORY).join("lock"))
        .is_ok_and(|lock| matches!(lock.try_lock(), Err(TryLockError::WouldBlock)))
}

impl Drop for ProcessControl {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) struct ProcessService {
    listener: UnixListener,
    state: Arc<ProcessState>,
}

struct ProcessState {
    reload: Arc<Reload>,
    shutdown: mpsc::Sender<ShutdownSignal>,
    status: bool,
    conf: Option<PathBuf>,
}

#[async_trait]
impl BackgroundService for ProcessService {
    async fn start(&self, _shutdown: ShutdownWatch) {
        let result = async {
            let listener = tokio::net::UnixListener::from_std(self.listener.try_clone()?)?;
            let connections = Arc::new(tokio::sync::Semaphore::new(16));
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => return Err::<(), io::Error>(error),
                };
                let state = self.state.clone();
                if let Ok(permit) = connections.clone().try_acquire_owned() {
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = state.handle(stream).await;
                    });
                }
            }
        }
        .await;
        if let Err(error) = result {
            tracing::error!(%error, "process control stopped");
        }
    }
}

impl ProcessState {
    async fn handle(&self, mut stream: tokio::net::UnixStream) -> Result<()> {
        let mut line = Vec::new();
        let mut input = tokio::io::BufReader::new((&mut stream).take(16_384));
        tokio::time::timeout(IO_TIMEOUT, input.read_until(b'\n', &mut line)).await??;
        let request: ProcessCommand = serde_json::from_slice(&line)?;
        let reply: Reply = match request {
            ProcessCommand::Health => Ok(std::process::id().to_string()),
            ProcessCommand::Conf => Ok(self
                .conf
                .as_deref()
                .map_or_else(String::new, |path| path.to_string_lossy().into_owned())),
            ProcessCommand::Reload { ref conf } => {
                if conf.is_some() && &self.conf != conf {
                    Err("reload with a different --conf requires a restart".into())
                } else {
                    let reload = self.reload.clone();
                    if tokio::task::spawn_blocking(move || reload.refresh()).await? {
                        Ok("Kong reloaded".into())
                    } else {
                        Err("could not reload declarative configuration".into())
                    }
                }
            }
            ProcessCommand::Drain { ttl, resume } => {
                if !self.status {
                    Ok("No status listeners found in configuration.".into())
                } else if !resume && ttl > MAX_DRAIN_TTL {
                    Err("Invalid drain TTL".into())
                } else {
                    self.reload.set_drain(ttl, resume);
                    let status = if resume { "ready" } else { "draining" };
                    Ok(format!("Kong's status successfully changed to '{status}'"))
                }
            }
            ProcessCommand::Stop => Ok("Kong stopped".into()),
            ProcessCommand::Quit { wait, .. } => {
                tokio::time::sleep(wait).await;
                Ok("Kong stopped (gracefully)".into())
            }
        };
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        tokio::time::timeout(IO_TIMEOUT, stream.write_all(&bytes)).await??;
        match request {
            ProcessCommand::Stop => {
                let _ = self.shutdown.try_send(ShutdownSignal::FastShutdown);
            }
            ProcessCommand::Quit { timeout, .. } => {
                let _ = self.shutdown.try_send(ShutdownSignal::GracefulTerminate);
                tokio::time::sleep(timeout).await;
                let _ = stream.write_all(b"forced\n").await;
                std::process::exit(0);
            }
            _ => {}
        }
        Ok(())
    }
}

pub(crate) struct Shutdown {
    events: Mutex<(Signal, Signal, Signal, mpsc::Receiver<ShutdownSignal>)>,
}

impl Shutdown {
    pub(crate) fn new() -> io::Result<(Self, mpsc::Sender<ShutdownSignal>)> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let _entered = runtime.enter();
        let (send, receive) = mpsc::channel(1);
        Ok((
            Self {
                events: Mutex::new((
                    signal(SignalKind::quit())?,
                    signal(SignalKind::terminate())?,
                    signal(SignalKind::interrupt())?,
                    receive,
                )),
            },
            send,
        ))
    }
}

#[async_trait]
impl ShutdownSignalWatch for Shutdown {
    async fn recv(&self) -> ShutdownSignal {
        let mut events = self.events.lock().await;
        let (quit, term, int, commands) = &mut *events;
        tokio::select! {
            _ = quit.recv() => ShutdownSignal::GracefulTerminate,
            _ = term.recv() => ShutdownSignal::GracefulTerminate,
            _ = int.recv() => ShutdownSignal::FastShutdown,
            Some(command) = commands.recv() => command,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_allows_one_gateway_and_recovers_a_stale_socket() {
        let prefix = tempfile::tempdir().unwrap();
        let control = ProcessControl::bind(prefix.path(), None).unwrap();
        assert!(ProcessControl::bind(prefix.path(), None).is_err());
        assert!(is_running(prefix.path()));
        let path = control.path.clone();
        drop(control);
        assert!(!is_running(prefix.path()));
        assert!(!path.exists());

        drop(UnixListener::bind(&path).unwrap());
        assert!(ProcessControl::bind(prefix.path(), None).is_ok());
        fs::write(&path, "other file").unwrap();
        assert!(ProcessControl::bind(prefix.path(), None).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "other file");
    }
}
