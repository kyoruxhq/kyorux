//! Prebind listeners for handoff to Pingora.

use std::net::{SocketAddr, ToSocketAddrs};
use std::os::fd::IntoRawFd;
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use pingora_core::apps::ServerApp;
use pingora_core::server::{Fds, ListenFds, ShutdownWatch};
use pingora_core::services::{Service, listening};
use socket2::{Domain, Socket, Type};

use crate::Listener;

pub(super) struct Worker<A> {
    service: listening::Service<A>,
    sockets: Vec<(String, Socket)>,
}

impl<A> Worker<A> {
    pub(super) fn local_addrs(&self) -> impl Iterator<Item = anyhow::Result<SocketAddr>> {
        self.sockets.iter().map(|(_, socket)| {
            socket
                .local_addr()?
                .as_socket()
                .context("expected TCP address")
        })
    }
}

pub(super) fn bind<A>(
    services: Vec<listening::Service<A>>,
    listeners: &[Listener],
) -> anyhow::Result<Vec<Worker<A>>> {
    let mut workers: Vec<_> = services
        .into_iter()
        .map(|service| Worker {
            service,
            sockets: Vec::new(),
        })
        .collect();
    for listener in listeners {
        let address = &listener.address;
        // The fd table maps one address to exactly one listener.
        anyhow::ensure!(
            !workers[0].sockets.iter().any(|(key, _)| key == address),
            "duplicate listener {address}"
        );
        // Resolve names and port zero once for the whole group.
        let mut addr = address
            .to_socket_addrs()?
            .next()
            .context("no listen address")?;
        for (i, worker) in workers.iter_mut().enumerate() {
            let socket = bind_socket(addr, listener).with_context(|| format!("binding {addr}"))?;
            if i == 0 {
                addr = socket
                    .local_addr()?
                    .as_socket()
                    .context("expected TCP address")?;
            }
            worker.sockets.push((address.clone(), socket));
        }
    }
    Ok(workers)
}

// Like nginx, `reuseport` lets any process with the flag share the address.
pub(super) fn bind_socket(addr: SocketAddr, listener: &Listener) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(listener.ipv6_only.unwrap_or(true))?;
    }
    socket.set_reuse_port(listener.reuseport)?;
    socket.bind(&addr.into())?;
    socket.listen(listener.backlog.unwrap_or(65_535))?;
    Ok(socket)
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> Service for Worker<A> {
    fn name(&self) -> &str {
        self.service.name()
    }

    fn threads(&self) -> Option<usize> {
        self.service.threads()
    }

    async fn start_service(&mut self, _: Option<ListenFds>, shutdown: ShutdownWatch, tasks: usize) {
        // Pingora's server-wide descriptor table is keyed only by address.
        // Give each service its own table so each descriptor is consumed
        // exactly once by Pingora's listener, including for HTTPS.
        let mut fds = Fds::new();
        for (address, socket) in self.sockets.drain(..) {
            fds.add(address, socket.into_raw_fd());
        }
        self.service
            .start_service(Some(Arc::new(fds.into())), shutdown, tasks)
            .await;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn ipv6_listener_leaves_the_ipv4_wildcard_available_by_default() {
        let listener = Listener {
            address: "[::]:0".into(),
            ..Listener::default()
        };
        assert_eq!(listener.tcp_options().ipv6_only, Some(true));
        let v6 = bind_socket(listener.address.parse().unwrap(), &listener).unwrap();
        let port = v6.local_addr().unwrap().as_socket().unwrap().port();
        assert!(v6.only_v6().unwrap());
        assert!(bind_socket(SocketAddr::from(([0, 0, 0, 0], port)), &Listener::default()).is_ok());

        let dual_stack = Listener {
            ipv6_only: Some(false),
            ..listener
        };
        assert_eq!(dual_stack.tcp_options().ipv6_only, Some(false));
        let socket = bind_socket(dual_stack.address.parse().unwrap(), &dual_stack).unwrap();
        assert!(!socket.only_v6().unwrap());
    }

    #[test]
    fn reuseport_lets_a_second_gateway_share_the_address() {
        let shared = Listener {
            reuseport: true,
            ..Listener::default()
        };
        let first = bind_socket("127.0.0.1:0".parse().unwrap(), &shared).unwrap();
        let addr = first.local_addr().unwrap().as_socket().unwrap();
        let second = bind_socket(addr, &shared).unwrap();
        assert_eq!(second.local_addr().unwrap().as_socket(), Some(addr));
        assert_eq!(
            bind_socket(addr, &Listener::default()).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
    }
}
