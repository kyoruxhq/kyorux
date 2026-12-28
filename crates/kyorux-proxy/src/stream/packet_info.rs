//! Preserve the received destination address when a UDP listener binds a wildcard.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt::{Ipv4PacketInfo, Ipv6RecvPacketInfo},
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

pub(super) fn configure(
    socket: &socket2::Socket,
    addr: SocketAddr,
    ipv6only: bool,
) -> io::Result<()> {
    if addr.is_ipv6() {
        setsockopt(socket, Ipv6RecvPacketInfo, &true)?;
    }
    if addr.is_ipv4() || !ipv6only {
        setsockopt(socket, Ipv4PacketInfo, &true)?;
    }
    Ok(())
}

pub(super) async fn receive(
    socket: &UdpSocket,
    local: SocketAddr,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    if !local.ip().is_unspecified() {
        let (size, peer) = socket.recv_from(buffer).await?;
        return Ok((size, peer, local));
    }
    socket
        .async_io(Interest::READABLE, || {
            let mut io = [IoSliceMut::new(buffer)];
            let mut control = nix::cmsg_space!(in_pktinfo, in6_pktinfo);
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut io,
                Some(&mut control),
                MsgFlags::empty(),
            )?;
            let peer = message
                .address
                .and_then(|addr| {
                    addr.as_sockaddr_in()
                        .copied()
                        .map(SocketAddr::from)
                        .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
                })
                .ok_or(io::ErrorKind::InvalidData)?;
            let mut destination = local;
            for info in message.cmsgs()? {
                match info {
                    ControlMessageOwned::Ipv4PacketInfo(info) => {
                        let ip = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
                        destination = SocketAddr::new(ip.into(), local.port());
                    }
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                        let scope = if ip.is_unicast_link_local() {
                            info.ipi6_ifindex
                        } else {
                            0
                        };
                        destination = SocketAddrV6::new(ip, local.port(), 0, scope).into();
                    }
                    _ => {}
                }
            }
            Ok((message.bytes, peer, destination))
        })
        .await
}

pub(super) async fn reply(
    socket: &UdpSocket,
    local: SocketAddr,
    peer: SocketAddr,
    data: &[u8],
) -> io::Result<usize> {
    let bound = socket.local_addr()?;
    if !bound.ip().is_unspecified() || local.ip().is_unspecified() || local.ip().is_multicast() {
        return socket.send_to(data, peer).await;
    }
    let peer = SockaddrStorage::from(peer);
    socket
        .async_io(Interest::WRITABLE, || {
            let data = [IoSlice::new(data)];
            let fd = socket.as_raw_fd();
            let size = match local {
                SocketAddr::V4(addr) => {
                    let info = in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: in_addr {
                            s_addr: u32::from_ne_bytes(addr.ip().octets()),
                        },
                        ipi_addr: in_addr { s_addr: 0 },
                    };
                    sendmsg(
                        fd,
                        &data,
                        &[ControlMessage::Ipv4PacketInfo(&info)],
                        MsgFlags::empty(),
                        Some(&peer),
                    )?
                }
                SocketAddr::V6(addr) => {
                    let info = in6_pktinfo {
                        ipi6_addr: in6_addr {
                            s6_addr: addr.ip().octets(),
                        },
                        ipi6_ifindex: addr.scope_id(),
                    };
                    sendmsg(
                        fd,
                        &data,
                        &[ControlMessage::Ipv6PacketInfo(&info)],
                        MsgFlags::empty(),
                        Some(&peer),
                    )?
                }
            };
            Ok(size)
        })
        .await
}
