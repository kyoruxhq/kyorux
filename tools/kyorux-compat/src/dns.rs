use std::net::Ipv4Addr;

use anyhow::Result;
use hickory_resolver::proto::{
    op::{Message, OpCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, SRV},
    },
};
use tokio::{net::UdpSocket, task::JoinHandle};

pub struct Fixture(JoinHandle<()>);

impl Drop for Fixture {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn start(address: Ipv4Addr, echo: u16) -> Result<(u16, Fixture)> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let port = socket.local_addr()?.port();
    let endpoint = Name::from_ascii("srv-endpoint.compat.test.")?;
    let task = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let Ok(request) = Message::from_vec(&buffer[..len]) else {
                continue;
            };
            let Some(query) = request.queries.first() else {
                continue;
            };
            let mut response = Message::response(request.id, OpCode::Query);
            response.add_query(query.clone());
            response.metadata.recursion_available = true;
            let name = query.name().to_ascii();
            let answer = match (name.as_str(), query.query_type()) {
                ("srv-service.compat.test." | "srv-target.compat.test.", RecordType::SRV) => {
                    Some(RData::SRV(SRV::new(0, 5, echo, endpoint.clone())))
                }
                ("srv-endpoint.compat.test.", RecordType::A) => Some(RData::A(A(address))),
                _ => None,
            };
            if let Some(answer) = answer {
                response.add_answer(Record::from_rdata(query.name().clone(), 5, answer));
            }
            if let Ok(bytes) = response.to_vec() {
                let _ = socket.send_to(&bytes, peer).await;
            }
        }
    });
    Ok((port, Fixture(task)))
}
