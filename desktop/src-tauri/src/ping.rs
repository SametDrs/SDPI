use std::{net::{Ipv4Addr, SocketAddrV4}, time::Duration};
use tokio::{net::TcpStream, time::{timeout, Instant}};

pub async fn measure() -> Option<u64> {
    for address in [Ipv4Addr::new(162,159,128,233), Ipv4Addr::new(162,159,135,232)] {
        let start = Instant::now();
        if matches!(timeout(Duration::from_millis(600), TcpStream::connect(SocketAddrV4::new(address,443))).await, Ok(Ok(_))) {
            return Some(start.elapsed().as_millis() as u64);
        }
    }
    None
}
