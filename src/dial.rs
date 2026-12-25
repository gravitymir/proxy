//! Исходящее соединение: сначала IPv4, потом IPv6, с пределом на каждый адрес.
//!
//! `TcpStream::connect` перебирает адреса в порядке системы, обычно IPv6 первым,
//! и ждёт каждый ~21 с. Когда IPv6 в сети есть только на бумаге, сайты с
//! IPv6-адресом (crates.io, jsdelivr) из-за этого «зависали».

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

/// Сколько ждать один адрес, если за ним есть ещё.
const PER_ADDR: Duration = Duration::from_secs(4);

/// Подключается к "host:port".
pub async fn connect(target: &str) -> io::Result<TcpStream> {
    try_all(order(lookup_host(target).await?.collect())).await
}

/// IPv4 вперёд; внутри семейства порядок DNS сохраняется.
fn order(mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addrs.sort_by_key(SocketAddr::is_ipv6);
    addrs
}

async fn try_all(addrs: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "у имени нет адресов");
    let count = addrs.len();
    for (i, addr) in addrs.into_iter().enumerate() {
        let attempt = TcpStream::connect(addr);
        // Последний (или единственный) адрес ждём сколько даёт система.
        let result = if i + 1 == count {
            attempt.await
        } else {
            timeout(PER_ADDR, attempt)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, format!("{addr} не отвечает"))))
        };
        match result {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[test]
    fn ipv4_goes_first() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            order(vec![a("[2606::1]:443"), a("1.1.1.1:443"), a("[2606::2]:443"), a("1.0.0.1:443")]),
            vec![a("1.1.1.1:443"), a("1.0.0.1:443"), a("[2606::1]:443"), a("[2606::2]:443")]
        );
    }

    /// Молчащий адрес не должен держать соединение дольше предела.
    #[tokio::test]
    async fn silent_address_is_skipped() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        let start = Instant::now();
        // 192.0.2.0/24 — адреса для документации, на них никто не отвечает.
        let s = try_all(vec!["192.0.2.1:9".parse().unwrap(), live]).await.unwrap();
        assert_eq!(s.peer_addr().unwrap(), live);
        assert!(start.elapsed() < Duration::from_secs(6));
    }

    #[tokio::test]
    async fn literal_addresses_work() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        connect(&l.local_addr().unwrap().to_string()).await.unwrap();
        if let Ok(l6) = TcpListener::bind("[::1]:0").await {
            connect(&l6.local_addr().unwrap().to_string()).await.unwrap();
        }
    }
}
