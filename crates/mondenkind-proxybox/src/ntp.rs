//! Time for the environments: a small SNTP server (RFC 4330) answering with ProxyBox's own
//! clock, which the host keeps. Environments ask it instead of the Internet, so keeping time
//! carries nothing of theirs out. Only client requests from known environments get an
//! answer; NTP's control and private modes, once used to amplify attacks, get none.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use jiff::Timestamp;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// Seconds from NTP's epoch (1900) to Unix's (1970).
const NTP_UNIX_OFFSET: i64 = 2_208_988_800;

/// The length of an NTP packet without extensions.
const PACKET: usize = 48;

/// How far ProxyBox is from a reference clock: it serves the host's clock, which keeps time
/// itself from servers of its own.
const STRATUM: u8 = 3;

/// About a microsecond, as a power of two.
const PRECISION: i8 = -20;

/// What a client may add to its error for ProxyBox's: 10 ms, as NTP's 16.16 fixed point.
const ROOT_DISPERSION: u32 = 655;

/// `at` as an NTP timestamp: seconds since 1900 (modulo 2^32, as NTP's eras go) and the
/// fraction of a second in 2^-32 parts.
fn ntp_timestamp(at: Timestamp) -> [u8; 8] {
    let seconds = (at.as_second() + NTP_UNIX_OFFSET) as u64 as u32;
    let fraction = ((u64::from(at.subsec_nanosecond() as u32) << 32) / 1_000_000_000) as u32;
    let mut out = [0; 8];
    out[..4].copy_from_slice(&seconds.to_be_bytes());
    out[4..].copy_from_slice(&fraction.to_be_bytes());
    out
}

/// The answer to `request`, received at `received` and to be sent at `sent`, when it is a
/// client's request; `None` for anything else.
pub fn answer(request: &[u8], received: Timestamp, sent: Timestamp) -> Option<[u8; PACKET]> {
    if request.len() < PACKET {
        return None;
    }
    let version = (request[0] >> 3) & 0b111;
    let mode = request[0] & 0b111;
    if mode != 3 || !(1..=4).contains(&version) {
        return None;
    }
    let mut reply = [0u8; PACKET];
    reply[0] = (version << 3) | 4; // no leap second warning, the client's version, server
    reply[1] = STRATUM;
    reply[2] = request[2]; // the client's poll interval
    reply[3] = PRECISION as u8;
    reply[8..12].copy_from_slice(&ROOT_DISPERSION.to_be_bytes());
    reply[12..16].copy_from_slice(b"LOCL");
    reply[16..24].copy_from_slice(&ntp_timestamp(received));
    reply[24..32].copy_from_slice(&request[40..48]); // the client's transmit time, as origin
    reply[32..40].copy_from_slice(&ntp_timestamp(received));
    reply[40..48].copy_from_slice(&ntp_timestamp(sent));
    Some(reply)
}

/// Answers on `socket` until it fails, to peers `known` says are environments.
pub async fn serve(
    socket: UdpSocket,
    known: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
) -> std::io::Result<()> {
    let mut buffer = [0u8; 512];
    loop {
        let (length, peer): (usize, SocketAddr) = socket.recv_from(&mut buffer).await?;
        let received = Timestamp::now();
        if !known(peer.ip()) {
            debug!(%peer, "ntp: not an environment; no answer");
            continue;
        }
        let Some(reply) = answer(&buffer[..length], received, Timestamp::now()) else {
            debug!(%peer, length, "ntp: not a client's request; no answer");
            continue;
        };
        if let Err(error) = socket.send_to(&reply, peer).await {
            warn!(%peer, %error, "ntp: could not answer");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(version: u8, mode: u8) -> [u8; PACKET] {
        let mut request = [0u8; PACKET];
        request[0] = (version << 3) | mode;
        request[2] = 6;
        request[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        request
    }

    #[test]
    fn a_clients_request_gets_the_time_and_its_own_timestamp_back() {
        let received: Timestamp = "2026-11-10T12:00:00.25Z".parse().unwrap();
        let sent: Timestamp = "2026-11-10T12:00:00.5Z".parse().unwrap();
        let reply = answer(&request(4, 3), received, sent).unwrap();
        assert_eq!(reply[0], (4 << 3) | 4);
        assert_eq!(reply[1], STRATUM);
        assert_eq!(reply[2], 6);
        assert_eq!(&reply[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
        // 2026-11-10T12:00:00Z is 1_794_312_000 after 1970; a quarter and a half second.
        let seconds = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        assert_eq!(seconds(32), (1_794_312_000i64 + NTP_UNIX_OFFSET) as u32);
        assert_eq!(seconds(36), 1 << 30);
        assert_eq!(seconds(40), (1_794_312_000i64 + NTP_UNIX_OFFSET) as u32);
        assert_eq!(seconds(44), 1 << 31);
        // Version 3 clients are answered in version 3.
        assert_eq!(
            answer(&request(3, 3), received, sent).unwrap()[0],
            (3 << 3) | 4
        );
    }

    #[test]
    fn nothing_but_a_clients_request_is_answered() {
        let now = Timestamp::now();
        for (version, mode) in [(4, 4), (4, 1), (2, 6), (2, 7), (0, 3), (5, 3)] {
            assert!(
                answer(&request(version, mode), now, now).is_none(),
                "{version} {mode}"
            );
        }
        assert!(answer(&request(4, 3)[..47], now, now).is_none());
        // Extensions after the header do not change the answer, nor its size.
        let mut long = request(4, 3).to_vec();
        long.extend_from_slice(&[0; 20]);
        assert_eq!(answer(&long, now, now).unwrap().len(), PACKET);
    }

    #[tokio::test]
    async fn only_environments_are_answered_over_udp() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let known: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> =
            Arc::new(|ip: IpAddr| ip.is_loopback());
        tokio::spawn(serve(server, known));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&request(4, 3), address).await.unwrap();
        let mut buffer = [0u8; 512];
        let (length, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(length, PACKET);
        let seconds = u32::from_be_bytes(buffer[40..44].try_into().unwrap());
        let now = (Timestamp::now().as_second() + NTP_UNIX_OFFSET) as u32;
        assert!(now.abs_diff(seconds) <= 2, "{now} {seconds}");

        // A stranger gets silence.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(serve(server, Arc::new(|_| false)));
        client.send_to(&request(4, 3), address).await.unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                client.recv_from(&mut buffer)
            )
            .await
            .is_err()
        );
    }
}
