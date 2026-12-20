use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::OnceLock;

pub const WS_PATH: &str = "/apiws";
pub const WS_PATH_TEST: &str = "/apiws_test";

pub fn default_dc_ips() -> &'static BTreeMap<i32, Ipv4Addr> {
    static MAP: OnceLock<BTreeMap<i32, Ipv4Addr>> = OnceLock::new();
    MAP.get_or_init(|| {
        [
            (1, Ipv4Addr::new(149, 154, 175, 50)),
            (2, Ipv4Addr::new(149, 154, 167, 51)),
            (3, Ipv4Addr::new(149, 154, 175, 100)),
            (4, Ipv4Addr::new(149, 154, 167, 91)),
            (5, Ipv4Addr::new(149, 154, 171, 5)),
            (203, Ipv4Addr::new(91, 105, 192, 100)),
        ]
        .into_iter()
        .collect()
    })
}

pub fn test_dc_ips() -> &'static BTreeMap<i32, Ipv4Addr> {
    static MAP: OnceLock<BTreeMap<i32, Ipv4Addr>> = OnceLock::new();
    MAP.get_or_init(|| {
        [
            (1, Ipv4Addr::new(149, 154, 175, 10)),
            (2, Ipv4Addr::new(149, 154, 167, 40)),
            (3, Ipv4Addr::new(149, 154, 175, 117)),
        ]
        .into_iter()
        .collect()
    })
}

pub const TCP_PORT: u16 = 443;

#[derive(Debug, Clone)]
pub struct TcpTargets {
    prod: BTreeMap<i32, SocketAddr>,
    test: BTreeMap<i32, SocketAddr>,
}

impl TcpTargets {
    #[cfg(test)]
    pub fn official() -> Self {
        Self::from_ips(default_dc_ips(), test_dc_ips(), TCP_PORT)
    }

    /// Build the tables from per-DC addresses, all on the same `port`.
    pub fn from_ips(
        prod: &BTreeMap<i32, Ipv4Addr>,
        test: &BTreeMap<i32, Ipv4Addr>,
        port: u16,
    ) -> Self {
        let map = |src: &BTreeMap<i32, Ipv4Addr>| {
            src.iter()
                .map(|(dc, ip)| (*dc, SocketAddr::from((*ip, port))))
                .collect()
        };
        Self {
            prod: map(prod),
            test: map(test),
        }
    }

    #[cfg(test)]
    pub fn new(prod: BTreeMap<i32, SocketAddr>, test: BTreeMap<i32, SocketAddr>) -> Self {
        Self { prod, test }
    }

    pub fn get(&self, dc: i32, is_test: bool) -> Option<SocketAddr> {
        let table = if is_test { &self.test } else { &self.prod };
        table.get(&dc).copied()
    }
}

pub fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let dc = if dc == 203 { 2 } else { dc };
    if !is_media {
        vec![format!("kws{dc}.web.telegram.org")]
    } else {
        vec![
            format!("kws{dc}-1.web.telegram.org"),
            format!("kws{dc}.web.telegram.org"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dc203_maps_to_dc2_hosts() {
        assert_eq!(ws_domains(203, false), ws_domains(2, false));
    }

    #[test]
    fn tcp_targets_use_official_addresses_on_443() {
        let t = TcpTargets::official();
        assert_eq!(t.get(2, false), Some("149.154.167.51:443".parse().unwrap()));
        assert_eq!(
            t.get(203, false),
            Some("91.105.192.100:443".parse().unwrap())
        );
        assert_eq!(t.get(2, true), Some("149.154.167.40:443".parse().unwrap()));
    }

    #[test]
    fn tcp_targets_from_ips_use_the_given_port() {
        let prod = BTreeMap::from([(7, Ipv4Addr::new(192, 0, 2, 7))]);
        let t = TcpTargets::from_ips(&prod, &BTreeMap::new(), 8443);
        assert_eq!(t.get(7, false), Some("192.0.2.7:8443".parse().unwrap()));
        assert_eq!(t.get(7, true), None);
    }

    #[test]
    fn tcp_targets_unknown_dc_is_none() {
        let t = TcpTargets::official();
        assert_eq!(t.get(9, false), None);
        // The test environment only has DCs 1-3.
        assert_eq!(t.get(4, true), None);
    }

    #[test]
    fn media_tries_dash_one_first() {
        let d = ws_domains(4, true);
        assert_eq!(d[0], "kws4-1.web.telegram.org");
        assert_eq!(d[1], "kws4.web.telegram.org");
    }
}
