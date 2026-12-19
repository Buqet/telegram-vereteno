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
    pub fn official() -> Self {
        let map = |src: &BTreeMap<i32, Ipv4Addr>| {
            src.iter()
                .map(|(dc, ip)| (*dc, SocketAddr::from((*ip, TCP_PORT))))
                .collect()
        };
        Self {
            prod: map(default_dc_ips()),
            test: map(test_dc_ips()),
        }
    }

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
