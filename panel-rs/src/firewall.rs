use crate::config::which;
use crate::db::{Db, ProxyFull, UserRow};
use crate::proxy::is_vpn_vip;
use crate::vici::OnlineUser;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

const DNS_SHIELD_CHAIN: &str = "IKE_DNS_SHIELD";
const DNS_SHIELD_FWD_CHAIN: &str = "IKE_DNS_SHIELD_FWD";
const DNS_SHIELD_DOH_CHAIN: &str = "IKE_DNS_BLOCK_DOH";
const DNS_SHIELD_DOH_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
];
const ABUSE_CHAIN: &str = "IKE_ABUSE_GUARD";

pub fn normalize_dns_shield(val: &str) -> &'static str {
    match val.trim().to_ascii_lowercase().as_str() {
        "ads_scam" => "ads_scam",
        "family" => "family",
        _ => "off",
    }
}

pub fn dns_shield_ip(mode: &str) -> Option<&'static str> {
    match normalize_dns_shield(mode) {
        "ads_scam" => Some("94.140.14.14"),
        "family" => Some("94.140.14.15"),
        _ => None,
    }
}

pub struct FirewallManager {
    dns_lock: Mutex<Option<BTreeMap<String, String>>>,
    abuse_lock: Mutex<()>,
}

impl Default for FirewallManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallManager {
    pub fn new() -> Self {
        Self {
            dns_lock: Mutex::new(None),
            abuse_lock: Mutex::new(()),
        }
    }

    pub fn reconcile_dns_shield(
        &self,
        online: &HashMap<String, OnlineUser>,
        users: &[UserRow],
        proxies_by_id: Option<&HashMap<i64, ProxyFull>>,
        force: bool,
    ) {
        let mut desired: BTreeMap<String, String> = BTreeMap::new();
        for u in users {
            if u.is_active != 1 {
                continue;
            }
            if let (Some(pid), Some(pmap)) = (u.proxy_id, proxies_by_id) {
                if let Some(p) = pmap.get(&pid) {
                    if p.is_active == 1 {
                        continue;
                    }
                }
            }
            let Some(dns_ip) = dns_shield_ip(&u.dns_shield) else {
                continue;
            };
            let Some(u_on) = online.get(&u.username) else {
                continue;
            };
            for vip in &u_on.vips {
                if let Ok(ip) = vip.trim().parse::<Ipv4Addr>() {
                    if is_vpn_vip(&ip) {
                        desired.insert(ip.to_string(), dns_ip.to_string());
                    }
                }
            }
        }

        let mut last = self.dns_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !force && last.as_ref() == Some(&desired) {
            return;
        }
        if which("iptables").is_none() {
            *last = Some(desired);
            return;
        }

        if desired.is_empty() {
            clear_dns_shield_chain();
            *last = Some(BTreeMap::new());
            return;
        }

        // 1. NAT DNAT rules for UDP/TCP port 53 to AdGuard DNS
        let _ = run_iptables(&["-t", "nat", "-N", DNS_SHIELD_CHAIN], false);
        let _ = run_iptables(&["-t", "nat", "-F", DNS_SHIELD_CHAIN], true);

        for (vip_str, dns_ip) in &desired {
            let src = format!("{vip_str}/32");
            let dest = format!("{dns_ip}:53");
            for proto in ["udp", "tcp"] {
                let _ = run_iptables(
                    &[
                        "-t",
                        "nat",
                        "-A",
                        DNS_SHIELD_CHAIN,
                        "-s",
                        &src,
                        "-p",
                        proto,
                        "--dport",
                        "53",
                        "-j",
                        "DNAT",
                        "--to-destination",
                        &dest,
                    ],
                    true,
                );
            }
        }

        if !run_iptables_ok(&[
            "-t",
            "nat",
            "-C",
            "PREROUTING",
            "-s",
            "10.10.10.0/24",
            "-j",
            DNS_SHIELD_CHAIN,
        ]) {
            let _ = run_iptables(
                &[
                    "-t",
                    "nat",
                    "-I",
                    "PREROUTING",
                    "1",
                    "-s",
                    "10.10.10.0/24",
                    "-j",
                    DNS_SHIELD_CHAIN,
                ],
                true,
            );
        }

        // 2. Filter table REJECT rules for DoT (853) and known public DoH IPs (443)
        let _ = run_iptables(&["-N", DNS_SHIELD_DOH_CHAIN], false);
        let _ = run_iptables(&["-F", DNS_SHIELD_DOH_CHAIN], true);
        let _ = run_iptables(
            &[
                "-A",
                DNS_SHIELD_DOH_CHAIN,
                "-p",
                "tcp",
                "--dport",
                "853",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
            true,
        );
        let _ = run_iptables(
            &[
                "-A",
                DNS_SHIELD_DOH_CHAIN,
                "-p",
                "udp",
                "--dport",
                "853",
                "-j",
                "REJECT",
                "--reject-with",
                "icmp-port-unreachable",
            ],
            true,
        );
        for doh_ip in DNS_SHIELD_DOH_IPS {
            let dst = format!("{doh_ip}/32");
            let _ = run_iptables(
                &[
                    "-A",
                    DNS_SHIELD_DOH_CHAIN,
                    "-d",
                    &dst,
                    "-p",
                    "tcp",
                    "--dport",
                    "443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ],
                true,
            );
            let _ = run_iptables(
                &[
                    "-A",
                    DNS_SHIELD_DOH_CHAIN,
                    "-d",
                    &dst,
                    "-p",
                    "udp",
                    "--dport",
                    "443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp-port-unreachable",
                ],
                true,
            );
        }
        let _ = run_iptables(&["-A", DNS_SHIELD_DOH_CHAIN, "-j", "RETURN"], true);

        let _ = run_iptables(&["-N", DNS_SHIELD_FWD_CHAIN], false);
        let _ = run_iptables(&["-F", DNS_SHIELD_FWD_CHAIN], true);
        for vip_str in desired.keys() {
            let src = format!("{vip_str}/32");
            let _ = run_iptables(
                &[
                    "-A",
                    DNS_SHIELD_FWD_CHAIN,
                    "-s",
                    &src,
                    "-j",
                    DNS_SHIELD_DOH_CHAIN,
                ],
                true,
            );
        }
        let _ = run_iptables(&["-A", DNS_SHIELD_FWD_CHAIN, "-j", "RETURN"], true);

        if !run_iptables_ok(&["-C", "FORWARD", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_FWD_CHAIN])
        {
            let _ = run_iptables(
                &[
                    "-I",
                    "FORWARD",
                    "1",
                    "-s",
                    "10.10.10.0/24",
                    "-j",
                    DNS_SHIELD_FWD_CHAIN,
                ],
                true,
            );
        }

        *last = Some(desired);
    }

    pub fn cleanup_dns_shield(&self) {
        let mut last = self.dns_lock.lock().unwrap_or_else(|e| e.into_inner());
        if which("iptables").is_some() {
            clear_dns_shield_chain();
        }
        *last = Some(BTreeMap::new());
    }

    pub fn sync_abuse_protection(&self, db: &Db, enabled_opt: Option<bool>) -> (bool, String) {
        let _guard = self.abuse_lock.lock().unwrap_or_else(|e| e.into_inner());
        let enabled = enabled_opt
            .unwrap_or_else(|| db.get_system_config("abuse_protection_enabled", "1") == "1");
        if which("iptables").is_none() {
            return (false, "iptables not available".to_string());
        }

        for _ in 0..10 {
            if !run_iptables_ok(&["-D", "FORWARD", "-s", "10.10.10.0/24", "-j", ABUSE_CHAIN]) {
                break;
            }
        }

        if !enabled {
            let _ = run_iptables_quiet(&["-F", ABUSE_CHAIN]);
            let _ = run_iptables_quiet(&["-X", ABUSE_CHAIN]);
            return (true, "disabled".to_string());
        }

        let _ = run_iptables_quiet(&["-N", ABUSE_CHAIN]);
        let _ = run_iptables_quiet(&["-F", ABUSE_CHAIN]);

        if !run_iptables_ok(&[
            "-A",
            ABUSE_CHAIN,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "RETURN",
        ]) {
            let _ = run_iptables_quiet(&[
                "-A",
                ABUSE_CHAIN,
                "-m",
                "state",
                "--state",
                "ESTABLISHED,RELATED",
                "-j",
                "RETURN",
            ]);
        }

        for cidr in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ] {
            let _ = run_iptables_quiet(&["-A", ABUSE_CHAIN, "-d", cidr, "-j", "DROP"]);
        }

        let _ = run_iptables_quiet(&[
            "-A",
            ABUSE_CHAIN,
            "-p",
            "tcp",
            "--syn",
            "-m",
            "multiport",
            "--dports",
            "22,23,25,445,3389,3306,5432,6379,27017",
            "-m",
            "hashlimit",
            "--hashlimit-name",
            "ike_sens_ports",
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-above",
            "6/min",
            "--hashlimit-burst",
            "10",
            "-j",
            "DROP",
        ]);

        let _ = run_iptables_quiet(&[
            "-A",
            ABUSE_CHAIN,
            "-p",
            "tcp",
            "--syn",
            "-m",
            "hashlimit",
            "--hashlimit-name",
            "ike_syn_scan",
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-above",
            "50/sec",
            "--hashlimit-burst",
            "100",
            "-j",
            "DROP",
        ]);

        let _ = run_iptables_quiet(&[
            "-A",
            ABUSE_CHAIN,
            "-p",
            "tcp",
            "--syn",
            "-m",
            "connlimit",
            "--connlimit-above",
            "250",
            "--connlimit-mask",
            "32",
            "-j",
            "DROP",
        ]);

        let _ = run_iptables_quiet(&[
            "-A",
            ABUSE_CHAIN,
            "-p",
            "udp",
            "-m",
            "multiport",
            "!",
            "--dports",
            "53,443",
            "-m",
            "hashlimit",
            "--hashlimit-name",
            "ike_udp_flood",
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-above",
            "150/sec",
            "--hashlimit-burst",
            "300",
            "-j",
            "DROP",
        ]);

        let _ = run_iptables_quiet(&["-A", ABUSE_CHAIN, "-j", "RETURN"]);
        let _ = run_iptables_quiet(&[
            "-I",
            "FORWARD",
            "1",
            "-s",
            "10.10.10.0/24",
            "-j",
            ABUSE_CHAIN,
        ]);

        (true, "enabled".to_string())
    }
}

fn clear_dns_shield_chain() {
    for _ in 0..10 {
        if !run_iptables_ok(&[
            "-t",
            "nat",
            "-D",
            "PREROUTING",
            "-s",
            "10.10.10.0/24",
            "-j",
            DNS_SHIELD_CHAIN,
        ]) {
            break;
        }
    }
    let _ = run_iptables_quiet(&["-t", "nat", "-F", DNS_SHIELD_CHAIN]);
    let _ = run_iptables_quiet(&["-t", "nat", "-X", DNS_SHIELD_CHAIN]);

    for _ in 0..10 {
        if !run_iptables_ok(&["-D", "FORWARD", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_FWD_CHAIN]) {
            break;
        }
    }
    let _ = run_iptables_quiet(&["-F", DNS_SHIELD_FWD_CHAIN]);
    let _ = run_iptables_quiet(&["-X", DNS_SHIELD_FWD_CHAIN]);
    let _ = run_iptables_quiet(&["-F", DNS_SHIELD_DOH_CHAIN]);
    let _ = run_iptables_quiet(&["-X", DNS_SHIELD_DOH_CHAIN]);
}

fn run_iptables(args: &[&str], log_error: bool) -> Option<Output> {
    let out = Command::new("iptables").args(args).output().ok()?;
    if log_error && !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        eprintln!(
            "[!] iptables {} failed ({:?}): {err}",
            args.join(" "),
            out.status.code()
        );
    }
    Some(out)
}

fn run_iptables_ok(args: &[&str]) -> bool {
    Command::new("iptables")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_iptables_quiet(args: &[&str]) -> bool {
    run_iptables_ok(args)
}
