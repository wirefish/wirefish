use crate::Opts;
use chrono::{DateTime, Local, Timelike};
use std::time::{Duration, UNIX_EPOCH};

#[derive(Default)]
pub struct Packet {
    pub network: &'static str,
    pub endpoints: [String; 2],
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    pub protocol: &'static str,
    pub depth: usize,
    pub checksums: Vec<u16>,
    pub layers: Vec<String>,
    pub tail: String,
    pub application: String,
    pub error: Option<(&'static str, &'static str)>,
}
impl Packet {
    pub fn layer(&mut self, name: &str, value: impl std::fmt::Display) {
        self.layers.push(format!("{:width$}[{name}]  {value}", "", width = 2 * self.depth));
        if !matches!(name, "Quoted" | "Wire") { self.depth += 1; }
    }
    pub fn matches(&self, opts: &Opts) -> bool {
        opts.proto.as_deref().is_none_or(|p| p.eq_ignore_ascii_case(self.protocol))
            && opts.host.as_ref().is_none_or(|h| self.hosts.contains(h))
            && opts.port.map_or_else(|| opts.iface.is_none() || !self.ports.contains(&22), |p| self.ports.contains(&p))
    }
    pub fn summary(&self, ts: Duration) -> String {
        let time: DateTime<Local> = (UNIX_EPOCH + ts).into();
        let [src, dst] = &self.endpoints;
        format!("{:02}:{:02}:{:02}.{:03}  {:<5} {src} → {dst}   {}", time.hour(), time.minute(),
            time.second(), ts.subsec_millis(), self.network, self.tail)
    }
    pub fn report_error(&self) {
        if let Some((layer, why)) = self.error {
            eprintln!("[ERROR] {layer}: {why}");
        }
    }
}
pub fn hex(bytes: &[u8], sep: &str) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * (2 + sep.len()));
    for &b in bytes {
        if !out.is_empty() { out.push_str(sep); }
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
#[derive(Default)]
pub struct Stats(pub [usize; 5]);
impl Stats {
    pub fn add(&mut self, pkt: &Packet) {
        let index = ["TCP", "UDP", "ICMP", "ARP"].iter().position(|&p| p == pkt.protocol).unwrap_or(4);
        self.0[index] += 1;
    }
    pub fn total(&self) -> usize { self.0.iter().sum() }
    pub fn line(&self) -> String {
        let [tcp, udp, icmp, arp, other] = self.0;
        format!("captured {}  |  TCP {tcp}  UDP {udp}  ICMP {icmp}  ARP {arp}  other {other}", self.total())
    }
}
