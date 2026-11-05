use crate::{parse::parse, Frame, Result};
use std::time::Duration;

pub fn frames() -> Vec<Frame> {
    include_str!("../../fixtures/demo.hex").lines()
        .enumerate()
        .map(|(i, s)| {
            let raw = (0..s.len()).step_by(2).map(|n| u8::from_str_radix(&s[n..n + 2], 16).unwrap()).collect();
            (Duration::from_millis(1_700_000_000_000 + i as u64 * 85), raw)
        })
        .collect()
}
pub fn run() -> Result<()> {
    let samples = frames();
    let expected = [
        "request", "reply", "example.com", "93.184.216.34,93.184.216.35", "SYN", "SYN,ACK", "GET /index",
        "200 OK", "encrypted", "id=0x0042", "seq=1", "33434", "33435", "malformed=ipv4",
    ];
    for ((_, raw), needle) in samples.iter().zip(expected) {
        let pkt = parse::<true>(raw);
        if !pkt.tail.contains(needle) { return Err(format!("자체 점검 실패: {}", pkt.tail).into()); }
        for end in 0..raw.len() { parse::<true>(&raw[..end]); }
    }
    let mut dns = samples[2].1.clone();
    dns[54..56].copy_from_slice(&[0xc0, 12]);
    if parse::<true>(&dns).error.is_none() { return Err("DNS pointer loop".into()); }
    println!("wirefish 자체 점검 통과");
    Ok(())
}

#[cfg(test)]
#[path = "../tests/reference.rs"]
mod reference;
