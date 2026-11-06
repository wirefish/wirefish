use crate::{parse::parse, selfcheck::frames};
#[test]
fn reference_outputs() {
    use crate::Opts;
    use clap::Parser;
    let reference = include_str!("../../fixtures/reference-output.txt");
    let samples = frames();
    let rows: Vec<_> = reference
        .strip_suffix('\n')
        .unwrap()
        .split("\n\n")
        .collect();
    assert_eq!(rows.len(), samples.len());
    for ((ts, raw), row) in samples.iter().zip(rows) {
        let pkt = parse::<true>(raw);
        let summary = pkt.summary(*ts);
        let (expected, layers) = row.split_once('\n').unwrap();
        assert_eq!(summary.split_once("  ").unwrap().1, expected);
        assert_eq!(pkt.layers.join("\n"), layers);
    }
    let opts = Opts::parse_from(["wirefish", "--port", "33434", "--host", "8.8.8.8"]);
    assert!(parse::<true>(&samples[11].1).matches(&opts));
    assert!(!parse::<true>(&samples[12].1).matches(&opts));
}

#[test]
fn dns_response_bounds() {
    let frame = &frames()[2].1;
    const DNS_OFFSET: usize = 42;
    let question = &frame[DNS_OFFSET + 12..];
    let response = |questions: u16, question_bytes: &[u8], records: &[&[u8]]| {
        let mut raw = frame[..DNS_OFFSET + 12].to_vec();
        raw[DNS_OFFSET + 2..DNS_OFFSET + 4].copy_from_slice(&0x8180u16.to_be_bytes());
        raw[DNS_OFFSET + 4..DNS_OFFSET + 6].copy_from_slice(&questions.to_be_bytes());
        raw[DNS_OFFSET + 6..DNS_OFFSET + 8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        raw.extend_from_slice(question_bytes);
        for record in records {
            raw.extend_from_slice(record);
        }
        let ip_len = (raw.len() - 14) as u16;
        let udp_len = ip_len - 20;
        raw[16..18].copy_from_slice(&ip_len.to_be_bytes());
        raw[38..40].copy_from_slice(&udp_len.to_be_bytes());
        parse::<true>(&raw)
    };

    let a = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    let cname = [0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12];
    let mut other_class = a;
    other_class[5] = 3;
    for (records, expected) in [
        (&[&cname[..], &a[..]][..], "answers=1.2.3.4"),
        (&[&other_class[..]][..], "answers=-"),
        (&[][..], "answers=-"),
    ] {
        let packet = response(1, question, records);
        assert!(packet.error.is_none(), "{:?}", packet.error);
        assert!(
            packet.application.ends_with(expected),
            "{}",
            packet.application
        );
    }
    let two_questions = [question, question].concat();
    let packet = response(2, &two_questions, &[&a]);
    assert!(packet.application.ends_with("answers=1.2.3.4"));
    assert!(response(1, &question[..question.len() - 1], &[])
        .error
        .is_some());

    let mut short_a = a;
    short_a[11] = 3;
    let mut looped_name = a;
    looped_name[1] = (12 + question.len()) as u8;
    for record in [&a[..5], &a[..a.len() - 1], &short_a[..], &looped_name[..]] {
        assert!(
            response(1, question, &[record]).error.is_some(),
            "{record:?}"
        );
    }
}

#[test]
#[ignore = "local release benchmark"]
fn packet_throughput() {
    use std::io::{BufReader, Read};
    use std::time::Duration;
    use std::{hint::black_box, time::Instant};

    fn cpu_time_ns() -> i64 {
        let mut ts = std::mem::MaybeUninit::uninit();
        // clock_gettime initializes ts on success.
        let ts = unsafe {
            assert_eq!(
                libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, ts.as_mut_ptr()),
                0
            );
            ts.assume_init()
        };
        ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
    }
    fn max_rss() -> i64 {
        let mut data = std::mem::MaybeUninit::uninit();
        // getrusage initializes the structure on success.
        let r = unsafe {
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, data.as_mut_ptr()), 0);
            data.assume_init()
        };
        r.ru_maxrss as i64
    }
    fn percentile(sorted: &[u128], pct: usize) -> u128 {
        let n = sorted.len();
        let pos = (n - 1) * pct;
        let (lo, rem) = (pos / 100, pos % 100);
        if rem == 0 || lo + 1 >= n {
            sorted[lo]
        } else {
            let diff = sorted[lo + 1] - sorted[lo];
            sorted[lo] + (diff * rem as u128 + 50) / 100
        }
    }
    fn measure_clock() -> (u128, u128) {
        const CLOCK_SAMPLES: usize = 100_000;
        let mut sum: u128 = 0;
        let mut tick: u128 = u128::MAX;
        for _ in 0..CLOCK_SAMPLES {
            let start = Instant::now();
            let delta = black_box(start).elapsed().as_nanos();
            sum += delta;
            if delta > 0 && delta < tick {
                tick = delta;
            }
        }
        (
            sum * 1000 / CLOCK_SAMPLES as u128,
            if tick == u128::MAX { 0 } else { tick },
        )
    }

    let baseline_rss = max_rss();
    let input = std::env::var_os("WIREFISH_INPUT");
    let paired = input.is_some();
    let (blob, entries, rounds) = if let Some(path) = input {
        let mut src = BufReader::new(std::fs::File::open(path).unwrap());
        let mut expected = std::env::var_os("WIREFISH_EXPECTED")
            .map(|p| BufReader::new(std::fs::File::open(p).unwrap()));
        let mut blob = Vec::new();
        let mut entries = Vec::new();
        let mut header = [0u8; 12];
        while src.read(&mut header[..1]).unwrap() == 1 {
            src.read_exact(&mut header[1..]).unwrap();
            let ts_ms = u64::from_le_bytes(header[..8].try_into().unwrap());
            let len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
            let ts = Duration::from_millis(ts_ms);
            let start = blob.len();
            blob.resize(start + len, 0);
            src.read_exact(&mut blob[start..start + len]).unwrap();
            if let Some(reader) = &mut expected {
                let raw = &blob[start..start + len];
                let fast = parse::<false>(raw);
                let full = parse::<true>(raw);
                let err = fast
                    .error
                    .map(|(k, w)| format!("{k}: {w}"))
                    .unwrap_or_default();
                assert_eq!(fast.error, full.error, "fast/full error mismatch");
                let summary = fast.summary(ts);
                assert_eq!(summary, full.summary(ts), "fast/full summary mismatch");
                for value in [summary, full.layers.join("\n"), err] {
                    let mut sz = [0u8; 4];
                    reader.read_exact(&mut sz).unwrap();
                    let mut bytes = vec![0; u32::from_le_bytes(sz) as usize];
                    reader.read_exact(&mut bytes).unwrap();
                    assert!(
                        value.as_bytes() == bytes,
                        "output mismatch at frame {}",
                        entries.len() + 1
                    );
                }
            }
            entries.push((ts, start, start + len));
        }
        assert!(!entries.is_empty());
        if let Some(mut reader) = expected {
            let mut tail = [0u8; 1];
            assert_eq!(reader.read(&mut tail).unwrap(), 0);
            return;
        }
        (
            blob,
            entries,
            std::env::var("WIREFISH_ROUNDS").unwrap().parse().unwrap(),
        )
    } else {
        let mut blob = Vec::new();
        let mut entries = Vec::new();
        for (ts, raw) in frames() {
            let start = blob.len();
            blob.extend_from_slice(&raw);
            entries.push((ts, start, blob.len()));
        }
        (blob, entries, 5000usize)
    };

    let warmup_ms: u64 = std::env::var("WIREFISH_WARMUP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150);
    let latency_rounds: usize = std::env::var("WIREFISH_LATENCY_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(rounds);

    fn bench_mode(
        blob: &[u8],
        entries: &[(Duration, usize, usize)],
        rounds: usize,
        paired: bool,
        warmup_ms: u64,
        latency_rounds: usize,
        baseline_rss: i64,
        mode: &str,
        mut step: impl FnMut(&[u8], Duration, usize, usize),
    ) {
        if paired {
            if warmup_ms > 0 {
                let limit = Duration::from_millis(warmup_ms);
                let wstart = Instant::now();
                for &(ts, a, b) in entries {
                    step(blob, ts, a, b);
                }
                while wstart.elapsed() < limit {
                    for &(ts, a, b) in entries {
                        step(blob, ts, a, b);
                    }
                }
            }
            let before = cpu_time_ns();
            let start = Instant::now();
            for _ in 0..rounds {
                for &(ts, a, b) in entries {
                    step(blob, ts, a, b);
                }
            }
            let elapsed = start.elapsed();
            let after = cpu_time_ns();
            let peak_rss = max_rss();
            let (clock_ps, clock_tick, p50, p95, p99) = if latency_rounds > 0 {
                let (cp, ct) = measure_clock();
                let mut lat = Vec::with_capacity(entries.len() * latency_rounds);
                for _ in 0..latency_rounds {
                    for &(ts, a, b) in entries {
                        let t0 = Instant::now();
                        step(blob, ts, a, b);
                        lat.push(t0.elapsed().as_nanos());
                    }
                }
                lat.sort_unstable();
                (
                    cp,
                    ct,
                    percentile(&lat, 50),
                    percentile(&lat, 95),
                    percentile(&lat, 99),
                )
            } else {
                (0, 0, 0, 0, 0)
            };
            println!(
                "metrics {} {} {baseline_rss} {peak_rss} {clock_ps} {clock_tick} {p50} {p95} {p99}",
                elapsed.as_nanos(),
                after - before,
            );
            return;
        }
        let mut rates = Vec::new();
        for run in 0..=5 {
            let start = Instant::now();
            for _ in 0..rounds {
                for &(ts, a, b) in entries {
                    step(blob, ts, a, b);
                }
            }
            let elapsed = start.elapsed();
            if run > 0 {
                rates.push(((entries.len() * rounds) as f64 / elapsed.as_secs_f64()) as u64);
            }
        }
        rates.sort_unstable();
        println!("{mode}: {} frames/s (median), {rates:?}", rates[2]);
    }

    let selected = std::env::var("WIREFISH_MODE").ok();
    for mode in ["parse", "summary", "verbose"] {
        if paired && selected.as_deref() != Some(mode) {
            continue;
        }
        match mode {
            "parse" => bench_mode(
                &blob,
                &entries,
                rounds,
                paired,
                warmup_ms,
                latency_rounds,
                baseline_rss,
                mode,
                |b, _, s, e| drop(black_box(parse::<false>(black_box(&b[s..e])))),
            ),
            "summary" => bench_mode(
                &blob,
                &entries,
                rounds,
                paired,
                warmup_ms,
                latency_rounds,
                baseline_rss,
                mode,
                |b, ts, s, e| {
                    drop(black_box(
                        parse::<false>(black_box(&b[s..e])).summary(black_box(ts)),
                    ))
                },
            ),
            "verbose" => bench_mode(
                &blob,
                &entries,
                rounds,
                paired,
                warmup_ms,
                latency_rounds,
                baseline_rss,
                mode,
                |b, _, s, e| {
                    drop(black_box(
                        parse::<true>(black_box(&b[s..e])).layers.join("\n"),
                    ))
                },
            ),
            _ => unreachable!(),
        }
        if paired {
            return;
        }
    }
}

#[test]
fn summary_matches_detail_for_every_prefix() {
    use chrono::{DateTime, Local};
    for (ts, raw) in frames() {
        let time: DateTime<Local> = (std::time::UNIX_EPOCH + ts).into();
        let prefix = time.format("%H:%M:%S%.3f  ").to_string();
        for end in 0..=raw.len() {
            let fast = parse::<false>(&raw[..end]);
            let full = parse::<true>(&raw[..end]);
            assert!(fast.layers.is_empty());
            assert!(fast.summary(ts).starts_with(&prefix));
            assert_eq!(fast.summary(ts), full.summary(ts));
            assert_eq!(fast.error, full.error);
            assert_eq!(fast.protocol, full.protocol);
            assert_eq!(fast.hosts, full.hosts);
            assert_eq!(fast.ports, full.ports);
            assert_eq!(fast.checksums, full.checksums);
        }
    }
}

#[test]
fn byte_formatting() {
    use crate::output::hex;
    let bytes: Vec<u8> = (0..=255).collect();
    for sep in ["", ":", " "] {
        let expected = bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(sep);
        assert_eq!(hex(&bytes, sep), expected);
    }
    let mut raw = frames()[6].1.clone();
    raw[54..61].copy_from_slice(b"\\\t\r\0\xff!\n");
    assert!(parse::<false>(&raw)
        .application
        .ends_with(r"\\\t\r\x00\xff!"));
}

#[cfg(unix)]
#[test]
fn private_new_pcap_only() {
    use clap::Parser;
    use std::{fs, io::ErrorKind, os::unix::fs::{PermissionsExt, symlink}};
    let dir = std::env::temp_dir().join(format!("wirefish-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("out.pcap");
    let link = dir.join("link.pcap");
    let mut opts = crate::Opts::parse_from(["wirefish"]);
    opts.write = Some(path.clone());
    let file = crate::writer(&opts).unwrap().unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    crate::save(&mut Some(file), &frames()[0]).unwrap();
    let before = fs::read(&path).unwrap();
    symlink(&path, &link).unwrap();
    for dest in [&path, &link] {
        opts.write = Some(dest.clone());
        assert_eq!(crate::writer(&opts).unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    fs::remove_dir_all(dir).unwrap();
}
