// Darwin <net/bpf.h> uses timeval32 and four-byte record alignment.
use super::{Frame, Result};
use std::time::Duration;

fn record(data: &[u8]) -> Result<(Frame, &[u8])> {
    if data.len() < 18 {
        return Err("잘린 BPF 헤더".into());
    }
    let sec = u32::from_ne_bytes(data[0..4].try_into()?);
    let micros = u32::from_ne_bytes(data[4..8].try_into()?);
    let size = u32::from_ne_bytes(data[8..12].try_into()?) as usize;
    let original = u32::from_ne_bytes(data[12..16].try_into()?) as usize;
    let header = u16::from_ne_bytes(data[16..18].try_into()?) as usize;
    if header < 18 || size != original || size > 65535 || header + size > data.len() {
        return Err("잘못된 BPF 프레임 길이".into());
    }
    let end = header + size;
    let ts = Duration::from_secs(sec.into()) + Duration::from_micros(micros.into());
    Ok((
        (ts, data[header..end].to_vec()),
        data.get(end.next_multiple_of(4)..).unwrap_or_default(),
    ))
}

#[cfg(target_os = "macos")]
pub(super) use darwin::{receive, socket};

#[cfg(target_os = "macos")]
mod darwin {
    use super::*;
    use crate::{Ordering, STOP};
    use std::{
        fs::File,
        io::{self, Read},
        os::fd::AsRawFd,
    };

    fn device() -> io::Result<File> {
        for n in 0..256 {
            match File::open(format!("/dev/bpf{n}")) {
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) => continue,
                result => return result,
            }
        }
        Err(io::Error::from_raw_os_error(libc::EBUSY))
    }

    pub(crate) fn socket(iface: &str) -> Result<(File, usize)> {
        extern "C" fn stop(_: libc::c_int) {
            STOP.store(true, Ordering::Relaxed);
        }
        if iface.is_empty() || iface.len() >= libc::IFNAMSIZ || iface.as_bytes().contains(&0) {
            return Err("잘못된 인터페이스 이름".into());
        }
        let file = device()?;
        let fd = file.as_raw_fd();
        // BIOCSETIF takes a zero-filled ifreq with a NUL-terminated name.
        let mut request = [0u8; std::mem::size_of::<libc::ifreq>()];
        request[..iface.len()].copy_from_slice(iface.as_bytes());
        let (mut link, mut size, immediate) = (0u32, 128 * 1024u32, 1u32);
        unsafe {
            if libc::ioctl(fd, libc::BIOCSBLEN, &mut size) < 0
                || libc::ioctl(fd, libc::BIOCSETIF, request.as_ptr()) < 0
                || libc::ioctl(fd, libc::BIOCGDLT, &mut link) < 0
                || libc::ioctl(fd, libc::BIOCIMMEDIATE, &immediate) < 0
                || libc::ioctl(fd, libc::BIOCGBLEN, &mut size) < 0
                || libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t)
                    == libc::SIG_ERR
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        if link != 1 {
            return Err("Ethernet 인터페이스가 필요합니다".into());
        }
        Ok((file, size as usize))
    }

    pub(crate) fn receive(
        (mut file, size): (File, usize),
        mut consume: impl FnMut(Frame) -> Result<bool>,
    ) -> Result<()> {
        let mut buf = vec![0; size];
        let mut poll = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        while !STOP.load(Ordering::Relaxed) {
            match unsafe { libc::poll(&mut poll, 1, 100) } {
                0 => continue,
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e.into());
                }
                _ => {}
            }
            let n = match file.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            let mut data = &buf[..n];
            while !data.is_empty() {
                let (frame, rest) = record(data)?;
                if !consume(frame)? {
                    return Ok(());
                }
                data = rest;
            }
        }
        Ok(())
    }
}

#[test]
fn aligned_batch_and_truncation() {
    let mut data = vec![0; 24];
    data[4..8].copy_from_slice(&125u32.to_ne_bytes());
    data[8..12].copy_from_slice(&3u32.to_ne_bytes());
    data[12..16].copy_from_slice(&3u32.to_ne_bytes());
    data[16..18].copy_from_slice(&18u16.to_ne_bytes());
    data[18..21].copy_from_slice(b"abc");
    data.extend_from_within(..21);
    let (first, rest) = record(&data).unwrap();
    assert_eq!(first, (Duration::from_micros(125), b"abc".to_vec()));
    assert_eq!(record(rest).unwrap(), (first, &[][..]));
    assert!(record(&data[..17]).is_err());
    assert!(record(&data[..20]).is_err());
    data[12..16].copy_from_slice(&4u32.to_ne_bytes());
    assert!(record(&data).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn receive_stops_inside_batch() {
    use std::{
        fs::File,
        io::Write,
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    let (rx, mut tx) = UnixStream::pair().unwrap();
    let mut batch = vec![0; 40];
    for (i, chunk) in batch.chunks_mut(20).enumerate() {
        chunk[8..12].copy_from_slice(&2u32.to_ne_bytes());
        chunk[12..16].copy_from_slice(&2u32.to_ne_bytes());
        chunk[16..18].copy_from_slice(&18u16.to_ne_bytes());
        chunk[18] = i as u8;
    }
    tx.write_all(&batch).unwrap();
    let mut frames = Vec::new();
    receive((File::from(OwnedFd::from(rx)), 4096), |frame| {
        frames.push(frame.1);
        Ok(false)
    })
    .unwrap();
    assert_eq!(frames, [vec![0, 0]]);
}
