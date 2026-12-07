use crate::luks2::Fido2Token;
use crate::p256::SecretKey;
use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const CTAPHID_PING: u8 = 0x01;
const CTAPHID_INIT: u8 = 0x06;
const CTAPHID_CBOR: u8 = 0x10;
const CTAPHID_CANCEL: u8 = 0x11;
const CTAPHID_KEEPALIVE: u8 = 0x3B;
const CTAPHID_ERROR: u8 = 0x3F;

const CTAPHID_BROADCAST_CID: u32 = 0xFFFF_FFFF;
const CTAPHID_PACKET_SIZE: usize = 64;
const CTAPHID_INIT_PAYLOAD_MAX: usize = 57;
const CTAPHID_CONT_PAYLOAD_MAX: usize = 59;
const CTAPHID_CAPABILITY_CBOR: u8 = 0x04;
const CTAPHID_KEEPALIVE_UPNEEDED: u8 = 0x02;

const CTAP2_CMD_GET_ASSERTION: u8 = 0x02;
const CTAP2_CMD_GET_INFO: u8 = 0x04;
const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;

const CTAP2_PIN_SUBCMD_GET_KEY_AGREEMENT: u64 = 0x02;
const CTAP2_PIN_SUBCMD_GET_PIN_TOKEN: u64 = 0x05;
const CTAP2_PIN_SUBCMD_GET_PIN_UV_AUTH_TOKEN_USING_PIN_WITH_PERMS: u64 = 0x09;
const CTAP2_PIN_PERM_GA: u64 = 0x02;

const CTAP1_ERR_INVALID_PARAMETER: u8 = 0x02;
const CTAP2_ERR_INVALID_CREDENTIAL: u8 = 0x22;
const CTAP2_ERR_INVALID_SUBCOMMAND: u8 = 0x27;
const CTAP2_ERR_UNSUPPORTED_OPTION: u8 = 0x2B;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
const CTAP2_ERR_PIN_REQUIRED: u8 = 0x36;

const MAX_CBOR_DEPTH: usize = 16;

// Linux hidraw ioctls on x86_64/generic Linux:
// HIDIOCGRDESCSIZE = _IOR('H', 0x01, int)
const HIDIOCGRDESCSIZE: u64 = 0x8004_4801;
// HIDIOCGRDESC = _IOR('H', 0x02, struct hidraw_report_descriptor { __u32 size; __u8 value[4096]; })
const HIDIOCGRDESC: u64 = 0x9004_4802;

#[repr(C)]
struct HidrawReportDescriptor {
    size: u32,
    value: [u8; 4096],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

impl CborValue {
    fn major_type(&self) -> u8 {
        match self {
            Self::Unsigned(_) => 0,
            Self::Negative(_) => 1,
            Self::Bytes(_) => 2,
            Self::Text(_) => 3,
            Self::Array(_) => 4,
            Self::Map(_) => 5,
            Self::Bool(_) | Self::Null => 7,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
        let m = major << 5;
        if val <= 23 {
            out.push(m | (val as u8));
        } else if val <= u8::MAX as u64 {
            out.push(m | 24);
            out.push(val as u8);
        } else if val <= u16::MAX as u64 {
            out.push(m | 25);
            out.extend_from_slice(&(val as u16).to_be_bytes());
        } else if val <= u32::MAX as u64 {
            out.push(m | 26);
            out.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            out.push(m | 27);
            out.extend_from_slice(&val.to_be_bytes());
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unsigned(v) => Self::encode_head(out, 0, *v),
            Self::Negative(v) => {
                // Negative CBOR integer encodes -1 - n where n >= 0.
                let n = if *v < 0 {
                    (-1i128 - (*v as i128)) as u64
                } else {
                    0
                };
                Self::encode_head(out, 1, n);
            }
            Self::Bytes(b) => {
                Self::encode_head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                Self::encode_head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Array(items) => {
                Self::encode_head(out, 4, items.len() as u64);
                for item in items {
                    item.encode_into(out);
                }
            }
            Self::Map(entries) => {
                Self::encode_head(out, 5, entries.len() as u64);
                let mut encoded_entries: Vec<(u8, Vec<u8>, Vec<u8>)> = entries
                    .iter()
                    .map(|(k, v)| (k.major_type(), k.encode(), v.encode()))
                    .collect();
                // CTAP2 canonical CBOR order: major type ascending, key byte len ascending, lexical byte order.
                encoded_entries.sort_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| a.1.len().cmp(&b.1.len()))
                        .then_with(|| a.1.cmp(&b.1))
                });
                for (_, k_bytes, v_bytes) in encoded_entries {
                    out.extend_from_slice(&k_bytes);
                    out.extend_from_slice(&v_bytes);
                }
            }
            Self::Bool(false) => out.push(0xF4),
            Self::Bool(true) => out.push(0xF5),
            Self::Null => out.push(0xF6),
        }
    }

    pub fn decode(input: &[u8]) -> io::Result<(Self, usize)> {
        Self::decode_depth(input, 0)
    }

    pub fn decode_exact(input: &[u8]) -> io::Result<Self> {
        let (val, used) = Self::decode(input)?;
        if used != input.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes after CBOR item",
            ));
        }
        Ok(val)
    }

    fn decode_head(input: &[u8]) -> io::Result<(u8, u8, u64, usize)> {
        let &initial = input
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty CBOR input"))?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        if ai <= 23 {
            Ok((major, ai, ai as u64, 1))
        } else if ai == 24 {
            let &b = input
                .get(1)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated CBOR u8"))?;
            Ok((major, ai, b as u64, 2))
        } else if ai == 25 {
            if input.len() < 3 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated CBOR u16",
                ));
            }
            let v = u16::from_be_bytes([input[1], input[2]]) as u64;
            Ok((major, ai, v, 3))
        } else if ai == 26 {
            if input.len() < 5 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated CBOR u32",
                ));
            }
            let v = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as u64;
            Ok((major, ai, v, 5))
        } else if ai == 27 {
            if input.len() < 9 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated CBOR u64",
                ));
            }
            let v = u64::from_be_bytes(input[1..9].try_into().unwrap());
            Ok((major, ai, v, 9))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported CBOR additional info {ai}"),
            ))
        }
    }

    fn decode_depth(input: &[u8], depth: usize) -> io::Result<(Self, usize)> {
        if depth > MAX_CBOR_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CBOR nesting depth exceeded",
            ));
        }

        let (major, ai, arg, mut offset) = Self::decode_head(input)?;
        match major {
            0 => Ok((Self::Unsigned(arg), offset)),
            1 => {
                let neg = -1i128 - (arg as i128);
                let val = i64::try_from(neg).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR negative integer overflow")
                })?;
                Ok((Self::Negative(val), offset))
            }
            2 => {
                let len = usize::try_from(arg).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR byte string too large")
                })?;
                let end = offset.checked_add(len).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR byte length overflow")
                })?;
                if end > input.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated CBOR byte string",
                    ));
                }
                Ok((Self::Bytes(input[offset..end].to_vec()), end))
            }
            3 => {
                let len = usize::try_from(arg).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR text string too large")
                })?;
                let end = offset.checked_add(len).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR text length overflow")
                })?;
                if end > input.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated CBOR text string",
                    ));
                }
                let s = std::str::from_utf8(&input[offset..end])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("UTF-8: {e}")))?
                    .to_string();
                Ok((Self::Text(s), end))
            }
            4 => {
                let count = usize::try_from(arg).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR array too large")
                })?;
                if count > input.len().saturating_sub(offset) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated CBOR array",
                    ));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let (item, used) = Self::decode_depth(&input[offset..], depth + 1)?;
                    offset += used;
                    items.push(item);
                }
                Ok((Self::Array(items), offset))
            }
            5 => {
                let count = usize::try_from(arg).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "CBOR map too large")
                })?;
                if count.saturating_mul(2) > input.len().saturating_sub(offset) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated CBOR map",
                    ));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let (k, k_used) = Self::decode_depth(&input[offset..], depth + 1)?;
                    offset += k_used;
                    let (v, v_used) = Self::decode_depth(&input[offset..], depth + 1)?;
                    offset += v_used;
                    entries.push((k, v));
                }
                Ok((Self::Map(entries), offset))
            }
            6 => {
                // Skip semantic tag and decode tagged value.
                let (val, used) = Self::decode_depth(&input[offset..], depth + 1)?;
                Ok((val, offset + used))
            }
            7 => match ai {
                20 => Ok((Self::Bool(false), offset)),
                21 => Ok((Self::Bool(true), offset)),
                22 | 23 => Ok((Self::Null, offset)),
                _ => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported CBOR simple value ai={ai}"),
                )),
            },
            _ => unreachable!(),
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn map_get_int(&self, key: i64) -> Option<&CborValue> {
        let entries = self.as_map()?;
        for (k, v) in entries {
            let matched = match (k, key >= 0) {
                (Self::Unsigned(u), true) => *u == key as u64,
                (Self::Negative(n), false) => *n == key,
                _ => false,
            };
            if matched {
                return Some(v);
            }
        }
        None
    }

    pub fn map_get_str(&self, key: &str) -> Option<&CborValue> {
        let entries = self.as_map()?;
        for (k, v) in entries {
            if let Self::Text(s) = k
                && s == key
            {
                return Some(v);
            }
        }
        None
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(u) => Some(*u),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(u) => i64::try_from(*u).ok(),
            Self::Negative(n) => Some(*n),
            _ => None,
        }
    }
}

/// Checks whether a USB/HID report descriptor advertises FIDO Alliance Usage Page `0xF1D0`
/// and Usage `0x01` (CTAPHID / U2F).
pub fn is_fido2_report_descriptor(desc: &[u8]) -> bool {
    let mut i = 0usize;
    let mut usage_page: u32 = 0;
    let mut local_usages: Vec<u32> = Vec::new();

    while i < desc.len() {
        let prefix = desc[i];
        if prefix == 0xFE {
            // Long item: [0xFE, data_size, long_item_tag, data...]
            if i + 3 > desc.len() {
                return false;
            }
            let data_size = desc[i + 1] as usize;
            let next = i + 3 + data_size;
            if next > desc.len() {
                return false;
            }
            i = next;
            continue;
        }

        let size_code = prefix & 0x03;
        let data_size = match size_code {
            0 => 0usize,
            1 => 1usize,
            2 => 2usize,
            _ => 4usize,
        };
        if i + 1 + data_size > desc.len() {
            return false;
        }

        let mut val = 0u32;
        for j in 0..data_size {
            val |= (desc[i + 1 + j] as u32) << (j * 8);
        }

        let kind = (prefix >> 2) & 0x03;
        let tag = (prefix >> 4) & 0x0F;

        match (kind, tag) {
            // Global: Usage Page
            (1, 0) => usage_page = val,
            // Local: Usage
            (2, 0) => local_usages.push(val),
            // Main: Collection (Application = 0x01)
            (0, 10) => {
                if val == 0x01 && usage_page == 0xF1D0 && local_usages.contains(&0x01) {
                    return true;
                }
                local_usages.clear();
            }
            // Any other Main item clears Local item state table
            (0, _) => local_usages.clear(),
            _ => {}
        }

        i += 1 + data_size;
    }

    false
}

fn read_hidraw_report_descriptor(sysfs_entry: &Path, dev_path: &Path) -> Option<Vec<u8>> {
    let sysfs_desc = sysfs_entry.join("device/report_descriptor");
    if let Ok(bytes) = fs::read(sysfs_desc)
        && !bytes.is_empty()
    {
        return Some(bytes);
    }

    let file = File::open(dev_path).ok()?;
    let fd = file.as_raw_fd();
    let mut size: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, HIDIOCGRDESCSIZE as _, &mut size as *mut libc::c_int) };
    if rc < 0 || size <= 0 || size as usize > 4096 {
        return None;
    }

    let mut desc = HidrawReportDescriptor {
        size: size as u32,
        value: [0u8; 4096],
    };
    let rc = unsafe {
        libc::ioctl(
            fd,
            HIDIOCGRDESC as _,
            &mut desc as *mut HidrawReportDescriptor,
        )
    };
    if rc < 0 {
        return None;
    }
    let actual_len = (desc.size as usize).min(4096);
    Some(desc.value[..actual_len].to_vec())
}

fn scan_fido2_hidraw_devices() -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir("/sys/class/hidraw") else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();

    let mut found = Vec::new();
    for name in names {
        let sysfs_path = Path::new("/sys/class/hidraw").join(&name);
        let dev_path = Path::new("/dev").join(&name);
        if !dev_path.exists() {
            continue;
        }
        if let Some(desc) = read_hidraw_report_descriptor(&sysfs_path, &dev_path)
            && is_fido2_report_descriptor(&desc)
        {
            found.push(dev_path);
        }
    }
    found
}

pub fn find_fido2_devices(timeout: Duration) -> Vec<PathBuf> {
    let deadline = Instant::now() + timeout;
    let mut backoff_ms = 2u64;
    loop {
        let devs = scan_fido2_hidraw_devices();
        let now = Instant::now();
        if !devs.is_empty() || now >= deadline {
            return devs;
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }
}

pub trait CtapTransport {
    fn ctap_cbor(
        &mut self,
        cmd: u8,
        payload: &[u8],
        on_touch_required: &mut dyn FnMut(),
    ) -> io::Result<(u8, Vec<u8>)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecheckResult {
    Matched,
    NoMatch,
    Unsupported,
}

#[derive(Debug)]
pub enum Fido2UnlockResult {
    Unlocked(Zeroizing<Vec<u8>>),
    WrongKey,
    Cancelled,
}

pub struct HidrawTransport {
    file: File,
    cid: u32,
    cancel: Option<Arc<AtomicBool>>,
}

impl HidrawTransport {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut transport = Self {
            file,
            cid: CTAPHID_BROADCAST_CID,
            cancel: None,
        };
        transport.init_channel()?;
        Ok(transport)
    }

    pub fn open_cancellable(path: &Path, cancel: Arc<AtomicBool>) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut transport = Self {
            file,
            cid: CTAPHID_BROADCAST_CID,
            cancel: Some(cancel),
        };
        transport.init_channel()?;
        Ok(transport)
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn write_packet(&mut self, pkt: &[u8; CTAPHID_PACKET_SIZE]) -> io::Result<()> {
        let mut out = [0u8; CTAPHID_PACKET_SIZE + 1];
        out[0] = 0x00; // HID report ID
        out[1..].copy_from_slice(pkt);
        self.file.write_all(&out)?;
        self.file.flush()
    }

    fn read_packet(&mut self, timeout_ms: i32) -> io::Result<[u8; CTAPHID_PACKET_SIZE]> {
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for FIDO2 device response",
                ));
            }
            let mut pkt = [0u8; CTAPHID_PACKET_SIZE];
            let n = self.file.read(&mut pkt)?;
            if n != CTAPHID_PACKET_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short CTAPHID packet ({n} bytes)"),
                ));
            }
            return Ok(pkt);
        }
    }

    fn send_message(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> io::Result<()> {
        if payload.len() > 7609 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CTAPHID payload exceeds maximum size",
            ));
        }
        let mut pkt = [0u8; CTAPHID_PACKET_SIZE];
        pkt[0..4].copy_from_slice(&cid.to_be_bytes());
        pkt[4] = cmd | 0x80;
        let len_u16 = payload.len() as u16;
        pkt[5..7].copy_from_slice(&len_u16.to_be_bytes());

        let first_chunk = payload.len().min(CTAPHID_INIT_PAYLOAD_MAX);
        pkt[7..7 + first_chunk].copy_from_slice(&payload[..first_chunk]);
        self.write_packet(&pkt)?;

        let mut offset = first_chunk;
        let mut seq = 0u8;
        while offset < payload.len() {
            let mut cont = [0u8; CTAPHID_PACKET_SIZE];
            cont[0..4].copy_from_slice(&cid.to_be_bytes());
            cont[4] = seq;
            let chunk = (payload.len() - offset).min(CTAPHID_CONT_PAYLOAD_MAX);
            cont[5..5 + chunk].copy_from_slice(&payload[offset..offset + chunk]);
            self.write_packet(&cont)?;
            offset += chunk;
            seq = seq.wrapping_add(1);
        }
        Ok(())
    }

    fn recv_message(
        &mut self,
        cid: u32,
        timeout: Duration,
        on_touch_required: &mut dyn FnMut(),
    ) -> io::Result<(u8, Vec<u8>)> {
        let deadline = Instant::now() + timeout;
        let mut touch_notified = false;

        let (resp_cmd, total_len, mut buf) = loop {
            if self.is_cancelled() {
                if cid != CTAPHID_BROADCAST_CID {
                    let _ = self.send_message(cid, CTAPHID_CANCEL, &[]);
                }
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "FIDO2 operation cancelled",
                ));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for FIDO2 device",
                ));
            }
            let pkt = match self.read_packet(rem.as_millis().min(100) as i32) {
                Ok(pkt) => pkt,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    if self.is_cancelled() {
                        if cid != CTAPHID_BROADCAST_CID {
                            let _ = self.send_message(cid, CTAPHID_CANCEL, &[]);
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "FIDO2 operation cancelled",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let pkt_cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            if pkt_cid != cid {
                continue;
            }
            if pkt[4] & 0x80 == 0 {
                // Ignore stray continuation packets while waiting for init packet.
                continue;
            }
            let cmd = pkt[4] & 0x7F;
            let len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            if cmd == CTAPHID_KEEPALIVE {
                if len >= 1 && pkt[7] == CTAPHID_KEEPALIVE_UPNEEDED && !touch_notified {
                    touch_notified = true;
                    on_touch_required();
                }
                continue;
            }
            if cmd == CTAPHID_ERROR {
                let code = if len >= 1 { pkt[7] } else { 0 };
                return Err(io::Error::other(format!(
                    "CTAPHID transport error 0x{code:02x}"
                )));
            }
            let first = len.min(CTAPHID_INIT_PAYLOAD_MAX);
            let mut data = Vec::with_capacity(len);
            data.extend_from_slice(&pkt[7..7 + first]);
            break (cmd, len, data);
        };

        let mut expected_seq = 0u8;
        while buf.len() < total_len {
            if self.is_cancelled() {
                if cid != CTAPHID_BROADCAST_CID {
                    let _ = self.send_message(cid, CTAPHID_CANCEL, &[]);
                }
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "FIDO2 operation cancelled",
                ));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out reading FIDO2 continuation packet",
                ));
            }
            let pkt = match self.read_packet(rem.as_millis().min(100) as i32) {
                Ok(pkt) => pkt,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(e) => return Err(e),
            };
            let pkt_cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            if pkt_cid != cid {
                continue;
            }
            if pkt[4] & 0x80 != 0 {
                let cmd = pkt[4] & 0x7F;
                if cmd == CTAPHID_KEEPALIVE {
                    continue;
                }
                if cmd == CTAPHID_ERROR {
                    let code = pkt[7];
                    return Err(io::Error::other(format!(
                        "CTAPHID transport error 0x{code:02x}"
                    )));
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected CTAPHID init packet during message reassembly",
                ));
            }
            if pkt[4] != expected_seq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "CTAPHID sequence mismatch: expected {}, got {}",
                        expected_seq, pkt[4]
                    ),
                ));
            }
            let need = (total_len - buf.len()).min(CTAPHID_CONT_PAYLOAD_MAX);
            buf.extend_from_slice(&pkt[5..5 + need]);
            expected_seq = expected_seq.wrapping_add(1);
        }

        Ok((resp_cmd, buf))
    }

    fn init_channel(&mut self) -> io::Result<()> {
        let mut nonce = [0x42u8; 8];
        if let Ok(mut f) = File::open("/dev/urandom") {
            let _ = f.read_exact(&mut nonce);
        }
        self.send_message(CTAPHID_BROADCAST_CID, CTAPHID_INIT, &nonce)?;
        let mut noop = || {};
        let (cmd, data) =
            self.recv_message(CTAPHID_BROADCAST_CID, Duration::from_secs(3), &mut noop)?;
        if cmd != CTAPHID_INIT || data.len() < 17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid CTAPHID_INIT response",
            ));
        }
        if data[..8] != nonce {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CTAPHID_INIT nonce mismatch",
            ));
        }
        let cid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let caps = data[16];
        if caps & CTAPHID_CAPABILITY_CBOR == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FIDO2 device does not advertise CTAP2 CBOR capability",
            ));
        }
        self.cid = cid;
        Ok(())
    }
}

impl CtapTransport for HidrawTransport {
    fn ctap_cbor(
        &mut self,
        cmd: u8,
        payload: &[u8],
        on_touch_required: &mut dyn FnMut(),
    ) -> io::Result<(u8, Vec<u8>)> {
        let mut msg = Vec::with_capacity(1 + payload.len());
        msg.push(cmd);
        msg.extend_from_slice(payload);

        self.send_message(self.cid, CTAPHID_CBOR, &msg)?;
        let (resp_cmd, data) =
            self.recv_message(self.cid, Duration::from_secs(30), on_touch_required)?;
        if resp_cmd == CTAPHID_PING {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected CTAPHID_PING response",
            ));
        }
        if resp_cmd != CTAPHID_CBOR || data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid CTAPHID_CBOR response",
            ));
        }
        Ok((data[0], data[1..].to_vec()))
    }
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    if !plaintext.len().is_multiple_of(16) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AES-256-CBC plaintext is not a multiple of 16 bytes",
        ));
    }
    let cipher = Aes256::new_from_slice(key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut out = Vec::with_capacity(plaintext.len());
    let mut prev = *iv;
    for chunk in plaintext.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block((&mut block).into());
        out.extend_from_slice(&block);
        prev = block;
    }
    Ok(out)
}

fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AES-256-CBC ciphertext is not a non-empty multiple of 16 bytes",
        ));
    }
    let cipher = Aes256::new_from_slice(key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = *iv;
    for &chunk in ciphertext.as_chunks::<16>().0 {
        let mut block = chunk;
        cipher.decrypt_block((&mut block).into());
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        out.extend_from_slice(&block);
        prev = chunk;
    }
    Ok(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Single-block (32-byte) HKDF-SHA256 (Extract + Expand) for CTAP2 PIN/UV protocol 2.
fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut prk = Zeroizing::new(hmac_sha256(salt, ikm));
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&*prk).expect("HMAC accepts 32-byte key");
    mac.update(info);
    mac.update(&[0x01]);
    prk.zeroize();
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn random_iv16() -> [u8; 16] {
    let mut iv = [0u8; 16];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut iv);
    }
    iv
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinUvProtocol {
    V1,
    V2,
}

impl PinUvProtocol {
    fn as_u64(self) -> u64 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

struct PinUvState {
    protocol: PinUvProtocol,
    hmac_key: Zeroizing<[u8; 32]>,
    aes_key: Zeroizing<[u8; 32]>,
}

impl PinUvState {
    fn new(protocol: PinUvProtocol, ecdh_shared_x: &[u8; 32]) -> Self {
        match protocol {
            PinUvProtocol::V1 => {
                let shared: Zeroizing<[u8; 32]> =
                    Zeroizing::new(Sha256::digest(ecdh_shared_x).into());
                Self {
                    protocol,
                    hmac_key: shared.clone(),
                    aes_key: shared,
                }
            }
            PinUvProtocol::V2 => {
                let zero_salt = [0u8; 32];
                let hmac_key = hkdf_sha256_32(&zero_salt, ecdh_shared_x, b"CTAP2 HMAC key");
                let aes_key = hkdf_sha256_32(&zero_salt, ecdh_shared_x, b"CTAP2 AES key");
                Self {
                    protocol,
                    hmac_key,
                    aes_key,
                }
            }
        }
    }

    fn encrypt(&self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        match self.protocol {
            PinUvProtocol::V1 => aes256_cbc_encrypt(&self.aes_key, &[0u8; 16], plaintext),
            PinUvProtocol::V2 => {
                let iv = random_iv16();
                let mut ct = aes256_cbc_encrypt(&self.aes_key, &iv, plaintext)?;
                let mut out = Vec::with_capacity(16 + ct.len());
                out.extend_from_slice(&iv);
                out.append(&mut ct);
                Ok(out)
            }
        }
    }

    fn decrypt(&self, ciphertext: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.protocol {
            PinUvProtocol::V1 => aes256_cbc_decrypt(&self.aes_key, &[0u8; 16], ciphertext),
            PinUvProtocol::V2 => {
                if ciphertext.len() < 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CTAP2 v2 ciphertext too short",
                    ));
                }
                let iv: [u8; 16] = ciphertext[..16].try_into().unwrap();
                aes256_cbc_decrypt(&self.aes_key, &iv, &ciphertext[16..])
            }
        }
    }

    fn authenticate_with_key(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let tag = hmac_sha256(key, msg);
        match self.protocol {
            PinUvProtocol::V1 => tag[..16].to_vec(),
            PinUvProtocol::V2 => tag.to_vec(),
        }
    }

    fn authenticate_shared(&self, msg: &[u8]) -> Vec<u8> {
        self.authenticate_with_key(&*self.hmac_key, msg)
    }
}

fn cose_key_p256(x: &[u8; 32], y: &[u8; 32]) -> CborValue {
    CborValue::Map(vec![
        (CborValue::Unsigned(1), CborValue::Unsigned(2)), // kty: EC2
        (CborValue::Unsigned(3), CborValue::Negative(-25)), // alg: ECDH-ES+HKDF-256
        (CborValue::Negative(-1), CborValue::Unsigned(1)), // crv: P-256
        (CborValue::Negative(-2), CborValue::Bytes(x.to_vec())),
        (CborValue::Negative(-3), CborValue::Bytes(y.to_vec())),
    ])
}

fn parse_cose_key_p256(val: &CborValue) -> io::Result<([u8; 32], [u8; 32])> {
    let kty = val.map_get_int(1).and_then(|v| v.as_i64());
    let crv = val.map_get_int(-1).and_then(|v| v.as_i64());
    if kty != Some(2) || crv != Some(1) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "authenticator keyAgreement is not a P-256 EC2 COSE_Key",
        ));
    }
    let x_slice = val
        .map_get_int(-2)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing COSE_Key x"))?;
    let y_slice = val
        .map_get_int(-3)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing COSE_Key y"))?;

    let x: [u8; 32] = x_slice
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid COSE_Key x length"))?;
    let y: [u8; 32] = y_slice
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid COSE_Key y length"))?;
    Ok((x, y))
}

fn ctap_cbor_checked<T: CtapTransport>(
    transport: &mut T,
    cmd: u8,
    req: Option<&CborValue>,
    on_touch_required: &mut dyn FnMut(),
) -> io::Result<CborValue> {
    let payload = req.map(CborValue::encode).unwrap_or_default();
    let (status, body) = transport.ctap_cbor(cmd, &payload, on_touch_required)?;
    if status != 0x00 {
        return Err(io::Error::other(format!(
            "CTAP2 command 0x{cmd:02x} failed with status 0x{status:02x}"
        )));
    }
    CborValue::decode_exact(&body)
}

fn select_protocol(info: &CborValue) -> io::Result<PinUvProtocol> {
    let extensions = info
        .map_get_int(2)
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "FIDO2 authenticator does not advertise extensions",
            )
        })?;
    let has_hmac_secret = extensions
        .iter()
        .any(|v| matches!(v, CborValue::Text(s) if s == "hmac-secret"));
    if !has_hmac_secret {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FIDO2 authenticator does not support hmac-secret",
        ));
    }

    if let Some(protos) = info.map_get_int(6).and_then(|v| v.as_array()) {
        if protos.iter().any(|v| v.as_u64() == Some(2)) {
            return Ok(PinUvProtocol::V2);
        }
        if protos.iter().any(|v| v.as_u64() == Some(1)) {
            return Ok(PinUvProtocol::V1);
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "FIDO2 authenticator supports neither PIN/UV protocol 1 nor 2",
        ));
    }
    Ok(PinUvProtocol::V1)
}

fn obtain_pin_token<T: CtapTransport>(
    transport: &mut T,
    proto: &PinUvState,
    platform_cose: &CborValue,
    rp_id: &str,
    pin: &[u8],
    on_touch_required: &mut dyn FnMut(),
) -> io::Result<Zeroizing<Vec<u8>>> {
    let pin_digest = Sha256::digest(pin);
    let pin_hash_enc = proto.encrypt(&pin_digest[..16])?;

    let req_perms = CborValue::Map(vec![
        (
            CborValue::Unsigned(1),
            CborValue::Unsigned(proto.protocol.as_u64()),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Unsigned(CTAP2_PIN_SUBCMD_GET_PIN_UV_AUTH_TOKEN_USING_PIN_WITH_PERMS),
        ),
        (CborValue::Unsigned(3), platform_cose.clone()),
        (
            CborValue::Unsigned(6),
            CborValue::Bytes(pin_hash_enc.clone()),
        ),
        (
            CborValue::Unsigned(9),
            CborValue::Unsigned(CTAP2_PIN_PERM_GA),
        ),
        (CborValue::Unsigned(10), CborValue::Text(rp_id.to_string())),
    ]);

    let (status, body) =
        transport.ctap_cbor(CTAP2_CMD_CLIENT_PIN, &req_perms.encode(), on_touch_required)?;

    let resp = if status == 0x00 {
        CborValue::decode_exact(&body)?
    } else if status == CTAP2_ERR_INVALID_SUBCOMMAND || status == CTAP1_ERR_INVALID_PARAMETER {
        let req_legacy = CborValue::Map(vec![
            (
                CborValue::Unsigned(1),
                CborValue::Unsigned(proto.protocol.as_u64()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Unsigned(CTAP2_PIN_SUBCMD_GET_PIN_TOKEN),
            ),
            (CborValue::Unsigned(3), platform_cose.clone()),
            (CborValue::Unsigned(6), CborValue::Bytes(pin_hash_enc)),
        ]);
        ctap_cbor_checked(
            transport,
            CTAP2_CMD_CLIENT_PIN,
            Some(&req_legacy),
            on_touch_required,
        )?
    } else {
        return Err(io::Error::other(format!(
            "CTAP2 ClientPIN failed with status 0x{status:02x}"
        )));
    };

    let enc_token = resp
        .map_get_int(2)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing pinUvAuthToken in ClientPIN response",
            )
        })?;
    proto.decrypt(enc_token)
}

fn extract_hmac_secret_bytes(auth_data: &[u8]) -> io::Result<Vec<u8>> {
    if auth_data.len() < 37 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CTAP2 authData shorter than 37 bytes",
        ));
    }
    let flags = auth_data[32];
    let mut pos = 37usize;

    if flags & 0x40 != 0 {
        if pos + 18 > auth_data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated attestedCredentialData in authData",
            ));
        }
        let cred_len = u16::from_be_bytes([auth_data[pos + 16], auth_data[pos + 17]]) as usize;
        pos = pos
            .checked_add(18 + cred_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cred_len overflow"))?;
        if pos >= auth_data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated credentialPublicKey in authData",
            ));
        }
        let (_, pubkey_used) = CborValue::decode(&auth_data[pos..])?;
        pos += pubkey_used;
    }

    if flags & 0x80 == 0 || pos >= auth_data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FIDO2 assertion response has no extension data",
        ));
    }

    let (ext_val, _) = CborValue::decode(&auth_data[pos..])?;
    let secret_enc = ext_val
        .map_get_str("hmac-secret")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "FIDO2 assertion missing hmac-secret output",
            )
        })?;
    Ok(secret_enc.to_vec())
}

pub fn precheck_credential_with_transport<T: CtapTransport>(
    transport: &mut T,
    token: &Fido2Token,
) -> io::Result<PrecheckResult> {
    let client_data_hash: [u8; 32] = Sha256::digest(b"rooster-fido2-precheck").into();
    let allow_list = CborValue::Array(vec![CborValue::Map(vec![
        (
            CborValue::Text("type".to_string()),
            CborValue::Text("public-key".to_string()),
        ),
        (
            CborValue::Text("id".to_string()),
            CborValue::Bytes(token.credential.clone()),
        ),
    ])]);
    let options = CborValue::Map(vec![(
        CborValue::Text("up".to_string()),
        CborValue::Bool(false),
    )]);
    let req = CborValue::Map(vec![
        (CborValue::Unsigned(1), CborValue::Text(token.rp.clone())),
        (
            CborValue::Unsigned(2),
            CborValue::Bytes(client_data_hash.to_vec()),
        ),
        (CborValue::Unsigned(3), allow_list),
        (CborValue::Unsigned(5), options),
    ]);

    let mut noop = || {};
    let (status, _) = transport.ctap_cbor(CTAP2_CMD_GET_ASSERTION, &req.encode(), &mut noop)?;
    match status {
        0x00 | CTAP2_ERR_PIN_REQUIRED => Ok(PrecheckResult::Matched),
        CTAP2_ERR_NO_CREDENTIALS | CTAP2_ERR_INVALID_CREDENTIAL => Ok(PrecheckResult::NoMatch),
        CTAP2_ERR_UNSUPPORTED_OPTION | CTAP1_ERR_INVALID_PARAMETER => {
            Ok(PrecheckResult::Unsupported)
        }
        _ => Ok(PrecheckResult::Unsupported),
    }
}

pub fn precheck_credential(dev_path: &Path, token: &Fido2Token) -> io::Result<PrecheckResult> {
    let mut transport = HidrawTransport::open(dev_path)?;
    let mut noop = || {};
    let info = ctap_cbor_checked(&mut transport, CTAP2_CMD_GET_INFO, None, &mut noop)?;
    let _ = select_protocol(&info)?;
    precheck_credential_with_transport(&mut transport, token)
}

pub fn unlock_token_with_transport_checked<T: CtapTransport>(
    transport: &mut T,
    token: &Fido2Token,
    get_pin: &mut dyn FnMut() -> io::Result<Zeroizing<String>>,
    on_touch_required: &mut dyn FnMut(),
) -> io::Result<Fido2UnlockResult> {
    if token.salt.len() != 32 && token.salt.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid systemd-fido2 salt length: {} (expected 32 or 64)",
                token.salt.len()
            ),
        ));
    }

    // 1. authenticatorGetInfo
    let info = match ctap_cbor_checked(transport, CTAP2_CMD_GET_INFO, None, on_touch_required) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            return Ok(Fido2UnlockResult::Cancelled);
        }
        Err(e) => return Err(e),
    };
    let protocol = select_protocol(&info)?;

    // 2. Silent credential pre-check before requesting PIN or touch.
    match precheck_credential_with_transport(transport, token) {
        Ok(PrecheckResult::NoMatch) => return Ok(Fido2UnlockResult::WrongKey),
        Ok(PrecheckResult::Matched | PrecheckResult::Unsupported) => {}
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            return Ok(Fido2UnlockResult::Cancelled);
        }
        Err(e) => return Err(e),
    }

    // 3. authenticatorClientPIN(getKeyAgreement)
    let ka_req = CborValue::Map(vec![
        (
            CborValue::Unsigned(1),
            CborValue::Unsigned(protocol.as_u64()),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Unsigned(CTAP2_PIN_SUBCMD_GET_KEY_AGREEMENT),
        ),
    ]);
    let ka_resp = match ctap_cbor_checked(
        transport,
        CTAP2_CMD_CLIENT_PIN,
        Some(&ka_req),
        on_touch_required,
    ) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            return Ok(Fido2UnlockResult::Cancelled);
        }
        Err(e) => return Err(e),
    };
    let auth_cose = ka_resp.map_get_int(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing keyAgreement in ClientPIN response",
        )
    })?;
    let (auth_x, auth_y) = parse_cose_key_p256(auth_cose)?;

    let sk = SecretKey::generate()?;
    let (plat_x, plat_y) = sk.public_key()?;
    let platform_cose = cose_key_p256(&plat_x, &plat_y);
    let ecdh_shared_x = sk.ecdh(&auth_x, &auth_y)?;
    let proto_state = PinUvState::new(protocol, &ecdh_shared_x);

    // 4. Obtain PIN token if PIN is required by token metadata.
    let pin_uv_auth_token = if token.client_pin_required {
        let pin = match get_pin() {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                return Ok(Fido2UnlockResult::Cancelled);
            }
            Err(e) => return Err(e),
        };
        match obtain_pin_token(
            transport,
            &proto_state,
            &platform_cose,
            &token.rp,
            pin.as_bytes(),
            on_touch_required,
        ) {
            Ok(tok) => Some(tok),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                return Ok(Fido2UnlockResult::Cancelled);
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    // 5. authenticatorGetAssertion with hmac-secret extension.
    let client_data_hash: [u8; 32] = Sha256::digest(b"rooster-fido2-unlock").into();
    let salt_enc = proto_state.encrypt(&token.salt)?;
    let salt_auth = proto_state.authenticate_shared(&salt_enc);

    let mut hmac_ext_entries = vec![
        (CborValue::Unsigned(1), platform_cose),
        (CborValue::Unsigned(2), CborValue::Bytes(salt_enc)),
        (CborValue::Unsigned(3), CborValue::Bytes(salt_auth)),
    ];
    if protocol == PinUvProtocol::V2 {
        hmac_ext_entries.push((CborValue::Unsigned(4), CborValue::Unsigned(2)));
    }
    let extensions = CborValue::Map(vec![(
        CborValue::Text("hmac-secret".to_string()),
        CborValue::Map(hmac_ext_entries),
    )]);

    let allow_list = CborValue::Array(vec![CborValue::Map(vec![
        (
            CborValue::Text("type".to_string()),
            CborValue::Text("public-key".to_string()),
        ),
        (
            CborValue::Text("id".to_string()),
            CborValue::Bytes(token.credential.clone()),
        ),
    ])]);

    let mut option_entries = vec![(
        CborValue::Text("up".to_string()),
        CborValue::Bool(token.up_required),
    )];
    if pin_uv_auth_token.is_none()
        && let Some(uv) = token.uv_required
    {
        option_entries.push((CborValue::Text("uv".to_string()), CborValue::Bool(uv)));
    }

    let mut ga_entries = vec![
        (CborValue::Unsigned(1), CborValue::Text(token.rp.clone())),
        (
            CborValue::Unsigned(2),
            CborValue::Bytes(client_data_hash.to_vec()),
        ),
        (CborValue::Unsigned(3), allow_list),
        (CborValue::Unsigned(4), extensions),
        (CborValue::Unsigned(5), CborValue::Map(option_entries)),
    ];
    if let Some(ref pin_tok) = pin_uv_auth_token {
        let auth_param = proto_state.authenticate_with_key(pin_tok, &client_data_hash);
        ga_entries.push((CborValue::Unsigned(6), CborValue::Bytes(auth_param)));
        ga_entries.push((
            CborValue::Unsigned(7),
            CborValue::Unsigned(protocol.as_u64()),
        ));
    }

    let ga_resp = match ctap_cbor_checked(
        transport,
        CTAP2_CMD_GET_ASSERTION,
        Some(&CborValue::Map(ga_entries)),
        on_touch_required,
    ) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            return Ok(Fido2UnlockResult::Cancelled);
        }
        Err(e) => return Err(e),
    };

    let auth_data = ga_resp
        .map_get_int(2)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing authData in CTAP2 GetAssertion response",
            )
        })?;

    let enc_secret = extract_hmac_secret_bytes(auth_data)?;
    let mut secret = proto_state.decrypt(&enc_secret)?;
    if secret.len() > 32 && token.salt.len() == 32 {
        secret.truncate(32);
    }
    Ok(Fido2UnlockResult::Unlocked(secret))
}

#[cfg(test)]
pub fn unlock_token_with_transport<T: CtapTransport>(
    transport: &mut T,
    token: &Fido2Token,
    get_pin: &mut dyn FnMut() -> io::Result<Zeroizing<String>>,
    on_touch_required: &mut dyn FnMut(),
) -> io::Result<Zeroizing<Vec<u8>>> {
    match unlock_token_with_transport_checked(transport, token, get_pin, on_touch_required)? {
        Fido2UnlockResult::Unlocked(secret) => Ok(secret),
        Fido2UnlockResult::WrongKey => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "FIDO2 key does not hold matching credential",
        )),
        Fido2UnlockResult::Cancelled => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "FIDO2 operation cancelled",
        )),
    }
}

pub fn unlock_token_cancellable(
    dev_path: &Path,
    token: &Fido2Token,
    cancel: Arc<AtomicBool>,
    get_pin: &mut dyn FnMut() -> io::Result<Zeroizing<String>>,
    on_touch_required: &mut dyn FnMut(),
) -> io::Result<Fido2UnlockResult> {
    if cancel.load(Ordering::Acquire) {
        return Ok(Fido2UnlockResult::Cancelled);
    }
    let mut transport = match HidrawTransport::open_cancellable(dev_path, cancel) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            return Ok(Fido2UnlockResult::Cancelled);
        }
        Err(e) => return Err(e),
    };
    unlock_token_with_transport_checked(&mut transport, token, get_pin, on_touch_required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_roundtrip_and_canonical_map_ordering() {
        let map = CborValue::Map(vec![
            (CborValue::Text("up".to_string()), CborValue::Bool(true)),
            (CborValue::Negative(-1), CborValue::Unsigned(1)),
            (CborValue::Unsigned(1), CborValue::Unsigned(2)),
            (CborValue::Unsigned(24), CborValue::Null),
            (
                CborValue::Text("a".to_string()),
                CborValue::Array(vec![
                    CborValue::Bytes(vec![1, 2, 3]),
                    CborValue::Bool(false),
                ]),
            ),
        ]);

        let encoded = map.encode();
        let decoded = CborValue::decode_exact(&encoded).unwrap();
        let entries = decoded.as_map().unwrap();
        // Canonical CTAP2 order:
        // Unsigned(1) [0x01], Unsigned(24) [0x18 0x18], Negative(-1) [0x20], Text("a"), Text("up")
        assert_eq!(entries[0].0, CborValue::Unsigned(1));
        assert_eq!(entries[1].0, CborValue::Unsigned(24));
        assert_eq!(entries[2].0, CborValue::Negative(-1));
        assert_eq!(entries[3].0, CborValue::Text("a".to_string()));
        assert_eq!(entries[4].0, CborValue::Text("up".to_string()));
    }

    #[test]
    fn detects_fido2_hid_report_descriptors() {
        // Standard FIDO U2F / CTAPHID report descriptor
        let fido_desc = [
            0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
            0x09, 0x01, // Usage (U2F HID)
            0xA1, 0x01, // Collection (Application)
            0x09, 0x20, // Usage (Input Report Data)
            0xC0, // End Collection
        ];
        assert!(is_fido2_report_descriptor(&fido_desc));

        // Keyboard HID descriptor (Generic Desktop 0x01, Keyboard 0x06)
        let kbd_desc = [
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x06, // Usage (Keyboard)
            0xA1, 0x01, // Collection (Application)
            0xC0,
        ];
        assert!(!is_fido2_report_descriptor(&kbd_desc));

        // Truncated descriptor
        assert!(!is_fido2_report_descriptor(&[0x06, 0xD0]));
    }

    struct MockAuthenticator {
        sk: SecretKey,
        supported_protos: Vec<u64>,
        supports_pin_with_perms: bool,
        expected_pin: Option<Vec<u8>>,
        expected_credential: Vec<u8>,
        expected_salt: Vec<u8>,
        expected_rp: String,
        hmac_output: Vec<u8>,
        include_at_in_auth_data: bool,
        saw_pin_with_perms: bool,
        saw_legacy_pin_token: bool,
        precheck_status_override: Option<u8>,
    }

    impl MockAuthenticator {
        fn new(supported_protos: Vec<u64>, supports_pin_with_perms: bool) -> Self {
            let d = [
                0x3b, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
                0xef, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                0xdd, 0xee, 0xff, 0x01,
            ];
            Self {
                sk: SecretKey::from_bytes(&d).unwrap(),
                supported_protos,
                supports_pin_with_perms,
                expected_pin: None,
                expected_credential: vec![1, 2, 3, 4],
                expected_salt: vec![0x55; 32],
                expected_rp: "io.systemd.cryptsetup".to_string(),
                hmac_output: (0..32u8)
                    .map(|i| i.wrapping_mul(3).wrapping_add(7))
                    .collect(),
                include_at_in_auth_data: false,
                saw_pin_with_perms: false,
                saw_legacy_pin_token: false,
                precheck_status_override: None,
            }
        }
    }

    impl CtapTransport for MockAuthenticator {
        fn ctap_cbor(
            &mut self,
            cmd: u8,
            payload: &[u8],
            on_touch_required: &mut dyn FnMut(),
        ) -> io::Result<(u8, Vec<u8>)> {
            match cmd {
                CTAP2_CMD_GET_INFO => {
                    let protos: Vec<CborValue> = self
                        .supported_protos
                        .iter()
                        .map(|&p| CborValue::Unsigned(p))
                        .collect();
                    let info = CborValue::Map(vec![
                        (
                            CborValue::Unsigned(1),
                            CborValue::Array(vec![CborValue::Text("FIDO_2_0".to_string())]),
                        ),
                        (
                            CborValue::Unsigned(2),
                            CborValue::Array(vec![CborValue::Text("hmac-secret".to_string())]),
                        ),
                        (CborValue::Unsigned(6), CborValue::Array(protos)),
                    ]);
                    Ok((0x00, info.encode()))
                }
                CTAP2_CMD_CLIENT_PIN => {
                    let req = CborValue::decode_exact(payload)?;
                    let proto_num = req.map_get_int(1).unwrap().as_u64().unwrap();
                    let proto_enum = if proto_num == 2 {
                        PinUvProtocol::V2
                    } else {
                        PinUvProtocol::V1
                    };
                    let subcmd = req.map_get_int(2).unwrap().as_u64().unwrap();
                    match subcmd {
                        CTAP2_PIN_SUBCMD_GET_KEY_AGREEMENT => {
                            let (ax, ay) = self.sk.public_key()?;
                            let resp = CborValue::Map(vec![(
                                CborValue::Unsigned(1),
                                cose_key_p256(&ax, &ay),
                            )]);
                            Ok((0x00, resp.encode()))
                        }
                        CTAP2_PIN_SUBCMD_GET_PIN_UV_AUTH_TOKEN_USING_PIN_WITH_PERMS => {
                            self.saw_pin_with_perms = true;
                            if !self.supports_pin_with_perms {
                                return Ok((CTAP2_ERR_INVALID_SUBCOMMAND, Vec::new()));
                            }
                            let plat_cose = req.map_get_int(3).unwrap();
                            let (px, py) = parse_cose_key_p256(plat_cose)?;
                            let shared_x = self.sk.ecdh(&px, &py)?;
                            let state = PinUvState::new(proto_enum, &shared_x);
                            let pin_hash_enc = req.map_get_int(6).unwrap().as_bytes().unwrap();
                            let pin_hash = state.decrypt(pin_hash_enc)?;
                            let exp_hash = Sha256::digest(self.expected_pin.as_ref().unwrap());
                            assert_eq!(&pin_hash[..16], &exp_hash[..16]);
                            assert_eq!(
                                req.map_get_int(9).unwrap().as_u64(),
                                Some(CTAP2_PIN_PERM_GA)
                            );
                            assert_eq!(
                                req.map_get_int(10),
                                Some(&CborValue::Text(self.expected_rp.clone()))
                            );

                            let pin_tok = vec![0x99u8; 32];
                            let enc_tok = state.encrypt(&pin_tok)?;
                            let resp = CborValue::Map(vec![(
                                CborValue::Unsigned(2),
                                CborValue::Bytes(enc_tok),
                            )]);
                            Ok((0x00, resp.encode()))
                        }
                        CTAP2_PIN_SUBCMD_GET_PIN_TOKEN => {
                            self.saw_legacy_pin_token = true;
                            let plat_cose = req.map_get_int(3).unwrap();
                            let (px, py) = parse_cose_key_p256(plat_cose)?;
                            let shared_x = self.sk.ecdh(&px, &py)?;
                            let state = PinUvState::new(proto_enum, &shared_x);
                            let pin_hash_enc = req.map_get_int(6).unwrap().as_bytes().unwrap();
                            let pin_hash = state.decrypt(pin_hash_enc)?;
                            let exp_hash = Sha256::digest(self.expected_pin.as_ref().unwrap());
                            assert_eq!(&pin_hash[..16], &exp_hash[..16]);

                            let pin_tok = vec![0x99u8; 32];
                            let enc_tok = state.encrypt(&pin_tok)?;
                            let resp = CborValue::Map(vec![(
                                CborValue::Unsigned(2),
                                CborValue::Bytes(enc_tok),
                            )]);
                            Ok((0x00, resp.encode()))
                        }
                        other => panic!("unexpected subcmd {other}"),
                    }
                }
                CTAP2_CMD_GET_ASSERTION => {
                    let req = CborValue::decode_exact(payload)?;
                    assert_eq!(
                        req.map_get_int(1),
                        Some(&CborValue::Text(self.expected_rp.clone()))
                    );
                    let allow = req.map_get_int(3).unwrap().as_array().unwrap();
                    let cred_id = allow[0].map_get_str("id").unwrap().as_bytes().unwrap();

                    // Silent pre-check has up=false and no extensions (map key 4).
                    let is_precheck = req.map_get_int(4).is_none()
                        && req.map_get_int(5).and_then(|o| o.map_get_str("up"))
                            == Some(&CborValue::Bool(false));
                    if is_precheck {
                        if let Some(status) = self.precheck_status_override {
                            return Ok((status, Vec::new()));
                        }
                        if cred_id != self.expected_credential.as_slice() {
                            return Ok((CTAP2_ERR_NO_CREDENTIALS, Vec::new()));
                        }
                        if self.expected_pin.is_some() {
                            return Ok((CTAP2_ERR_PIN_REQUIRED, Vec::new()));
                        }
                        return Ok((0x00, Vec::new()));
                    }

                    on_touch_required();
                    assert_eq!(cred_id, self.expected_credential.as_slice());

                    let exts = req.map_get_int(4).unwrap();
                    let hmac_ext = exts.map_get_str("hmac-secret").unwrap();
                    let plat_cose = hmac_ext.map_get_int(1).unwrap();
                    let salt_enc = hmac_ext.map_get_int(2).unwrap().as_bytes().unwrap();
                    let salt_auth = hmac_ext.map_get_int(3).unwrap().as_bytes().unwrap();
                    let proto_enum = if hmac_ext.map_get_int(4).and_then(|v| v.as_u64()) == Some(2)
                    {
                        PinUvProtocol::V2
                    } else {
                        PinUvProtocol::V1
                    };

                    let (px, py) = parse_cose_key_p256(plat_cose)?;
                    let shared_x = self.sk.ecdh(&px, &py)?;
                    let state = PinUvState::new(proto_enum, &shared_x);
                    assert_eq!(salt_auth, state.authenticate_shared(salt_enc).as_slice());
                    let dec_salt = state.decrypt(salt_enc)?;
                    assert_eq!(dec_salt.as_slice(), self.expected_salt.as_slice());

                    if let Some(ref _pin) = self.expected_pin {
                        let pin_tok = [0x99u8; 32];
                        let client_data_hash = req.map_get_int(2).unwrap().as_bytes().unwrap();
                        let auth_param = req.map_get_int(6).unwrap().as_bytes().unwrap();
                        assert_eq!(
                            auth_param,
                            state
                                .authenticate_with_key(&pin_tok, client_data_hash)
                                .as_slice()
                        );
                    }

                    let enc_output = state.encrypt(&self.hmac_output)?;
                    let ext_map = CborValue::Map(vec![(
                        CborValue::Text("hmac-secret".to_string()),
                        CborValue::Bytes(enc_output),
                    )]);

                    let mut auth_data = Vec::new();
                    auth_data.extend_from_slice(&[0xAAu8; 32]); // rpIdHash
                    let flags = 0x01
                        | 0x80
                        | if self.include_at_in_auth_data {
                            0x40
                        } else {
                            0
                        };
                    auth_data.push(flags);
                    auth_data.extend_from_slice(&1u32.to_be_bytes()); // signCount
                    if self.include_at_in_auth_data {
                        auth_data.extend_from_slice(&[0x11u8; 16]); // aaguid
                        auth_data.extend_from_slice(&4u16.to_be_bytes());
                        auth_data.extend_from_slice(&[1, 2, 3, 4]);
                        let (ax, ay) = self.sk.public_key()?;
                        auth_data.extend_from_slice(&cose_key_p256(&ax, &ay).encode());
                    }
                    auth_data.extend_from_slice(&ext_map.encode());

                    let resp =
                        CborValue::Map(vec![(CborValue::Unsigned(2), CborValue::Bytes(auth_data))]);
                    Ok((0x00, resp.encode()))
                }
                other => panic!("unexpected CTAP2 command 0x{other:02x}"),
            }
        }
    }

    #[test]
    fn unlock_flow_protocol_v1_no_pin_with_at_flag() {
        let mut mock = MockAuthenticator::new(vec![1], false);
        mock.include_at_in_auth_data = true;
        let expected = mock.hmac_output.clone();

        let token = Fido2Token {
            id: "0".to_string(),
            keyslots: vec!["1".to_string()],
            credential: vec![1, 2, 3, 4],
            salt: vec![0x55; 32],
            rp: "io.systemd.cryptsetup".to_string(),
            client_pin_required: false,
            up_required: true,
            uv_required: None,
        };

        let mut touched = false;
        let got = unlock_token_with_transport(
            &mut mock,
            &token,
            &mut || unreachable!("PIN should not be requested"),
            &mut || touched = true,
        )
        .unwrap();

        assert!(touched);
        assert_eq!(got.as_slice(), expected.as_slice());
    }

    #[test]
    fn unlock_flow_protocol_v2_with_pin_and_legacy_fallback() {
        let mut mock = MockAuthenticator::new(vec![2, 1], false);
        mock.expected_pin = Some(b"123456".to_vec());
        let expected = mock.hmac_output.clone();

        let token = Fido2Token {
            id: "1".to_string(),
            keyslots: vec!["1".to_string()],
            credential: vec![1, 2, 3, 4],
            salt: vec![0x55; 32],
            rp: "io.systemd.cryptsetup".to_string(),
            client_pin_required: true,
            up_required: true,
            uv_required: Some(false),
        };

        let mut touched = false;
        let got = unlock_token_with_transport(
            &mut mock,
            &token,
            &mut || Ok(Zeroizing::new("123456".to_string())),
            &mut || touched = true,
        )
        .unwrap();

        assert!(touched);
        assert!(mock.saw_pin_with_perms);
        assert!(mock.saw_legacy_pin_token);
        assert_eq!(got.as_slice(), expected.as_slice());
    }

    #[test]
    fn unlock_flow_protocol_v2_with_pin_permissions() {
        let mut mock = MockAuthenticator::new(vec![2, 1], true);
        mock.expected_pin = Some(b"secret-pin".to_vec());
        let expected = mock.hmac_output.clone();

        let token = Fido2Token {
            id: "2".to_string(),
            keyslots: vec!["1".to_string()],
            credential: vec![1, 2, 3, 4],
            salt: vec![0x55; 32],
            rp: "io.systemd.cryptsetup".to_string(),
            client_pin_required: true,
            up_required: true,
            uv_required: None,
        };

        let got = unlock_token_with_transport(
            &mut mock,
            &token,
            &mut || Ok(Zeroizing::new("secret-pin".to_string())),
            &mut || {},
        )
        .unwrap();

        assert!(mock.saw_pin_with_perms);
        assert!(!mock.saw_legacy_pin_token);
        assert_eq!(got.as_slice(), expected.as_slice());
    }

    #[test]
    fn precheck_skips_wrong_key_without_prompting_pin_or_touch() {
        let mut mock = MockAuthenticator::new(vec![2, 1], true);
        mock.expected_pin = Some(b"123456".to_vec());
        mock.expected_credential = vec![9, 9, 9, 9]; // different credential on key

        let token = Fido2Token {
            id: "3".to_string(),
            keyslots: vec!["1".to_string()],
            credential: vec![1, 2, 3, 4],
            salt: vec![0x55; 32],
            rp: "io.systemd.cryptsetup".to_string(),
            client_pin_required: true,
            up_required: true,
            uv_required: None,
        };

        let mut pin_called = false;
        let mut touch_called = false;
        let res = unlock_token_with_transport_checked(
            &mut mock,
            &token,
            &mut || {
                pin_called = true;
                Ok(Zeroizing::new("123456".to_string()))
            },
            &mut || {
                touch_called = true;
            },
        )
        .unwrap();

        assert!(matches!(res, Fido2UnlockResult::WrongKey));
        assert!(!pin_called);
        assert!(!touch_called);
    }

    #[test]
    fn precheck_unsupported_option_falls_through_to_unlock() {
        let mut mock = MockAuthenticator::new(vec![2, 1], true);
        mock.expected_pin = Some(b"secret-pin".to_vec());
        mock.precheck_status_override = Some(CTAP2_ERR_UNSUPPORTED_OPTION);
        let expected = mock.hmac_output.clone();

        let token = Fido2Token {
            id: "4".to_string(),
            keyslots: vec!["1".to_string()],
            credential: vec![1, 2, 3, 4],
            salt: vec![0x55; 32],
            rp: "io.systemd.cryptsetup".to_string(),
            client_pin_required: true,
            up_required: true,
            uv_required: None,
        };

        let res = unlock_token_with_transport_checked(
            &mut mock,
            &token,
            &mut || Ok(Zeroizing::new("secret-pin".to_string())),
            &mut || {},
        )
        .unwrap();

        match res {
            Fido2UnlockResult::Unlocked(secret) => {
                assert_eq!(secret.as_slice(), expected.as_slice())
            }
            other => panic!("expected Unlocked, got {other:?}"),
        }
    }
}
