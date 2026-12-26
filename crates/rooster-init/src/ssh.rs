//! Minimal pure-Rust SSH-2.0 server for remote LUKS2 and encrypted ZFS unlocking.
//!
//! Supported algorithms:
//! - KEX: `mlkem768x25519-sha256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp256` (deprecated fallback)
//! - Host keys / UserAuth public keys: `ecdsa-sha2-nistp384`, `ssh-ed25519` (deprecated), `ecdsa-sha2-nistp256` (deprecated)
//! - Ciphers: `aes256-ctr`, `aes128-ctr`
//! - MACs: `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-256`

use crate::ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify, x25519, x25519_public_key};
use crate::log::Logger;
use crate::mlkem768;
use crate::p256::{SecretKey as P256SecretKey, ecdsa_sign, ecdsa_verify};
use crate::p384::{
    SecretKey as P384SecretKey, ecdsa_sign as p384_ecdsa_sign, ecdsa_verify as p384_ecdsa_verify,
};
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256, Sha384};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const SERVER_BANNER: &str = "SSH-2.0-rooster_0.1";

const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_UNIMPLEMENTED: u8 = 3;
const SSH_MSG_DEBUG: u8 = 4;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_USERAUTH_PK_OK: u8 = 60;
const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
const SSH_MSG_REQUEST_FAILURE: u8 = 82;
const SSH_MSG_CHANNEL_OPEN: u8 = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const SSH_MSG_CHANNEL_DATA: u8 = 94;
const SSH_MSG_CHANNEL_EOF: u8 = 96;
const SSH_MSG_CHANNEL_CLOSE: u8 = 97;
const SSH_MSG_CHANNEL_REQUEST: u8 = 98;
const SSH_MSG_CHANNEL_SUCCESS: u8 = 99;
const SSH_MSG_CHANNEL_FAILURE: u8 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizedKey {
    Ed25519 {
        pubkey: [u8; 32],
        blob: Vec<u8>,
    },
    EcdsaP256 {
        pub_point: Vec<u8>, // 65 bytes 0x04 || x || y
        blob: Vec<u8>,
    },
    EcdsaP384 {
        pub_point: Vec<u8>, // 97 bytes 0x04 || x || y
        blob: Vec<u8>,
    },
}

impl AuthorizedKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            AuthorizedKey::Ed25519 { .. } => "ssh-ed25519",
            AuthorizedKey::EcdsaP256 { .. } => "ecdsa-sha2-nistp256",
            AuthorizedKey::EcdsaP384 { .. } => "ecdsa-sha2-nistp384",
        }
    }

    pub fn is_deprecated_256bit(&self) -> bool {
        matches!(
            self,
            AuthorizedKey::Ed25519 { .. } | AuthorizedKey::EcdsaP256 { .. }
        )
    }

    fn key_blob(&self) -> &[u8] {
        match self {
            AuthorizedKey::Ed25519 { blob, .. }
            | AuthorizedKey::EcdsaP256 { blob, .. }
            | AuthorizedKey::EcdsaP384 { blob, .. } => blob,
        }
    }
}

pub enum HostKey {
    Ed25519 {
        seed: Zeroizing<[u8; 32]>,
        blob: Vec<u8>,
    },
    EcdsaP256 {
        priv_scalar: Zeroizing<[u8; 32]>,
        blob: Vec<u8>,
    },
    EcdsaP384 {
        priv_scalar: Zeroizing<[u8; 48]>,
        blob: Vec<u8>,
    },
}

fn ecdsa_pubkey_blob(alg: &str, curve: &str, pub_point: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    write_ssh_string(&mut blob, alg.as_bytes());
    write_ssh_string(&mut blob, curve.as_bytes());
    write_ssh_string(&mut blob, pub_point);
    blob
}

fn ecdsa_sig_blob(alg: &str, r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut rs_blob = Vec::new();
    write_mpint(&mut rs_blob, r);
    write_mpint(&mut rs_blob, s);
    let mut out = Vec::new();
    write_ssh_string(&mut out, alg.as_bytes());
    write_ssh_string(&mut out, &rs_blob);
    out
}

impl HostKey {
    pub fn generate_ephemeral_ecdsa_p384() -> io::Result<Self> {
        let sk = P384SecretKey::generate()?;
        let priv_bytes = sk.to_be_bytes();
        Self::from_ecdsa_p384_scalar(*priv_bytes)
    }

    pub fn from_ed25519_seed(seed_bytes: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed_bytes);
        let pubkey = ed25519_public_key(&seed);
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-ed25519");
        write_ssh_string(&mut blob, &pubkey);
        Self::Ed25519 { seed, blob }
    }

    pub fn from_ecdsa_p256_scalar(priv_bytes: [u8; 32]) -> io::Result<Self> {
        let sk = P256SecretKey::from_bytes(&priv_bytes)?;
        let (px, py) = sk.public_key()?;
        let mut pub_point = Vec::with_capacity(65);
        pub_point.push(0x04);
        pub_point.extend_from_slice(&px);
        pub_point.extend_from_slice(&py);

        let blob = ecdsa_pubkey_blob("ecdsa-sha2-nistp256", "nistp256", &pub_point);
        Ok(Self::EcdsaP256 {
            priv_scalar: Zeroizing::new(priv_bytes),
            blob,
        })
    }

    pub fn from_ecdsa_p384_scalar(priv_bytes: [u8; 48]) -> io::Result<Self> {
        let sk = P384SecretKey::from_bytes(&priv_bytes)?;
        let (px, py) = sk.public_key()?;
        let mut pub_point = Vec::with_capacity(97);
        pub_point.push(0x04);
        pub_point.extend_from_slice(&px);
        pub_point.extend_from_slice(&py);

        let blob = ecdsa_pubkey_blob("ecdsa-sha2-nistp384", "nistp384", &pub_point);
        Ok(Self::EcdsaP384 {
            priv_scalar: Zeroizing::new(priv_bytes),
            blob,
        })
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            HostKey::Ed25519 { .. } => "ssh-ed25519",
            HostKey::EcdsaP256 { .. } => "ecdsa-sha2-nistp256",
            HostKey::EcdsaP384 { .. } => "ecdsa-sha2-nistp384",
        }
    }

    pub fn is_deprecated_256bit(&self) -> bool {
        matches!(self, HostKey::Ed25519 { .. } | HostKey::EcdsaP256 { .. })
    }

    pub fn public_key_blob(&self) -> &[u8] {
        match self {
            HostKey::Ed25519 { blob, .. }
            | HostKey::EcdsaP256 { blob, .. }
            | HostKey::EcdsaP384 { blob, .. } => blob,
        }
    }

    pub fn fingerprint_sha256(&self) -> String {
        let digest = Sha256::digest(self.public_key_blob());
        let b64 = BASE64.encode(digest);
        format!("SHA256:{}", b64.trim_end_matches('='))
    }

    fn sign_ssh(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            HostKey::Ed25519 { seed, .. } => {
                let mut out = Vec::new();
                let sig = ed25519_sign(seed, data);
                write_ssh_string(&mut out, b"ssh-ed25519");
                write_ssh_string(&mut out, &sig);
                Ok(out)
            }
            HostKey::EcdsaP256 { priv_scalar, .. } => {
                let digest: [u8; 32] = Sha256::digest(data).into();
                let (r, s) = ecdsa_sign(priv_scalar, &digest)?;
                Ok(ecdsa_sig_blob("ecdsa-sha2-nistp256", &r, &s))
            }
            HostKey::EcdsaP384 { priv_scalar, .. } => {
                let digest: [u8; 48] = Sha384::digest(data).into();
                let (r, s) = p384_ecdsa_sign(priv_scalar, &digest)?;
                Ok(ecdsa_sig_blob("ecdsa-sha2-nistp384", &r, &s))
            }
        }
    }
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    write_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

fn write_name_list(buf: &mut Vec<u8>, s: &str) {
    write_ssh_string(buf, s.as_bytes());
}

/// Encodes an unsigned big-endian integer as an RFC 4251 `mpint`.
pub fn encode_mpint(unsigned_be: &[u8]) -> Vec<u8> {
    let first_nonzero = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(unsigned_be.len());
    let trimmed = &unsigned_be[first_nonzero..];
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(trimmed.len() + 1);
    if (trimmed[0] & 0x80) != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn write_mpint(buf: &mut Vec<u8>, unsigned_be: &[u8]) {
    let encoded = encode_mpint(unsigned_be);
    write_ssh_string(buf, &encoded);
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated ssh u8",
            ));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_bool(&mut self) -> io::Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated ssh u32",
            ));
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated ssh bytes",
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_string(&mut self) -> io::Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_bytes(len)
    }

    fn read_str(&mut self) -> io::Result<&'a str> {
        let bytes = self.read_string()?;
        std::str::from_utf8(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 in ssh string"))
    }
}

fn tokenize_authorized_key_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_tok = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            in_tok = true;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                cur.push(ch);
            }
            in_tok = true;
            continue;
        }
        if ch == '"' {
            in_quotes = true;
            in_tok = true;
        } else if ch.is_whitespace() {
            if in_tok {
                tokens.push(std::mem::take(&mut cur));
                in_tok = false;
            }
        } else {
            cur.push(ch);
            in_tok = true;
        }
    }
    if in_tok {
        tokens.push(cur);
    }
    tokens
}

pub fn parse_authorized_keys(contents: &str) -> Vec<AuthorizedKey> {
    let mut keys = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = tokenize_authorized_key_line(line);
        let Some(pos) = tokens.iter().position(|t| {
            t == "ssh-ed25519" || t == "ecdsa-sha2-nistp256" || t == "ecdsa-sha2-nistp384"
        }) else {
            continue;
        };
        let key_type = &tokens[pos];
        let Some(b64) = tokens.get(pos + 1) else {
            continue;
        };
        let Ok(blob) = BASE64.decode(b64.as_bytes()) else {
            continue;
        };

        let mut r = WireReader::new(&blob);
        let Ok(blob_type) = r.read_str() else {
            continue;
        };
        if blob_type != key_type {
            continue;
        }

        if key_type == "ssh-ed25519" {
            if let Ok(pk) = r.read_string()
                && let Ok(pk_arr) = <[u8; 32]>::try_from(pk)
            {
                keys.push(AuthorizedKey::Ed25519 {
                    pubkey: pk_arr,
                    blob,
                });
            }
        } else if key_type == "ecdsa-sha2-nistp256"
            && let (Ok(curve), Ok(point)) = (r.read_str(), r.read_string())
            && curve == "nistp256"
            && point.len() == 65
            && point[0] == 0x04
        {
            keys.push(AuthorizedKey::EcdsaP256 {
                pub_point: point.to_vec(),
                blob,
            });
        } else if key_type == "ecdsa-sha2-nistp384"
            && let (Ok(curve), Ok(point)) = (r.read_str(), r.read_string())
            && curve == "nistp384"
            && point.len() == 97
            && point[0] == 0x04
        {
            keys.push(AuthorizedKey::EcdsaP384 {
                pub_point: point.to_vec(),
                blob,
            });
        }
    }
    keys
}

/// Parses an unencrypted OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`).
pub fn parse_openssh_private_key(pem: &str) -> io::Result<HostKey> {
    let mut in_body = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            in_body = true;
            continue;
        }
        if line == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if in_body {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing OPENSSH PRIVATE KEY PEM block",
        ));
    }

    let raw = Zeroizing::new(
        BASE64
            .decode(b64.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("base64: {e}")))?,
    );

    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !raw.starts_with(MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid openssh-key-v1 header",
        ));
    }

    let mut r = WireReader::new(&raw[MAGIC.len()..]);
    let ciphername = r.read_str()?;
    let kdfname = r.read_str()?;
    let _kdfoptions = r.read_string()?;
    if ciphername != "none" || kdfname != "none" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "encrypted OpenSSH host keys are not supported (provide unencrypted host key)",
        ));
    }

    let nkeys = r.read_u32()?;
    if nkeys != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 1 key in OpenSSH private key file, got {nkeys}"),
        ));
    }
    let _pub_blob = r.read_string()?;
    let priv_section = r.read_string()?;

    let mut pr = WireReader::new(priv_section);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted OpenSSH private key checkints",
        ));
    }

    let key_type = pr.read_str()?;
    match key_type {
        "ssh-ed25519" => {
            let _pub = pr.read_string()?;
            let priv_pub = pr.read_string()?;
            if priv_pub.len() < 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated ed25519 private key",
                ));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&priv_pub[..32]);
            let hk = HostKey::from_ed25519_seed(seed);
            seed.zeroize();
            Ok(hk)
        }
        "ecdsa-sha2-nistp256" => {
            let curve = pr.read_str()?;
            if curve != "nistp256" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported ECDSA curve '{curve}'"),
                ));
            }
            let _pub_q = pr.read_string()?;
            let priv_mpint = pr.read_string()?;
            let mut scalar = Zeroizing::new(
                mpint_to_fixed::<32>(priv_mpint)
                    .filter(|s| s.iter().any(|&b| b != 0))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid P-256 private scalar length",
                        )
                    })?,
            );
            let hk = HostKey::from_ecdsa_p256_scalar(*scalar);
            scalar.zeroize();
            hk
        }
        "ecdsa-sha2-nistp384" => {
            let curve = pr.read_str()?;
            if curve != "nistp384" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported ECDSA curve '{curve}'"),
                ));
            }
            let _pub_q = pr.read_string()?;
            let priv_mpint = pr.read_string()?;
            let mut scalar = Zeroizing::new(
                mpint_to_fixed::<48>(priv_mpint)
                    .filter(|s| s.iter().any(|&b| b != 0))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid P-384 private scalar length",
                        )
                    })?,
            );
            let hk = HostKey::from_ecdsa_p384_scalar(*scalar);
            scalar.zeroize();
            hk
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported OpenSSH host key type '{other}'"),
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Aes128Ctr,
    Aes256Ctr,
}

impl CipherKind {
    fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Ctr => 16,
            CipherKind::Aes256Ctr => 32,
        }
    }
}

enum AesCtrState {
    Aes128 {
        cipher: Aes128,
        counter: [u8; 16],
        keystream: [u8; 16],
        used: usize,
    },
    Aes256 {
        cipher: Aes256,
        counter: [u8; 16],
        keystream: [u8; 16],
        used: usize,
    },
}

impl AesCtrState {
    fn new(kind: CipherKind, key: &[u8], iv: &[u8; 16]) -> io::Result<Self> {
        match kind {
            CipherKind::Aes128Ctr => {
                let cipher = Aes128::new_from_slice(key)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                Ok(Self::Aes128 {
                    cipher,
                    counter: *iv,
                    keystream: [0u8; 16],
                    used: 16,
                })
            }
            CipherKind::Aes256Ctr => {
                let cipher = Aes256::new_from_slice(key)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                Ok(Self::Aes256 {
                    cipher,
                    counter: *iv,
                    keystream: [0u8; 16],
                    used: 16,
                })
            }
        }
    }

    fn increment_counter(ctr: &mut [u8; 16]) {
        for b in ctr.iter_mut().rev() {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
    }

    fn apply_ctr(
        mut encrypt_block: impl FnMut(&mut [u8; 16]),
        counter: &mut [u8; 16],
        keystream: &mut [u8; 16],
        used: &mut usize,
        mut data: &mut [u8],
    ) {
        if data.is_empty() {
            return;
        }
        if *used < 16 {
            let take = data.len().min(16 - *used);
            for (b, &ks) in data[..take].iter_mut().zip(&keystream[*used..*used + take]) {
                *b ^= ks;
            }
            *used += take;
            data = &mut data[take..];
        }
        let (chunks, rem) = data.as_chunks_mut::<16>();
        for block in chunks {
            *keystream = *counter;
            encrypt_block(keystream);
            Self::increment_counter(counter);
            for (b, &ks) in block.iter_mut().zip(keystream.iter()) {
                *b ^= ks;
            }
        }
        if !rem.is_empty() {
            *keystream = *counter;
            encrypt_block(keystream);
            Self::increment_counter(counter);
            for (b, &ks) in rem.iter_mut().zip(keystream.iter()) {
                *b ^= ks;
            }
            *used = rem.len();
        }
    }

    fn apply_keystream(&mut self, data: &mut [u8]) {
        match self {
            AesCtrState::Aes128 {
                cipher,
                counter,
                keystream,
                used,
            } => Self::apply_ctr(
                |ks| cipher.encrypt_block(ks.into()),
                counter,
                keystream,
                used,
                data,
            ),
            AesCtrState::Aes256 {
                cipher,
                counter,
                keystream,
                used,
            } => Self::apply_ctr(
                |ks| cipher.encrypt_block(ks.into()),
                counter,
                keystream,
                used,
                data,
            ),
        }
    }
}

struct TransportCrypto {
    cipher: AesCtrState,
    mac_key: Zeroizing<[u8; 32]>,
    etm: bool,
}

impl TransportCrypto {
    fn compute_mac(&self, seq: u32, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&*self.mac_key)
            .expect("HMAC accepts 32-byte key");
        mac.update(&seq.to_be_bytes());
        for p in parts {
            mac.update(p);
        }
        mac.finalize().into_bytes().into()
    }
}

fn ct_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(15);

struct ClientConnection {
    socket: TcpStream,
    deadline: Instant,
    session_open: AtomicBool,
}

impl ClientConnection {
    fn cancel(&self) {
        // Interrupt even a partial packet, blocked banner read or stalled write.
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

struct SshTransport {
    client: Arc<ClientConnection>,
    shutdown: Arc<AtomicBool>,
    seq_in: u32,
    seq_out: u32,
    recv_crypto: Option<TransportCrypto>,
    send_crypto: Option<TransportCrypto>,
}

enum ReadPacketResult {
    Packet(Vec<u8>),
    Timeout,
    Eof,
}

impl SshTransport {
    fn new(client: Arc<ClientConnection>, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            client,
            shutdown,
            seq_in: 0,
            seq_out: 0,
            recv_crypto: None,
            send_crypto: None,
        }
    }

    fn read_exact_checking_first_timeout(&mut self, buf: &mut [u8]) -> io::Result<Option<bool>> {
        let mut read = 0;
        while read < buf.len() {
            match (&self.client.socket).read(&mut buf[read..]) {
                Ok(0) => {
                    if read == 0 {
                        return Ok(Some(false)); // clean EOF
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF mid-packet",
                    ));
                }
                Ok(n) => read += n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if read == 0 {
                        return Ok(None); // timed out before any byte of packet arrived
                    }
                    if self.shutdown.load(Ordering::Acquire) {
                        return Err(e);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(Some(true))
    }

    fn read_exact_blocking(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut read = 0;
        while read < buf.len() {
            match (&self.client.socket).read(&mut buf[read..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading SSH packet",
                    ));
                }
                Ok(n) => read += n,
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        || (matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) && !self.shutdown.load(Ordering::Acquire)) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_packet(&mut self) -> io::Result<ReadPacketResult> {
        let mut len_buf = [0u8; 4];
        match self.read_exact_checking_first_timeout(&mut len_buf)? {
            None => return Ok(ReadPacketResult::Timeout),
            Some(false) => return Ok(ReadPacketResult::Eof),
            Some(true) => {}
        }

        let seq = self.seq_in;
        self.seq_in = self.seq_in.wrapping_add(1);

        match &mut self.recv_crypto {
            None => {
                let pkt_len = u32::from_be_bytes(len_buf) as usize;
                if !(2..=35000).contains(&pkt_len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid unencrypted SSH packet length {pkt_len}"),
                    ));
                }
                let mut body = vec![0u8; pkt_len];
                self.read_exact_blocking(&mut body)?;
                let pad_len = body[0] as usize;
                if pad_len < 4 || pad_len + 1 > pkt_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid SSH padding length",
                    ));
                }
                Ok(ReadPacketResult::Packet(
                    body[1..pkt_len - pad_len].to_vec(),
                ))
            }
            Some(crypto) => {
                if crypto.etm {
                    let pkt_len = u32::from_be_bytes(len_buf) as usize;
                    if !(16..=35000).contains(&pkt_len) || !pkt_len.is_multiple_of(16) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid EtM SSH packet length {pkt_len}"),
                        ));
                    }
                    let mut enc_body = vec![0u8; pkt_len];
                    let mut mac_tag = [0u8; 32];
                    // Read body then MAC
                    self.read_exact_blocking(&mut enc_body)?;
                    self.read_exact_blocking(&mut mac_tag)?;
                    let crypto = self.recv_crypto.as_mut().unwrap();
                    let expected = crypto.compute_mac(seq, &[&len_buf, &enc_body]);
                    if !ct_eq_32(&mac_tag, &expected) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SSH EtM MAC verification failed",
                        ));
                    }
                    crypto.cipher.apply_keystream(&mut enc_body);
                    let pad_len = enc_body[0] as usize;
                    if pad_len < 4 || pad_len + 1 > pkt_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SSH padding length",
                        ));
                    }
                    Ok(ReadPacketResult::Packet(
                        enc_body[1..pkt_len - pad_len].to_vec(),
                    ))
                } else {
                    crypto.cipher.apply_keystream(&mut len_buf);
                    let pkt_len = u32::from_be_bytes(len_buf) as usize;
                    if !(12..=35000).contains(&pkt_len) || !(4 + pkt_len).is_multiple_of(16) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid encrypted SSH packet length {pkt_len}"),
                        ));
                    }
                    let mut body = vec![0u8; pkt_len];
                    let mut mac_tag = [0u8; 32];
                    self.read_exact_blocking(&mut body)?;
                    self.read_exact_blocking(&mut mac_tag)?;
                    let crypto = self.recv_crypto.as_mut().unwrap();
                    crypto.cipher.apply_keystream(&mut body);
                    let expected = crypto.compute_mac(seq, &[&len_buf, &body]);
                    if !ct_eq_32(&mac_tag, &expected) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SSH MAC verification failed",
                        ));
                    }
                    let pad_len = body[0] as usize;
                    if pad_len < 4 || pad_len + 1 > pkt_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SSH padding length",
                        ));
                    }
                    Ok(ReadPacketResult::Packet(
                        body[1..pkt_len - pad_len].to_vec(),
                    ))
                }
            }
        }
    }

    fn read_next_packet_blocking(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
            }
            match self.read_packet()? {
                ReadPacketResult::Timeout => continue,
                ReadPacketResult::Eof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "SSH peer closed connection",
                    ));
                }
                ReadPacketResult::Packet(pkt) => {
                    if matches!(pkt.first().copied(), Some(SSH_MSG_IGNORE | SSH_MSG_DEBUG)) {
                        continue;
                    }
                    return Ok(pkt);
                }
            }
        }
    }

    fn encode_packet(&mut self, payload: &[u8], wire: &mut Vec<u8>) {
        let seq = self.seq_out;
        self.seq_out = self.seq_out.wrapping_add(1);

        let etm = self.send_crypto.as_ref().is_some_and(|c| c.etm);
        let block_size = if self.send_crypto.is_some() { 16 } else { 8 };

        let pad_len = if etm {
            // Encrypted part is `1 + payload.len() + pad_len`, which must be a multiple of 16.
            let unpadded = 1 + payload.len();
            let rem = unpadded % block_size;
            let mut p = if rem == 0 { 0 } else { block_size - rem };
            if p < 4 {
                p += block_size;
            }
            p
        } else {
            let unpadded = 4 + 1 + payload.len();
            let rem = unpadded % block_size;
            let mut p = if rem == 0 { 0 } else { block_size - rem };
            if p < 4 {
                p += block_size;
            }
            p
        };

        let pkt_len = (1 + payload.len() + pad_len) as u32;
        let len_bytes = pkt_len.to_be_bytes();
        let mac_len = if self.send_crypto.is_some() { 32 } else { 0 };

        let start = wire.len();
        wire.reserve(4 + pkt_len as usize + mac_len);
        wire.extend_from_slice(&len_bytes);
        wire.push(pad_len as u8);
        wire.extend_from_slice(payload);
        // Zero padding is fine when encrypted; deterministic non-sensitive padding.
        wire.resize(start + 4 + pkt_len as usize, 0);

        if let Some(crypto) = &mut self.send_crypto {
            let pkt_slice = &mut wire[start..];
            let mac_tag = if crypto.etm {
                crypto.cipher.apply_keystream(&mut pkt_slice[4..]);
                crypto.compute_mac(seq, &[&pkt_slice[..4], &pkt_slice[4..]])
            } else {
                let tag = crypto.compute_mac(seq, &[&pkt_slice[..4], &pkt_slice[4..]]);
                crypto.cipher.apply_keystream(pkt_slice);
                tag
            };
            wire.extend_from_slice(&mac_tag);
        }
    }

    fn send_packet(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut wire = Vec::with_capacity(payload.len() + 64);
        self.encode_packet(payload, &mut wire);
        (&self.client.socket).write_all(&wire)
    }

    fn send_packets(&mut self, payloads: &[&[u8]]) -> io::Result<()> {
        let cap: usize = payloads.iter().map(|p| p.len() + 64).sum();
        let mut wire = Vec::with_capacity(cap);
        for payload in payloads {
            self.encode_packet(payload, &mut wire);
        }
        (&self.client.socket).write_all(&wire)
    }
}

fn read_banner(mut stream: &TcpStream) -> io::Result<String> {
    let mut line = Vec::with_capacity(128);
    let mut peek_buf = [0u8; 256];
    let mut consume_buf = [0u8; 256];
    loop {
        line.clear();
        loop {
            match stream.peek(&mut peek_buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF waiting for SSH client banner",
                    ));
                }
                Ok(n) => {
                    let avail = &peek_buf[..n];
                    if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
                        if line.len() + nl_pos > 255 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SSH banner too long",
                            ));
                        }
                        line.extend_from_slice(&avail[..nl_pos]);
                        stream.read_exact(&mut consume_buf[..nl_pos + 1])?;
                        break;
                    }
                    if line.len() + n > 255 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SSH banner too long",
                        ));
                    }
                    line.extend_from_slice(avail);
                    stream.read_exact(&mut consume_buf[..n])?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        while line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.starts_with(b"SSH-2.0-") {
            return String::from_utf8(line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 banner"));
        }
        if line.starts_with(b"SSH-") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported SSH protocol version",
            ));
        }
    }
}

fn build_server_kexinit(host_key_alg: &str) -> io::Result<Vec<u8>> {
    let mut cookie = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut cookie);
    }

    let mut payload = Vec::with_capacity(256);
    payload.push(SSH_MSG_KEXINIT);
    payload.extend_from_slice(&cookie);
    write_name_list(
        &mut payload,
        "mlkem768x25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256",
    );
    write_name_list(&mut payload, host_key_alg);
    write_name_list(&mut payload, "aes256-ctr,aes128-ctr");
    write_name_list(&mut payload, "aes256-ctr,aes128-ctr");
    write_name_list(&mut payload, "hmac-sha2-256-etm@openssh.com,hmac-sha2-256");
    write_name_list(&mut payload, "hmac-sha2-256-etm@openssh.com,hmac-sha2-256");
    write_name_list(&mut payload, "none");
    write_name_list(&mut payload, "none");
    write_name_list(&mut payload, "");
    write_name_list(&mut payload, "");
    payload.push(0); // first_kex_packet_follows = false
    write_u32(&mut payload, 0); // reserved
    Ok(payload)
}

fn negotiate_alg(client_csv: &str, server_prefs: &[&str]) -> Option<String> {
    let client_list: Vec<&str> = client_csv.split(',').filter(|s| !s.is_empty()).collect();
    for alg in &client_list {
        if server_prefs.contains(alg) {
            return Some((*alg).to_string());
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KexKind {
    MlKem768X25519Sha256,
    EcdhNistP384,
    EcdhNistP256,
}

impl KexKind {
    fn uses_sha384(self) -> bool {
        matches!(self, KexKind::EcdhNistP384)
    }
}

struct KexSelection {
    kex: KexKind,
    cipher_c2s: CipherKind,
    cipher_s2c: CipherKind,
    etm_c2s: bool,
    etm_s2c: bool,
    discard_guessed_kex: bool,
}

fn parse_client_kexinit(payload: &[u8], host_key_alg: &str) -> io::Result<KexSelection> {
    if payload.first().copied() != Some(SSH_MSG_KEXINIT) || payload.len() < 17 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_KEXINIT",
        ));
    }
    let mut r = WireReader::new(&payload[17..]);
    let kex_algs = r.read_str()?;
    let host_algs = r.read_str()?;
    let enc_c2s = r.read_str()?;
    let enc_s2c = r.read_str()?;
    let mac_c2s = r.read_str()?;
    let mac_s2c = r.read_str()?;
    let comp_c2s = r.read_str()?;
    let comp_s2c = r.read_str()?;
    let _lang_c2s = r.read_str()?;
    let _lang_s2c = r.read_str()?;
    let first_follows = r.read_bool()?;
    let _reserved = r.read_u32()?;

    let kex = negotiate_alg(
        kex_algs,
        &[
            "mlkem768x25519-sha256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp256",
        ],
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no common SSH KEX algorithm"))?;
    let kex_kind = match kex.as_str() {
        "mlkem768x25519-sha256" => KexKind::MlKem768X25519Sha256,
        "ecdh-sha2-nistp384" => KexKind::EcdhNistP384,
        "ecdh-sha2-nistp256" => KexKind::EcdhNistP256,
        _ => unreachable!(),
    };
    let _host = negotiate_alg(host_algs, &[host_key_alg]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "no common SSH host key algorithm",
        )
    })?;

    let c_c2s = match negotiate_alg(enc_c2s, &["aes256-ctr", "aes128-ctr"]).as_deref() {
        Some("aes256-ctr") => CipherKind::Aes256Ctr,
        Some("aes128-ctr") => CipherKind::Aes128Ctr,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no common c2s cipher",
            ));
        }
    };
    let c_s2c = match negotiate_alg(enc_s2c, &["aes256-ctr", "aes128-ctr"]).as_deref() {
        Some("aes256-ctr") => CipherKind::Aes256Ctr,
        Some("aes128-ctr") => CipherKind::Aes128Ctr,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no common s2c cipher",
            ));
        }
    };

    let m_c2s = negotiate_alg(mac_c2s, &["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"])
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no common c2s MAC"))?;
    let m_s2c = negotiate_alg(mac_s2c, &["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"])
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no common s2c MAC"))?;

    negotiate_alg(comp_c2s, &["none"])
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no common c2s compression"))?;
    negotiate_alg(comp_s2c, &["none"])
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no common s2c compression"))?;

    let client_first_kex = kex_algs.split(',').next().unwrap_or("");
    let discard_guessed_kex = first_follows && client_first_kex != kex;

    Ok(KexSelection {
        kex: kex_kind,
        cipher_c2s: c_c2s,
        cipher_s2c: c_s2c,
        etm_c2s: m_c2s == "hmac-sha2-256-etm@openssh.com",
        etm_s2c: m_s2c == "hmac-sha2-256-etm@openssh.com",
        discard_guessed_kex,
    })
}

fn hash_kex_step(
    use_sha384: bool,
    shared_k_wire: &[u8],
    exchange_hash: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    if use_sha384 {
        let mut h = Sha384::new();
        h.update(shared_k_wire);
        h.update(exchange_hash);
        h.update(tail);
        h.finalize().to_vec()
    } else {
        let mut h = Sha256::new();
        h.update(shared_k_wire);
        h.update(exchange_hash);
        h.update(tail);
        h.finalize().to_vec()
    }
}

fn derive_ssh_key(
    shared_k_wire: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    needed_len: usize,
    use_sha384: bool,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(needed_len.max(48)));
    let mut first_tail = Vec::with_capacity(1 + session_id.len());
    first_tail.push(letter);
    first_tail.extend_from_slice(session_id);
    out.extend_from_slice(&hash_kex_step(
        use_sha384,
        shared_k_wire,
        exchange_hash,
        &first_tail,
    ));

    while out.len() < needed_len {
        let kn = hash_kex_step(use_sha384, shared_k_wire, exchange_hash, &out);
        out.extend_from_slice(&kn);
    }
    out.truncate(needed_len);
    out
}

fn verify_userauth_signature(
    key: &AuthorizedKey,
    alg: &str,
    sig_blob: &[u8],
    signed_data: &[u8],
) -> bool {
    if key.algorithm_name() != alg {
        return false;
    }
    let mut r = WireReader::new(sig_blob);
    let Ok(sig_alg) = r.read_str() else {
        return false;
    };
    if sig_alg != alg {
        return false;
    }
    let Ok(sig_bytes) = r.read_string() else {
        return false;
    };

    match key {
        AuthorizedKey::Ed25519 { pubkey, .. } => {
            let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
                return false;
            };
            ed25519_verify(pubkey, signed_data, &sig_arr)
        }
        AuthorizedKey::EcdsaP256 { pub_point, .. } => {
            let mut sr = WireReader::new(sig_bytes);
            let (Ok(r_mp), Ok(s_mp)) = (sr.read_string(), sr.read_string()) else {
                return false;
            };
            let (Some(r_32), Some(s_32)) = (mpint_to_fixed::<32>(r_mp), mpint_to_fixed::<32>(s_mp))
            else {
                return false;
            };
            let digest: [u8; 32] = Sha256::digest(signed_data).into();
            ecdsa_verify(pub_point, &digest, &r_32, &s_32)
        }
        AuthorizedKey::EcdsaP384 { pub_point, .. } => {
            let mut sr = WireReader::new(sig_bytes);
            let (Ok(r_mp), Ok(s_mp)) = (sr.read_string(), sr.read_string()) else {
                return false;
            };
            let (Some(r_48), Some(s_48)) = (mpint_to_fixed::<48>(r_mp), mpint_to_fixed::<48>(s_mp))
            else {
                return false;
            };
            let digest: [u8; 48] = Sha384::digest(signed_data).into();
            p384_ecdsa_verify(pub_point, &digest, &r_48, &s_48)
        }
    }
}

fn mpint_to_fixed<const N: usize>(mp: &[u8]) -> Option<[u8; N]> {
    let first_nz = mp.iter().position(|&b| b != 0).unwrap_or(mp.len());
    let stripped = &mp[first_nz..];
    if stripped.len() > N {
        return None;
    }
    let mut out = [0u8; N];
    out[N - stripped.len()..].copy_from_slice(stripped);
    Some(out)
}

#[cfg_attr(not(feature = "luks2"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockOutcome {
    Unlocked,
    Incorrect,
    Done,
}

#[cfg_attr(not(feature = "luks2"), allow(dead_code))]
pub struct PassphraseAttempt {
    pub volume_index: usize,
    pub passphrase: Zeroizing<String>,
    pub responder: mpsc::Sender<UnlockOutcome>,
}

#[derive(Clone, Default)]
struct UnlockPromptState {
    active_prompt: Option<(usize, String)>,
    finished: bool,
}

struct ClientWorker {
    connection: std::sync::Weak<ClientConnection>,
    handle: JoinHandle<()>,
}

impl ClientWorker {
    fn handshake_deadline(&self) -> Option<Instant> {
        let client = self.connection.upgrade()?;
        if client.session_open.load(Ordering::Acquire) {
            return None;
        }
        if Instant::now() >= client.deadline {
            client.cancel();
            return None;
        }
        Some(client.deadline)
    }
}

fn stop_clients(workers: Vec<ClientWorker>) {
    for worker in &workers {
        if let Some(client) = worker.connection.upgrade()
            && !client.session_open.load(Ordering::Acquire)
        {
            client.cancel();
        }
    }
    // One shared grace period for authenticated clients to receive exit-status
    // and acknowledge CHANNEL_CLOSE. A slow peer cannot extend it for others.
    let grace = Instant::now() + Duration::from_millis(650);
    while workers.iter().any(|w| !w.handle.is_finished()) && Instant::now() < grace {
        thread::sleep(Duration::from_millis(5));
    }
    for worker in &workers {
        if let Some(client) = worker.connection.upgrade() {
            client.cancel();
        }
    }
    for worker in workers {
        let _ = worker.handle.join();
    }
}

pub struct SshUnlockServer {
    #[cfg_attr(not(test), allow(dead_code))]
    local_addr: SocketAddr,
    state: Arc<(Mutex<UnlockPromptState>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    wakeup_fd: Arc<OwnedFd>,
    attempt_rx: Mutex<mpsc::Receiver<PassphraseAttempt>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl SshUnlockServer {
    pub fn start(
        bind_addr: SocketAddr,
        authorized_keys: Vec<AuthorizedKey>,
        host_key: HostKey,
        logger: Logger,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            return Err(io::Error::last_os_error());
        }
        let wakeup_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });

        logger.info(&format!(
            "SSH unlock server listening on {} (host key {})",
            local_addr,
            host_key.fingerprint_sha256()
        ));
        if host_key.is_deprecated_256bit() {
            logger.warn(&format!(
                "SSH host key uses deprecated 256-bit algorithm '{}'; migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384)",
                host_key.algorithm_name()
            ));
        }
        let mut deprecated_algs: Vec<&'static str> = authorized_keys
            .iter()
            .filter(|k| k.is_deprecated_256bit())
            .map(AuthorizedKey::algorithm_name)
            .collect();
        deprecated_algs.sort_unstable();
        deprecated_algs.dedup();
        if !deprecated_algs.is_empty() {
            logger.warn(&format!(
                "SSH authorized_keys contains deprecated 256-bit key(s) ({}); migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384)",
                deprecated_algs.join(", ")
            ));
        }

        let state = Arc::new((Mutex::new(UnlockPromptState::default()), Condvar::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (attempt_tx, attempt_rx) = mpsc::channel();

        let auth_keys = Arc::new(authorized_keys);
        let host_key = Arc::new(host_key);
        let logger = Arc::new(logger);
        let state_bg = Arc::clone(&state);
        let shutdown_bg = Arc::clone(&shutdown);
        let wakeup_bg = Arc::clone(&wakeup_fd);

        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<ClientWorker> = Vec::new();
            let mut pfds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wakeup_bg.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            while !shutdown_bg.load(Ordering::Acquire) {
                workers.retain(|worker| !worker.handle.is_finished());
                // Recheck cancellation and timers even under continuous accepts.
                for _ in 0..16 {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let ak = Arc::clone(&auth_keys);
                            let hk = Arc::clone(&host_key);
                            let st = Arc::clone(&state_bg);
                            let sd = Arc::clone(&shutdown_bg);
                            let tx = attempt_tx.clone();
                            let log = Arc::clone(&logger);
                            let client = Arc::new(ClientConnection {
                                socket: stream,
                                deadline: Instant::now() + HANDSHAKE_LIMIT,
                                session_open: AtomicBool::new(false),
                            });
                            let connection = Arc::downgrade(&client);
                            let handle = thread::spawn(move || {
                                if let Err(e) =
                                    handle_ssh_client(client, peer, &ak, &hk, &st, &sd, &tx, &log)
                                {
                                    log.debug(&format!("SSH client {peer} ended: {e}"));
                                }
                            });
                            workers.push(ClientWorker { connection, handle });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            logger.warn(&format!("SSH accept error: {e}"));
                            thread::sleep(Duration::from_millis(100));
                            break;
                        }
                    }
                }
                if shutdown_bg.load(Ordering::Acquire) {
                    break;
                }
                pfds[0].revents = 0;
                pfds[1].revents = 0;
                // A socket timeout alone restarts on every byte. Enforce an
                // absolute limit through banner, authentication and channel open.
                let timeout = workers
                    .iter()
                    .filter_map(ClientWorker::handshake_deadline)
                    .min()
                    .map_or(-1, |at| {
                        at.saturating_duration_since(Instant::now())
                            .as_nanos()
                            .div_ceil(1_000_000) as i32
                    });
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    logger.warn(&format!("SSH poll error: {err}"));
                    break;
                }
                if (pfds[1].revents & libc::POLLIN) != 0 {
                    break;
                }
            }
            shutdown_bg.store(true, Ordering::Release);
            stop_clients(workers);
        });

        Ok(Self {
            local_addr,
            state,
            shutdown,
            wakeup_fd,
            attempt_rx: Mutex::new(attempt_rx),
            accept_thread: Some(accept_thread),
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[cfg_attr(not(feature = "luks2"), allow(dead_code))]
    pub fn set_active_volume(&self, volume_index: usize, prompt: String) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.active_prompt = Some((volume_index, prompt));
        cv.notify_all();
    }

    #[cfg_attr(not(feature = "luks2"), allow(dead_code))]
    pub fn clear_active_volume(&self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.active_prompt = None;
        cv.notify_all();
    }

    #[cfg_attr(not(feature = "luks2"), allow(dead_code))]
    pub fn recv_attempt_timeout(&self, timeout: Duration) -> Option<PassphraseAttempt> {
        self.attempt_rx
            .lock()
            .ok()
            .and_then(|rx| rx.recv_timeout(timeout).ok())
    }

    pub fn finish_and_shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { libc::write(self.wakeup_fd.as_raw_fd(), val.as_ptr().cast(), val.len()) };
        {
            let (lock, cv) = &*self.state;
            let mut st = lock.lock().unwrap();
            st.active_prompt = None;
            st.finished = true;
            cv.notify_all();
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SshUnlockServer {
    fn drop(&mut self) {
        self.finish_and_shutdown();
    }
}

struct SessionSecurityInfo {
    kex: KexKind,
    auth_key_alg: &'static str,
    auth_key_deprecated: bool,
}

fn perform_kex_and_auth(
    transport: &mut SshTransport,
    client_banner: &str,
    server_kexinit: &[u8],
    host_key: &HostKey,
    authorized_keys: &[AuthorizedKey],
) -> io::Result<SessionSecurityInfo> {
    let client_kexinit = transport.read_next_packet_blocking()?;
    let kex_sel = parse_client_kexinit(&client_kexinit, host_key.algorithm_name())?;
    if kex_sel.discard_guessed_kex {
        let _ = transport.read_next_packet_blocking()?;
    }

    let kex_init_pkt = transport.read_next_packet_blocking()?;
    if kex_init_pkt.first().copied() != Some(SSH_MSG_KEX_ECDH_INIT) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_KEX_ECDH_INIT",
        ));
    }
    let mut kr = WireReader::new(&kex_init_pkt[1..]);
    let q_c = kr.read_string()?;

    let mut q_s;
    let mut shared_k_wire = Zeroizing::new(Vec::new());

    match kex_sel.kex {
        KexKind::MlKem768X25519Sha256 => {
            if q_c.len() != mlkem768::EK_LEN + 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid client mlkem768x25519-sha256 C_INIT length",
                ));
            }
            let ek = &q_c[..mlkem768::EK_LEN];
            let c_x25519: [u8; 32] = q_c[mlkem768::EK_LEN..].try_into().unwrap();
            let (ct, k_pq) = mlkem768::encaps(ek)?;

            let mut s_sk = Zeroizing::new([0u8; 32]);
            let mut f = fs::File::open("/dev/urandom")?;
            f.read_exact(&mut *s_sk)?;
            let s_pk = x25519_public_key(&s_sk);
            let k_cl = Zeroizing::new(x25519(&s_sk, &c_x25519));
            if k_cl.iter().all(|&b| b == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X25519 shared secret is all-zero",
                ));
            }

            let mut k_in = Zeroizing::new([0u8; 64]);
            k_in[..32].copy_from_slice(&*k_pq);
            k_in[32..].copy_from_slice(&*k_cl);
            let k_hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(*k_in)));
            write_ssh_string(&mut shared_k_wire, &*k_hash);

            q_s = Vec::with_capacity(mlkem768::CT_LEN + 32);
            q_s.extend_from_slice(&ct);
            q_s.extend_from_slice(&s_pk);
        }
        KexKind::EcdhNistP384 => {
            if q_c.len() != 97 || q_c[0] != 0x04 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid client P-384 ECDH public point",
                ));
            }
            let q_c_x: [u8; 48] = q_c[1..49].try_into().unwrap();
            let q_c_y: [u8; 48] = q_c[49..97].try_into().unwrap();

            let eph_sk = P384SecretKey::generate()?;
            let (q_s_x, q_s_y) = eph_sk.public_key()?;
            q_s = Vec::with_capacity(97);
            q_s.push(0x04);
            q_s.extend_from_slice(&q_s_x);
            q_s.extend_from_slice(&q_s_y);

            let shared_secret = eph_sk.ecdh(&q_c_x, &q_c_y)?;
            write_mpint(&mut shared_k_wire, &*shared_secret);
        }
        KexKind::EcdhNistP256 => {
            if q_c.len() != 65 || q_c[0] != 0x04 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid client P-256 ECDH public point",
                ));
            }
            let q_c_x: [u8; 32] = q_c[1..33].try_into().unwrap();
            let q_c_y: [u8; 32] = q_c[33..65].try_into().unwrap();

            let eph_sk = P256SecretKey::generate()?;
            let (q_s_x, q_s_y) = eph_sk.public_key()?;
            q_s = Vec::with_capacity(65);
            q_s.push(0x04);
            q_s.extend_from_slice(&q_s_x);
            q_s.extend_from_slice(&q_s_y);

            let shared_secret = eph_sk.ecdh(&q_c_x, &q_c_y)?;
            write_mpint(&mut shared_k_wire, &*shared_secret);
        }
    }

    let mut hash_input = Vec::new();
    write_ssh_string(&mut hash_input, client_banner.as_bytes());
    write_ssh_string(&mut hash_input, SERVER_BANNER.as_bytes());
    write_ssh_string(&mut hash_input, &client_kexinit);
    write_ssh_string(&mut hash_input, server_kexinit);
    write_ssh_string(&mut hash_input, host_key.public_key_blob());
    write_ssh_string(&mut hash_input, q_c);
    write_ssh_string(&mut hash_input, &q_s);
    hash_input.extend_from_slice(&shared_k_wire);

    let use_sha384 = kex_sel.kex.uses_sha384();
    let exchange_hash: Vec<u8> = if use_sha384 {
        Sha384::digest(&hash_input).to_vec()
    } else {
        Sha256::digest(&hash_input).to_vec()
    };
    let session_id = exchange_hash.clone();
    let host_sig = host_key.sign_ssh(&exchange_hash)?;

    let mut reply = Vec::new();
    reply.push(SSH_MSG_KEX_ECDH_REPLY);
    write_ssh_string(&mut reply, host_key.public_key_blob());
    write_ssh_string(&mut reply, &q_s);
    write_ssh_string(&mut reply, &host_sig);
    transport.send_packets(&[&reply, &[SSH_MSG_NEWKEYS]])?;
    let newkeys = transport.read_next_packet_blocking()?;
    if newkeys.first().copied() != Some(SSH_MSG_NEWKEYS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_NEWKEYS",
        ));
    }

    let iv_c2s: [u8; 16] = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'A',
        &session_id,
        16,
        use_sha384,
    )[..16]
        .try_into()
        .unwrap();
    let iv_s2c: [u8; 16] = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'B',
        &session_id,
        16,
        use_sha384,
    )[..16]
        .try_into()
        .unwrap();
    let enc_c2s = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'C',
        &session_id,
        kex_sel.cipher_c2s.key_len(),
        use_sha384,
    );
    let enc_s2c = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'D',
        &session_id,
        kex_sel.cipher_s2c.key_len(),
        use_sha384,
    );
    let mac_c2s: [u8; 32] = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'E',
        &session_id,
        32,
        use_sha384,
    )[..32]
        .try_into()
        .unwrap();
    let mac_s2c: [u8; 32] = derive_ssh_key(
        &shared_k_wire,
        &exchange_hash,
        b'F',
        &session_id,
        32,
        use_sha384,
    )[..32]
        .try_into()
        .unwrap();

    transport.recv_crypto = Some(TransportCrypto {
        cipher: AesCtrState::new(kex_sel.cipher_c2s, &enc_c2s, &iv_c2s)?,
        mac_key: Zeroizing::new(mac_c2s),
        etm: kex_sel.etm_c2s,
    });
    transport.send_crypto = Some(TransportCrypto {
        cipher: AesCtrState::new(kex_sel.cipher_s2c, &enc_s2c, &iv_s2c)?,
        mac_key: Zeroizing::new(mac_s2c),
        etm: kex_sel.etm_s2c,
    });

    // Service request for ssh-userauth
    let svc_req = transport.read_next_packet_blocking()?;
    if svc_req.first().copied() != Some(SSH_MSG_SERVICE_REQUEST) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_SERVICE_REQUEST",
        ));
    }
    let mut sr = WireReader::new(&svc_req[1..]);
    let svc_name = sr.read_str()?;
    if svc_name != "ssh-userauth" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported SSH service '{svc_name}'"),
        ));
    }
    let mut svc_accept = vec![SSH_MSG_SERVICE_ACCEPT];
    write_ssh_string(&mut svc_accept, b"ssh-userauth");
    transport.send_packet(&svc_accept)?;

    // UserAuth loop (publickey only)
    loop {
        let pkt = transport.read_next_packet_blocking()?;
        let msg = pkt.first().copied().unwrap_or(0);
        if msg == SSH_MSG_DISCONNECT {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "client disconnected during auth",
            ));
        }
        if msg != SSH_MSG_USERAUTH_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected SSH message {msg} during userauth"),
            ));
        }

        let mut ur = WireReader::new(&pkt[1..]);
        let username = ur.read_str()?;
        let service = ur.read_str()?;
        let method = ur.read_str()?;

        let send_failure = |transport: &mut SshTransport| -> io::Result<()> {
            let mut fail = vec![SSH_MSG_USERAUTH_FAILURE];
            write_name_list(&mut fail, "publickey");
            fail.push(0); // partial success = false
            transport.send_packet(&fail)
        };

        if service != "ssh-connection" || method != "publickey" {
            send_failure(transport)?;
            continue;
        }

        let has_sig = ur.read_bool()?;
        let alg = ur.read_str()?;
        let key_blob = ur.read_string()?;

        let matched_key = authorized_keys
            .iter()
            .find(|k| k.algorithm_name() == alg && k.key_blob() == key_blob);

        let Some(auth_key) = matched_key else {
            send_failure(transport)?;
            continue;
        };

        if !has_sig {
            let mut pk_ok = vec![SSH_MSG_USERAUTH_PK_OK];
            write_ssh_string(&mut pk_ok, alg.as_bytes());
            write_ssh_string(&mut pk_ok, key_blob);
            transport.send_packet(&pk_ok)?;
            continue;
        }

        let sig_blob = ur.read_string()?;
        let mut signed_data = Vec::new();
        write_ssh_string(&mut signed_data, &session_id);
        signed_data.push(SSH_MSG_USERAUTH_REQUEST);
        write_ssh_string(&mut signed_data, username.as_bytes());
        write_ssh_string(&mut signed_data, service.as_bytes());
        write_ssh_string(&mut signed_data, b"publickey");
        signed_data.push(1);
        write_ssh_string(&mut signed_data, alg.as_bytes());
        write_ssh_string(&mut signed_data, key_blob);

        if verify_userauth_signature(auth_key, alg, sig_blob, &signed_data) {
            transport.send_packet(&[SSH_MSG_USERAUTH_SUCCESS])?;
            return Ok(SessionSecurityInfo {
                kex: kex_sel.kex,
                auth_key_alg: auth_key.algorithm_name(),
                auth_key_deprecated: auth_key.is_deprecated_256bit(),
            });
        } else {
            send_failure(transport)?;
        }
    }
}

fn send_channel_data(transport: &mut SshTransport, peer_chan: u32, data: &[u8]) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(9 + data.len());
    pkt.push(SSH_MSG_CHANNEL_DATA);
    write_u32(&mut pkt, peer_chan);
    write_ssh_string(&mut pkt, data);
    transport.send_packet(&pkt)
}

fn close_channel_cleanly(
    transport: &mut SshTransport,
    peer_chan: u32,
    logger: &Logger,
) -> io::Result<()> {
    let t_close = logger.timer_start();
    let mut exit_req = Vec::new();
    exit_req.push(SSH_MSG_CHANNEL_REQUEST);
    write_u32(&mut exit_req, peer_chan);
    write_ssh_string(&mut exit_req, b"exit-status");
    exit_req.push(0); // want_reply = false
    write_u32(&mut exit_req, 0); // exit status 0
    transport.send_packet(&exit_req)?;

    let mut eof = vec![SSH_MSG_CHANNEL_EOF];
    write_u32(&mut eof, peer_chan);
    transport.send_packet(&eof)?;

    let mut close = vec![SSH_MSG_CHANNEL_CLOSE];
    write_u32(&mut close, peer_chan);
    transport.send_packet(&close)?;

    // Wait briefly for the peer's CHANNEL_CLOSE so the client exits cleanly with exit-status 0.
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    let _ = transport
        .client
        .socket
        .set_read_timeout(Some(Duration::from_millis(50)));
    while std::time::Instant::now() < deadline {
        match transport.read_packet() {
            Ok(ReadPacketResult::Packet(pkt)) => {
                if matches!(
                    pkt.first().copied(),
                    Some(SSH_MSG_CHANNEL_CLOSE | SSH_MSG_DISCONNECT)
                ) {
                    break;
                }
            }
            Ok(ReadPacketResult::Timeout) => continue,
            Ok(ReadPacketResult::Eof) | Err(_) => break,
        }
    }
    logger.log_timing("ssh.client_close_channel", t_close);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_ssh_client(
    client: Arc<ClientConnection>,
    peer: SocketAddr,
    authorized_keys: &[AuthorizedKey],
    host_key: &HostKey,
    state: &Arc<(Mutex<UnlockPromptState>, Condvar)>,
    shutdown: &Arc<AtomicBool>,
    attempt_tx: &mpsc::Sender<PassphraseAttempt>,
    logger: &Logger,
) -> io::Result<()> {
    let stream = &client.socket;
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_LIMIT))?;
    stream.set_write_timeout(Some(HANDSHAKE_LIMIT))?;

    let t_kex = logger.timer_start();
    let server_kexinit = build_server_kexinit(host_key.algorithm_name())?;
    let mut transport = SshTransport::new(client, Arc::clone(shutdown));
    let mut init_wire = Vec::with_capacity(SERVER_BANNER.len() + 2 + server_kexinit.len() + 32);
    init_wire.extend_from_slice(SERVER_BANNER.as_bytes());
    init_wire.extend_from_slice(b"\r\n");
    transport.encode_packet(&server_kexinit, &mut init_wire);
    (&transport.client.socket).write_all(&init_wire)?;
    (&transport.client.socket).flush()?;

    let client_banner = read_banner(&transport.client.socket)?;
    let sec_info = perform_kex_and_auth(
        &mut transport,
        &client_banner,
        &server_kexinit,
        host_key,
        authorized_keys,
    )?;
    logger.log_timing("ssh.client_kex_and_auth", t_kex);
    logger.info(&format!("authenticated SSH unlock client from {peer}"));
    if sec_info.kex == KexKind::EcdhNistP256 {
        logger.warn(&format!(
            "SSH client {peer} negotiated deprecated KEX 'ecdh-sha2-nistp256'; upgrade client to support mlkem768x25519-sha256 or ecdh-sha2-nistp384"
        ));
    }
    if sec_info.auth_key_deprecated {
        logger.warn(&format!(
            "SSH client {peer} authenticated with deprecated 256-bit key '{}'; migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384)",
            sec_info.auth_key_alg
        ));
    }

    // Wait for session channel open + shell/exec request.
    let t_chan = logger.timer_start();
    let mut peer_chan: Option<u32> = None;
    let mut has_pty = false;

    loop {
        let pkt = transport.read_next_packet_blocking()?;
        let msg = pkt.first().copied().unwrap_or(0);
        match msg {
            SSH_MSG_GLOBAL_REQUEST => {
                let mut r = WireReader::new(&pkt[1..]);
                let _req = r.read_str()?;
                let want_reply = r.read_bool()?;
                if want_reply {
                    transport.send_packet(&[SSH_MSG_REQUEST_FAILURE])?;
                }
            }
            SSH_MSG_CHANNEL_OPEN => {
                let mut r = WireReader::new(&pkt[1..]);
                let chan_type = r.read_str()?;
                let sender_chan = r.read_u32()?;
                if chan_type == "session" && peer_chan.is_none() {
                    peer_chan = Some(sender_chan);
                    let mut conf = vec![SSH_MSG_CHANNEL_OPEN_CONFIRMATION];
                    write_u32(&mut conf, sender_chan);
                    write_u32(&mut conf, 0); // recipient channel
                    write_u32(&mut conf, 256 * 1024); // window size
                    write_u32(&mut conf, 32 * 1024); // max packet
                    transport.send_packet(&conf)?;
                } else {
                    let mut fail = vec![SSH_MSG_CHANNEL_OPEN_FAILURE];
                    write_u32(&mut fail, sender_chan);
                    write_u32(&mut fail, 1); // administratively prohibited
                    write_ssh_string(&mut fail, b"only one session channel supported");
                    write_ssh_string(&mut fail, b"");
                    transport.send_packet(&fail)?;
                }
            }
            SSH_MSG_CHANNEL_REQUEST => {
                let mut r = WireReader::new(&pkt[1..]);
                let _recip = r.read_u32()?;
                let req_type = r.read_str()?;
                let want_reply = r.read_bool()?;
                let Some(pc) = peer_chan else {
                    continue;
                };
                match req_type {
                    "pty-req" => {
                        has_pty = true;
                        if want_reply {
                            let mut ok = vec![SSH_MSG_CHANNEL_SUCCESS];
                            write_u32(&mut ok, pc);
                            transport.send_packet(&ok)?;
                        }
                    }
                    "env" | "window-change" => {
                        if want_reply {
                            let mut ok = vec![SSH_MSG_CHANNEL_SUCCESS];
                            write_u32(&mut ok, pc);
                            transport.send_packet(&ok)?;
                        }
                    }
                    "shell" | "exec" => {
                        if want_reply {
                            let mut ok = vec![SSH_MSG_CHANNEL_SUCCESS];
                            write_u32(&mut ok, pc);
                            transport.send_packet(&ok)?;
                        }
                        break;
                    }
                    _ => {
                        if want_reply {
                            let mut fail = vec![SSH_MSG_CHANNEL_FAILURE];
                            write_u32(&mut fail, pc);
                            transport.send_packet(&fail)?;
                        }
                    }
                }
            }
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {}
            SSH_MSG_DISCONNECT | SSH_MSG_CHANNEL_CLOSE => return Ok(()),
            _ => {
                let mut unimpl = vec![SSH_MSG_UNIMPLEMENTED];
                write_u32(&mut unimpl, transport.seq_in.wrapping_sub(1));
                transport.send_packet(&unimpl)?;
            }
        }
    }

    let peer_chan = peer_chan.ok_or_else(|| io::Error::other("missing channel"))?;
    transport.client.session_open.store(true, Ordering::Release);
    logger.log_timing("ssh.client_channel_open", t_chan);
    transport
        .client
        .socket
        .set_read_timeout(Some(Duration::from_millis(100)))?;

    let newline = if has_pty { "\r\n" } else { "\n" };
    if sec_info.kex == KexKind::EcdhNistP256 {
        send_channel_data(
            &mut transport,
            peer_chan,
            format!(
                "WARNING: Session negotiated deprecated KEX 'ecdh-sha2-nistp256'; upgrade client to mlkem768x25519-sha256 or ecdh-sha2-nistp384.{newline}"
            )
            .as_bytes(),
        )?;
    }
    if sec_info.auth_key_deprecated {
        send_channel_data(
            &mut transport,
            peer_chan,
            format!(
                "WARNING: Authenticated with deprecated 256-bit SSH key '{}'; migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384).{newline}",
                sec_info.auth_key_alg
            )
            .as_bytes(),
        )?;
    }
    let mut line_buf = Zeroizing::new(Vec::<u8>::new());
    let mut last_prompted_vol: Option<usize> = None;
    let mut first_prompt_logged = false;

    loop {
        if shutdown.load(Ordering::Relaxed) {
            send_channel_data(
                &mut transport,
                peer_chan,
                format!("All encrypted volumes unlocked.{newline}").as_bytes(),
            )?;
            let _ = close_channel_cleanly(&mut transport, peer_chan, logger);
            return Ok(());
        }

        let t_wait = if !first_prompt_logged {
            logger.timer_start()
        } else {
            None
        };
        let current_prompt = {
            let (lock, cv) = &**state;
            let mut guard = lock.lock().unwrap();
            loop {
                if guard.finished || shutdown.load(Ordering::Relaxed) {
                    break None;
                }
                if let Some(ref active) = guard.active_prompt {
                    break Some(active.clone());
                }
                let (g, _) = cv.wait_timeout(guard, Duration::from_millis(100)).unwrap();
                guard = g;
            }
        };
        if !first_prompt_logged {
            logger.log_timing("ssh.client_wait_first_prompt", t_wait);
            first_prompt_logged = true;
        }

        let Some((vol_idx, prompt_text)) = current_prompt else {
            send_channel_data(
                &mut transport,
                peer_chan,
                format!("All encrypted volumes unlocked.{newline}").as_bytes(),
            )?;
            let _ = close_channel_cleanly(&mut transport, peer_chan, logger);
            return Ok(());
        };

        if last_prompted_vol != Some(vol_idx) {
            line_buf.clear();
            send_channel_data(&mut transport, peer_chan, prompt_text.as_bytes())?;
            last_prompted_vol = Some(vol_idx);
        }

        match transport.read_packet()? {
            ReadPacketResult::Timeout => {
                // Check if active volume changed while waiting for input.
                let changed = {
                    let (lock, _) = &**state;
                    let g = lock.lock().unwrap();
                    g.finished
                        || g.active_prompt
                            .as_ref()
                            .is_some_and(|(idx, _)| *idx != vol_idx)
                };
                if changed && last_prompted_vol == Some(vol_idx) {
                    send_channel_data(
                        &mut transport,
                        peer_chan,
                        format!("{newline}Volume unlocked.{newline}").as_bytes(),
                    )?;
                    last_prompted_vol = None;
                }
            }
            ReadPacketResult::Eof => return Ok(()),
            ReadPacketResult::Packet(pkt) => {
                let msg = pkt.first().copied().unwrap_or(0);
                match msg {
                    SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_CHANNEL_WINDOW_ADJUST => {}
                    SSH_MSG_DISCONNECT | SSH_MSG_CHANNEL_CLOSE => return Ok(()),
                    SSH_MSG_CHANNEL_EOF => {
                        if !line_buf.is_empty() {
                            let pass =
                                Zeroizing::new(String::from_utf8_lossy(&line_buf).into_owned());
                            line_buf.clear();
                            let _ = submit_passphrase_and_reply(
                                &mut transport,
                                peer_chan,
                                vol_idx,
                                pass,
                                attempt_tx,
                                newline,
                            )?;
                        }
                        // Wait briefly for unlock completion so we can return clean exit-status 0.
                        let wait_deadline = std::time::Instant::now() + Duration::from_millis(500);
                        loop {
                            let finished = {
                                let (lock, _) = &**state;
                                lock.lock().unwrap().finished
                            };
                            if finished || shutdown.load(Ordering::Relaxed) {
                                send_channel_data(
                                    &mut transport,
                                    peer_chan,
                                    format!("All encrypted volumes unlocked.{newline}").as_bytes(),
                                )?;
                                let _ = close_channel_cleanly(&mut transport, peer_chan, logger);
                                return Ok(());
                            }
                            if std::time::Instant::now() >= wait_deadline {
                                let _ = close_channel_cleanly(&mut transport, peer_chan, logger);
                                return Ok(());
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                    SSH_MSG_CHANNEL_REQUEST => {
                        let mut r = WireReader::new(&pkt[1..]);
                        let _recip = r.read_u32()?;
                        let _req = r.read_str()?;
                        let want_reply = r.read_bool()?;
                        if want_reply {
                            let mut ok = vec![SSH_MSG_CHANNEL_SUCCESS];
                            write_u32(&mut ok, peer_chan);
                            transport.send_packet(&ok)?;
                        }
                    }
                    SSH_MSG_CHANNEL_DATA => {
                        let mut r = WireReader::new(&pkt[1..]);
                        let _recip = r.read_u32()?;
                        let data = r.read_string()?;
                        for &b in data {
                            match b {
                                b'\r' | b'\n' => {
                                    // Several complete lines can arrive in a single packet.
                                    // Do not queue another attempt after the final unlock.
                                    if shutdown.load(Ordering::Acquire) {
                                        break;
                                    }
                                    // Avoid submitting duplicate empty line when client sends "\r\n"
                                    if b == b'\n' && line_buf.is_empty() && has_pty {
                                        continue;
                                    }
                                    if has_pty {
                                        send_channel_data(
                                            &mut transport,
                                            peer_chan,
                                            newline.as_bytes(),
                                        )?;
                                    }
                                    let pass = Zeroizing::new(
                                        String::from_utf8_lossy(&line_buf).into_owned(),
                                    );
                                    line_buf.clear();
                                    let unlocked = submit_passphrase_and_reply(
                                        &mut transport,
                                        peer_chan,
                                        vol_idx,
                                        pass,
                                        attempt_tx,
                                        newline,
                                    )?;
                                    if unlocked {
                                        last_prompted_vol = None;
                                    } else {
                                        // Re-prompt if still on the same volume
                                        let still_same = {
                                            let (lock, _) = &**state;
                                            let g = lock.lock().unwrap();
                                            !g.finished
                                                && g.active_prompt
                                                    .as_ref()
                                                    .is_some_and(|(idx, _)| *idx == vol_idx)
                                        };
                                        if still_same {
                                            send_channel_data(
                                                &mut transport,
                                                peer_chan,
                                                prompt_text.as_bytes(),
                                            )?;
                                        } else {
                                            last_prompted_vol = None;
                                        }
                                    }
                                }
                                0x08 | 0x7f => {
                                    line_buf.pop();
                                }
                                0x03 | 0x04 => {
                                    let _ =
                                        close_channel_cleanly(&mut transport, peer_chan, logger);
                                    return Ok(());
                                }
                                _ => {
                                    if line_buf.len() < 1024 {
                                        line_buf.push(b);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn submit_passphrase_and_reply(
    transport: &mut SshTransport,
    peer_chan: u32,
    vol_idx: usize,
    passphrase: Zeroizing<String>,
    attempt_tx: &mpsc::Sender<PassphraseAttempt>,
    newline: &str,
) -> io::Result<bool> {
    let (resp_tx, resp_rx) = mpsc::channel();
    if attempt_tx
        .send(PassphraseAttempt {
            volume_index: vol_idx,
            passphrase,
            responder: resp_tx,
        })
        .is_err()
    {
        return Ok(true);
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    let response = loop {
        match resp_rx.recv_timeout(Duration::from_millis(100)) {
            Err(mpsc::RecvTimeoutError::Timeout)
                if Instant::now() < deadline && !transport.shutdown.load(Ordering::Acquire) =>
            {
                continue;
            }
            result => break result,
        }
    };
    match response {
        Ok(UnlockOutcome::Unlocked) => {
            send_channel_data(
                transport,
                peer_chan,
                format!("Volume unlocked.{newline}").as_bytes(),
            )?;
            Ok(true)
        }
        Ok(UnlockOutcome::Done) => Ok(true),
        Ok(UnlockOutcome::Incorrect) => {
            send_channel_data(
                transport,
                peer_chan,
                format!("Incorrect passphrase.{newline}").as_bytes(),
            )?;
            Ok(false)
        }
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn handshake_deadline_only_closes_pending_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let client = Arc::new(ClientConnection {
            socket: listener.accept().unwrap().0,
            deadline: Instant::now(),
            session_open: AtomicBool::new(true),
        });
        let worker = ClientWorker {
            connection: Arc::downgrade(&client),
            handle: thread::spawn(|| {}),
        };
        assert!(worker.handshake_deadline().is_none());
        (&client.socket).write_all(b"x").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");

        client.session_open.store(false, Ordering::Release);
        assert!(worker.handshake_deadline().is_none());
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
        worker.handle.join().unwrap();
    }

    #[test]
    fn mpint_encoding_cases() {
        assert_eq!(encode_mpint(&[0, 0, 0]), Vec::<u8>::new());
        assert_eq!(encode_mpint(&[0, 0x7f, 0x01]), vec![0x7f, 0x01]);
        assert_eq!(encode_mpint(&[0x80, 0x01]), vec![0x00, 0x80, 0x01]);
    }

    #[test]
    fn aes_ctr_stream_roundtrip() {
        let key = [0x42u8; 32];
        let iv = [0xffu8; 16];
        let mut enc = AesCtrState::new(CipherKind::Aes256Ctr, &key, &iv).unwrap();
        let mut dec = AesCtrState::new(CipherKind::Aes256Ctr, &key, &iv).unwrap();

        let original = b"SSH-2.0-rooster continuous CTR keystream test across block boundary!!";
        let mut buf = original.to_vec();
        enc.apply_keystream(&mut buf[..17]);
        enc.apply_keystream(&mut buf[17..]);
        assert_ne!(&buf[..], original);

        dec.apply_keystream(&mut buf[..5]);
        dec.apply_keystream(&mut buf[5..]);
        assert_eq!(&buf[..], original);
    }

    #[test]
    fn authorized_keys_parsing_ed25519_and_ecdsa() {
        let ed = HostKey::from_ed25519_seed([7u8; 32]);
        let ec256 = HostKey::from_ecdsa_p256_scalar([9u8; 32]).unwrap();
        let ec384 = HostKey::from_ecdsa_p384_scalar([11u8; 48]).unwrap();
        let line1 = format!(
            "# comment\nno-port-forwarding,command=\"ignored\" ssh-ed25519 {} ed@host\n",
            BASE64.encode(ed.public_key_blob())
        );
        let line2 = format!(
            "ecdsa-sha2-nistp256 {} ec256@host\necdsa-sha2-nistp384 {} ec384@host\ninvalid-alg AAAA\n",
            BASE64.encode(ec256.public_key_blob()),
            BASE64.encode(ec384.public_key_blob())
        );
        let parsed = parse_authorized_keys(&(line1 + &line2));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].algorithm_name(), "ssh-ed25519");
        assert!(parsed[0].is_deprecated_256bit());
        assert_eq!(parsed[0].key_blob(), ed.public_key_blob());
        assert_eq!(parsed[1].algorithm_name(), "ecdsa-sha2-nistp256");
        assert!(parsed[1].is_deprecated_256bit());
        assert_eq!(parsed[1].key_blob(), ec256.public_key_blob());
        assert_eq!(parsed[2].algorithm_name(), "ecdsa-sha2-nistp384");
        assert!(!parsed[2].is_deprecated_256bit());
        assert_eq!(parsed[2].key_blob(), ec384.public_key_blob());
    }

    fn has_openssh_tools() -> bool {
        Command::new("ssh")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
            && Command::new("ssh-keygen")
                .arg("--help")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
    }

    fn make_temp_dir(label: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("rooster_ssh_test_{}_{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn run_ssh_unlock_scenario(
        key_type: &str,
        key_bits: Option<&str>,
        kex_alg: Option<&str>,
        wrong_first: bool,
        reject_unauth: bool,
        expect_warning: bool,
    ) {
        if !has_openssh_tools() {
            return;
        }
        let dir = make_temp_dir(&format!(
            "{key_type}_{}_{}_{wrong_first}_{reject_unauth}",
            key_bits.unwrap_or("def"),
            kex_alg.unwrap_or("default")
        ));
        let host_key_path = dir.join("host_key");
        let client_key_path = dir.join("client_key");
        let other_key_path = dir.join("other_key");

        for (path, kt, bits) in [
            (&host_key_path, key_type, key_bits),
            (&client_key_path, key_type, key_bits),
            (&other_key_path, "ed25519", None),
        ] {
            let mut cmd = Command::new("ssh-keygen");
            cmd.args(["-q", "-t", kt]);
            if let Some(b) = bits {
                cmd.args(["-b", b]);
            }
            let status = cmd.args(["-N", "", "-f"]).arg(path).status().unwrap();
            assert!(status.success());
        }

        let host_pem = fs::read_to_string(&host_key_path).unwrap();
        let host_key = parse_openssh_private_key(&host_pem).unwrap();

        let auth_pub = fs::read_to_string(dir.join("client_key.pub")).unwrap();
        let authorized = parse_authorized_keys(&auth_pub);
        assert_eq!(authorized.len(), 1);

        let logger = Logger::new(true);
        let mut server =
            SshUnlockServer::start("127.0.0.1:0".parse().unwrap(), authorized, host_key, logger)
                .unwrap();
        let addr = server.local_addr();
        // Leave peers stalled before the banner and inside the packet length.
        let mut stalled = Vec::new();
        for bytes in [&b""[..], b"SSH-2.0-test\r\n\x00\x00"] {
            let mut peer = TcpStream::connect(addr).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut prefix = [0; 4];
            peer.read_exact(&mut prefix).unwrap();
            assert_eq!(&prefix, b"SSH-");
            peer.write_all(bytes).unwrap();
            stalled.push(peer);
        }
        server.set_active_volume(
            0,
            "Enter passphrase for ssh-var-luks (/dev/vda2): ".to_string(),
        );

        let expected_pass = "super-secret-luks";
        let handler = thread::spawn(move || {
            loop {
                if let Some(attempt) = server.recv_attempt_timeout(Duration::from_millis(50)) {
                    if *attempt.passphrase == expected_pass {
                        let _ = attempt.responder.send(UnlockOutcome::Unlocked);
                        let started = Instant::now();
                        server.finish_and_shutdown();
                        assert!(started.elapsed() < Duration::from_secs(2));
                        return true;
                    } else {
                        let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                    }
                }
            }
        });

        let common_ssh_args = |key: &std::path::Path| -> Vec<String> {
            let mut args = vec![
                "-F".into(),
                "/dev/null".into(),
                "-o".into(),
                "StrictHostKeyChecking=no".into(),
                "-o".into(),
                "UserKnownHostsFile=/dev/null".into(),
                "-o".into(),
                "BatchMode=yes".into(),
                "-o".into(),
                "IdentitiesOnly=yes".into(),
                "-o".into(),
                "ConnectTimeout=5".into(),
            ];
            if let Some(kex) = kex_alg {
                args.push("-o".into());
                args.push(format!("KexAlgorithms={kex}"));
            }
            args.extend([
                "-p".into(),
                addr.port().to_string(),
                "-i".into(),
                key.to_string_lossy().into_owned(),
                "-T".into(),
                "root@127.0.0.1".into(),
            ]);
            args
        };

        if reject_unauth {
            let mut child = Command::new("ssh")
                .args(common_ssh_args(&other_key_path))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdin.take());
            let out = child.wait_with_output().unwrap();
            assert!(!out.status.success(), "unauthorized key must be rejected");
        }

        let mut child = Command::new("ssh")
            .args(common_ssh_args(&client_key_path))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let mut stdin = child.stdin.take().unwrap();
            if wrong_first {
                stdin.write_all(b"wrong-pass\n").unwrap();
                stdin.flush().unwrap();
                thread::sleep(Duration::from_millis(150));
            }
            let mut input = format!("{expected_pass}\n");
            if reject_unauth {
                // Extra buffered lines must not each wait for a reply on shutdown.
                input.push_str(&"\n".repeat(32));
            }
            stdin.write_all(input.as_bytes()).unwrap();
            stdin.flush().unwrap();
        }

        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "ssh unlock failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(stdout_str.contains("Volume unlocked."));
        assert_eq!(stdout_str.contains("WARNING:"), expect_warning);
        assert!(handler.join().unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn openssh_real_client_ed25519_unlock() {
        run_ssh_unlock_scenario("ed25519", None, None, false, true, true);
    }

    #[test]
    fn openssh_real_client_ecdsa_p256_and_retry_unlock() {
        run_ssh_unlock_scenario("ecdsa", Some("256"), None, true, false, true);
    }

    #[test]
    fn openssh_real_client_ecdsa_p384_mlkem_unlock() {
        run_ssh_unlock_scenario(
            "ecdsa",
            Some("384"),
            Some("mlkem768x25519-sha256"),
            false,
            true,
            false,
        );
    }

    #[test]
    fn openssh_real_client_ecdh_p384_unlock() {
        run_ssh_unlock_scenario(
            "ecdsa",
            Some("384"),
            Some("ecdh-sha2-nistp384"),
            false,
            false,
            false,
        );
    }

    #[test]
    fn openssh_real_client_ecdh_p256_fallback_warns() {
        run_ssh_unlock_scenario(
            "ecdsa",
            Some("384"),
            Some("ecdh-sha2-nistp256"),
            false,
            false,
            true,
        );
    }
}
