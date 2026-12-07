//! Pure-Rust Clevis Tang (NBDE) client for LUKS1 (LUKSMeta) and LUKS2 tokens.
//!
//! Implements RFC 7516/7518 JWE (`ECDH-ES` + `A256GCM`/`A128GCM`), RFC 7638 JWK
//! thumbprints, NIST SP 800-38D AES-GCM, and Tang ECMR key recovery over HTTP/1.1.

use crate::luks2::{ClevisToken, sha1_digest};
use crate::p256::{self, SecretKey};
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use zeroize::Zeroizing;

const TANG_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

enum AesGcmCipher {
    K128(Aes128),
    K256(Aes256),
}

impl AesGcmCipher {
    fn new(key: &[u8]) -> io::Result<Self> {
        match key.len() {
            16 => Ok(Self::K128(Aes128::new_from_slice(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            })?)),
            32 => Ok(Self::K256(Aes256::new_from_slice(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            })?)),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported AES-GCM key length: {other} bytes"),
            )),
        }
    }

    fn encrypt_block(&self, data: [u8; 16]) -> [u8; 16] {
        let mut blk = Block::from(data);
        match self {
            Self::K128(c) => c.encrypt_block(&mut blk),
            Self::K256(c) => c.encrypt_block(&mut blk),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&blk);
        out
    }
}

/// Multiplication in GF(2^128) using NIST SP 800-38D bit ordering.
fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash_update(h: u128, state: &mut u128, block: &[u8; 16]) {
    let x = u128::from_be_bytes(*block);
    *state = gf128_mul(*state ^ x, h);
}

fn ghash(h_bytes: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(h_bytes);
    let mut state = 0u128;

    for chunk in aad.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        ghash_update(h, &mut state, &block);
    }

    for chunk in ct.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        ghash_update(h, &mut state, &block);
    }

    let mut len_block = [0u8; 16];
    let aad_bits = (aad.len() as u64).saturating_mul(8);
    let ct_bits = (ct.len() as u64).saturating_mul(8);
    len_block[0..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    ghash_update(h, &mut state, &len_block);

    state.to_be_bytes()
}

/// Pure-Rust AES-128-GCM / AES-256-GCM authenticated decryption (96-bit IV, 128-bit tag).
pub fn aes_gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    if iv.len() != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported AES-GCM IV length: {} bytes (expected 12)",
                iv.len()
            ),
        ));
    }
    if tag.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported AES-GCM tag length: {} bytes (expected 16)",
                tag.len()
            ),
        ));
    }

    let cipher = AesGcmCipher::new(key)?;
    let h = cipher.encrypt_block([0u8; 16]);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());

    let s = ghash(h, aad, ciphertext);
    let ej0 = cipher.encrypt_block(j0);
    let mut computed_tag = [0u8; 16];
    for i in 0..16 {
        computed_tag[i] = s[i] ^ ej0[i];
    }

    if !ct_eq(&computed_tag, tag) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AES-GCM authentication tag mismatch",
        ));
    }

    let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len()]);
    let mut counter = 2u32;
    for (pt_chunk, ct_chunk) in plaintext.chunks_mut(16).zip(ciphertext.chunks(16)) {
        let mut ctr_block = [0u8; 16];
        ctr_block[..12].copy_from_slice(iv);
        ctr_block[12..16].copy_from_slice(&counter.to_be_bytes());
        let keystream = cipher.encrypt_block(ctr_block);
        for (dst, (&c, &k)) in pt_chunk
            .iter_mut()
            .zip(ct_chunk.iter().zip(keystream.iter()))
        {
            *dst = c ^ k;
        }
        counter = counter.wrapping_add(1);
    }

    Ok(plaintext)
}

#[cfg(test)]
fn aes_gcm_encrypt(key: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let cipher = AesGcmCipher::new(key).unwrap();
    let h = cipher.encrypt_block([0u8; 16]);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());

    let mut ct = vec![0u8; plaintext.len()];
    let mut counter = 2u32;
    for (ct_chunk, pt_chunk) in ct.chunks_mut(16).zip(plaintext.chunks(16)) {
        let mut ctr_block = [0u8; 16];
        ctr_block[..12].copy_from_slice(iv);
        ctr_block[12..16].copy_from_slice(&counter.to_be_bytes());
        let keystream = cipher.encrypt_block(ctr_block);
        for (dst, (&p, &k)) in ct_chunk
            .iter_mut()
            .zip(pt_chunk.iter().zip(keystream.iter()))
        {
            *dst = p ^ k;
        }
        counter = counter.wrapping_add(1);
    }

    let s = ghash(h, aad, &ct);
    let ej0 = cipher.encrypt_block(j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    (ct, tag)
}

fn decode_b64url_32(s: &str, label: &str) -> io::Result<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid {label}: {e}")))?;
    if bytes.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    } else if bytes.len() < 32 {
        // Handle unpadded big-endian coordinates missing leading zero bytes
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(&bytes);
        Ok(out)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid P-256 coordinate length for {label}: {}",
                bytes.len()
            ),
        ))
    }
}

fn parse_p256_jwk_coords(jwk: &serde_json::Value, label: &str) -> io::Result<([u8; 32], [u8; 32])> {
    let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
    let crv = jwk.get("crv").and_then(|v| v.as_str()).unwrap_or("");
    if kty != "EC" || crv != "P-256" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported JWK curve for {label}: kty={kty}, crv={crv}"),
        ));
    }
    let x_str = jwk
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing {label}.x")))?;
    let y_str = jwk
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing {label}.y")))?;
    Ok((
        decode_b64url_32(x_str, &format!("{label}.x"))?,
        decode_b64url_32(y_str, &format!("{label}.y"))?,
    ))
}

/// Computes RFC 7638 canonical P-256 JWK thumbprints (SHA-256 and SHA-1).
fn jwk_p256_thumbprints(x_b64: &str, y_b64: &str) -> (String, String) {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    let s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let s1 = URL_SAFE_NO_PAD.encode(sha1_digest(canonical.as_bytes()));
    (s256, s1)
}

/// RFC 7518 Section 4.6.2 Concat KDF with SHA-256 for ECDH-ES.
fn ecdh_es_concat_kdf(
    shared_z: &[u8; 32],
    enc: &str,
    apu: &[u8],
    apv: &[u8],
    key_bytes: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if key_bytes > 32 || key_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported KDF output size: {key_bytes} bytes"),
        ));
    }
    let key_bits = (key_bytes * 8) as u32;
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(shared_z);
    hasher.update((enc.len() as u32).to_be_bytes());
    hasher.update(enc.as_bytes());
    hasher.update((apu.len() as u32).to_be_bytes());
    hasher.update(apu);
    hasher.update((apv.len() as u32).to_be_bytes());
    hasher.update(apv);
    hasher.update(key_bits.to_be_bytes());

    let digest = Zeroizing::new(hasher.finalize().to_vec());
    Ok(Zeroizing::new(digest[..key_bytes].to_vec()))
}

struct ParsedJwe<'a> {
    protected_b64: String,
    iv_b64: String,
    ct_b64: String,
    tag_b64: String,
    _marker: std::marker::PhantomData<&'a ()>,
}

fn split_jwe(jwe: &serde_json::Value) -> io::Result<ParsedJwe<'_>> {
    if let Some(compact) = jwe.as_str() {
        let parts: Vec<&str> = compact.split('.').collect();
        if parts.len() != 5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid compact JWE segment count",
            ));
        }
        return Ok(ParsedJwe {
            protected_b64: parts[0].to_string(),
            iv_b64: parts[2].to_string(),
            ct_b64: parts[3].to_string(),
            tag_b64: parts[4].to_string(),
            _marker: std::marker::PhantomData,
        });
    }

    let obj = jwe.as_object().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Clevis JWE must be object or compact string",
        )
    })?;
    let get_str = |field: &str| -> io::Result<String> {
        obj.get(field)
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, format!("missing JWE.{field}"))
            })
    };
    Ok(ParsedJwe {
        protected_b64: get_str("protected")?,
        iv_b64: get_str("iv")?,
        ct_b64: get_str("ciphertext")?,
        tag_b64: get_str("tag")?,
        _marker: std::marker::PhantomData,
    })
}

fn extract_adv_keys(adv: &serde_json::Value) -> io::Result<Vec<serde_json::Value>> {
    if let Some(arr) = adv.get("keys").and_then(|v| v.as_array()) {
        return Ok(arr.clone());
    }
    if let Some(payload_b64) = adv.get("payload").and_then(|v| v.as_str()) {
        let decoded = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid adv.payload: {e}"),
                )
            })?;
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid adv.payload JSON: {e}"),
            )
        })?;
        if let Some(arr) = parsed.get("keys").and_then(|v| v.as_array()) {
            return Ok(arr.clone());
        }
    }
    if let Some(compact) = adv.as_str() {
        let parts: Vec<&str> = compact.split('.').collect();
        if parts.len() == 3 {
            let decoded = URL_SAFE_NO_PAD.decode(parts[1].as_bytes()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid compact adv: {e}"),
                )
            })?;
            let parsed: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid compact adv JSON: {e}"),
                )
            })?;
            if let Some(arr) = parsed.get("keys").and_then(|v| v.as_array()) {
                return Ok(arr.clone());
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing keys in Tang advertisement",
    ))
}

fn find_tang_key_for_kid(
    keys: &[serde_json::Value],
    kid: &str,
) -> io::Result<([u8; 32], [u8; 32])> {
    for key in keys {
        let kty = key.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let crv = key.get("crv").and_then(|v| v.as_str()).unwrap_or("");
        if kty != "EC" || crv != "P-256" {
            continue;
        }
        let Some(x_b64) = key.get("x").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(y_b64) = key.get("y").and_then(|v| v.as_str()) else {
            continue;
        };
        let explicit_kid = key.get("kid").and_then(|v| v.as_str());
        let (t256, t1) = jwk_p256_thumbprints(x_b64, y_b64);
        if explicit_kid == Some(kid) || t256 == kid || t1 == kid {
            return parse_p256_jwk_coords(key, "tang.key");
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no P-256 Tang key matching kid '{kid}' found in advertisement"),
    ))
}

struct HttpEndpoint {
    connect_host: String,
    host_header: String,
    port: u16,
    base_path: String,
}

fn parse_http_url(raw_url: &str) -> io::Result<HttpEndpoint> {
    let trimmed = raw_url.trim();
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Tang URL scheme (only http:// is supported): {trimmed}"),
        )
    })?;

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let base_path = path_part.trim_end_matches('/').to_string();

    if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 Tang authority")
        })?;
        let host = &authority[1..close];
        let after = &authority[close + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Tang port"))?
        } else if after.is_empty() {
            80
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Tang authority",
            ));
        };
        Ok(HttpEndpoint {
            connect_host: host.to_string(),
            host_header: authority.to_string(),
            port,
            base_path,
        })
    } else if let Some((host, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Tang port"))?;
        Ok(HttpEndpoint {
            connect_host: host.to_string(),
            host_header: authority.to_string(),
            port,
            base_path,
        })
    } else {
        Ok(HttpEndpoint {
            connect_host: authority.to_string(),
            host_header: authority.to_string(),
            port: 80,
            base_path,
        })
    }
}

fn decode_chunked_body(raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed chunked HTTP response",
                )
            })?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk hex size"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunked HTTP body",
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

fn http_post_tang_rec(url: &str, kid: &str, request_body: &str) -> io::Result<Vec<u8>> {
    let ep = parse_http_url(url)?;
    let addr: SocketAddr = (ep.connect_host.as_str(), ep.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("failed to resolve Tang host {}", ep.connect_host),
            )
        })?;

    let mut stream = TcpStream::connect_timeout(&addr, TANG_IO_TIMEOUT)?;
    stream.set_read_timeout(Some(TANG_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(TANG_IO_TIMEOUT))?;

    let req_path = format!("{}/rec/{kid}", ep.base_path);
    let req = format!(
        "POST {req_path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/jwk+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ep.host_header,
        request_body.len(),
        request_body
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_HTTP_RESPONSE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Tang HTTP response exceeded size limit",
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if raw.is_empty() {
                    return Err(e);
                }
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let hdr_str = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP headers"))?;
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(io::Error::other(format!(
            "Tang server returned HTTP status {status_code}"
        )));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }

    let body = &raw[hdr_end + 4..];
    if is_chunked {
        decode_chunked_body(body)
    } else if let Some(len) = content_length {
        if body.len() < len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Tang HTTP response body",
            ));
        }
        Ok(body[..len].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

/// Recovers the Clevis passphrase from a Tang-bound `ClevisToken` using ECMR over HTTP.
pub fn recover_clevis_passphrase(token: &ClevisToken) -> io::Result<Zeroizing<Vec<u8>>> {
    let parsed = split_jwe(&token.jwe)?;
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(parsed.protected_b64.as_bytes())
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("JWE protected header: {e}"),
            )
        })?;
    let hdr: serde_json::Value = serde_json::from_slice(&protected_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE header JSON: {e}")))?;

    let alg = hdr.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if alg != "ECDH-ES" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported JWE alg '{alg}' (expected ECDH-ES)"),
        ));
    }
    let enc = hdr.get("enc").and_then(|v| v.as_str()).unwrap_or("");
    let cek_len = match enc {
        "A256GCM" => 32usize,
        "A128GCM" => 16usize,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported JWE enc '{other}'"),
            ));
        }
    };

    let kid = hdr
        .get("kid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing JWE kid"))?;
    let epk_val = hdr
        .get("epk")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing JWE epk"))?;
    let (ex, ey) = parse_p256_jwk_coords(epk_val, "epk")?;

    let apu = if let Some(s) = hdr.get("apu").and_then(|v| v.as_str()) {
        URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE apu: {e}")))?
    } else {
        Vec::new()
    };
    let apv = if let Some(s) = hdr.get("apv").and_then(|v| v.as_str()) {
        URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE apv: {e}")))?
    } else {
        Vec::new()
    };

    let clevis = hdr
        .get("clevis")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing clevis JWE metadata"))?;
    let pin = clevis.get("pin").and_then(|v| v.as_str()).unwrap_or("");
    if pin != "tang" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Clevis pin '{pin}' (only 'tang' is supported)"),
        ));
    }
    let tang = clevis
        .get("tang")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing clevis.tang"))?;
    let url = tang
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing clevis.tang.url"))?;
    let adv = tang
        .get("adv")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing clevis.tang.adv"))?;
    let keys = extract_adv_keys(adv)?;
    let (sx, sy) = find_tang_key_for_kid(&keys, kid)?;

    // Tang ECMR client step:
    // 1. Choose blinding scalar e, compute E_tmp = e * G, X = E + E_tmp.
    let e_blind = SecretKey::generate()?;
    let (ep_x, ep_y) = e_blind.public_key()?;
    let (xx, xy) = p256::point_add(&ex, &ey, &ep_x, &ep_y)?;

    let req_jwk = serde_json::json!({
        "alg": "ECMR",
        "crv": "P-256",
        "kty": "EC",
        "x": URL_SAFE_NO_PAD.encode(xx),
        "y": URL_SAFE_NO_PAD.encode(xy),
    });
    let resp_bytes = http_post_tang_rec(url, kid, &req_jwk.to_string())?;
    let resp_jwk: serde_json::Value = serde_json::from_slice(&resp_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Tang response JWK: {e}"),
        )
    })?;
    let (yx, yy) = parse_p256_jwk_coords(&resp_jwk, "tang.response")?;

    // 2. Unblind: B = e * S, Z_pt = Y - B, shared Z = Z_pt.x.
    let (bx, by) = e_blind.scalar_mul_point(&sx, &sy)?;
    let (zx, _zy) = p256::point_sub(&yx, &yy, &bx, &by)?;

    // 3. Derive CEK with RFC 7518 Concat KDF and decrypt JWE payload.
    let cek = ecdh_es_concat_kdf(&zx, enc, &apu, &apv, cek_len)?;
    let iv = URL_SAFE_NO_PAD
        .decode(parsed.iv_b64.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE iv: {e}")))?;
    let ct = URL_SAFE_NO_PAD
        .decode(parsed.ct_b64.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE ciphertext: {e}")))?;
    let tag = URL_SAFE_NO_PAD
        .decode(parsed.tag_b64.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JWE tag: {e}")))?;

    aes_gcm_decrypt(&cek, &iv, parsed.protected_b64.as_bytes(), &ct, &tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::luks2::{parse_luks_header, unlock_luks};
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::thread;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_aes_gcm_test_vectors_and_tamper_rejection() {
        // NIST SP 800-38D Test Case 14 (AES-256-GCM, 96-bit IV, 0-bit AAD, 128-bit PT)
        let key = hex_decode("0000000000000000000000000000000000000000000000000000000000000000");
        let iv = hex_decode("000000000000000000000000");
        let pt = hex_decode("00000000000000000000000000000000");
        let expected_ct = hex_decode("cea7403d4d606b6e074ec5d3baf39d18");
        let expected_tag = hex_decode("d0d1c8a799996bf0265b98b5d48ab919");

        let dec = aes_gcm_decrypt(&key, &iv, &[], &expected_ct, &expected_tag).unwrap();
        assert_eq!(*dec, pt);

        // NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD)
        let k128 = hex_decode("feffe9928665731c6d6a8f9467308308");
        let iv128 = hex_decode("cafebabefacedbaddecaf888");
        let aad128 = hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt128 = hex_decode(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let ct128 = hex_decode(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let tag128 = hex_decode("5bc94fbc3221a5db94fae95ae7121a47");

        let dec128 = aes_gcm_decrypt(&k128, &iv128, &aad128, &ct128, &tag128).unwrap();
        assert_eq!(*dec128, pt128);

        // Tampered tag and AAD must fail
        let mut bad_tag = tag128.clone();
        bad_tag[0] ^= 1;
        assert!(aes_gcm_decrypt(&k128, &iv128, &aad128, &ct128, &bad_tag).is_err());

        let mut bad_aad = aad128.clone();
        bad_aad[0] ^= 1;
        assert!(aes_gcm_decrypt(&k128, &iv128, &bad_aad, &ct128, &tag128).is_err());
    }

    #[test]
    fn tang_ecmr_recovery_roundtrip_over_mock_http_server() {
        let server_sk_bytes = [
            0xC8, 0x8F, 0x01, 0xF5, 0x10, 0xD9, 0xAC, 0x3F, 0x70, 0xA2, 0x92, 0xDA, 0xA2, 0x31,
            0x6D, 0xE5, 0x44, 0xE9, 0xAA, 0xB8, 0xAF, 0xE8, 0x40, 0x49, 0xC6, 0x2A, 0x9C, 0x57,
            0x86, 0x2D, 0x14, 0x33,
        ];
        let server_sk = SecretKey::from_bytes(&server_sk_bytes).unwrap();
        let (sx, sy) = server_sk.public_key().unwrap();
        let sx_b64 = URL_SAFE_NO_PAD.encode(sx);
        let sy_b64 = URL_SAFE_NO_PAD.encode(sy);
        let (kid, _) = jwk_p256_thumbprints(&sx_b64, &sy_b64);

        // Provisioning ephemeral key E
        let epk_sk = SecretKey::from_bytes(&[
            0xC6, 0xEF, 0x9C, 0x5D, 0x78, 0xAE, 0x01, 0x2A, 0x01, 0x11, 0x64, 0xAC, 0xB3, 0x97,
            0xCE, 0x20, 0x88, 0x68, 0x5D, 0x8F, 0x06, 0xBF, 0x9B, 0xE0, 0xB2, 0x83, 0xAB, 0x46,
            0x47, 0x6B, 0xEE, 0x53,
        ])
        .unwrap();
        let (ex, ey) = epk_sk.public_key().unwrap();
        let z_expected = epk_sk.ecdh(&sx, &sy).unwrap();
        let cek = ecdh_es_concat_kdf(&z_expected, "A256GCM", &[], &[], 32).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let adv_payload = serde_json::json!({
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": sx_b64,
                    "y": sy_b64,
                    "alg": "ECMR",
                    "key_ops": ["deriveKey"]
                }
            ]
        });
        let adv_jws = serde_json::json!({
            "payload": URL_SAFE_NO_PAD.encode(adv_payload.to_string().as_bytes()),
            "signatures": []
        });

        let protected_json = serde_json::json!({
            "alg": "ECDH-ES",
            "enc": "A256GCM",
            "kid": kid,
            "epk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(ex),
                "y": URL_SAFE_NO_PAD.encode(ey),
            },
            "clevis": {
                "pin": "tang",
                "tang": {
                    "url": format!("http://127.0.0.1:{}", addr.port()),
                    "adv": adv_jws,
                }
            }
        });
        let protected_b64 = URL_SAFE_NO_PAD.encode(protected_json.to_string().as_bytes());
        let iv = [0x42u8; 12];
        let secret_passphrase = b"clevis-recovered-passphrase";
        let (ct, tag) = aes_gcm_encrypt(&cek, &iv, protected_b64.as_bytes(), secret_passphrase);

        let jwe = serde_json::json!({
            "protected": protected_b64,
            "iv": URL_SAFE_NO_PAD.encode(iv),
            "ciphertext": URL_SAFE_NO_PAD.encode(ct),
            "tag": URL_SAFE_NO_PAD.encode(tag),
        });

        let srv_handle = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            assert!(req_str.contains(&format!("POST /rec/{kid} HTTP/1.1")));
            let body_start = req_str.find("\r\n\r\n").unwrap() + 4;
            let body_json: serde_json::Value =
                serde_json::from_str(&req_str[body_start..]).unwrap();
            let (xx, xy) = parse_p256_jwk_coords(&body_json, "req").unwrap();
            let srv_sk = SecretKey::from_bytes(&server_sk_bytes).unwrap();
            let (yx, yy) = srv_sk.scalar_mul_point(&xx, &xy).unwrap();
            let resp_body = serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(yx),
                "y": URL_SAFE_NO_PAD.encode(yy),
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/jwk+json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            conn.write_all(resp.as_bytes()).unwrap();
        });

        let token = ClevisToken {
            id: "0".to_string(),
            keyslots: vec!["0".to_string()],
            jwe,
        };
        let recovered = recover_clevis_passphrase(&token).unwrap();
        assert_eq!(recovered.as_slice(), secret_passphrase);
        srv_handle.join().unwrap();

        // Also test unlocking a real cryptsetup LUKS2 image with the recovered passphrase if available.
        if std::process::Command::new("cryptsetup")
            .arg("--version")
            .status()
            .is_ok_and(|s| s.success())
        {
            let dir =
                std::env::temp_dir().join(format!("rooster_clevis_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let img_path = dir.join("clevis_luks2.img");
            let file = std::fs::File::create(&img_path).unwrap();
            file.set_len(32 * 1024 * 1024).unwrap();
            drop(file);

            let mut child = std::process::Command::new("cryptsetup")
                .args([
                    "luksFormat",
                    "--type",
                    "luks2",
                    "--batch-mode",
                    "--pbkdf",
                    "argon2id",
                    "--pbkdf-memory",
                    "4096",
                    "--pbkdf-parallel",
                    "1",
                    "--pbkdf-force-iterations",
                    "4",
                    "--key-file",
                    "-",
                ])
                .arg(&img_path)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(&recovered).unwrap();
            assert!(child.wait().unwrap().success());

            let mut f = std::fs::File::open(&img_path).unwrap();
            let hdr = parse_luks_header(&mut f).unwrap();
            let vol = unlock_luks(&mut f, &hdr, &recovered).unwrap().unwrap();
            assert_eq!(vol.luks_version, 2);
            let _ = std::fs::remove_dir_all(&dir);
        }
        // Keep Cursor import used cleanly
        let _ = Cursor::new(Vec::<u8>::new());
    }
}
