use crate::luks2::Tpm2Token;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_POLICY_AUTH_VALUE: u32 = 0x0000_016B;
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_SRK_PERSISTENT_HANDLE: u32 = 0x8100_0001;

const TPM_SE_POLICY: u8 = 0x01;

const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_SHA384: u16 = 0x000C;
const TPM_ALG_SHA512: u16 = 0x000D;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;

// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
const SRK_OBJECT_ATTRS: u32 = 0x0003_0472;
// Same without noDA (default tpm2_createprimary template)
const SRK_OBJECT_ATTRS_NO_NODA: u32 = 0x0003_0072;

pub trait Tpm2Transport {
    fn transmit(&mut self, cmd: &[u8]) -> io::Result<Vec<u8>>;
}

pub struct FileTransport {
    file: File,
}

impl FileTransport {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self { file })
    }
}

impl Tpm2Transport for FileTransport {
    fn transmit(&mut self, cmd: &[u8]) -> io::Result<Vec<u8>> {
        self.file.write_all(cmd)?;
        self.file.flush()?;

        let mut buf = vec![0u8; 4096];
        let n = self.file.read(&mut buf)?;
        if n < 10 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short TPM2 response ({n} bytes)"),
            ));
        }
        let resp_size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
        if !(10..=4096).contains(&resp_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid TPM2 response size: {resp_size}"),
            ));
        }
        let mut total = n;
        while total < resp_size {
            let r = self.file.read(&mut buf[total..resp_size])?;
            if r == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TPM2 response",
                ));
            }
            total += r;
        }
        buf.truncate(resp_size);
        Ok(buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryAlg {
    Ecc,
    Rsa,
}

impl PrimaryAlg {
    fn parse(s: &str) -> io::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "ecc" => Ok(Self::Ecc),
            "rsa" => Ok(Self::Rsa),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported TPM2 primary algorithm: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniqueMode {
    Empty,
    ZeroPadded,
}

pub fn split_tpm2_blob(blob: &[u8]) -> io::Result<(&[u8], &[u8])> {
    if blob.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TPM2 blob too short",
        ));
    }
    let priv_len = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    let priv_end = 2usize.checked_add(priv_len).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "TPM2 private length overflow")
    })?;
    if priv_end + 2 > blob.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TPM2 private blob truncated",
        ));
    }
    let in_private = &blob[..priv_end];
    let rest = &blob[priv_end..];
    let pub_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let pub_end = 2usize
        .checked_add(pub_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TPM2 public length overflow"))?;
    if pub_end != rest.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TPM2 blob length mismatch",
        ));
    }
    Ok((in_private, &rest[..pub_end]))
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_2b(buf: &mut Vec<u8>, data: &[u8]) {
    push_u16(buf, data.len() as u16);
    buf.extend_from_slice(data);
}

fn build_cmd_no_sessions(cc: u32, payload: &[u8]) -> Vec<u8> {
    let total = (10 + payload.len()) as u32;
    let mut cmd = Vec::with_capacity(total as usize);
    push_u16(&mut cmd, TPM_ST_NO_SESSIONS);
    push_u32(&mut cmd, total);
    push_u32(&mut cmd, cc);
    cmd.extend_from_slice(payload);
    cmd
}

fn build_cmd_with_session(
    cc: u32,
    handles: &[u32],
    session_handle: u32,
    session_attrs: u8,
    auth_value: &[u8],
    params: &[u8],
) -> Zeroizing<Vec<u8>> {
    let auth_entry_len = 4 + 2 + 1 + 2 + auth_value.len();
    let total = 10 + handles.len() * 4 + 4 + auth_entry_len + params.len();
    let mut cmd = Zeroizing::new(Vec::with_capacity(total));
    push_u16(&mut cmd, TPM_ST_SESSIONS);
    push_u32(&mut cmd, total as u32);
    push_u32(&mut cmd, cc);
    for &h in handles {
        push_u32(&mut cmd, h);
    }
    push_u32(&mut cmd, auth_entry_len as u32);
    push_u32(&mut cmd, session_handle);
    push_u16(&mut cmd, 0); // nonceCaller (empty)
    cmd.push(session_attrs);
    push_2b(&mut cmd, auth_value);
    cmd.extend_from_slice(params);
    cmd
}

fn parse_response(cc: u32, resp: &[u8]) -> io::Result<&[u8]> {
    if resp.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM2 response shorter than header",
        ));
    }
    let size = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(io::Error::other(format!(
            "TPM2 command 0x{cc:08x} failed with rc=0x{rc:08x}"
        )));
    }
    if size < 10 || size > resp.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid TPM2 response size {size} (received {})",
                resp.len()
            ),
        ));
    }
    Ok(&resp[10..size])
}

fn pcr_bank_alg(bank: &str) -> io::Result<u16> {
    match bank.trim().to_ascii_lowercase().as_str() {
        "sha1" => Ok(TPM_ALG_SHA1),
        "sha256" | "" => Ok(TPM_ALG_SHA256),
        "sha384" => Ok(TPM_ALG_SHA384),
        "sha512" => Ok(TPM_ALG_SHA512),
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported TPM2 PCR bank: {other}"),
        )),
    }
}

fn pcr_selection_mask(pcrs: &[u8]) -> io::Result<[u8; 3]> {
    let mut mask = [0u8; 3];
    for &pcr in pcrs {
        if pcr >= 24 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TPM2 PCR index out of range: {pcr}"),
            ));
        }
        mask[(pcr / 8) as usize] |= 1u8 << (pcr % 8);
    }
    Ok(mask)
}

fn read_random_nonce16() -> [u8; 16] {
    let mut nonce = [
        0x52, 0x6f, 0x6f, 0x73, 0x74, 0x65, 0x72, 0x54, 0x50, 0x4d, 0x32, 0x4e, 0x6f, 0x6e, 0x63,
        0x65,
    ];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut nonce);
    }
    nonce
}

fn tpm2_read_public<T: Tpm2Transport>(transport: &mut T, handle: u32) -> io::Result<bool> {
    let cmd = build_cmd_no_sessions(TPM_CC_READ_PUBLIC, &handle.to_be_bytes());
    let resp = transport.transmit(&cmd)?;
    Ok(parse_response(TPM_CC_READ_PUBLIC, &resp).is_ok())
}

fn build_srk_public_area(alg: PrimaryAlg, unique_mode: UniqueMode, attrs: u32) -> Vec<u8> {
    let mut tpmt = Vec::new();
    match alg {
        PrimaryAlg::Ecc => push_u16(&mut tpmt, TPM_ALG_ECC),
        PrimaryAlg::Rsa => push_u16(&mut tpmt, TPM_ALG_RSA),
    }
    push_u16(&mut tpmt, TPM_ALG_SHA256); // nameAlg
    push_u32(&mut tpmt, attrs);
    push_u16(&mut tpmt, 0); // authPolicy

    // symmetric: AES-128-CFB
    push_u16(&mut tpmt, TPM_ALG_AES);
    push_u16(&mut tpmt, 128);
    push_u16(&mut tpmt, TPM_ALG_CFB);

    // scheme: NULL
    push_u16(&mut tpmt, TPM_ALG_NULL);

    match alg {
        PrimaryAlg::Ecc => {
            push_u16(&mut tpmt, TPM_ECC_NIST_P256);
            push_u16(&mut tpmt, TPM_ALG_NULL); // kdf
            match unique_mode {
                UniqueMode::Empty => {
                    push_u16(&mut tpmt, 0);
                    push_u16(&mut tpmt, 0);
                }
                UniqueMode::ZeroPadded => {
                    push_2b(&mut tpmt, &[0u8; 32]);
                    push_2b(&mut tpmt, &[0u8; 32]);
                }
            }
        }
        PrimaryAlg::Rsa => {
            push_u16(&mut tpmt, 2048); // keyBits
            push_u32(&mut tpmt, 0); // exponent
            match unique_mode {
                UniqueMode::Empty => {
                    push_u16(&mut tpmt, 0);
                }
                UniqueMode::ZeroPadded => {
                    push_2b(&mut tpmt, &[0u8; 256]);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(2 + tpmt.len());
    push_2b(&mut out, &tpmt);
    out
}

fn tpm2_create_primary<T: Tpm2Transport>(
    transport: &mut T,
    alg: PrimaryAlg,
    unique_mode: UniqueMode,
    attrs: u32,
) -> io::Result<u32> {
    let mut params = Vec::new();
    // inSensitive: TPM2B_SENSITIVE_CREATE (size=4, empty userAuth, empty data)
    push_u16(&mut params, 4);
    push_u16(&mut params, 0);
    push_u16(&mut params, 0);
    // inPublic
    params.extend_from_slice(&build_srk_public_area(alg, unique_mode, attrs));
    // outsideInfo (empty)
    push_u16(&mut params, 0);
    // creationPCR (count=0)
    push_u32(&mut params, 0);

    let cmd = build_cmd_with_session(
        TPM_CC_CREATE_PRIMARY,
        &[TPM_RH_OWNER],
        TPM_RS_PW,
        0,
        &[],
        &params,
    );
    let resp = transport.transmit(&cmd)?;
    let body = parse_response(TPM_CC_CREATE_PRIMARY, &resp)?;
    if body.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM2_CreatePrimary missing object handle",
        ));
    }
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

fn tpm2_load<T: Tpm2Transport>(
    transport: &mut T,
    parent_handle: u32,
    in_private: &[u8],
    in_public: &[u8],
) -> io::Result<u32> {
    let mut params = Vec::with_capacity(in_private.len() + in_public.len());
    params.extend_from_slice(in_private);
    params.extend_from_slice(in_public);

    let cmd = build_cmd_with_session(TPM_CC_LOAD, &[parent_handle], TPM_RS_PW, 0, &[], &params);
    let resp = transport.transmit(&cmd)?;
    let body = parse_response(TPM_CC_LOAD, &resp)?;
    if body.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM2_Load missing object handle",
        ));
    }
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

fn tpm2_start_auth_session<T: Tpm2Transport>(transport: &mut T) -> io::Result<u32> {
    let mut payload = Vec::new();
    push_u32(&mut payload, TPM_RH_NULL); // tpmKey
    push_u32(&mut payload, TPM_RH_NULL); // bind
    push_2b(&mut payload, &read_random_nonce16()); // nonceCaller
    push_u16(&mut payload, 0); // encryptedSalt
    payload.push(TPM_SE_POLICY);
    push_u16(&mut payload, TPM_ALG_NULL); // symmetric
    push_u16(&mut payload, TPM_ALG_SHA256); // authHash

    let cmd = build_cmd_no_sessions(TPM_CC_START_AUTH_SESSION, &payload);
    let resp = transport.transmit(&cmd)?;
    let body = parse_response(TPM_CC_START_AUTH_SESSION, &resp)?;
    if body.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM2_StartAuthSession missing session handle",
        ));
    }
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

fn tpm2_policy_pcr<T: Tpm2Transport>(
    transport: &mut T,
    session_handle: u32,
    pcr_bank: &str,
    pcrs: &[u8],
) -> io::Result<()> {
    let bank_alg = pcr_bank_alg(pcr_bank)?;
    let mask = pcr_selection_mask(pcrs)?;

    let mut payload = Vec::new();
    push_u32(&mut payload, session_handle);
    push_u16(&mut payload, 0); // pcrDigest (empty -> evaluate current PCRs)
    push_u32(&mut payload, 1); // TPML_PCR_SELECTION count
    push_u16(&mut payload, bank_alg);
    payload.push(3); // sizeofSelect
    payload.extend_from_slice(&mask);

    let cmd = build_cmd_no_sessions(TPM_CC_POLICY_PCR, &payload);
    let resp = transport.transmit(&cmd)?;
    parse_response(TPM_CC_POLICY_PCR, &resp)?;
    Ok(())
}

fn tpm2_policy_auth_value<T: Tpm2Transport>(
    transport: &mut T,
    session_handle: u32,
) -> io::Result<()> {
    let cmd = build_cmd_no_sessions(TPM_CC_POLICY_AUTH_VALUE, &session_handle.to_be_bytes());
    let resp = transport.transmit(&cmd)?;
    parse_response(TPM_CC_POLICY_AUTH_VALUE, &resp)?;
    Ok(())
}

fn tpm2_unseal<T: Tpm2Transport>(
    transport: &mut T,
    item_handle: u32,
    session_handle: u32,
    auth_value: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    let cmd = build_cmd_with_session(
        TPM_CC_UNSEAL,
        &[item_handle],
        session_handle,
        0x01, // continueSession
        auth_value,
        &[],
    );
    let resp = transport.transmit(&cmd)?;
    let body = parse_response(TPM_CC_UNSEAL, &resp)?;
    // TPM_ST_SESSIONS response with 0 handles: parameterSize (u32) + outData (TPM2B_SENSITIVE_DATA)
    if body.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM2_Unseal response too short",
        ));
    }
    let param_size = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if param_size < 2 || 4 + param_size > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TPM2_Unseal invalid parameterSize",
        ));
    }
    let data_len = u16::from_be_bytes([body[4], body[5]]) as usize;
    if 2 + data_len > param_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TPM2_Unseal outData exceeds parameterSize",
        ));
    }
    let mut secret = Zeroizing::new(vec![0u8; data_len]);
    secret.copy_from_slice(&body[6..6 + data_len]);
    Ok(secret)
}

fn tpm2_flush_context<T: Tpm2Transport>(transport: &mut T, handle: u32) {
    let cmd = build_cmd_no_sessions(TPM_CC_FLUSH_CONTEXT, &handle.to_be_bytes());
    let _ = transport.transmit(&cmd);
}

fn load_sealed_object<T: Tpm2Transport>(
    transport: &mut T,
    alg: PrimaryAlg,
    in_private: &[u8],
    in_public: &[u8],
) -> io::Result<(Option<u32>, u32)> {
    // 1. Try persistent SRK at 0x81000001 if present.
    if tpm2_read_public(transport, TPM_SRK_PERSISTENT_HANDLE)? {
        if let Ok(obj) = tpm2_load(transport, TPM_SRK_PERSISTENT_HANDLE, in_private, in_public) {
            return Ok((None, obj));
        }
    }

    // 2. Try transient primary SRK templates (with/without noDA, Empty/ZeroPadded unique).
    let mut last_err = None;
    for attrs in [SRK_OBJECT_ATTRS, SRK_OBJECT_ATTRS_NO_NODA] {
        for mode in [UniqueMode::Empty, UniqueMode::ZeroPadded] {
            match tpm2_create_primary(transport, alg, mode, attrs) {
                Ok(srk) => match tpm2_load(transport, srk, in_private, in_public) {
                    Ok(obj) => return Ok((Some(srk), obj)),
                    Err(e) => {
                        tpm2_flush_context(transport, srk);
                        last_err = Some(e);
                    }
                },
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("failed to load TPM2 sealed object")))
}

pub fn unseal_with_transport<T: Tpm2Transport>(
    transport: &mut T,
    token: &Tpm2Token,
    pin: Option<&[u8]>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let (in_private, in_public) = split_tpm2_blob(&token.blob)?;
    let alg = PrimaryAlg::parse(&token.primary_alg)?;
    let (transient_srk, loaded_handle) = load_sealed_object(transport, alg, in_private, in_public)?;

    let mut session_handle: Option<u32> = None;
    let res = (|| -> io::Result<Zeroizing<Vec<u8>>> {
        let sess = tpm2_start_auth_session(transport)?;
        session_handle = Some(sess);

        if !token.pcrs.is_empty() {
            tpm2_policy_pcr(transport, sess, &token.pcr_bank, &token.pcrs)?;
        }
        if token.pin {
            tpm2_policy_auth_value(transport, sess)?;
        }

        let mut auth = Zeroizing::new(pin.unwrap_or(&[]).to_vec());
        let secret = tpm2_unseal(transport, loaded_handle, sess, &auth)?;
        auth.zeroize();
        Ok(secret)
    })();

    if let Some(sess) = session_handle {
        tpm2_flush_context(transport, sess);
    }
    tpm2_flush_context(transport, loaded_handle);
    if let Some(srk) = transient_srk {
        tpm2_flush_context(transport, srk);
    }

    res
}

pub fn unseal_token(
    dev_path: &Path,
    token: &Tpm2Token,
    pin: Option<&[u8]>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut transport = FileTransport::open(dev_path)?;
    unseal_with_transport(&mut transport, token, pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockCall {
        cc: u32,
        cmd: Vec<u8>,
    }

    struct MockTransport {
        calls: Vec<MockCall>,
        responses: VecDeque<Vec<u8>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Vec<u8>>) -> Self {
            Self {
                calls: Vec::new(),
                responses: responses.into(),
            }
        }
    }

    impl Tpm2Transport for MockTransport {
        fn transmit(&mut self, cmd: &[u8]) -> io::Result<Vec<u8>> {
            assert!(cmd.len() >= 10);
            let cc = u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]);
            self.calls.push(MockCall {
                cc,
                cmd: cmd.to_vec(),
            });
            self.responses
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no mock response"))
        }
    }

    fn mock_resp(tag: u16, rc: u32, body: &[u8]) -> Vec<u8> {
        let mut r = Vec::with_capacity(10 + body.len());
        push_u16(&mut r, tag);
        push_u32(&mut r, (10 + body.len()) as u32);
        push_u32(&mut r, rc);
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn splits_valid_and_rejects_invalid_tpm2_blobs() {
        let mut valid = Vec::new();
        push_2b(&mut valid, b"priv");
        push_2b(&mut valid, b"public");
        let (p, q) = split_tpm2_blob(&valid).unwrap();
        assert_eq!(p, &valid[..6]);
        assert_eq!(q, &valid[6..]);

        assert!(split_tpm2_blob(&[0, 1]).is_err());
        assert!(split_tpm2_blob(&[0, 10, 1, 2, 0, 1, 3]).is_err());
        let mut trailing = valid.clone();
        trailing.push(0x99);
        assert!(split_tpm2_blob(&trailing).is_err());
    }

    #[test]
    fn unseal_flow_falls_back_to_zero_padded_primary_and_flushes_handles() {
        let mut blob = Vec::new();
        push_2b(&mut blob, &[0x11, 0x22]);
        push_2b(&mut blob, &[0x33, 0x44, 0x55]);

        let token = Tpm2Token {
            id: "0".to_string(),
            keyslots: vec!["1".to_string()],
            blob,
            pcrs: vec![0, 7],
            pcr_bank: "sha256".to_string(),
            primary_alg: "ecc".to_string(),
            policy_hash: None,
            pin: true,
        };

        let mut unseal_body = Vec::new();
        let secret = b"unsealed-secret";
        push_u32(&mut unseal_body, (2 + secret.len()) as u32);
        push_2b(&mut unseal_body, secret);

        let responses = vec![
            // 1. ReadPublic(0x81000001) -> not found (rc = 0x18b)
            mock_resp(TPM_ST_NO_SESSIONS, 0x0000_018B, &[]),
            // 2. CreatePrimary(Empty) -> handle 0x80000001
            mock_resp(TPM_ST_SESSIONS, 0, &0x8000_0001u32.to_be_bytes()),
            // 3. Load(0x80000001) -> failed (wrong parent template)
            mock_resp(TPM_ST_SESSIONS, 0x0000_01DF, &[]),
            // 4. FlushContext(0x80000001)
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
            // 5. CreatePrimary(ZeroPadded) -> handle 0x80000002
            mock_resp(TPM_ST_SESSIONS, 0, &0x8000_0002u32.to_be_bytes()),
            // 6. Load(0x80000002) -> handle 0x80000003
            mock_resp(TPM_ST_SESSIONS, 0, &0x8000_0003u32.to_be_bytes()),
            // 7. StartAuthSession -> session 0x03000001
            mock_resp(TPM_ST_NO_SESSIONS, 0, &0x0300_0001u32.to_be_bytes()),
            // 8. PolicyPCR
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
            // 9. PolicyAuthValue
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
            // 10. Unseal
            mock_resp(TPM_ST_SESSIONS, 0, &unseal_body),
            // 11-13. FlushContext(session, loaded, srk)
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
            mock_resp(TPM_ST_NO_SESSIONS, 0, &[]),
        ];

        let mut transport = MockTransport::new(responses);
        let got = unseal_with_transport(&mut transport, &token, Some(b"1234")).unwrap();
        assert_eq!(got.as_slice(), secret);

        let ccs: Vec<u32> = transport.calls.iter().map(|c| c.cc).collect();
        assert_eq!(
            ccs,
            vec![
                TPM_CC_READ_PUBLIC,
                TPM_CC_CREATE_PRIMARY,
                TPM_CC_LOAD,
                TPM_CC_FLUSH_CONTEXT,
                TPM_CC_CREATE_PRIMARY,
                TPM_CC_LOAD,
                TPM_CC_START_AUTH_SESSION,
                TPM_CC_POLICY_PCR,
                TPM_CC_POLICY_AUTH_VALUE,
                TPM_CC_UNSEAL,
                TPM_CC_FLUSH_CONTEXT,
                TPM_CC_FLUSH_CONTEXT,
                TPM_CC_FLUSH_CONTEXT,
            ]
        );

        // Verify PolicyPCR payload encodes SHA-256 bank (0x000B) and PCRs [0, 7] => 0x81, 0x00, 0x00.
        let pcr_cmd = &transport.calls[7].cmd;
        assert_eq!(
            &pcr_cmd[pcr_cmd.len() - 6..],
            &[0x00, 0x0B, 3, 0x81, 0x00, 0x00]
        );
    }
}
