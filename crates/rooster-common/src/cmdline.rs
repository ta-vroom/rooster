#![doc = include_str!(concat!(env!("OUT_DIR"), "/rooster.cmdline.7.md"))]

use crate::config::MountConfig;
use crate::kmod::normalize_mod_name;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootSpec {
    Path(String),
    Uuid(String),
    PartUuid(String),
    Label(String),
    PartLabel(String),
    MajorMinor(u32, u32),
    GptAuto,
    GptAutoVar,
    GptAutoEsp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuthorizedKeysSource {
    Initramfs {
        path: String,
    },
    DeviceFile {
        device: RootSpec,
        fstype: Option<String>,
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyfileSource {
    Initramfs {
        path: String,
    },
    DeviceFile {
        device: RootSpec,
        fstype: Option<String>,
        path: String,
    },
    RawDevice {
        device: RootSpec,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksKeyfileSpec {
    pub source: KeyfileSource,
    pub offset: u64,
    pub size: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LuksHeaderSource {
    PathOrDevice(RootSpec),
    DeviceFile {
        device: RootSpec,
        fstype: Option<String>,
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksMapping {
    pub device: RootSpec,
    pub name: String,
    pub allow_discards: bool,
    pub no_read_workqueue: bool,
    pub no_write_workqueue: bool,
    pub keyfiles: Vec<LuksKeyfileSpec>,
    pub keyfile_offset: u64,
    pub keyfile_size: Option<usize>,
    pub header: Option<LuksHeaderSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpConfig {
    Off,
    Dhcp {
        interface: Option<String>,
    },
    Static {
        address: [u8; 4],
        prefix_len: u8,
        gateway: Option<[u8; 4]>,
        dns: Option<[u8; 4]>,
        hostname: Option<String>,
        interface: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerityParams {
    pub enabled: Option<bool>,
    pub name: Option<String>,
    pub data_device: Option<RootSpec>,
    pub hash_device: Option<RootSpec>,
    pub root_hash: Option<String>,
    pub root_hash_sig: Option<String>,
    pub hash_offset: Option<u64>,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootParams {
    pub root: Option<RootSpec>,
    pub rootfstype: Option<String>,
    pub rootflags: Vec<String>,
    pub rw: bool,
    pub init: String,
    pub rootdelay: Option<u64>,
    pub debug: bool,
    pub module_params: HashMap<String, Vec<String>>,
    pub blacklist: HashSet<String>,
    pub luks_mappings: Vec<LuksMapping>,
    pub luks_tpm2: bool,
    pub luks_fido2: bool,
    pub luks_clevis: bool,
    pub ip: Option<IpConfig>,
    pub neednet: bool,
    pub ssh_enabled: Option<bool>,
    pub ssh_port: Option<u16>,
    pub ssh_authorized_keys: Vec<String>,
    pub verity: VerityParams,
    pub lvm_enabled: bool,
    pub lvm_vgs: Vec<String>,
    pub lvm_lvs: Vec<String>,
    pub md_enabled: bool,
    pub md_uuids: Vec<String>,
    pub gpt_auto: bool,
    pub resume: Option<RootSpec>,
    pub resume_offset: Option<u64>,
    pub noresume: bool,
    pub emergency_shell: Option<bool>,
    pub mounts: Vec<MountConfig>,
}

impl Default for BootParams {
    fn default() -> Self {
        Self {
            root: None,
            rootfstype: None,
            rootflags: Vec::new(),
            rw: false,
            init: "/sbin/init".to_string(),
            rootdelay: None,
            debug: false,
            module_params: HashMap::new(),
            blacklist: HashSet::new(),
            luks_mappings: Vec::new(),
            luks_tpm2: true,
            luks_fido2: true,
            luks_clevis: true,
            ip: None,
            neednet: false,
            ssh_enabled: None,
            ssh_port: None,
            ssh_authorized_keys: Vec::new(),
            verity: VerityParams::default(),
            lvm_enabled: true,
            lvm_vgs: Vec::new(),
            lvm_lvs: Vec::new(),
            md_enabled: true,
            md_uuids: Vec::new(),
            gpt_auto: true,
            resume: None,
            resume_offset: None,
            noresume: false,
            emergency_shell: None,
            mounts: Vec::new(),
        }
    }
}

fn split_cmdline_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

pub fn parse_root_spec(val: &str) -> Option<RootSpec> {
    if val.is_empty() {
        return None;
    }
    if let Some(u) = val.strip_prefix("UUID=") {
        return Some(RootSpec::Uuid(u.to_string()));
    }
    if let Some(u) = val.strip_prefix("PARTUUID=") {
        return Some(RootSpec::PartUuid(u.to_string()));
    }
    if let Some(l) = val.strip_prefix("LABEL=") {
        return Some(RootSpec::Label(l.to_string()));
    }
    if let Some(l) = val.strip_prefix("PARTLABEL=") {
        return Some(RootSpec::PartLabel(l.to_string()));
    }
    if val.eq_ignore_ascii_case("gpt-auto") {
        return Some(RootSpec::GptAuto);
    }
    if val.eq_ignore_ascii_case("gpt-auto:var") || val.eq_ignore_ascii_case("gpt-auto-var") {
        return Some(RootSpec::GptAutoVar);
    }
    if val.eq_ignore_ascii_case("gpt-auto:esp") || val.eq_ignore_ascii_case("gpt-auto-esp") {
        return Some(RootSpec::GptAutoEsp);
    }
    if !val.starts_with('/') {
        if let Some((maj, min)) = val.split_once(':')
            && let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>())
        {
            return Some(RootSpec::MajorMinor(maj, min));
        }
        if val.len() == 4
            && val.chars().all(|c| c.is_ascii_hexdigit())
            && let Ok(dev) = u32::from_str_radix(val, 16)
        {
            return Some(RootSpec::MajorMinor(dev >> 8, dev & 0xff));
        }
    }
    Some(RootSpec::Path(val.to_string()))
}

pub fn normalize_uuid(uuid: &str) -> String {
    uuid.chars()
        .filter(|&c| c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn parse_luks_device_spec(spec: &str) -> Option<RootSpec> {
    if spec.is_empty() {
        return None;
    }
    if spec.starts_with('/')
        || spec.starts_with("UUID=")
        || spec.starts_with("PARTUUID=")
        || spec.starts_with("LABEL=")
        || spec.starts_with("PARTLABEL=")
        || spec.eq_ignore_ascii_case("gpt-auto:var")
        || spec.eq_ignore_ascii_case("gpt-auto-var")
    {
        parse_root_spec(spec)
    } else {
        Some(RootSpec::Uuid(spec.to_string()))
    }
}

fn strip_prefix_ascii_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let (head, tail) = input.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

fn parse_device_file_rest(rest: &str) -> Option<(Option<String>, String)> {
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    if rest.starts_with('/') {
        return Some((None, rest.to_string()));
    }
    if let Some((fs, path)) = rest.split_once(':') {
        let fs = fs.trim();
        let path = path.trim();
        if !fs.is_empty() && path.starts_with('/') {
            let fstype = if fs.eq_ignore_ascii_case("auto") {
                None
            } else {
                Some(fs.to_string())
            };
            return Some((fstype, path.to_string()));
        }
    }
    Some((None, format!("/{rest}")))
}

pub fn parse_ssh_authorized_keys_spec(spec: &str) -> Option<SshAuthorizedKeysSource> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(in_image) = trimmed.strip_prefix("initramfs:") {
        let p = in_image.trim();
        if p.is_empty() {
            return None;
        }
        let path = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        return Some(SshAuthorizedKeysSource::Initramfs { path });
    }

    let (had_device_prefix, body) = match trimmed.strip_prefix("device:") {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };

    for (prefix, device) in [
        ("gpt-auto:esp:", RootSpec::GptAutoEsp),
        ("gpt-auto-esp:", RootSpec::GptAutoEsp),
        ("gpt-auto:var:", RootSpec::GptAutoVar),
        ("gpt-auto-var:", RootSpec::GptAutoVar),
    ] {
        if let Some(rest) = strip_prefix_ascii_ci(body, prefix) {
            let (fstype, path) = parse_device_file_rest(rest)?;
            return Some(SshAuthorizedKeysSource::DeviceFile {
                device,
                fstype,
                path,
            });
        }
    }

    let has_dev_spec_prefix = body.starts_with("PARTLABEL=")
        || body.starts_with("PARTUUID=")
        || body.starts_with("UUID=")
        || body.starts_with("LABEL=")
        || body.starts_with("/dev/");

    if (had_device_prefix || has_dev_spec_prefix)
        && let Some((dev_str, rest)) = body.split_once(':')
    {
        let device = parse_root_spec(dev_str.trim())?;
        let (fstype, path) = parse_device_file_rest(rest)?;
        return Some(SshAuthorizedKeysSource::DeviceFile {
            device,
            fstype,
            path,
        });
    }

    if had_device_prefix {
        return None;
    }

    Some(SshAuthorizedKeysSource::Initramfs {
        path: trimmed.to_string(),
    })
}

pub fn is_external_ssh_authorized_keys_spec(spec: &str) -> bool {
    matches!(
        parse_ssh_authorized_keys_spec(spec),
        Some(SshAuthorizedKeysSource::DeviceFile { .. })
    )
}

pub fn parse_mount_spec(spec: &str) -> Option<MountConfig> {
    let trimmed = spec.trim();
    let sep_idx = trimmed.find(":/")?;
    let source = &trimmed[..sep_idx];
    if source.is_empty() {
        return None;
    }
    let rest = &trimmed[sep_idx + 1..];
    let mut parts = rest.splitn(3, ':');
    let target = parts.next()?;
    if !target.starts_with('/')
        || target.trim_end_matches('/').is_empty()
        || Path::new(target)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }

    let fstype = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut required = true;
    let mut options = Vec::new();
    if let Some(opts_raw) = parts.next() {
        for opt in opts_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if opt == "nofail" {
                required = false;
            } else {
                options.push(opt.to_string());
            }
        }
    }

    Some(MountConfig {
        source: source.to_string(),
        target: target.to_string(),
        fstype,
        options,
        required,
    })
}

pub fn parse_luks_header_source(spec: &str) -> Option<LuksHeaderSource> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(path) = trimmed.strip_prefix("rootfs:") {
        if path.is_empty() {
            return None;
        }
        return Some(LuksHeaderSource::PathOrDevice(RootSpec::Path(
            path.to_string(),
        )));
    }
    if trimmed.starts_with('/')
        && let Some((path, dev_str)) = trimmed.split_once(':')
        && !path.is_empty()
        && let Some(device) = parse_luks_device_spec(dev_str)
    {
        return Some(LuksHeaderSource::DeviceFile {
            device,
            fstype: None,
            path: path.to_string(),
        });
    }
    let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
    if parts.len() == 3
        && !parts[0].is_empty()
        && !parts[2].is_empty()
        && let Some(device) = parse_luks_device_spec(parts[0])
    {
        let fstype = if parts[1].is_empty() || parts[1].eq_ignore_ascii_case("auto") {
            None
        } else {
            Some(parts[1].to_string())
        };
        return Some(LuksHeaderSource::DeviceFile {
            device,
            fstype,
            path: parts[2].to_string(),
        });
    }
    parse_root_spec(trimmed).map(LuksHeaderSource::PathOrDevice)
}

fn parse_rd_luks_key(val: &str) -> Option<(LuksKeyfileSpec, Option<RootSpec>)> {
    let mut parts = val.splitn(3, ':');
    let key_path = parts.next()?.trim();
    if key_path.is_empty() {
        return None;
    }
    let key_dev = parts.next().map(str::trim).unwrap_or("");
    let luks_dev = parts.next().map(str::trim).unwrap_or("");

    let source = if key_dev.is_empty() {
        KeyfileSource::Initramfs {
            path: key_path.to_string(),
        }
    } else {
        let device = parse_luks_device_spec(key_dev)?;
        KeyfileSource::DeviceFile {
            device,
            fstype: None,
            path: key_path.to_string(),
        }
    };
    let target = if luks_dev.is_empty() {
        None
    } else {
        parse_luks_device_spec(luks_dev)
    };
    Some((
        LuksKeyfileSpec {
            source,
            offset: 0,
            size: None,
        },
        target,
    ))
}

fn parse_cryptkey(val: &str) -> Option<LuksKeyfileSpec> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(path) = trimmed.strip_prefix("rootfs:") {
        if path.is_empty() {
            return None;
        }
        return Some(LuksKeyfileSpec {
            source: KeyfileSource::Initramfs {
                path: path.to_string(),
            },
            offset: 0,
            size: None,
        });
    }
    let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
    if parts.len() == 3 && !parts[0].is_empty() {
        let device = parse_luks_device_spec(parts[0])?;
        if let (Ok(offset), Ok(size)) = (parts[1].parse::<u64>(), parts[2].parse::<usize>())
            && size > 0
        {
            return Some(LuksKeyfileSpec {
                source: KeyfileSource::RawDevice { device },
                offset,
                size: Some(size),
            });
        }
        if !parts[2].is_empty() {
            let fstype = if parts[1].is_empty() || parts[1].eq_ignore_ascii_case("auto") {
                None
            } else {
                Some(parts[1].to_string())
            };
            return Some(LuksKeyfileSpec {
                source: KeyfileSource::DeviceFile {
                    device,
                    fstype,
                    path: parts[2].to_string(),
                },
                offset: 0,
                size: None,
            });
        }
    }
    None
}

fn apply_luks_options(mapping: &mut LuksMapping, opts: &str) {
    for opt in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(hdr_spec) = opt.strip_prefix("header=") {
            if let Some(hdr) = parse_luks_header_source(hdr_spec) {
                mapping.header = Some(hdr);
            }
            continue;
        }
        if let Some(off_str) = opt
            .strip_prefix("keyfile-offset=")
            .or_else(|| opt.strip_prefix("keyfile_offset="))
        {
            if let Ok(off) = off_str.parse::<u64>() {
                mapping.keyfile_offset = off;
            }
            continue;
        }
        if let Some(sz_str) = opt
            .strip_prefix("keyfile-size=")
            .or_else(|| opt.strip_prefix("keyfile_size="))
        {
            if let Ok(sz) = sz_str.parse::<usize>()
                && sz > 0
            {
                mapping.keyfile_size = Some(sz);
            }
            continue;
        }
        match opt {
            "discard" | "allow-discards" => mapping.allow_discards = true,
            "no-read-workqueue" => mapping.no_read_workqueue = true,
            "no-write-workqueue" => mapping.no_write_workqueue = true,
            _ => {}
        }
    }
}

fn parse_bool_flag(val: &str) -> Option<bool> {
    if val == "0"
        || val.eq_ignore_ascii_case("false")
        || val.eq_ignore_ascii_case("no")
        || val.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else if val == "1"
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("yes")
        || val.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else {
        None
    }
}

pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = s.trim().split('.');
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty() {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

pub fn netmask_to_prefix(mask: [u8; 4]) -> Option<u8> {
    let bits = u32::from_be_bytes(mask);
    if bits == 0 {
        return Some(0);
    }
    let ones = bits.leading_ones() as u8;
    let expected = !0u32 << (32 - ones);
    if bits == expected { Some(ones) } else { None }
}

pub fn parse_ipv4_cidr(s: &str) -> Option<([u8; 4], u8)> {
    let trimmed = s.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip = parse_ipv4(ip_str)?;
        let prefix = prefix_str.parse::<u8>().ok()?;
        if prefix > 32 {
            return None;
        }
        Some((ip, prefix))
    } else {
        let ip = parse_ipv4(trimmed)?;
        Some((ip, 24))
    }
}

fn non_empty_str(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_ip_config(val: &str) -> Option<IpConfig> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
        return Some(IpConfig::Off);
    }
    if trimmed.eq_ignore_ascii_case("dhcp")
        || trimmed.eq_ignore_ascii_case("on")
        || trimmed.eq_ignore_ascii_case("any")
    {
        return Some(IpConfig::Dhcp { interface: None });
    }

    if !trimmed.contains(':') {
        if let Some((address, prefix_len)) = parse_ipv4_cidr(trimmed) {
            return Some(IpConfig::Static {
                address,
                prefix_len,
                gateway: None,
                dns: None,
                hostname: None,
                interface: None,
            });
        }
        return None;
    }

    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() == 2 {
        let iface = non_empty_str(parts[0]);
        let mode = parts[1].trim();
        if mode.eq_ignore_ascii_case("dhcp")
            || mode.eq_ignore_ascii_case("on")
            || mode.eq_ignore_ascii_case("any")
        {
            return Some(IpConfig::Dhcp { interface: iface });
        }
        if mode.eq_ignore_ascii_case("off") || mode.eq_ignore_ascii_case("none") {
            return Some(IpConfig::Off);
        }
    }

    // Standard Linux kernel / dracut format:
    // ip=<client-ip>:<server-ip>:<gw-ip>:<netmask>:<hostname>:<device>:<autoconf>[:<dns0-ip>...]
    let client = parts.first().copied().unwrap_or("").trim();
    let gw_str = parts.get(2).copied().unwrap_or("").trim();
    let mask_str = parts.get(3).copied().unwrap_or("").trim();
    let host_str = parts.get(4).copied().unwrap_or("").trim();
    let dev_str = parts.get(5).copied().unwrap_or("").trim();
    let autoconf = parts.get(6).copied().unwrap_or("").trim();
    let dns_str = parts.get(7).copied().unwrap_or("").trim();

    let interface = non_empty_str(dev_str);

    if client.is_empty() {
        if autoconf.eq_ignore_ascii_case("dhcp")
            || autoconf.eq_ignore_ascii_case("on")
            || autoconf.eq_ignore_ascii_case("any")
        {
            return Some(IpConfig::Dhcp { interface });
        }
        if autoconf.eq_ignore_ascii_case("off") || autoconf.eq_ignore_ascii_case("none") {
            return Some(IpConfig::Off);
        }
        return None;
    }

    let (address, default_prefix, has_explicit_cidr) =
        if let Some((ip_part, pfx_part)) = client.split_once('/') {
            let ip = parse_ipv4(ip_part)?;
            let pfx = pfx_part.parse::<u8>().ok()?;
            if pfx > 32 {
                return None;
            }
            (ip, pfx, true)
        } else {
            (parse_ipv4(client)?, 24, false)
        };

    let prefix_len = if !mask_str.is_empty() {
        if let Some(mask) = parse_ipv4(mask_str) {
            netmask_to_prefix(mask)?
        } else if let Ok(pfx) = mask_str.parse::<u8>() {
            if pfx > 32 {
                return None;
            }
            pfx
        } else {
            return None;
        }
    } else if has_explicit_cidr {
        default_prefix
    } else {
        24
    };

    let gateway = if gw_str.is_empty() {
        None
    } else {
        Some(parse_ipv4(gw_str)?)
    };

    let dns = if dns_str.is_empty() {
        None
    } else {
        Some(parse_ipv4(dns_str)?)
    };

    Some(IpConfig::Static {
        address,
        prefix_len,
        gateway,
        dns,
        hostname: non_empty_str(host_str),
        interface,
    })
}

fn apply_verity_options(verity: &mut VerityParams, opts: &str) {
    for opt in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(off_str) = opt
            .strip_prefix("hash-offset=")
            .or_else(|| opt.strip_prefix("hash_offset="))
        {
            if let Ok(off) = off_str.parse::<u64>() {
                verity.hash_offset = Some(off);
            }
            continue;
        }
        if let Some(sig_str) = opt
            .strip_prefix("root-hash-signature=")
            .or_else(|| opt.strip_prefix("root_hash_signature="))
        {
            if !sig_str.is_empty() {
                verity.root_hash_sig = Some(sig_str.to_string());
            }
            continue;
        }
        if let Some(desc_str) = opt
            .strip_prefix("root-hash-sig-key-desc=")
            .or_else(|| opt.strip_prefix("root_hash_sig_key_desc="))
        {
            if !desc_str.is_empty() {
                verity.root_hash_sig = Some(format!("key:{desc_str}"));
            }
            continue;
        }
        let normalized = match opt {
            "ignore-corruption" => "ignore_corruption",
            "restart-on-corruption" => "restart_on_corruption",
            "panic-on-corruption" => "panic_on_corruption",
            "ignore-zero-blocks" => "ignore_zero_blocks",
            "check-at-most-once" => "check_at_most_once",
            other => other,
        };
        if !verity.options.iter().any(|existing| existing == normalized) {
            verity.options.push(normalized.to_string());
        }
    }
}

fn mapping_matches_uuid(mapping: &LuksMapping, uuid: &str) -> bool {
    let target = normalize_uuid(uuid);
    if target.is_empty() {
        return false;
    }
    match &mapping.device {
        RootSpec::Uuid(u) | RootSpec::PartUuid(u) => normalize_uuid(u) == target,
        _ => false,
    }
}

fn mapping_matches_spec(mapping: &LuksMapping, spec: &RootSpec) -> bool {
    match spec {
        RootSpec::Uuid(u) | RootSpec::PartUuid(u) => {
            mapping_matches_uuid(mapping, u) || &mapping.device == spec
        }
        other => &mapping.device == other,
    }
}

fn split_luks_option_target(entry: &str) -> (Option<&str>, &str) {
    let Some((prefix, rest)) = entry.split_once('=') else {
        return (None, entry);
    };
    if matches!(
        prefix,
        "header" | "keyfile-offset" | "keyfile_offset" | "keyfile-size" | "keyfile_size"
    ) {
        return (None, entry);
    }
    let uuid = prefix.strip_prefix("luks-").unwrap_or(prefix);
    (Some(uuid), rest)
}

fn split_luks_header_target(entry: &str) -> (Option<&str>, &str) {
    let Some((prefix, rest)) = entry.split_once('=') else {
        return (None, entry);
    };
    if prefix.starts_with('/')
        || prefix.starts_with("rootfs:")
        || matches!(prefix, "UUID" | "PARTUUID" | "LABEL" | "PARTLABEL")
    {
        return (None, entry);
    }
    let uuid = prefix.strip_prefix("luks-").unwrap_or(prefix);
    (Some(uuid), rest)
}

pub fn parse_cmdline(input: &str) -> BootParams {
    let mut params = BootParams::default();
    let mut pending_luks_options: Vec<String> = Vec::new();
    let mut pending_luks_keys: Vec<(LuksKeyfileSpec, Option<RootSpec>)> = Vec::new();
    let mut pending_luks_headers: Vec<(Option<String>, LuksHeaderSource)> = Vec::new();

    for token in split_cmdline_tokens(input) {
        if token == "ro" {
            params.rw = false;
            continue;
        }
        if token == "rw" {
            params.rw = true;
            continue;
        }
        if token == "rooster.debug" || token == "rd.debug" {
            params.debug = true;
            continue;
        }
        if token == "rd.neednet" {
            params.neednet = true;
            continue;
        }
        if token == "rd.ssh" || token == "rooster.ssh" {
            params.ssh_enabled = Some(true);
            continue;
        }
        if token == "noresume" {
            params.noresume = true;
            continue;
        }
        if token == "rd.shell" || token == "rooster.shell" {
            params.emergency_shell = Some(true);
            continue;
        }

        let Some((key, val)) = token.split_once('=') else {
            continue;
        };

        match key {
            "root" => {
                params.root = parse_root_spec(val);
            }
            "rootfstype" => {
                if !val.is_empty() {
                    params.rootfstype = Some(val.to_string());
                }
            }
            "rootflags" => {
                for flag in val.split(',').filter(|s| !s.is_empty()) {
                    params.rootflags.push(flag.to_string());
                }
            }
            "init" => {
                if !val.is_empty() {
                    params.init = val.to_string();
                }
            }
            "rootdelay" => {
                if let Ok(secs) = val.parse::<u64>() {
                    params.rootdelay = Some(secs);
                }
            }
            "rooster.debug" | "rd.debug" => {
                params.debug = val == "1"
                    || val.eq_ignore_ascii_case("true")
                    || val.eq_ignore_ascii_case("yes");
            }
            "module_blacklist" | "rd.driver.blacklist" => {
                for m in val.split(',').filter(|s| !s.is_empty()) {
                    params.blacklist.insert(normalize_mod_name(m));
                }
            }
            "rd.luks.name" => {
                if let Some((spec_str, name)) = val.rsplit_once('=')
                    && !name.is_empty()
                    && let Some(device) = parse_luks_device_spec(spec_str)
                {
                    if let RootSpec::Uuid(ref u) = device
                        && let Some(existing) = params
                            .luks_mappings
                            .iter_mut()
                            .find(|m| mapping_matches_uuid(m, u))
                    {
                        existing.name = name.to_string();
                        continue;
                    }
                    params.luks_mappings.push(LuksMapping {
                        device,
                        name: name.to_string(),
                        allow_discards: false,
                        no_read_workqueue: false,
                        no_write_workqueue: false,
                        keyfiles: Vec::new(),
                        keyfile_offset: 0,
                        keyfile_size: None,
                        header: None,
                    });
                }
            }
            "rd.luks.uuid" => {
                let uuid = val.strip_prefix("luks-").unwrap_or(val);
                if !uuid.is_empty()
                    && !params
                        .luks_mappings
                        .iter()
                        .any(|m| mapping_matches_uuid(m, uuid))
                {
                    params.luks_mappings.push(LuksMapping {
                        device: RootSpec::Uuid(uuid.to_string()),
                        name: format!("luks-{uuid}"),
                        allow_discards: false,
                        no_read_workqueue: false,
                        no_write_workqueue: false,
                        keyfiles: Vec::new(),
                        keyfile_offset: 0,
                        keyfile_size: None,
                        header: None,
                    });
                }
            }
            "rd.luks.options" => {
                if !val.is_empty() {
                    pending_luks_options.push(val.to_string());
                }
            }
            "rd.luks.key" => {
                if let Some(entry) = parse_rd_luks_key(val) {
                    pending_luks_keys.push(entry);
                }
            }
            "cryptkey" => {
                if let Some(kf) = parse_cryptkey(val) {
                    pending_luks_keys.push((kf, None));
                }
            }
            "rd.luks.header" => {
                let (target_uuid, spec_str) = split_luks_header_target(val);
                if let Some(hdr) = parse_luks_header_source(spec_str) {
                    pending_luks_headers.push((target_uuid.map(str::to_string), hdr));
                }
            }
            "cryptheader" => {
                if let Some(hdr) = parse_luks_header_source(val) {
                    pending_luks_headers.push((None, hdr));
                }
            }
            "rd.luks.tpm2" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.luks_tpm2 = enabled;
                }
            }
            "rd.luks.fido2" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.luks_fido2 = enabled;
                }
            }
            "rd.luks.clevis" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.luks_clevis = enabled;
                }
            }
            "ip" => {
                if let Some(ip_cfg) = parse_ip_config(val) {
                    params.ip = Some(ip_cfg);
                }
            }
            "rd.neednet" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.neednet = enabled;
                }
            }
            "rd.ssh" | "rooster.ssh" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.ssh_enabled = Some(enabled);
                }
            }
            "rd.ssh.port" | "rooster.ssh.port" => {
                if let Ok(port) = val.parse::<u16>()
                    && port > 0
                {
                    params.ssh_port = Some(port);
                }
            }
            "rd.ssh.authorized_keys" | "rooster.ssh.authorized_keys" => {
                if !val.is_empty() {
                    params.ssh_authorized_keys.push(val.to_string());
                }
            }
            "roothash" => {
                if !val.is_empty() {
                    params.verity.root_hash = Some(val.to_string());
                }
            }
            "systemd.verity_root_hash_sig"
            | "verity.roothashsig"
            | "rooster.verity.roothashsig" => {
                if !val.is_empty() {
                    params.verity.root_hash_sig = Some(val.to_string());
                }
            }
            "systemd.verity" | "rd.verity" | "rooster.verity" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.verity.enabled = Some(enabled);
                }
            }
            "systemd.verity_root_data" | "verity.datadev" => {
                params.verity.data_device = parse_root_spec(val);
            }
            "systemd.verity_root_hash" | "verity.hashdev" => {
                params.verity.hash_device = parse_root_spec(val);
            }
            "systemd.verity_root_options" | "verity.options" => {
                apply_verity_options(&mut params.verity, val);
            }
            "verity.name" | "rooster.verity.name" => {
                if !val.is_empty() {
                    params.verity.name = Some(val.to_string());
                }
            }
            "verity.hashoffset" => {
                if let Ok(off) = val.parse::<u64>() {
                    params.verity.hash_offset = Some(off);
                }
            }
            "rd.lvm" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.lvm_enabled = enabled;
                }
            }
            "rd.lvm.vg" => {
                if !val.is_empty() {
                    params.lvm_vgs.push(val.to_string());
                }
            }
            "rd.lvm.lv" => {
                if !val.is_empty() {
                    params.lvm_lvs.push(val.to_string());
                }
            }
            "rd.md" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.md_enabled = enabled;
                }
            }
            "rd.md.conf" => {}
            "rd.md.uuid" => {
                if !val.is_empty() {
                    params.md_uuids.push(val.to_string());
                }
            }
            "resume" => {
                params.resume = parse_root_spec(val);
            }
            "resume_offset" => {
                if let Ok(off) = val.parse::<u64>() {
                    params.resume_offset = Some(off);
                }
            }
            "rd.gpt.auto" | "systemd.gpt_auto" | "rooster.gpt_auto" => {
                if let Some(b) = parse_bool_flag(val) {
                    params.gpt_auto = b;
                }
            }
            "rd.shell" | "rooster.shell" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.emergency_shell = Some(enabled);
                }
            }
            "rooster.mount" | "rd.mount" => {
                if let Some(mount) = parse_mount_spec(val) {
                    params.mounts.push(mount);
                }
            }
            "cryptdevice" => {
                let mut parts = val.splitn(3, ':');
                let spec_str = parts.next().unwrap_or("");
                let name = parts.next().unwrap_or("");
                let opts = parts.next().unwrap_or("");
                if !name.is_empty()
                    && let Some(device) = parse_root_spec(spec_str)
                {
                    let mut mapping = LuksMapping {
                        device,
                        name: name.to_string(),
                        allow_discards: false,
                        no_read_workqueue: false,
                        no_write_workqueue: false,
                        keyfiles: Vec::new(),
                        keyfile_offset: 0,
                        keyfile_size: None,
                        header: None,
                    };
                    if !opts.is_empty() {
                        apply_luks_options(&mut mapping, opts);
                    }
                    params.luks_mappings.push(mapping);
                }
            }
            other => {
                if let Some((mod_name, param_name)) = other.split_once('.') {
                    // Ignore rooster.* / rd.* / systemd.* / verity.* namespace keys; treat kernel module params `<mod>.<param>=<val>`.
                    if !mod_name.is_empty()
                        && !param_name.is_empty()
                        && !matches!(mod_name, "rooster" | "rd" | "systemd" | "verity")
                    {
                        let norm = normalize_mod_name(mod_name);
                        params
                            .module_params
                            .entry(norm)
                            .or_default()
                            .push(format!("{param_name}={val}"));
                    }
                }
            }
        }
    }

    for entry in pending_luks_options {
        if let (Some(uuid), opts) = split_luks_option_target(&entry) {
            for mapping in &mut params.luks_mappings {
                if mapping_matches_uuid(mapping, uuid) {
                    apply_luks_options(mapping, opts);
                }
            }
        } else {
            for mapping in &mut params.luks_mappings {
                apply_luks_options(mapping, &entry);
            }
        }
    }

    for (target_uuid, hdr) in pending_luks_headers {
        for mapping in &mut params.luks_mappings {
            if target_uuid
                .as_deref()
                .is_none_or(|u| mapping_matches_uuid(mapping, u))
            {
                mapping.header = Some(hdr.clone());
            }
        }
    }

    for (kf, target) in pending_luks_keys {
        for mapping in &mut params.luks_mappings {
            if target
                .as_ref()
                .is_none_or(|spec| mapping_matches_spec(mapping, spec))
            {
                mapping.keyfiles.push(kf.clone());
            }
        }
    }

    for mapping in &mut params.luks_mappings {
        for kf in &mut mapping.keyfiles {
            if kf.offset == 0 && mapping.keyfile_offset > 0 {
                kf.offset = mapping.keyfile_offset;
            }
            if kf.size.is_none() && mapping.keyfile_size.is_some() {
                kf.size = mapping.keyfile_size;
            }
        }
    }

    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_typical_cmdline() {
        let cmd = r#"BOOT_IMAGE=/vmlinuz root=UUID=1234-ABCD rootfstype=ext4 rootflags=noatime,discard rw init=/usr/lib/systemd/systemd rootdelay=2 rooster.debug module_blacklist=nouveau,pc-spkr nvme_core.default_ps_max_latency_us=0 root="LABEL=My Root""#;
        // Wait: later root= overrides earlier root=
        let p = parse_cmdline(cmd);
        assert_eq!(p.root, Some(RootSpec::Label("My Root".to_string())));
        assert_eq!(p.rootfstype.as_deref(), Some("ext4"));
        assert_eq!(p.rootflags, vec!["noatime", "discard"]);
        assert!(p.rw);
        assert_eq!(p.init, "/usr/lib/systemd/systemd");
        assert_eq!(p.rootdelay, Some(2));
        assert!(p.debug);
        assert!(p.blacklist.contains("nouveau"));
        assert!(p.blacklist.contains("pc_spkr"));
        assert_eq!(
            p.module_params.get("nvme_core").unwrap(),
            &vec!["default_ps_max_latency_us=0".to_string()]
        );
    }

    #[test]
    fn ro_rw_last_wins_default_ro() {
        assert!(!parse_cmdline("root=/dev/vda1").rw);
        assert!(parse_cmdline("ro rw").rw);
        assert!(!parse_cmdline("rw ro").rw);
    }

    #[test]
    fn parse_partuuid_and_majorminor() {
        let p1 = parse_cmdline("root=PARTUUID=deadbeef-01");
        assert_eq!(p1.root, Some(RootSpec::PartUuid("deadbeef-01".to_string())));

        let p2 = parse_cmdline("root=8:2");
        assert_eq!(p2.root, Some(RootSpec::MajorMinor(8, 2)));

        let p3 = parse_cmdline("root=0802");
        assert_eq!(p3.root, Some(RootSpec::MajorMinor(8, 2)));
    }

    #[test]
    fn parse_luks_params() {
        let p1 = parse_cmdline(
            "rd.luks.options=discard rd.luks.name=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee=cryptroot root=/dev/mapper/cryptroot",
        );
        assert_eq!(
            p1.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string()),
                name: "cryptroot".to_string(),
                allow_discards: true,
                no_read_workqueue: false,
                no_write_workqueue: false,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            }]
        );

        let p2 = parse_cmdline(
            "rd.luks.name=UUID=11112222-3333-4444-5555-666677778888=root_crypt rd.luks.options=11112222333344445555666677778888=allow-discards,no-read-workqueue",
        );
        assert_eq!(
            p2.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("11112222-3333-4444-5555-666677778888".to_string()),
                name: "root_crypt".to_string(),
                allow_discards: true,
                no_read_workqueue: true,
                no_write_workqueue: false,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            }]
        );

        let p3 =
            parse_cmdline("rd.luks.uuid=luks-deadbeef-0001 rd.luks.options=no-write-workqueue");
        assert_eq!(
            p3.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("deadbeef-0001".to_string()),
                name: "luks-deadbeef-0001".to_string(),
                allow_discards: false,
                no_read_workqueue: false,
                no_write_workqueue: true,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            }]
        );

        let p4 = parse_cmdline(
            "cryptdevice=PARTUUID=9999-8888:encroot:allow-discards,no-read-workqueue,no-write-workqueue",
        );
        assert_eq!(
            p4.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::PartUuid("9999-8888".to_string()),
                name: "encroot".to_string(),
                allow_discards: true,
                no_read_workqueue: true,
                no_write_workqueue: true,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            }]
        );

        let p5 = parse_cmdline("cryptdevice=UUID=aaaa-bbbb:plaincrypt");
        assert_eq!(
            p5.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("aaaa-bbbb".to_string()),
                name: "plaincrypt".to_string(),
                allow_discards: false,
                no_read_workqueue: false,
                no_write_workqueue: false,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            }]
        );
        assert!(p5.luks_tpm2);
        assert!(p5.luks_fido2);
        assert!(p5.luks_clevis);
    }

    #[test]
    fn parse_luks_keyfiles_headers_and_clevis() {
        let p1 = parse_cmdline(
            "rd.luks.key=/etc/keys/root.key rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=header=/etc/hdrs/root.hdr,keyfile-offset=16,keyfile-size=64 rd.luks.clevis=0",
        );
        assert!(!p1.luks_clevis);
        assert_eq!(p1.luks_mappings.len(), 1);
        assert_eq!(
            p1.luks_mappings[0].header,
            Some(LuksHeaderSource::PathOrDevice(RootSpec::Path(
                "/etc/hdrs/root.hdr".to_string()
            )))
        );
        assert_eq!(p1.luks_mappings[0].keyfile_offset, 16);
        assert_eq!(p1.luks_mappings[0].keyfile_size, Some(64));
        assert_eq!(
            p1.luks_mappings[0].keyfiles,
            vec![LuksKeyfileSpec {
                source: KeyfileSource::Initramfs {
                    path: "/etc/keys/root.key".to_string()
                },
                offset: 16,
                size: Some(64),
            }]
        );

        let p2 = parse_cmdline(
            "rd.luks.name=1111-2222=c1 rd.luks.name=3333-4444=c2 rd.luks.key=/k.bin:PARTLABEL=keypart:1111-2222 rd.luks.header=3333-4444=PARTLABEL=hdr2",
        );
        assert_eq!(p2.luks_mappings[0].keyfiles.len(), 1);
        assert_eq!(
            p2.luks_mappings[0].keyfiles[0].source,
            KeyfileSource::DeviceFile {
                device: RootSpec::PartLabel("keypart".to_string()),
                fstype: None,
                path: "/k.bin".to_string(),
            }
        );
        assert!(p2.luks_mappings[0].header.is_none());
        assert!(p2.luks_mappings[1].keyfiles.is_empty());
        assert_eq!(
            p2.luks_mappings[1].header,
            Some(LuksHeaderSource::PathOrDevice(RootSpec::PartLabel(
                "hdr2".to_string()
            )))
        );

        let p3 = parse_cmdline(
            "cryptdevice=PARTLABEL=enc:cryptroot:header=/boot/luks.hdr:PARTLABEL=boot,discard cryptkey=rootfs:/etc/k.key",
        );
        assert!(p3.luks_mappings[0].allow_discards);
        assert_eq!(
            p3.luks_mappings[0].header,
            Some(LuksHeaderSource::DeviceFile {
                device: RootSpec::PartLabel("boot".to_string()),
                fstype: None,
                path: "/boot/luks.hdr".to_string(),
            })
        );
        assert_eq!(
            p3.luks_mappings[0].keyfiles,
            vec![LuksKeyfileSpec {
                source: KeyfileSource::Initramfs {
                    path: "/etc/k.key".to_string()
                },
                offset: 0,
                size: None,
            }]
        );

        let p4 = parse_cmdline(
            "cryptdevice=/dev/vda2:cryptroot cryptkey=/dev/vda1:ext4:/secret.key cryptkey=/dev/vda3:512:32 cryptheader=PARTLABEL=hdrpart",
        );
        assert_eq!(
            p4.luks_mappings[0].header,
            Some(LuksHeaderSource::PathOrDevice(RootSpec::PartLabel(
                "hdrpart".to_string()
            )))
        );
        assert_eq!(
            p4.luks_mappings[0].keyfiles,
            vec![
                LuksKeyfileSpec {
                    source: KeyfileSource::DeviceFile {
                        device: RootSpec::Path("/dev/vda1".to_string()),
                        fstype: Some("ext4".to_string()),
                        path: "/secret.key".to_string(),
                    },
                    offset: 0,
                    size: None,
                },
                LuksKeyfileSpec {
                    source: KeyfileSource::RawDevice {
                        device: RootSpec::Path("/dev/vda3".to_string()),
                    },
                    offset: 512,
                    size: Some(32),
                },
            ]
        );
        assert!(p4.module_params.is_empty());
    }

    #[test]
    fn parse_luks_tpm2_flag() {
        assert!(parse_cmdline("root=/dev/vda1").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=0").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=false").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=no").luks_tpm2);
        assert!(parse_cmdline("rd.luks.tpm2=0 rd.luks.tpm2=1").luks_tpm2);
    }

    #[test]
    fn parse_luks_fido2_flag() {
        assert!(parse_cmdline("root=/dev/vda1").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=0").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=false").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=no").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=off").luks_fido2);
        assert!(parse_cmdline("rd.luks.fido2=0 rd.luks.fido2=1").luks_fido2);
        assert!(parse_cmdline("rd.luks.fido2=0 rd.luks.fido2=yes").luks_fido2);
    }

    #[test]
    fn parse_ip_and_ssh_params() {
        assert_eq!(parse_cmdline("ip=off").ip, Some(IpConfig::Off));
        assert_eq!(parse_cmdline("ip=none").ip, Some(IpConfig::Off));
        assert_eq!(
            parse_cmdline("ip=dhcp").ip,
            Some(IpConfig::Dhcp { interface: None })
        );
        assert_eq!(
            parse_cmdline("ip=eth0:dhcp").ip,
            Some(IpConfig::Dhcp {
                interface: Some("eth0".to_string())
            })
        );
        assert_eq!(
            parse_cmdline("ip=:::::enp1s0:dhcp").ip,
            Some(IpConfig::Dhcp {
                interface: Some("enp1s0".to_string())
            })
        );
        assert_eq!(
            parse_cmdline("ip=192.168.1.50/24").ip,
            Some(IpConfig::Static {
                address: [192, 168, 1, 50],
                prefix_len: 24,
                gateway: None,
                dns: None,
                hostname: None,
                interface: None,
            })
        );
        assert_eq!(
            parse_cmdline("ip=10.0.2.15::10.0.2.2:255.255.255.0:rooster-box:eth0:off:1.1.1.1").ip,
            Some(IpConfig::Static {
                address: [10, 0, 2, 15],
                prefix_len: 24,
                gateway: Some([10, 0, 2, 2]),
                dns: Some([1, 1, 1, 1]),
                hostname: Some("rooster-box".to_string()),
                interface: Some("eth0".to_string()),
            })
        );
        assert_eq!(
            parse_cmdline("ip=10.0.2.15::10.0.2.2:16::eth0:none").ip,
            Some(IpConfig::Static {
                address: [10, 0, 2, 15],
                prefix_len: 16,
                gateway: Some([10, 0, 2, 2]),
                dns: None,
                hostname: None,
                interface: Some("eth0".to_string()),
            })
        );

        let p = parse_cmdline("rd.neednet=1 rd.ssh=1 rd.ssh.port=2222");
        assert!(p.neednet);
        assert_eq!(p.ssh_enabled, Some(true));
        assert_eq!(p.ssh_port, Some(2222));

        let p2 = parse_cmdline("rd.neednet rooster.ssh rooster.ssh.port=2200");
        assert!(p2.neednet);
        assert_eq!(p2.ssh_enabled, Some(true));
        assert_eq!(p2.ssh_port, Some(2200));

        let p3 = parse_cmdline("rd.ssh=1 rd.ssh=0 rd.neednet=1 rd.neednet=0");
        assert!(!p3.neednet);
        assert_eq!(p3.ssh_enabled, Some(false));
    }

    #[test]
    fn parse_verity_params() {
        let cmd = "roothash=0123456789abcdef systemd.verity_root_hash_sig=base64:AQID== systemd.verity=1 systemd.verity_root_data=PARTLABEL=root_a systemd.verity_root_hash=PARTLABEL=verity_a systemd.verity_root_options=ignore-corruption,hash-offset=8192,check-at-most-once verity.name=verityroot";
        let p = parse_cmdline(cmd);
        assert_eq!(p.verity.enabled, Some(true));
        assert_eq!(p.verity.root_hash.as_deref(), Some("0123456789abcdef"));
        assert_eq!(p.verity.root_hash_sig.as_deref(), Some("base64:AQID=="));
        assert_eq!(
            p.verity.data_device,
            Some(RootSpec::PartLabel("root_a".to_string()))
        );
        assert_eq!(
            p.verity.hash_device,
            Some(RootSpec::PartLabel("verity_a".to_string()))
        );
        assert_eq!(p.verity.hash_offset, Some(8192));
        assert_eq!(p.verity.name.as_deref(), Some("verityroot"));
        assert_eq!(
            p.verity.options,
            vec!["ignore_corruption", "check_at_most_once"]
        );
        assert!(p.module_params.is_empty());

        let p3 =
            parse_cmdline("verity.hashoffset=4096 rd.verity=0 verity.roothashsig=/etc/root.p7s");
        assert_eq!(p3.verity.hash_offset, Some(4096));
        assert_eq!(p3.verity.enabled, Some(false));
        assert_eq!(p3.verity.root_hash_sig.as_deref(), Some("/etc/root.p7s"));

        let p4 = parse_cmdline(
            "systemd.verity_root_options=ignore-corruption,root-hash-signature=base64:deadbeef==,check-at-most-once",
        );
        assert_eq!(
            p4.verity.root_hash_sig.as_deref(),
            Some("base64:deadbeef==")
        );
        assert_eq!(
            p4.verity.options,
            vec!["ignore_corruption", "check_at_most_once"]
        );

        let p5 = parse_cmdline("verity.options=root-hash-sig-key-desc=my_verity_key");
        assert_eq!(
            p5.verity.root_hash_sig.as_deref(),
            Some("key:my_verity_key")
        );
        assert!(p5.verity.options.is_empty());
    }

    #[test]
    fn parse_lvm_md_params() {
        let def = parse_cmdline("root=/dev/vda1");
        assert!(def.lvm_enabled);
        assert!(def.md_enabled);

        let p = parse_cmdline(
            "root=/dev/vda1 rd.lvm=0 rd.lvm.vg=vg0 rd.lvm.lv=vg0/root rd.md=0 rd.md.conf=0 rd.md.uuid=11112222:33334444:55556666:77778888",
        );
        assert!(!p.lvm_enabled);
        assert_eq!(p.lvm_vgs, vec!["vg0"]);
        assert_eq!(p.lvm_lvs, vec!["vg0/root"]);
        assert!(!p.md_enabled);
        assert_eq!(p.md_uuids, vec!["11112222:33334444:55556666:77778888"]);
        assert!(p.module_params.is_empty());
    }

    #[test]
    fn parse_resume_and_gpt_auto_params() {
        let def = parse_cmdline("root=/dev/vda1");
        assert!(def.gpt_auto);
        assert_eq!(def.resume, None);
        assert_eq!(def.resume_offset, None);
        assert!(!def.noresume);

        let p1 = parse_cmdline(
            "root=gpt-auto resume=UUID=11112222-3333-4444-5555-666677778888 resume_offset=12345 rd.gpt.auto=0",
        );
        assert_eq!(p1.root, Some(RootSpec::GptAuto));
        assert_eq!(
            p1.resume,
            Some(RootSpec::Uuid(
                "11112222-3333-4444-5555-666677778888".to_string()
            ))
        );
        assert_eq!(p1.resume_offset, Some(12345));
        assert!(!p1.gpt_auto);
        assert!(!p1.noresume);
        assert!(p1.module_params.is_empty());

        let p2 = parse_cmdline("noresume systemd.gpt_auto=1 rooster.gpt_auto=0 systemd.gpt_auto=1");
        assert!(p2.noresume);
        assert!(p2.gpt_auto);
        assert!(p2.module_params.is_empty());
    }

    #[test]
    fn parse_emergency_shell_flags() {
        let def = parse_cmdline("root=/dev/vda1");
        assert_eq!(def.emergency_shell, None);
        assert!(def.module_params.is_empty());

        assert_eq!(parse_cmdline("rd.shell").emergency_shell, Some(true));
        assert_eq!(parse_cmdline("rd.shell=0").emergency_shell, Some(false));
        assert_eq!(parse_cmdline("rd.shell=1").emergency_shell, Some(true));
        assert_eq!(parse_cmdline("rooster.shell").emergency_shell, Some(true));
        assert_eq!(
            parse_cmdline("rooster.shell=false").emergency_shell,
            Some(false)
        );
        assert_eq!(
            parse_cmdline("rooster.shell=true").emergency_shell,
            Some(true)
        );

        let override_chain = parse_cmdline("rd.shell=1 rooster.shell=0 rd.shell=1");
        assert_eq!(override_chain.emergency_shell, Some(true));
        assert!(override_chain.module_params.is_empty());
    }

    #[test]
    fn parse_gpt_auto_var_and_mount_specs() {
        assert_eq!(parse_root_spec("gpt-auto:var"), Some(RootSpec::GptAutoVar));
        assert_eq!(parse_root_spec("GPT-AUTO-VAR"), Some(RootSpec::GptAutoVar));

        let luks_var = parse_cmdline("rd.luks.name=gpt-auto:var=var");
        assert_eq!(luks_var.luks_mappings.len(), 1);
        assert_eq!(luks_var.luks_mappings[0].device, RootSpec::GptAutoVar);
        assert_eq!(luks_var.luks_mappings[0].name, "var");

        assert_eq!(
            parse_mount_spec("gpt-auto:var:/var"),
            Some(MountConfig {
                source: "gpt-auto:var".to_string(),
                target: "/var".to_string(),
                fstype: None,
                options: Vec::new(),
                required: true,
            })
        );
        assert_eq!(
            parse_mount_spec("/dev/mapper/var:/var:xfs:noatime,nofail"),
            Some(MountConfig {
                source: "/dev/mapper/var".to_string(),
                target: "/var".to_string(),
                fstype: Some("xfs".to_string()),
                options: vec!["noatime".to_string()],
                required: false,
            })
        );
        assert_eq!(
            parse_mount_spec("8:2:/var::ro,nodev"),
            Some(MountConfig {
                source: "8:2".to_string(),
                target: "/var".to_string(),
                fstype: None,
                options: vec!["ro".to_string(), "nodev".to_string()],
                required: true,
            })
        );
        assert_eq!(
            parse_mount_spec("tmpfs:/etc:tmpfs:mode=0755"),
            Some(MountConfig {
                source: "tmpfs".to_string(),
                target: "/etc".to_string(),
                fstype: Some("tmpfs".to_string()),
                options: vec!["mode=0755".to_string()],
                required: true,
            })
        );

        assert_eq!(parse_mount_spec(":/var"), None);
        assert_eq!(parse_mount_spec("gpt-auto:var:/"), None);
        assert_eq!(parse_mount_spec("gpt-auto:var:/../etc"), None);
        assert_eq!(parse_mount_spec("gpt-auto:var:var"), None);

        let cmd = parse_cmdline(
            "rooster.mount=gpt-auto:var:/var:xfs:noatime rd.mount=tmpfs:/run/overlay:tmpfs:nofail,mode=0755",
        );
        assert_eq!(cmd.mounts.len(), 2);
        assert_eq!(cmd.mounts[0].source, "gpt-auto:var");
        assert_eq!(cmd.mounts[0].target, "/var");
        assert_eq!(cmd.mounts[0].fstype.as_deref(), Some("xfs"));
        assert_eq!(cmd.mounts[0].options, vec!["noatime"]);
        assert!(cmd.mounts[0].required);
        assert_eq!(cmd.mounts[1].source, "tmpfs");
        assert_eq!(cmd.mounts[1].target, "/run/overlay");
        assert_eq!(cmd.mounts[1].fstype.as_deref(), Some("tmpfs"));
        assert_eq!(cmd.mounts[1].options, vec!["mode=0755"]);
        assert!(!cmd.mounts[1].required);
        assert!(cmd.module_params.is_empty());
    }

    #[test]
    fn parse_gpt_auto_esp_and_ssh_authorized_keys_specs() {
        assert_eq!(parse_root_spec("gpt-auto:esp"), Some(RootSpec::GptAutoEsp));
        assert_eq!(parse_root_spec("GPT-AUTO-ESP"), Some(RootSpec::GptAutoEsp));

        assert_eq!(
            parse_ssh_authorized_keys_spec("/etc/rooster/authorized_keys"),
            Some(SshAuthorizedKeysSource::Initramfs {
                path: "/etc/rooster/authorized_keys".to_string()
            })
        );
        assert_eq!(
            parse_ssh_authorized_keys_spec("initramfs:etc/rooster/authorized_keys"),
            Some(SshAuthorizedKeysSource::Initramfs {
                path: "/etc/rooster/authorized_keys".to_string()
            })
        );
        assert_eq!(
            parse_ssh_authorized_keys_spec("gpt-auto:esp:/unlock/authorized_keys"),
            Some(SshAuthorizedKeysSource::DeviceFile {
                device: RootSpec::GptAutoEsp,
                fstype: None,
                path: "/unlock/authorized_keys".to_string(),
            })
        );
        assert_eq!(
            parse_ssh_authorized_keys_spec("PARTLABEL=esp:/unlock/authorized_keys"),
            Some(SshAuthorizedKeysSource::DeviceFile {
                device: RootSpec::PartLabel("esp".to_string()),
                fstype: None,
                path: "/unlock/authorized_keys".to_string(),
            })
        );
        assert_eq!(
            parse_ssh_authorized_keys_spec("device:PARTLABEL=esp:vfat:/unlock/authorized_keys"),
            Some(SshAuthorizedKeysSource::DeviceFile {
                device: RootSpec::PartLabel("esp".to_string()),
                fstype: Some("vfat".to_string()),
                path: "/unlock/authorized_keys".to_string(),
            })
        );
        assert_eq!(
            parse_ssh_authorized_keys_spec("/dev/sda1:/unlock/authorized_keys"),
            Some(SshAuthorizedKeysSource::DeviceFile {
                device: RootSpec::Path("/dev/sda1".to_string()),
                fstype: None,
                path: "/unlock/authorized_keys".to_string(),
            })
        );
        assert!(is_external_ssh_authorized_keys_spec(
            "gpt-auto:esp:/unlock/authorized_keys"
        ));
        assert!(!is_external_ssh_authorized_keys_spec(
            "/etc/rooster/authorized_keys"
        ));
        assert_eq!(parse_ssh_authorized_keys_spec(""), None);
        assert_eq!(parse_ssh_authorized_keys_spec("device:PARTLABEL=esp"), None);

        let cmd = parse_cmdline(
            "rd.ssh=1 rd.ssh.authorized_keys=gpt-auto:esp:/unlock/authorized_keys rooster.ssh.authorized_keys=PARTLABEL=esp:/extra_keys",
        );
        assert_eq!(cmd.ssh_enabled, Some(true));
        assert_eq!(
            cmd.ssh_authorized_keys,
            vec![
                "gpt-auto:esp:/unlock/authorized_keys".to_string(),
                "PARTLABEL=esp:/extra_keys".to_string(),
            ]
        );
    }
}
