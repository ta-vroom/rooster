use crate::ab::Slot;
use crate::kmod::normalize_mod_name;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootSpec {
    Path(String),
    Uuid(String),
    PartUuid(String),
    Label(String),
    PartLabel(String),
    MajorMinor(u32, u32),
    Zfs(String),
    GptAuto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksMapping {
    pub device: RootSpec,
    pub name: String,
    pub allow_discards: bool,
    pub no_read_workqueue: bool,
    pub no_write_workqueue: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AbParams {
    pub enabled: Option<bool>,
    pub slot: Option<Slot>,
    pub fallback: Option<bool>,
    pub state_device: Option<RootSpec>,
    pub slot_a_data: Option<RootSpec>,
    pub slot_b_data: Option<RootSpec>,
    pub slot_a_hash: Option<RootSpec>,
    pub slot_b_hash: Option<RootSpec>,
    pub slot_a_roothash: Option<String>,
    pub slot_b_roothash: Option<String>,
    pub slot_a_roothash_sig: Option<String>,
    pub slot_b_roothash_sig: Option<String>,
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
    pub selinux: bool,
    pub selinux_relabel: Option<bool>,
    pub ip: Option<IpConfig>,
    pub neednet: bool,
    pub ssh_enabled: Option<bool>,
    pub ssh_port: Option<u16>,
    pub verity: VerityParams,
    pub ab: AbParams,
    pub lvm_enabled: bool,
    pub lvm_vgs: Vec<String>,
    pub lvm_lvs: Vec<String>,
    pub md_enabled: bool,
    pub md_uuids: Vec<String>,
    pub zfs_enabled: bool,
    pub zfs_force: bool,
    pub gpt_auto: bool,
    pub resume: Option<RootSpec>,
    pub resume_offset: Option<u64>,
    pub noresume: bool,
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
            selinux: true,
            selinux_relabel: None,
            ip: None,
            neednet: false,
            ssh_enabled: None,
            ssh_port: None,
            verity: VerityParams::default(),
            ab: AbParams::default(),
            lvm_enabled: true,
            lvm_vgs: Vec::new(),
            lvm_lvs: Vec::new(),
            md_enabled: true,
            md_uuids: Vec::new(),
            zfs_enabled: true,
            zfs_force: false,
            gpt_auto: true,
            resume: None,
            resume_offset: None,
            noresume: false,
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
    if let Some(ds) = val
        .strip_prefix("ZFS=")
        .or_else(|| val.strip_prefix("zfs:"))
    {
        if ds.is_empty() {
            return None;
        }
        return Some(RootSpec::Zfs(ds.to_string()));
    }
    if val.eq_ignore_ascii_case("gpt-auto") {
        return Some(RootSpec::GptAuto);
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
    {
        parse_root_spec(spec)
    } else {
        Some(RootSpec::Uuid(spec.to_string()))
    }
}

fn apply_luks_options(mapping: &mut LuksMapping, opts: &str) {
    for opt in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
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

pub fn parse_cmdline(input: &str) -> BootParams {
    let mut params = BootParams::default();
    let mut pending_luks_options: Vec<String> = Vec::new();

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
        if matches!(
            token.as_str(),
            "autorelabel" | "rd.selinux.relabel" | "rooster.selinux.relabel"
        ) {
            params.selinux_relabel = Some(true);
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
        if token == "zfs_force" || token == "rd.zfs.force" {
            params.zfs_force = true;
            continue;
        }
        if token == "noresume" {
            params.noresume = true;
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
                    });
                }
            }
            "rd.luks.options" => {
                if !val.is_empty() {
                    pending_luks_options.push(val.to_string());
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
            "selinux" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.selinux = enabled;
                }
            }
            "autorelabel" | "rd.selinux.relabel" | "rooster.selinux.relabel" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.selinux_relabel = Some(enabled);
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
            "rooster.ab" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.ab.enabled = Some(enabled);
                }
            }
            "rooster.ab.fallback" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.ab.fallback = Some(enabled);
                }
            }
            "rooster.ab.state" => {
                params.ab.state_device = parse_root_spec(val);
            }
            "rooster.slot" | "rauc.slot" | "androidboot.slot_suffix" => {
                if let Some(slot) = Slot::parse(val) {
                    params.ab.slot = Some(slot);
                }
            }
            "rooster.slot.a" => {
                params.ab.slot_a_data = parse_root_spec(val);
            }
            "rooster.slot.b" => {
                params.ab.slot_b_data = parse_root_spec(val);
            }
            "rooster.slot.a.hash" => {
                params.ab.slot_a_hash = parse_root_spec(val);
            }
            "rooster.slot.b.hash" => {
                params.ab.slot_b_hash = parse_root_spec(val);
            }
            "rooster.slot.a.roothash" => {
                if !val.is_empty() {
                    params.ab.slot_a_roothash = Some(val.to_string());
                }
            }
            "rooster.slot.b.roothash" => {
                if !val.is_empty() {
                    params.ab.slot_b_roothash = Some(val.to_string());
                }
            }
            "rooster.slot.a.roothashsig" => {
                if !val.is_empty() {
                    params.ab.slot_a_roothash_sig = Some(val.to_string());
                }
            }
            "rooster.slot.b.roothashsig" => {
                if !val.is_empty() {
                    params.ab.slot_b_roothash_sig = Some(val.to_string());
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
            "rd.zfs" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.zfs_enabled = enabled;
                }
            }
            "zfs_force" | "rd.zfs.force" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.zfs_force = enabled;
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
                    };
                    if !opts.is_empty() {
                        apply_luks_options(&mut mapping, opts);
                    }
                    params.luks_mappings.push(mapping);
                }
            }
            other => {
                if let Some((mod_name, param_name)) = other.split_once('.') {
                    // Ignore rooster.* / rd.* / systemd.* / verity.* / rauc.* / androidboot.* namespace keys; treat kernel module params `<mod>.<param>=<val>`.
                    if !mod_name.is_empty()
                        && !param_name.is_empty()
                        && !matches!(
                            mod_name,
                            "rooster" | "rd" | "systemd" | "verity" | "rauc" | "androidboot"
                        )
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
        if let Some((uuid_prefix, opts)) = entry.split_once('=') {
            let uuid = uuid_prefix.strip_prefix("luks-").unwrap_or(uuid_prefix);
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
            }]
        );
        assert!(p5.luks_tpm2);
        assert!(p5.luks_fido2);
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
    fn parse_selinux_flags() {
        let def = parse_cmdline("root=/dev/vda1");
        assert!(def.selinux);
        assert_eq!(def.selinux_relabel, None);
        assert!(def.module_params.is_empty());

        assert!(!parse_cmdline("selinux=0").selinux);
        assert!(!parse_cmdline("selinux=false").selinux);
        assert!(parse_cmdline("selinux=0 selinux=1").selinux);
        assert!(parse_cmdline("selinux=0 selinux=true").selinux);

        assert_eq!(parse_cmdline("autorelabel").selinux_relabel, Some(true));
        assert_eq!(parse_cmdline("autorelabel=0").selinux_relabel, Some(false));
        assert_eq!(parse_cmdline("autorelabel=1").selinux_relabel, Some(true));
        assert_eq!(
            parse_cmdline("autorelabel=0 autorelabel=1").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("autorelabel autorelabel=0").selinux_relabel,
            Some(false)
        );

        assert_eq!(
            parse_cmdline("rd.selinux.relabel").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("rd.selinux.relabel=0").selinux_relabel,
            Some(false)
        );
        assert_eq!(
            parse_cmdline("rd.selinux.relabel=1").selinux_relabel,
            Some(true)
        );

        assert_eq!(
            parse_cmdline("rooster.selinux.relabel").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("rooster.selinux.relabel=0").selinux_relabel,
            Some(false)
        );
        assert_eq!(
            parse_cmdline("rooster.selinux.relabel=1").selinux_relabel,
            Some(true)
        );

        let mixed =
            parse_cmdline("selinux=0 autorelabel=1 rd.selinux.relabel=0 rooster.selinux.relabel=1");
        assert!(!mixed.selinux);
        assert_eq!(mixed.selinux_relabel, Some(true));
        assert!(mixed.module_params.is_empty());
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
    fn parse_verity_and_ab_params() {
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

        let ab_cmd = "rooster.ab=1 rooster.ab.fallback=0 rooster.ab.state=PARTLABEL=ab_state androidboot.slot_suffix=_b rooster.slot.a=PARTLABEL=root_a rooster.slot.b=PARTLABEL=root_b rooster.slot.a.hash=PARTLABEL=verity_a rooster.slot.b.hash=PARTLABEL=verity_b rooster.slot.a.roothash=aaaa rooster.slot.b.roothash=bbbb rooster.slot.a.roothashsig=/etc/sig_a.p7s rooster.slot.b.roothashsig=key:verity_b";
        let p2 = parse_cmdline(ab_cmd);
        assert_eq!(p2.ab.enabled, Some(true));
        assert_eq!(p2.ab.fallback, Some(false));
        assert_eq!(
            p2.ab.state_device,
            Some(RootSpec::PartLabel("ab_state".to_string()))
        );
        assert_eq!(p2.ab.slot, Some(Slot::B));
        assert_eq!(
            p2.ab.slot_a_data,
            Some(RootSpec::PartLabel("root_a".to_string()))
        );
        assert_eq!(
            p2.ab.slot_b_data,
            Some(RootSpec::PartLabel("root_b".to_string()))
        );
        assert_eq!(
            p2.ab.slot_a_hash,
            Some(RootSpec::PartLabel("verity_a".to_string()))
        );
        assert_eq!(
            p2.ab.slot_b_hash,
            Some(RootSpec::PartLabel("verity_b".to_string()))
        );
        assert_eq!(p2.ab.slot_a_roothash.as_deref(), Some("aaaa"));
        assert_eq!(p2.ab.slot_b_roothash.as_deref(), Some("bbbb"));
        assert_eq!(p2.ab.slot_a_roothash_sig.as_deref(), Some("/etc/sig_a.p7s"));
        assert_eq!(p2.ab.slot_b_roothash_sig.as_deref(), Some("key:verity_b"));
        assert!(p2.module_params.is_empty());

        let p3 = parse_cmdline(
            "rauc.slot=a verity.hashoffset=4096 rd.verity=0 verity.roothashsig=/etc/root.p7s",
        );
        assert_eq!(p3.ab.slot, Some(Slot::A));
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
    fn parse_lvm_md_zfs_params() {
        let def = parse_cmdline("root=/dev/vda1");
        assert!(def.lvm_enabled);
        assert!(def.md_enabled);
        assert!(def.zfs_enabled);
        assert!(!def.zfs_force);

        let p = parse_cmdline(
            "root=ZFS=rpool/ROOT/default rd.lvm=0 rd.lvm.vg=vg0 rd.lvm.lv=vg0/root rd.md=0 rd.md.conf=0 rd.md.uuid=11112222:33334444:55556666:77778888 rd.zfs=0 zfs_force=1",
        );
        assert_eq!(
            p.root,
            Some(RootSpec::Zfs("rpool/ROOT/default".to_string()))
        );
        assert!(!p.lvm_enabled);
        assert_eq!(p.lvm_vgs, vec!["vg0"]);
        assert_eq!(p.lvm_lvs, vec!["vg0/root"]);
        assert!(!p.md_enabled);
        assert_eq!(p.md_uuids, vec!["11112222:33334444:55556666:77778888"]);
        assert!(!p.zfs_enabled);
        assert!(p.zfs_force);
        assert!(p.module_params.is_empty());

        let p2 = parse_cmdline("root=zfs:AUTO zfs_force rd.zfs.force=0 rd.zfs.force=1");
        assert_eq!(p2.root, Some(RootSpec::Zfs("AUTO".to_string())));
        assert!(p2.zfs_force);
        assert!(p2.module_params.is_empty());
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
}
