#![doc = include_str!(concat!(env!("OUT_DIR"), "/rooster.pkl.5.md"))]

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    None,
    Gzip,
    #[default]
    Zstd,
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Compression::None => write!(f, "none"),
            Compression::Gzip => write!(f, "gzip"),
            Compression::Zstd => write!(f, "zstd"),
        }
    }
}

impl FromStr for Compression {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "raw" | "cpio" => Ok(Compression::None),
            "gzip" | "gz" => Ok(Compression::Gzip),
            "zstd" | "zst" => Ok(Compression::Zstd),
            other => Err(format!(
                "unsupported compression '{other}' (expected none, gzip, or zstd)"
            )),
        }
    }
}

fn default_mount_timeout_secs() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_network_timeout_secs() -> u64 {
    15
}

fn default_ssh_port() -> u16 {
    22
}

fn default_verity_name() -> String {
    "root".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub enable: bool,
    #[serde(default = "default_true")]
    pub dhcp: bool,
    pub interface: Option<String>,
    pub static_ip: Option<String>,
    pub gateway: Option<String>,
    #[serde(default = "default_network_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub teardown: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enable: false,
            dhcp: default_true(),
            interface: None,
            static_ip: None,
            gateway: None,
            timeout_secs: default_network_timeout_secs(),
            teardown: default_true(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshConfig {
    pub enable: bool,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub authorized_keys: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_keys_files: Vec<String>,
    pub host_key: Option<String>,
}

impl SshConfig {
    pub fn effective_authorized_keys_sources(&self) -> Vec<String> {
        let mut out = Vec::new();
        for src in self
            .authorized_keys
            .iter()
            .chain(self.authorized_keys_files.iter())
        {
            let trimmed = src.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enable: false,
            port: default_ssh_port(),
            authorized_keys: None,
            authorized_keys_files: Vec::new(),
            host_key: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerityConfig {
    pub enable: bool,
    #[serde(default = "default_verity_name")]
    pub name: String,
    pub data_device: Option<String>,
    pub hash_device: Option<String>,
    pub root_hash: Option<String>,
    pub root_hash_sig: Option<String>,
    pub hash_offset: Option<u64>,
    pub options: Vec<String>,
}

impl Default for VerityConfig {
    fn default() -> Self {
        Self {
            enable: false,
            name: default_verity_name(),
            data_device: None,
            hash_device: None,
            root_hash: None,
            root_hash_sig: None,
            hash_offset: None,
            options: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FeaturesConfig {
    pub lvm: bool,
    pub mdraid: bool,
    pub clevis: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmergencyShellConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    pub busybox: Option<String>,
}

impl Default for EmergencyShellConfig {
    fn default() -> Self {
        Self {
            enable: true,
            busybox: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MountConfig {
    pub source: String,
    pub target: String,
    pub fstype: Option<String>,
    pub options: Vec<String>,
    #[serde(default = "default_true")]
    pub required: bool,
}

impl Default for MountConfig {
    fn default() -> Self {
        Self {
            source: String::new(),
            target: String::new(),
            fstype: None,
            options: Vec::new(),
            required: default_true(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MountOptions {
    Single(String),
    List(Vec<String>),
}

impl MountOptions {
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            MountOptions::Single(s) => s
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect(),
            MountOptions::List(list) => list
                .iter()
                .flat_map(|entry| entry.split(','))
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TmpfilesHookConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_mounted: Option<String>,
    #[serde(default)]
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MountHookConfig {
    #[serde(default)]
    pub what: String,
    #[serde(rename = "where")]
    pub where_path: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub fs_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<MountOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_mounted: Option<String>,
    #[serde(default)]
    pub only_if_exists: bool,
    #[serde(default)]
    pub only_if_nonempty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecHookConfig {
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default)]
    pub chroot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_mounted: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_files: Vec<String>,
    #[serde(default)]
    pub skip_if_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_file: Option<String>,
    #[serde(default)]
    pub ignore_errors: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum HookActionSpec {
    Tmpfiles(TmpfilesHookConfig),
    Mount(MountHookConfig),
    Exec(ExecHookConfig),
}

impl HookActionSpec {
    pub fn default_name(&self) -> &'static str {
        match self {
            HookActionSpec::Tmpfiles(_) => "tmpfiles",
            HookActionSpec::Mount(_) => "mount",
            HookActionSpec::Exec(_) => "exec",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredHookSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(flatten)]
    pub action: HookActionSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PreSwitchRootHookSpec {
    Shorthand(String),
    Structured(StructuredHookSpec),
}

impl PreSwitchRootHookSpec {
    pub fn effective_name(&self) -> Option<String> {
        match self {
            PreSwitchRootHookSpec::Structured(s) => s
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .or_else(|| Some(s.action.default_name().to_string())),
            PreSwitchRootHookSpec::Shorthand(raw) => {
                let trimmed = raw.trim();
                if let Some(name) = trimmed.strip_prefix("builtin:") {
                    let name = name.trim();
                    return (!name.is_empty()).then(|| name.to_string());
                }
                let path_part = if let Some(in_image) = trimmed.strip_prefix("initramfs:") {
                    in_image.trim()
                } else if let Some((src, _dst)) = trimmed.split_once(':') {
                    src.trim()
                } else {
                    trimmed
                };
                std::path::Path::new(path_part)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InitHook {
    Path(String),
    Structured(StructuredHookSpec),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TmpfilesKind {
    Dir,
    File,
    Symlink,
    Adjust,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmpfilesEntry {
    pub kind: TmpfilesKind,
    pub path: String,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub argument: Option<String>,
}

pub fn parse_octal_mode(s: &str) -> Result<u32, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty octal mode".to_string());
    }
    let mode =
        u32::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal mode '{trimmed}'"))?;
    if mode > 0o7777 {
        return Err(format!("octal mode '{trimmed}' exceeds 07777"));
    }
    Ok(mode)
}

fn parse_tmpfiles_id(s: &str, label: &str) -> Result<Option<u32>, String> {
    if s == "-" {
        return Ok(None);
    }
    if s == "root" {
        return Ok(Some(0));
    }
    s.parse::<u32>().map(Some).map_err(|_| {
        format!("invalid tmpfiles {label} '{s}' (expected '-', 'root', or numeric ID)")
    })
}

pub fn parse_tmpfiles_entry(line: &str) -> Result<TmpfilesEntry, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty tmpfiles entry".to_string());
    }

    let mut fields = Vec::with_capacity(6);
    let mut argument: Option<String> = None;
    let bytes = trimmed.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() && fields.len() < 6 {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        fields.push(&trimmed[start..idx]);
    }

    if fields.len() == 6 {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx < bytes.len() {
            argument = Some(trimmed[idx..].to_string());
        }
    }

    if fields.len() < 2 {
        return Err(format!(
            "tmpfiles entry '{trimmed}' requires at least type and path"
        ));
    }

    let kind = match fields[0] {
        "d" => TmpfilesKind::Dir,
        "f" => TmpfilesKind::File,
        "L" => TmpfilesKind::Symlink,
        "z" => TmpfilesKind::Adjust,
        other => {
            return Err(format!(
                "unsupported tmpfiles type '{other}' (expected d, f, L, or z)"
            ));
        }
    };

    let path = fields[1];
    if !path.starts_with('/') {
        return Err(format!(
            "tmpfiles path '{path}' must be an absolute path starting with '/'"
        ));
    }
    if path.split('/').any(|comp| comp == "..") {
        return Err(format!(
            "tmpfiles path '{path}' must not contain '..' components"
        ));
    }

    let mode = match fields.get(2).copied() {
        None | Some("-") => None,
        Some(m) => Some(parse_octal_mode(m)?),
    };
    let uid = match fields.get(3).copied() {
        None | Some("-") => None,
        Some(u) => parse_tmpfiles_id(u, "user")?,
    };
    let gid = match fields.get(4).copied() {
        None | Some("-") => None,
        Some(g) => parse_tmpfiles_id(g, "group")?,
    };
    match fields.get(5).copied() {
        None | Some("-") => {}
        Some(age) => {
            return Err(format!(
                "unsupported tmpfiles age '{age}' (expected '-' or omitted)"
            ));
        }
    }

    if kind == TmpfilesKind::Symlink && argument.as_deref().is_none_or(|a| a.trim().is_empty()) {
        return Err(format!(
            "tmpfiles symlink entry for '{path}' requires a non-empty target argument"
        ));
    }

    Ok(TmpfilesEntry {
        kind,
        path: path.to_string(),
        mode,
        uid,
        gid,
        argument,
    })
}

pub fn expand_builtin_hook_shorthand(name: &str) -> Result<StructuredHookSpec, String> {
    match name.trim() {
        "etc-overlay" => Ok(StructuredHookSpec {
            name: Some("etc-overlay".to_string()),
            action: HookActionSpec::Mount(MountHookConfig {
                what: "overlay".to_string(),
                where_path: "/etc".to_string(),
                fs_type: Some("overlay".to_string()),
                options: Some(MountOptions::Single("mode=0755,size=64m".to_string())),
                ..MountHookConfig::default()
            }),
        }),
        other => Err(format!(
            "unknown built-in hook 'builtin:{other}' (known built-ins: etc-overlay)"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InitConfig {
    pub modules_force_load: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builtin_modules: Vec<String>,
    pub mount_timeout_secs: u64,
    pub debug: bool,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub verity: VerityConfig,
    pub features: FeaturesConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_shell: Option<EmergencyShellConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_switch_root_hooks: Vec<InitHook>,
}

impl InitConfig {
    pub fn emergency_shell_enabled(&self) -> bool {
        self.emergency_shell.as_ref().is_some_and(|e| e.enable)
    }
}

impl Default for InitConfig {
    fn default() -> Self {
        Self {
            modules_force_load: Vec::new(),
            builtin_modules: Vec::new(),
            mount_timeout_secs: default_mount_timeout_secs(),
            debug: false,
            network: NetworkConfig::default(),
            ssh: SshConfig::default(),
            verity: VerityConfig::default(),
            features: FeaturesConfig::default(),
            emergency_shell: None,
            mounts: Vec::new(),
            pre_switch_root_hooks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneratorConfig {
    pub compression: Compression,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_level: Option<u32>,
    pub universal: bool,
    pub init_bin: Option<String>,
    pub modules: Vec<String>,
    pub modules_force_load: Vec<String>,
    pub mount_timeout_secs: u64,
    pub extra_files: Vec<String>,
    pub debug: bool,
    pub bundle_firmware: bool,
    pub firmware: Vec<String>,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub verity: VerityConfig,
    pub features: FeaturesConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_shell: Option<EmergencyShellConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_switch_root_hooks: Vec<PreSwitchRootHookSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub override_hooks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disable_hooks: Vec<String>,
}

impl GeneratorConfig {
    pub fn emergency_shell_enabled(&self) -> bool {
        self.emergency_shell.as_ref().is_some_and(|e| e.enable)
    }
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            compression: Compression::Zstd,
            compression_level: None,
            universal: false,
            init_bin: None,
            modules: Vec::new(),
            modules_force_load: Vec::new(),
            mount_timeout_secs: default_mount_timeout_secs(),
            extra_files: Vec::new(),
            debug: false,
            bundle_firmware: false,
            firmware: Vec::new(),
            network: NetworkConfig::default(),
            ssh: SshConfig::default(),
            verity: VerityConfig::default(),
            features: FeaturesConfig::default(),
            emergency_shell: None,
            mounts: Vec::new(),
            pre_switch_root_hooks: Vec::new(),
            override_hooks: Vec::new(),
            disable_hooks: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_roundtrip() {
        for c in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let s = c.to_string();
            assert_eq!(Compression::from_str(&s).unwrap(), c);
        }
        assert!(Compression::from_str("lz4").is_err());
    }

    #[test]
    fn generator_config_compression_level_roundtrip() {
        let cfg = GeneratorConfig {
            compression: Compression::Zstd,
            compression_level: Some(15),
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.compression_level, Some(15));

        let default_json = serde_json::to_string(&GeneratorConfig::default()).unwrap();
        assert!(!default_json.contains("compression_level"));
    }

    #[test]
    fn init_config_json_defaults() {
        let cfg: InitConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.mount_timeout_secs, 10);
        assert!(!cfg.debug);
        assert!(cfg.modules_force_load.is_empty());
        assert!(cfg.builtin_modules.is_empty());
        assert!(!cfg.network.enable);
        assert!(cfg.network.dhcp);
        assert_eq!(cfg.network.timeout_secs, 15);
        assert!(cfg.network.teardown);
        assert!(!cfg.ssh.enable);
        assert_eq!(cfg.ssh.port, 22);
        assert!(cfg.ssh.authorized_keys.is_none());
        assert!(cfg.ssh.host_key.is_none());
        assert!(!cfg.verity.enable);
        assert_eq!(cfg.verity.name, "root");
        assert!(cfg.verity.options.is_empty());
        assert!(!cfg.features.lvm);
        assert!(!cfg.features.mdraid);
        assert!(!cfg.features.clevis);
        assert!(!cfg.emergency_shell_enabled());
        assert!(cfg.emergency_shell.is_none());
    }

    #[test]
    fn emergency_shell_config_roundtrip() {
        let cfg = GeneratorConfig {
            emergency_shell: Some(EmergencyShellConfig {
                enable: true,
                busybox: Some("/usr/bin/busybox".to_string()),
            }),
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert!(parsed.emergency_shell_enabled());
        assert_eq!(
            parsed
                .emergency_shell
                .as_ref()
                .and_then(|e| e.busybox.as_deref()),
            Some("/usr/bin/busybox")
        );

        let present_default: GeneratorConfig =
            serde_json::from_str(r#"{"emergency_shell":{}}"#).unwrap();
        assert!(present_default.emergency_shell_enabled());

        let disabled_override: GeneratorConfig =
            serde_json::from_str(r#"{"emergency_shell":{"enable":false}}"#).unwrap();
        assert!(!disabled_override.emergency_shell_enabled());

        let init_cfg = InitConfig {
            emergency_shell: Some(EmergencyShellConfig {
                enable: true,
                busybox: Some("/bin/busybox".to_string()),
            }),
            ..InitConfig::default()
        };
        let init_json = serde_json::to_string(&init_cfg).unwrap();
        let parsed_init: InitConfig = serde_json::from_str(&init_json).unwrap();
        assert_eq!(parsed_init, init_cfg);
    }

    #[test]
    fn clevis_config_roundtrip() {
        let cfg = GeneratorConfig {
            features: FeaturesConfig {
                clevis: true,
                ..FeaturesConfig::default()
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert!(parsed.features.clevis);
    }

    #[test]
    fn storage_and_firmware_config_roundtrip() {
        let defaults: GeneratorConfig = serde_json::from_str("{}").unwrap();
        assert!(!defaults.bundle_firmware);
        assert!(defaults.firmware.is_empty());
        assert!(!defaults.features.lvm);
        assert!(!defaults.features.mdraid);

        let cfg = GeneratorConfig {
            bundle_firmware: true,
            firmware: vec!["rtl_nic/rtl8168h-2.fw".to_string(), "-amdgpu/*".to_string()],
            features: FeaturesConfig {
                lvm: true,
                mdraid: true,
                ..FeaturesConfig::default()
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn verity_config_roundtrip() {
        let cfg = GeneratorConfig {
            verity: VerityConfig {
                enable: true,
                name: "verity_root".to_string(),
                data_device: Some("PARTLABEL=root_a".to_string()),
                hash_device: Some("PARTLABEL=verity_a".to_string()),
                root_hash: Some("deadbeef".to_string()),
                root_hash_sig: Some("/etc/rooster/verity_root.p7s".to_string()),
                hash_offset: Some(4096),
                options: vec!["ignore_corruption".to_string()],
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn network_and_ssh_config_roundtrip() {
        let cfg = GeneratorConfig {
            network: NetworkConfig {
                enable: true,
                dhcp: false,
                interface: Some("eth0".to_string()),
                static_ip: Some("10.0.2.15/24".to_string()),
                gateway: Some("10.0.2.2".to_string()),
                timeout_secs: 20,
                teardown: false,
            },
            ssh: SshConfig {
                enable: true,
                port: 2222,
                authorized_keys: Some("/etc/rooster/authorized_keys".to_string()),
                authorized_keys_files: vec!["gpt-auto:esp:/unlock/authorized_keys".to_string()],
                host_key: Some("/etc/rooster/ssh_host_key".to_string()),
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn network_teardown_defaults_true_and_parses_false() {
        let default_cfg: GeneratorConfig =
            serde_json::from_str(r#"{"network":{"enable":true}}"#).unwrap();
        assert!(default_cfg.network.teardown);

        let keep_up_cfg: GeneratorConfig =
            serde_json::from_str(r#"{"network":{"enable":true,"teardown":false}}"#).unwrap();
        assert!(!keep_up_cfg.network.teardown);
    }

    #[test]
    fn generator_config_init_bin_roundtrip_and_default() {
        let defaults: GeneratorConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.init_bin, None);

        let cfg = GeneratorConfig {
            init_bin: Some("/usr/local/lib/rooster/rooster-init-minimal".to_string()),
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn mounts_and_hooks_config_roundtrip_and_defaults() {
        let mount_defaults: MountConfig = serde_json::from_str("{}").unwrap();
        assert!(mount_defaults.required);
        assert!(mount_defaults.source.is_empty());
        assert!(mount_defaults.target.is_empty());
        assert_eq!(mount_defaults.fstype, None);
        assert!(mount_defaults.options.is_empty());

        let init_defaults: InitConfig = serde_json::from_str("{}").unwrap();
        assert!(init_defaults.mounts.is_empty());
        assert!(init_defaults.pre_switch_root_hooks.is_empty());

        let cfg = GeneratorConfig {
            mounts: vec![
                MountConfig {
                    source: "gpt-auto:var".to_string(),
                    target: "/var".to_string(),
                    fstype: Some("xfs".to_string()),
                    options: vec!["noatime".to_string()],
                    required: true,
                },
                MountConfig {
                    source: "tmpfs".to_string(),
                    target: "/etc".to_string(),
                    fstype: Some("tmpfs".to_string()),
                    options: vec!["mode=0755".to_string()],
                    required: false,
                },
            ],
            pre_switch_root_hooks: vec![
                PreSwitchRootHookSpec::Shorthand("/usr/local/bin/mount-etc-overlay".to_string()),
                PreSwitchRootHookSpec::Shorthand(
                    "initramfs:/usr/lib/rooster/hooks/custom".to_string(),
                ),
            ],
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);

        let init_cfg = InitConfig {
            mounts: cfg.mounts.clone(),
            pre_switch_root_hooks: vec![
                InitHook::Path("/usr/local/bin/mount-etc-overlay".to_string()),
                InitHook::Path("/usr/lib/rooster/hooks/custom".to_string()),
            ],
            ..InitConfig::default()
        };
        let init_json = serde_json::to_string(&init_cfg).unwrap();
        let parsed_init: InitConfig = serde_json::from_str(&init_json).unwrap();
        assert_eq!(parsed_init, init_cfg);
    }

    #[test]
    fn structured_hooks_and_mount_options_roundtrip() {
        let cfg = GeneratorConfig {
            pre_switch_root_hooks: vec![
                PreSwitchRootHookSpec::Shorthand("builtin:etc-overlay".to_string()),
                PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                    name: Some("var-tmpfiles".to_string()),
                    action: HookActionSpec::Tmpfiles(TmpfilesHookConfig {
                        when_mounted: Some("/var".to_string()),
                        entries: vec![
                            "d /var/lib/ssh 0700 root 0 -".to_string(),
                            "f /var/lib/machine-id 0444 - - - %random_uuid_hex".to_string(),
                        ],
                    }),
                }),
                PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                    name: Some("etc-overlay".to_string()),
                    action: HookActionSpec::Mount(MountHookConfig {
                        what: "overlay".to_string(),
                        where_path: "/etc".to_string(),
                        fs_type: Some("overlay".to_string()),
                        options: Some(MountOptions::Single("mode=0755,size=64m".to_string())),
                        directory_mode: Some("0755".to_string()),
                        when_mounted: None,
                        only_if_exists: false,
                        only_if_nonempty: false,
                    }),
                }),
                PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                    name: Some("bind-credstore".to_string()),
                    action: HookActionSpec::Mount(MountHookConfig {
                        what: "/var/lib/credstore.encrypted".to_string(),
                        where_path: "/etc/credstore.encrypted".to_string(),
                        fs_type: Some("bind".to_string()),
                        options: Some(MountOptions::List(vec!["bind".to_string()])),
                        directory_mode: None,
                        when_mounted: Some("/var".to_string()),
                        only_if_exists: true,
                        only_if_nonempty: false,
                    }),
                }),
                PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                    name: Some("relabel".to_string()),
                    action: HookActionSpec::Exec(ExecHookConfig {
                        program: "/usr/sbin/setfiles".to_string(),
                        args: vec!["-m".to_string(), "/var".to_string()],
                        chroot: true,
                        when_mounted: Some("/var".to_string()),
                        require_files: vec![
                            "/etc/selinux/targeted/contexts/files/file_contexts".to_string(),
                        ],
                        skip_if_missing: true,
                        marker_file: Some("/var/.selinux-labeled".to_string()),
                        ignore_errors: false,
                    }),
                }),
            ],
            override_hooks: vec!["etc-overlay=/tmp/custom".to_string()],
            disable_hooks: vec!["relabel".to_string()],
            ..GeneratorConfig::default()
        };

        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);

        assert_eq!(
            MountOptions::Single("mode=0755, size=64m,".to_string()).to_vec(),
            vec!["mode=0755", "size=64m"]
        );
        assert_eq!(
            MountOptions::List(vec!["bind,ro".to_string(), " nosuid ".to_string()]).to_vec(),
            vec!["bind", "ro", "nosuid"]
        );
    }

    #[test]
    fn tmpfiles_entry_parser_handles_valid_and_invalid_inputs() {
        let dir = parse_tmpfiles_entry("d /var/lib/ssh 0700 root 1000 -").unwrap();
        assert_eq!(dir.kind, TmpfilesKind::Dir);
        assert_eq!(dir.path, "/var/lib/ssh");
        assert_eq!(dir.mode, Some(0o700));
        assert_eq!(dir.uid, Some(0));
        assert_eq!(dir.gid, Some(1000));
        assert_eq!(dir.argument, None);

        let short = parse_tmpfiles_entry("d /var/lib/empty 755").unwrap();
        assert_eq!(short.mode, Some(0o755));
        assert_eq!(short.uid, None);
        assert_eq!(short.gid, None);

        let file = parse_tmpfiles_entry("f /var/lib/msg 0644 - - - hello world").unwrap();
        assert_eq!(file.kind, TmpfilesKind::File);
        assert_eq!(file.argument.as_deref(), Some("hello world"));

        let link = parse_tmpfiles_entry("L /etc/mtab - - - - /proc/self/mounts").unwrap();
        assert_eq!(link.kind, TmpfilesKind::Symlink);
        assert_eq!(link.argument.as_deref(), Some("/proc/self/mounts"));

        let adj = parse_tmpfiles_entry("z /var/lib/ssh 0700 0 0").unwrap();
        assert_eq!(adj.kind, TmpfilesKind::Adjust);

        assert!(parse_tmpfiles_entry("").is_err());
        assert!(parse_tmpfiles_entry("d").is_err());
        assert!(parse_tmpfiles_entry("x /var/foo").is_err());
        assert!(parse_tmpfiles_entry("d var/foo 0755").is_err());
        assert!(parse_tmpfiles_entry("d /var/../etc 0755").is_err());
        assert!(parse_tmpfiles_entry("d /var/foo 999").is_err());
        assert!(parse_tmpfiles_entry("d /var/foo 0755 alice").is_err());
        assert!(parse_tmpfiles_entry("d /var/foo 0755 - - 10d").is_err());
        assert!(parse_tmpfiles_entry("L /etc/mtab").is_err());
    }

    #[test]
    fn builtin_hook_shorthand_and_effective_names() {
        let expanded = expand_builtin_hook_shorthand("etc-overlay").unwrap();
        assert_eq!(expanded.name.as_deref(), Some("etc-overlay"));
        match &expanded.action {
            HookActionSpec::Mount(m) => {
                assert_eq!(m.what, "overlay");
                assert_eq!(m.where_path, "/etc");
                assert_eq!(m.fs_type.as_deref(), Some("overlay"));
                assert_eq!(
                    m.options.as_ref().map(MountOptions::to_vec),
                    Some(vec!["mode=0755".to_string(), "size=64m".to_string()])
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(expand_builtin_hook_shorthand("unknown").is_err());

        assert_eq!(
            PreSwitchRootHookSpec::Shorthand("builtin:etc-overlay".to_string()).effective_name(),
            Some("etc-overlay".to_string())
        );
        assert_eq!(
            PreSwitchRootHookSpec::Shorthand("/usr/local/bin/my-hook".to_string()).effective_name(),
            Some("my-hook".to_string())
        );
        assert_eq!(
            PreSwitchRootHookSpec::Shorthand("initramfs:/usr/lib/rooster/hooks/custom".to_string())
                .effective_name(),
            Some("custom".to_string())
        );
        assert_eq!(
            PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                name: None,
                action: HookActionSpec::Tmpfiles(TmpfilesHookConfig::default()),
            })
            .effective_name(),
            Some("tmpfiles".to_string())
        );
    }

    #[test]
    fn ssh_config_effective_authorized_keys_sources_merges_and_dedups() {
        let single = SshConfig {
            enable: true,
            authorized_keys: Some("gpt-auto:esp:/unlock/authorized_keys".to_string()),
            ..SshConfig::default()
        };
        assert_eq!(
            single.effective_authorized_keys_sources(),
            vec!["gpt-auto:esp:/unlock/authorized_keys".to_string()]
        );

        let multi: SshConfig = serde_json::from_str(
            r#"{
                "enable": true,
                "authorized_keys_files": [
                    "/etc/rooster/authorized_keys",
                    "gpt-auto:esp:/unlock/authorized_keys",
                    "/etc/rooster/authorized_keys"
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(
            multi.effective_authorized_keys_sources(),
            vec![
                "/etc/rooster/authorized_keys".to_string(),
                "gpt-auto:esp:/unlock/authorized_keys".to_string(),
            ]
        );

        let combined = SshConfig {
            enable: true,
            authorized_keys: Some(" /etc/rooster/authorized_keys ".to_string()),
            authorized_keys_files: vec![
                "".to_string(),
                "gpt-auto:esp:/unlock/authorized_keys".to_string(),
                "/etc/rooster/authorized_keys".to_string(),
            ],
            ..SshConfig::default()
        };
        assert_eq!(
            combined.effective_authorized_keys_sources(),
            vec![
                "/etc/rooster/authorized_keys".to_string(),
                "gpt-auto:esp:/unlock/authorized_keys".to_string(),
            ]
        );
    }
}
