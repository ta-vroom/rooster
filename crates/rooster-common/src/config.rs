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

fn default_ab_slot() -> String {
    "a".to_string()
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
    pub host_key: Option<String>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enable: false,
            port: default_ssh_port(),
            authorized_keys: None,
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
pub struct AbSlotConfig {
    pub data_device: Option<String>,
    pub hash_device: Option<String>,
    pub root_hash: Option<String>,
    pub root_hash_sig: Option<String>,
    pub hash_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AbConfig {
    pub enable: bool,
    #[serde(default = "default_ab_slot")]
    pub default_slot: String,
    pub state_device: Option<String>,
    #[serde(default = "default_true")]
    pub fallback: bool,
    pub slot_a: AbSlotConfig,
    pub slot_b: AbSlotConfig,
}

impl Default for AbConfig {
    fn default() -> Self {
        Self {
            enable: false,
            default_slot: default_ab_slot(),
            state_device: None,
            fallback: default_true(),
            slot_a: AbSlotConfig::default(),
            slot_b: AbSlotConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LvmConfig {
    pub enable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MdraidConfig {
    pub enable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ZfsConfig {
    pub enable: bool,
    pub pool: Option<String>,
    pub cachefile: Option<String>,
    pub hostid: Option<String>,
    pub force_import: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClevisConfig {
    pub enable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EmergencyShellConfig {
    pub enable: bool,
    pub busybox: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InitConfig {
    pub modules_force_load: Vec<String>,
    pub builtin_modules: Vec<String>,
    pub mount_timeout_secs: u64,
    pub debug: bool,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub verity: VerityConfig,
    pub ab: AbConfig,
    pub lvm: LvmConfig,
    pub mdraid: MdraidConfig,
    pub zfs: ZfsConfig,
    pub clevis: ClevisConfig,
    pub emergency_shell: EmergencyShellConfig,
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
            ab: AbConfig::default(),
            lvm: LvmConfig::default(),
            mdraid: MdraidConfig::default(),
            zfs: ZfsConfig::default(),
            clevis: ClevisConfig::default(),
            emergency_shell: EmergencyShellConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorConfig {
    pub compression: Compression,
    pub universal: bool,
    pub init_bin: Option<String>,
    pub modules: Vec<String>,
    pub modules_force_load: Vec<String>,
    pub mount_timeout_secs: u64,
    pub extra_files: Vec<String>,
    pub debug: bool,
    #[serde(default = "default_true")]
    pub bundle_firmware: bool,
    pub firmware: Vec<String>,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub verity: VerityConfig,
    pub ab: AbConfig,
    pub lvm: LvmConfig,
    pub mdraid: MdraidConfig,
    pub zfs: ZfsConfig,
    pub clevis: ClevisConfig,
    pub emergency_shell: EmergencyShellConfig,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            compression: Compression::Zstd,
            universal: false,
            init_bin: None,
            modules: Vec::new(),
            modules_force_load: Vec::new(),
            mount_timeout_secs: default_mount_timeout_secs(),
            extra_files: Vec::new(),
            debug: false,
            bundle_firmware: default_true(),
            firmware: Vec::new(),
            network: NetworkConfig::default(),
            ssh: SshConfig::default(),
            verity: VerityConfig::default(),
            ab: AbConfig::default(),
            lvm: LvmConfig::default(),
            mdraid: MdraidConfig::default(),
            zfs: ZfsConfig::default(),
            clevis: ClevisConfig::default(),
            emergency_shell: EmergencyShellConfig::default(),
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
    fn init_config_json_defaults() {
        let cfg: InitConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.mount_timeout_secs, 10);
        assert!(!cfg.debug);
        assert!(cfg.modules_force_load.is_empty());
        assert!(cfg.builtin_modules.is_empty());
        assert!(!cfg.network.enable);
        assert!(cfg.network.dhcp);
        assert_eq!(cfg.network.timeout_secs, 15);
        assert!(!cfg.ssh.enable);
        assert_eq!(cfg.ssh.port, 22);
        assert!(cfg.ssh.authorized_keys.is_none());
        assert!(cfg.ssh.host_key.is_none());
        assert!(!cfg.verity.enable);
        assert_eq!(cfg.verity.name, "root");
        assert!(cfg.verity.options.is_empty());
        assert!(!cfg.ab.enable);
        assert_eq!(cfg.ab.default_slot, "a");
        assert!(cfg.ab.fallback);
        assert!(!cfg.lvm.enable);
        assert!(!cfg.mdraid.enable);
        assert!(!cfg.zfs.enable);
        assert!(!cfg.zfs.force_import);
        assert!(cfg.zfs.pool.is_none());
        assert!(cfg.zfs.cachefile.is_none());
        assert!(cfg.zfs.hostid.is_none());
        assert!(!cfg.clevis.enable);
        assert!(!cfg.emergency_shell.enable);
        assert!(cfg.emergency_shell.busybox.is_none());
    }

    #[test]
    fn emergency_shell_config_roundtrip() {
        let cfg = GeneratorConfig {
            emergency_shell: EmergencyShellConfig {
                enable: true,
                busybox: Some("/usr/bin/busybox".to_string()),
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert!(parsed.emergency_shell.enable);
        assert_eq!(
            parsed.emergency_shell.busybox.as_deref(),
            Some("/usr/bin/busybox")
        );

        let init_cfg = InitConfig {
            emergency_shell: EmergencyShellConfig {
                enable: true,
                busybox: Some("/bin/busybox".to_string()),
            },
            ..InitConfig::default()
        };
        let init_json = serde_json::to_string(&init_cfg).unwrap();
        let parsed_init: InitConfig = serde_json::from_str(&init_json).unwrap();
        assert_eq!(parsed_init, init_cfg);
    }

    #[test]
    fn clevis_config_roundtrip() {
        let cfg = GeneratorConfig {
            clevis: ClevisConfig { enable: true },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert!(parsed.clevis.enable);
    }

    #[test]
    fn storage_and_firmware_config_roundtrip() {
        let defaults: GeneratorConfig = serde_json::from_str("{}").unwrap();
        assert!(defaults.bundle_firmware);
        assert!(defaults.firmware.is_empty());
        assert!(!defaults.lvm.enable);
        assert!(!defaults.mdraid.enable);
        assert!(!defaults.zfs.enable);

        let cfg = GeneratorConfig {
            bundle_firmware: false,
            firmware: vec!["rtl_nic/rtl8168h-2.fw".to_string(), "-amdgpu/*".to_string()],
            lvm: LvmConfig { enable: true },
            mdraid: MdraidConfig { enable: true },
            zfs: ZfsConfig {
                enable: true,
                pool: Some("rpool".to_string()),
                cachefile: Some("/etc/zfs/zpool.cache".to_string()),
                hostid: Some("/etc/hostid".to_string()),
                force_import: true,
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn verity_and_ab_config_roundtrip() {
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
            ab: AbConfig {
                enable: true,
                default_slot: "b".to_string(),
                state_device: Some("PARTLABEL=ab_state".to_string()),
                fallback: false,
                slot_a: AbSlotConfig {
                    data_device: Some("PARTLABEL=root_a".to_string()),
                    hash_device: Some("PARTLABEL=verity_a".to_string()),
                    root_hash: Some("aaaa".to_string()),
                    root_hash_sig: Some("base64:AQID".to_string()),
                    hash_offset: None,
                },
                slot_b: AbSlotConfig {
                    data_device: Some("PARTLABEL=root_b".to_string()),
                    hash_device: Some("PARTLABEL=verity_b".to_string()),
                    root_hash: Some("bbbb".to_string()),
                    root_hash_sig: Some("key:verity_b".to_string()),
                    hash_offset: Some(8192),
                },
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
            },
            ssh: SshConfig {
                enable: true,
                port: 2222,
                authorized_keys: Some("/etc/rooster/authorized_keys".to_string()),
                host_key: Some("/etc/rooster/ssh_host_key".to_string()),
            },
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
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
}
