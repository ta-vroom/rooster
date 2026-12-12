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
    pub lvm: LvmConfig,
    pub mdraid: MdraidConfig,
    pub clevis: ClevisConfig,
    pub emergency_shell: EmergencyShellConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_switch_root_hooks: Vec<String>,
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
            lvm: LvmConfig::default(),
            mdraid: MdraidConfig::default(),
            clevis: ClevisConfig::default(),
            emergency_shell: EmergencyShellConfig::default(),
            mounts: Vec::new(),
            pre_switch_root_hooks: Vec::new(),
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
    pub bundle_firmware: bool,
    pub firmware: Vec<String>,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub verity: VerityConfig,
    pub lvm: LvmConfig,
    pub mdraid: MdraidConfig,
    pub clevis: ClevisConfig,
    pub emergency_shell: EmergencyShellConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_switch_root_hooks: Vec<String>,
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
            bundle_firmware: false,
            firmware: Vec::new(),
            network: NetworkConfig::default(),
            ssh: SshConfig::default(),
            verity: VerityConfig::default(),
            lvm: LvmConfig::default(),
            mdraid: MdraidConfig::default(),
            clevis: ClevisConfig::default(),
            emergency_shell: EmergencyShellConfig::default(),
            mounts: Vec::new(),
            pre_switch_root_hooks: Vec::new(),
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
        assert!(!cfg.lvm.enable);
        assert!(!cfg.mdraid.enable);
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
        assert!(!defaults.bundle_firmware);
        assert!(defaults.firmware.is_empty());
        assert!(!defaults.lvm.enable);
        assert!(!defaults.mdraid.enable);

        let cfg = GeneratorConfig {
            bundle_firmware: true,
            firmware: vec!["rtl_nic/rtl8168h-2.fw".to_string(), "-amdgpu/*".to_string()],
            lvm: LvmConfig { enable: true },
            mdraid: MdraidConfig { enable: true },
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
                "/usr/local/bin/mount-etc-overlay".to_string(),
                "initramfs:/usr/lib/rooster/hooks/custom".to_string(),
            ],
            ..GeneratorConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GeneratorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);

        let init_cfg = InitConfig {
            mounts: cfg.mounts.clone(),
            pre_switch_root_hooks: cfg.pre_switch_root_hooks.clone(),
            ..InitConfig::default()
        };
        let init_json = serde_json::to_string(&init_cfg).unwrap();
        let parsed_init: InitConfig = serde_json::from_str(&init_json).unwrap();
        assert_eq!(parsed_init, init_cfg);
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
