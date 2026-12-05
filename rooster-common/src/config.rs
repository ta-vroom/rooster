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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InitConfig {
    pub modules_force_load: Vec<String>,
    pub builtin_modules: Vec<String>,
    pub mount_timeout_secs: u64,
    pub debug: bool,
}

impl Default for InitConfig {
    fn default() -> Self {
        Self {
            modules_force_load: Vec::new(),
            builtin_modules: Vec::new(),
            mount_timeout_secs: default_mount_timeout_secs(),
            debug: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorConfig {
    pub compression: Compression,
    pub universal: bool,
    pub modules: Vec<String>,
    pub modules_force_load: Vec<String>,
    pub mount_timeout_secs: u64,
    pub extra_files: Vec<String>,
    pub debug: bool,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            compression: Compression::Zstd,
            universal: false,
            modules: Vec::new(),
            modules_force_load: Vec::new(),
            mount_timeout_secs: default_mount_timeout_secs(),
            extra_files: Vec::new(),
            debug: false,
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
    }
}
