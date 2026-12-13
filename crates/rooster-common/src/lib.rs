//! Shared library for the `rooster` initramfs generator and `rooster-init`.
//!
//! Reference guides:
//! - [`docs`]: Documentation index (including [`docs::cli`] for `rooster(1)`)
//! - [`config`]: `rooster.toml(5)` configuration format and shared config structs
//! - [`cmdline`]: `rooster.cmdline(7)` kernel command-line parser and parameters

pub mod cmdline;
pub mod config;
pub mod cpio;
pub mod features;
pub mod kmod;

/// Reference manuals rendered alongside the crate API documentation.
///
/// - [`docs::cli`]: `rooster(1)` CLI usage, subcommands, flags, and `rooster-init` features
/// - [`config`]: `rooster.toml(5)` configuration file reference
/// - [`cmdline`]: `rooster.cmdline(7)` kernel command-line parameters
pub mod docs {
    #[doc = include_str!(concat!(env!("OUT_DIR"), "/rooster.1.md"))]
    pub mod cli {}
}
