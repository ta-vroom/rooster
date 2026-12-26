# Rooster - A fast Linux initramfs generator and init
<p align="center">
  <img src="docs/rooster.png" alt="Rooster initramfs generator" width="250">
</p>

A fast, udev-less Linux initramfs generator and PID 1 `init` binary written in Rust, modeled after [booster](https://github.com/anatol/booster).

## Architecture

The workspace consists of three crates:

- **`rooster-common`**: Pure-Rust shared library containing:
  - `cpio`: SVR4 portable `newc` (`070701`) CPIO archive writer and reader.
  - `cmdline`: Kernel command line parser (see [`rooster.cmdline(7)`](docs/rooster.cmdline.7.md)).
  - `kmod`: Parsers for `modules.dep`, `modules.alias`, `modules.softdep`, `modules.builtin`, and pure-Rust `glob_match` for `MODALIAS` matching.
  - `config`: Shared generator (`GeneratorConfig`) and init (`InitConfig`) configuration structs (see [`rooster.pkl(5)`](docs/rooster.pkl.5.md)).
- **`rooster-init`**: Minimal PID 1 init binary using Linux syscalls directly via `libc` (no `udev`, no `blkid` subprocesses, no C compression libraries):
  - Mounts `/proc`, `/sys`, `/dev` (`devtmpfs`), `/dev/pts`, and `/run`, then reads `/etc/rooster.init.json` and `/proc/cmdline`.
  - Force-loads configured modules, scans `/sys/devices/**/modalias`, listens on `NETLINK_KOBJECT_UEVENT`, triggers kernel coldplug uevents, and loads uncompressed `.ko` modules (resolving `modules.dep` and `modules.softdep`) via `finit_module(2)`.
  - Probes block devices in pure Rust (`ext2`/`ext3`/`ext4`, `btrfs`, `xfs`, `f2fs`, `vfat`, `erofs`, `squashfs`, `swap`/`swsuspend`, `crypto_LUKS` LUKS1/LUKS2, `LVM2_member`, `linux_raid_member`, GPT & MBR partition tables, and Discoverable Partitions Spec GPT root autodiscovery) and triggers hibernation resume.
  - Assembles software RAID arrays (`md` v1.x) and LVM2 volume groups/logical volumes via `/dev/mapper/control`.
  - Unlocks LUKS1 and LUKS2 encrypted volumes in pure Rust (passphrases, keyfiles, detached headers, Clevis Tang NBDE over HTTP/1.1, `systemd-tpm2`, `systemd-fido2` CTAP2/CTAPHID with silent credential pre-checking, and remote SSH-2.0 unlock over early IPv4/DHCPv4), activating `dm-crypt` mappings via `/dev/mapper/control`.
  - Verifies read-only rootfs images via `dm-verity` (including PKCS#7 `dm-verity-sig` keyring verification).
  - Mounts `/` and configured extra `mounts`, runs `pre_switch_root_hooks` (see [`rooster.pkl(5)`](docs/rooster.pkl.5.md)), drops to an optional `busybox` emergency recovery shell on failure, and performs `switch_root` into real `init`.
- **`rooster-gen`**: Host CLI (`rooster`; see [`rooster(1)`](docs/rooster.1.md)) to `build`, `inspect`, read (`cat`), and unpack (`extract`) initramfs images:
  - Detects the running kernel version, loaded modules, root filesystem type, and sysfs `modalias` entries (or builds a `--universal` image).
  - Decompresses `.ko.gz`, `.ko.zst`, and `.ko.xz` modules into uncompressed `.ko`, optionally bundles `.modinfo`-referenced and configured `/lib/firmware` blobs, generates pruned `modules.{dep,alias,softdep}`, and compresses the CPIO archive with `zstd` (default), `gzip`, or `none`.

## Building

Standard build:

```sh
cargo build --release
```

Static musl build for `rooster-init` (recommended for deploying into an initramfs without host `glibc` shared libraries):

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init
```

The resulting binaries are in `target/release/rooster` and `target/<triple>/release/rooster-init`.

### Customizing `rooster-init` Features

By default, `rooster-init` compiles with all optional subsystems enabled (`luks2`, `argon2-parallel`, `tpm2`, `fido2`, `clevis`, `net`, `ssh`, `verity`, `lvm`, `mdraid`). You can build a smaller or more restricted `rooster-init` binary using Cargo feature flags (`--no-default-features` plus only the features you need):

```sh
# Bare-bones init (no crypto, network, verity, lvm, or mdraid)
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init --no-default-features

# LUKS2 + TPM2 only
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init \
  --no-default-features --features luks2,tpm2
```

Each `rooster-init` binary embeds its compiled-in feature list. Inspect it with `rooster-init --features` or `rooster inspect`; `rooster build` verifies that the selected `init_bin` has all features required by your configuration. See [`rooster(1)`](docs/rooster.1.md) for the full feature table.

## Quick Start

Build a host-only image for the current kernel (see [`rooster(1)`](docs/rooster.1.md) for all subcommands and flags):

```sh
rooster build \
  --output /boot/initramfs-rooster.img \
  --init-bin target/x86_64-unknown-linux-musl/release/rooster-init
```

### Sharing boot files on the ESP

Build a normal image and an incremental fallback for the same kernel together.

```sh
rooster build -o normal.img --fallback-output fallback.img
```

Boot `normal.img` alone for everyday use. For fallback, load `normal.img`
followed by `fallback.img`. The second archive supplies additional drivers,
their firmware and updated module indexes. Both entries depend on the normal
image. Keep a separate rescue option if you need recovery from a damaged ESP.

For multiple kernels, `--common-output` separates init, configuration and
tools. `--firmware-output` separates selected normal boot firmware. Reuse
those files across builds with identical contents. See the
[layered image examples](docs/rooster.1.md#layered-images) for load order.

#### One UKI with an optional fallback

With a recent [systemd-stub](https://man7.org/linux/man-pages/man7/systemd-stub.7.html)
and [systemd-boot](https://man.archlinux.org/man/systemd-boot.7.en) supporting
per-entry add-ons (tested with systemd 263), package the two images above
using the matching kernel.

```sh
ukify build --linux="$KERNEL_IMAGE" --uname="$KERNEL_VERSION" \
  --cmdline="$KERNEL_CMDLINE" --initrd=normal.img --output=linux.efi
ukify build --uname="$KERNEL_VERSION" --initrd=fallback.img \
  --output=fallback.addon.efi
```

These commands produce unsigned test files unless signing is configured.
For Secure Boot, sign both PE files with trusted keys. If using TPM-bound
unlock, check the policy for both entries. Place both files in
`/EFI/Rooster/` on the boot partition. Create two separate files under
`/loader/entries/` on that partition.

```text
# normal.conf
title Linux
uki /EFI/Rooster/linux.efi
```

```text
# fallback.conf
title Linux fallback
uki /EFI/Rooster/linux.efi
extra /EFI/Rooster/fallback.addon.efi
```

Keep the fallback add-on outside the automatically loaded add-on directories.
Embedding the same archive in two standalone UKIs still stores it twice.
In a [multi-profile UKI](https://uapi-group.org/specifications/specs/unified_kernel_image/),
a profile's `.initrd` replaces the base `.initrd`, so a fallback delta alone
cannot serve as the profile's initramfs.

### Pkl configuration

Rooster evaluates Pkl on the build host. PID 1 still reads JSON. Start with
[examples/rooster.pkl](examples/rooster.pkl) or run `sudo rooster config init`
to create `/etc/rooster/rooster.pkl`. Existing files are preserved.

```pkl
amends "rooster:default"

modules = List("nvme", "ext4", "-nouveau")
bundle_firmware = true
```

```sh
rooster config validate -c examples/rooster.pkl
rooster config show --profile universal
rooster config sources
rooster build --output /boot/initramfs-rooster.img --config examples/rooster.pkl
```

Without an explicit file or profile, Rooster checks `/etc/rooster/rooster.pkl`,
then `/usr/share/rooster/default.pkl`, then the embedded default. Package
maintainers can install the contents of [pkl/](pkl/) under
`/usr/share/rooster/`. See [rooster.pkl(5)](docs/rooster.pkl.5.md) for
inheritance, named profiles and all options.

**Breaking change** — convert old TOML files to Pkl before rebuilding.
Replace arrays with `List(...)` and tables such as `[network]` with
`network { enable = true }` in a module amending `"rooster:default"`.

### Image utilities

Inspect, read, or unpack an existing initramfs image:

```sh
rooster inspect /boot/initramfs-rooster.img --list
rooster cat /boot/initramfs-rooster.img etc/rooster.init.json
rooster extract /boot/initramfs-rooster.img -o /tmp/initramfs-unpacked
```

Boot-time kernel parameters (`root=`, `rd.luks.*`, `ip=`, `rd.ssh`, `roothash=`, `rd.lvm`, `rd.md`, `rooster.mount=`, `rd.shell`, etc.) are documented in [`rooster.cmdline(7)`](docs/rooster.cmdline.7.md).

## Documentation

Full reference documentation is written in Markdown under [`docs/`](docs/) (rendered on GitHub) and compiled into standard `man(7)` pages under [`docs/man/`](docs/man/) via [`scripts/gen-man.py`](scripts/gen-man.py):

- [`rooster(1)`](docs/rooster.1.md) — CLI usage, subcommands, flags, and `rooster-init` feature flags
- [`rooster.pkl(5)`](docs/rooster.pkl.5.md) — Configuration file format, `mounts`, and `pre_switch_root_hooks`
- [`rooster.cmdline(7)`](docs/rooster.cmdline.7.md) — Kernel command-line parameters

Regenerate the man pages after editing `docs/*.md`:

```sh
python3 scripts/gen-man.py
```

Build and open the Rust API + embedded reference docs with `cargo doc`:

```sh
cargo doc --workspace --no-deps --open
```

View locally with `man`:

```sh
man docs/man/rooster.1
man docs/man/rooster.pkl.5
man docs/man/rooster.cmdline.7
```

Or install system-wide:

```sh
sudo install -Dm644 docs/man/rooster.1 /usr/local/share/man/man1/rooster.1
sudo install -Dm644 docs/man/rooster.pkl.5 /usr/local/share/man/man5/rooster.pkl.5
sudo install -Dm644 docs/man/rooster.cmdline.7 /usr/local/share/man/man7/rooster.cmdline.7
```

## Testing & CI

Run formatting, clippy, and unit/integration tests locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

After building the release binaries (see [Building](#building)), run the end-to-end QEMU boot tests under [`tests/`](tests/) (requires `qemu-system-x86_64`, `e2fsprogs`, `sfdisk`, `cryptsetup`, `swtpm`/`tpm2-tools`, `openssh-client`, `lvm2`, `mdadm`, `busybox-static`, and a readable kernel image in `/boot/vmlinuz-*`):

```sh
for t in tests/qemu-*.sh; do
    [[ "$t" == tests/qemu-uki.sh ]] || "./$t"
done
```

GitHub Actions CI is configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) with three jobs: `lint-and-test`, `musl-build`, and `qemu-boot`.

### Signed UKI boot tests

Run the optional two-kernel test from the repository root after building
the release generator and full static init. Supply two indexed x86-64 module
directories with matching `vmlinuz` files. The NVMe fallback check needs
kernels with modular NVMe support and a host profile that omits NVMe.

```sh
UKI_METRICS_JSON=target/uki.json UKI_LOG_DIR=target/uki-logs \
    ./tests/qemu-uki.sh "/usr/lib/modules/$FIRST_VERSION" "/usr/lib/modules/$SECOND_VERSION"
```

The harness uses systemd-boot, systemd-stub and ukify with per-entry add-on
support (tested with systemd 263), Secure Boot OVMF, virt-fw-vars, OpenSSL,
sbsigntools, mtools, dosfstools, QEMU, cryptsetup, swtpm and tpm2-tools.
Set `OVMF_CODE`, `OVMF_VARS` and `SYSTEMD_EFI` to override the Arch paths.
It enrolls a disposable certificate in a private copy of the VM variable
store. It never writes to the host ESP or host firmware.

The test compares FAT allocation for four standalone UKIs with two UKIs
sharing a common init and a small firmware fixture plus per-kernel fallback
add-ons. Normal boots use VirtIO. Fallback boots require an NVMe root.
A modified or missing common add-on must prevent the test root from booting.
An independent UKI must boot while that file is missing. The test restores
the file and boots the older kernel again. PCR 15 checks TPM auto-unlock
only. It does not bind the key to a UKI or its add-ons. VM time includes
firmware and shutdown. Init time stops immediately before switching root.

### Testing shared archive storage

With the release binaries built, Python 3.11+, Zstd and two distinct module
trees indexed by `depmod`, run the offline experiment from the repository root.

```sh
cargo build --locked -p rooster-gen --example compare-layers
python3 tests/bench-layers.py --output target/layer-storage.json \
    "/lib/modules/$FIRST_VERSION" "/lib/modules/$SECOND_VERSION"
```

Set `FIRST_VERSION` and `SECOND_VERSION` to installed kernel releases before running. The report
counts compressed archive bytes for normal and fallback entries, excluding
kernels, manifests and filesystem allocation. The same small synthetic firmware
file is included in each build. The composable comparison splits all standalone
images by their common entries in memory. The layered comparison uses Rooster's
normal build flags and stores identical compressed layers once by SHA-256.

The Python harness models local manifests, reuse, ordered inspection and
rollback cleanup inside a private temporary directory. It verifies file modes,
types and content against standalone builds. It never modifies installed boot
files. These operations are experimental and only exposed through the test.
The benchmark workflow uploads the `layer-storage` report.

### Performance checks

Build the release generator and static musl init as above. On a Linux host
or VM with Python 3.11+, Zstd and a populated kernel module directory, run

```sh
mkdir -p target/bench
python3 tests/bench-rooster.py --iterations 7 --large-files --output target/bench/performance.json
BOOT_METRICS_JSON=target/bench/boot.json ./tests/qemu-boot.sh
SSH_METRICS_JSON=target/bench/ssh.json ./tests/qemu-ssh.sh
```

The generator benchmark builds universal images at Zstd level 3 with CPU
affinity limited to 2, 4, 8 and 16 logical CPUs, capped at the available
count. Use `--cpus 1 2` to choose a smaller set. It checks that decompressed
CPIO content matches across CPU counts and verifies extraction of a 64 MiB
file. The optional `--large-files` cases build images containing 64, 256 and
512 MiB sparse files with markers at each end. They map each file twice to
the same destination, then verify the extracted bytes. These compressible
files exercise peak memory and duplicate handling. Allow at least 512 MiB
of temporary space per generator for the extracted files.
Add `--baseline /path/to/previous/rooster` to alternate two compatible
generators with the same init, configuration and module tree. The JSON
contains elapsed times, CPU times, peak RSS, image sizes and CPIO hashes.
One warmup per case is excluded. For a single command, use
`python3 tests/bench-command.py target/release/rooster inspect image.img`.

The boot test needs QEMU, a matching readable kernel, Rust's musl target,
`sfdisk` and `mkfs.ext4`. It uses temporary image files and automatically
selects KVM or software emulation. Set `QEMU_ACCEL=tcg` to force emulation.
To use a kernel extracted inside a VM without installing it, point
`MODULES_DIR` at the directory containing its generated `modules.dep` and
`modules.alias` files. For example, with an extracted Arch kernel package

```sh
export KERNEL_VERSION=7.3.10-arch1-1  # replace with the extracted version
export MODULES_DIR="$PWD/usr/lib/modules/$KERNEL_VERSION"
export KERNEL_IMAGE="$MODULES_DIR/vmlinuz"
depmod -b "$PWD" -m /usr/lib/modules "$KERNEL_VERSION"
python3 tests/bench-rooster.py --modules-dir "$MODULES_DIR" --output target/bench/performance.json
BOOT_METRICS_JSON=target/bench/boot.json ./tests/qemu-boot.sh
SSH_METRICS_JSON=target/bench/ssh.json ./tests/qemu-ssh.sh
```

The guest boots by UUID with a second disk, by PARTUUID and by direct path.
Two more boots attach the root disk through QMP after two discovery retries.
One finds it by path and the other finds it by UUID among 12 extra disks.
The report includes root mount times, elapsed time up to
`switch_root` and fallback counts. Debug logging and the intentional hotplug
delay affect timings. Compare runs with the same accelerator and root mode.

The SSH test also needs a full-featured init, OpenSSH and cryptsetup with
offline LUKS2 encryption support. It encrypts a temporary file without root
privileges. The first guest waits 1.5 seconds for a virtual NIC on a network
without DHCP. The test checks a shared four-second deadline and stops the
guest after the timeout. Two other guests boot with DHCP and static IPv4.
Each unlocks via SSH while another client stalls mid-packet. The test checks
the SSH exit status, shutdown time and successful boot.

CI uploads `qemu-boot` and `qemu-ssh`. The benchmark workflow uploads `rooster-performance`
independently of Booster. For repeated boot comparisons with Booster installed,
run `ROOT_MODE=uuid ITERATIONS=7 OUTPUT_JSON=target/bench/comparison.json ./tests/bench-vs-booster.sh`.
The workflow and script also support `partuuid` and `path`.

## Roadmap

### Planned Features

- **`/etc/crypttab` support**: Parse `/etc/crypttab` mappings (respecting `x-initrd.attach` / root-only volumes) and automatically bundle FIDO2 support when `fido2-device=` is configured.
- **Direct `root=` references to LUKS containers**: Auto-unlock when `root=<spec>` points directly to a LUKS volume without requiring `rd.luks.*` or `cryptdevice=` (in addition to GPT-autodiscovered LUKS partitions).
- **Shared passphrase caching**: Cache successfully entered passphrases across multiple related encrypted volumes during boot.
- **Additional Clevis policies**: Support `tpm2`, `sss` (Shamir's Secret Sharing), and other non-Tang Clevis pins (currently only `tang` is supported; TPM2 is handled via `systemd-tpm2` tokens).
- **Multi-device Btrfs scanning**: Register Btrfs member block devices via `/dev/btrfs-control` (`BTRFS_IOC_SCAN_DEV`) before mounting multi-device Btrfs roots.
- **`HWPATH=` and `WWID=` device specifiers**: Support hardware-path and WWID device matching alongside path, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, `major:minor`, and `gpt-auto`.
- **Configurable log destinations & network log retrieval**: Support `console` log sinks (e.g., `rooster.log=debug,console`) and network log retrieval for unbootable machines (currently `rooster.debug` / `rd.debug` logs to `/dev/kmsg` with `stderr` fallback).
- **Concurrent non-interactive token racing & FIDO2 hotplug waiting**: Race non-interactive tokens (TPM2, Clevis) concurrently in the background with delayed missing-token hints and hotplug waiting if a FIDO2 key is inserted after the initial scan.

### Planned Performance Optimizations

- For host-only builds, filter `/sys/bus` by prefixes in `modules.alias`, keeping cross-bus matches for `platform`, `i2c`, `spi` and `amba`. Measure the effect of using `openat` and a stack buffer to read `modalias` files.
- For faster gzip module decoding in `rooster-gen`, reuse `flate2::Decompress` with trailing-ISIZE pre-allocation for `.ko.gz`.
- Add parallel chunked `gzip` compression to `rooster-gen`.
- **Trim `--universal` image bloat (`rooster-gen`)**: Exclude large enterprise FC/SAN/RBD/target drivers (`lpfc`, `qla2xxx`, `bfa`, `cxgb4` + firmware, `rbd`/`libceph`, `target_core_mod`) from `BOOT_PREFIXES` by default while keeping them opt-in via `--add-module` / config.
- **LUKS1 PBKDF2-HMAC-SHA1 optimization (`rooster-init`)**: Delegate inline SHA-1 in `luks2.rs` to RustCrypto's `sha1` crate compiled at `opt-level = 3`.

### Differences from Booster

- **FIDO2 configuration**: Instead of a generator-side `enable_fido2` config option (or `crypttab` `fido2-device=` auto-bundling), FIDO2 support is compiled into `rooster-init` by default via the `fido2` Cargo feature ([`rooster(1)`](docs/rooster.1.md)) and toggled at boot with `rd.luks.fido2=0|1` ([`rooster.cmdline(7)`](docs/rooster.cmdline.7.md)).
- **Image inspection CLI subcommands**: `rooster` uses `rooster inspect --list` (instead of `booster ls`), `rooster cat`, and `rooster extract` (instead of `booster unpack`).
- **Token orchestration order**: Non-interactive unlock paths (keyfiles, non-PIN TPM2, Clevis Tang) and FIDO2 credential pre-checking run sequentially before concurrent Phase 3 prompts (SSH, touch-only FIDO2, and console/PIN prompts) rather than racing non-interactive tokens in the background.

## License

Rooster is licensed under the [Mozilla Public License 2.0](LICENSE) (`MPL-2.0`).
