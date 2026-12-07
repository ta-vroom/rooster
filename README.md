# Rooster - A fast Linux initramfs generator and init 
<p align="center">
  <img src="docs/rooster.png" alt="Rooster initramfs generator" width="250">
</p>

A fast, udev-less Linux initramfs generator and PID 1 `init` binary written in Rust, modeled after [booster](https://github.com/anatol/booster).

## Architecture

The workspace consists of three crates:

- **`rooster-common`**: Pure-Rust shared library containing:
  - `cpio`: SVR4 portable `newc` (`070701`) CPIO archive writer and reader.
  - `cmdline`: Kernel command line parser (`root=`, `rootfstype=`, `rootflags=`, `ro`/`rw`, `init=`, `rootdelay=`, `rooster.debug`, `module_blacklist=`, `<mod>.<param>=<val>`).
  - `kmod`: Parsers for `modules.dep`, `modules.alias`, `modules.softdep`, `modules.builtin`, and pure-Rust `glob_match` for `MODALIAS` matching.
  - `config`: Shared generator (`GeneratorConfig`) and init (`InitConfig`) configuration structs.
- **`rooster-init`**: Minimal PID 1 init binary using Linux syscalls directly via `libc` (no `udev`, no `blkid` subprocesses, no C compression libraries):
  - Mounts `/proc`, `/sys`, `/dev` (`devtmpfs`), `/dev/pts`, and `/run`.
  - Reads `/etc/rooster.init.json` and `/proc/cmdline`.
  - Force-loads configured modules, scans `/sys/devices/**/modalias`, opens a `NETLINK_KOBJECT_UEVENT` socket, and triggers kernel coldplug uevents.
  - Resolves `modules.dep` hard dependencies and `modules.softdep` pre/post dependencies, loading uncompressed `.ko` modules via `finit_module(2)`.
  - Probes block devices in pure Rust (`ext2`/`ext3`/`ext4`, `btrfs`, `xfs`, `f2fs`, `vfat`, `erofs`, `squashfs`, `swap`/`swsuspend`, `crypto_LUKS` LUKS2, `LVM2_member`, `linux_raid_member`, `zfs_member`, plus GPT & MBR partition tables and Discoverable Partitions Spec GPT root autodiscovery) to match `root=` by path, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, `major:minor`, `gpt-auto`, or `ZFS=`, and triggers hibernation resume via `resume=` / `resume_offset=`.
  - Assembles software RAID arrays (`md` v1.x via kernel `md` ioctls) and LVM2 volume groups/logical volumes (`linear` and `striped` targets via `/dev/mapper/control`), and imports/mounts ZFS pools and datasets (`zpool`/`zfs`).
  - Unlocks LUKS1 and LUKS2 encrypted volumes in pure Rust (`Argon2id`/`Argon2i`/`PBKDF2-HMAC-{SHA1,SHA256,SHA512}`, `AES-XTS`, `AES-CBC` plain/plain64/ESSIV, LUKS1 AF-merge) with keyfiles (`rd.luks.key=`, `cryptkey=`), detached LUKS headers (`header=`, `rd.luks.header=`, `cryptheader=`), and coordinated, cancellable prompts across Clevis Tang (NBDE) bindings over HTTP/1.1 (`ECDH-ES` + `ECMR` + `A128GCM`/`A256GCM` via LUKS2 tokens or LUKS1 LUKSMeta), PCR-bound `systemd-tpm2` TPM2.0 auto-unlock over `/dev/tpmrm0`, FIDO2 `systemd-fido2` (`hmac-secret`) CTAP2/CTAPHID unlock over `/dev/hidraw*` (with silent credential pre-checking before prompting for PIN/touch and `CTAPHID_CANCEL` support), local console passphrase, and remote SSH-2.0 unlocking over early NIC link-up + DHCPv4 / static IPv4, activating `dm-crypt` mappings directly via `/dev/mapper/control` `ioctl`s.
  - Verifies read-only rootfs images via `dm-verity` (`/dev/mapper/control` with `DM_READONLY_FLAG`), including signed root hashes (`dm-verity-sig` / `root_hash_sig_key_desc` loaded into the kernel keyring via `add_key`), and supports A/B slot selection (`PARTLABEL=root_a`/`root_b`, `verity_a`/`verity_b`, CRC32-protected `ab_state` partition with `tries_remaining` decrement and automatic fallback).
  - Mounts the root filesystem on `/newroot` and performs `switch_root` (moving virtual filesystems, cleaning old ramfs/tmpfs, `MS_MOVE` + `chroot`, and `execv` into real `init`).
- **`rooster-gen`**: Host CLI (`rooster`) to build, inspect, read (`cat`), and unpack (`extract`) initramfs images:
  - Detects the running kernel version, loaded modules, root filesystem type, and sysfs `modalias` entries (or builds a `--universal` image).
  - Decompresses `.ko.gz`, `.ko.zst`, and `.ko.xz` modules into uncompressed `.ko` inside the CPIO archive, bundles `.modinfo`-referenced and explicitly configured `/lib/firmware` blobs, and generates pruned `modules.dep`, `modules.alias`, and `modules.softdep`.
  - Compresses the CPIO archive with `zstd` (default), `gzip`, or `none`.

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

By default, `rooster-init` compiles with all optional subsystems enabled. You can build a smaller or more restricted `rooster-init` binary using Cargo feature flags (`--no-default-features` plus only the features you need):

| Feature | Implies | Description |
| --- | --- | --- |
| `luks2` | — | LUKS1/LUKS2 / `dm-crypt` volume unlocking (`Argon2id`/`Argon2i`/`PBKDF2`, `AES-XTS`, `AES-CBC`, keyfiles, detached headers) |
| `tpm2` | `luks2` | TPM2.0 (`systemd-tpm2`) auto-unlock over `/dev/tpmrm0` |
| `fido2` | `luks2` | FIDO2 (`systemd-fido2`) CTAP2/CTAPHID unlock over `/dev/hidraw*` |
| `clevis` | `net`, `luks2` | Clevis Tang (NBDE) auto-unlock for LUKS1 (LUKSMeta) and LUKS2 tokens |
| `net` | — | Early IPv4 / DHCPv4 network bring-up (`ip=`, `rd.neednet=`) |
| `ssh` | `net` | Initramfs SSH-2.0 server for remote LUKS2 and encrypted ZFS unlock |
| `verity` | — | `dm-verity` verified read-only rootfs mounting |
| `ab` | — | A/B slot selection (`ab_state` partition and slot fallback) |
| `selinux` | — | First-boot SELinux `setfiles` relabeling (`/.autorelabel`) |
| `lvm` | — | Pure-Rust LVM2 volume group / logical volume assembly via `/dev/mapper/control` |
| `mdraid` | — | Pure-Rust Linux software RAID (`md` v1.x) array assembly |
| `zfs` | — | ZFS pool import and root dataset mounting (`root=ZFS=...`) |

Example minimal build (plain block/filesystem root only) or tailored LUKS2 + TPM2 build:

```sh
# Bare-bones init (no crypto, network, verity, A/B, or SELinux)
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init --no-default-features

# LUKS2 + TPM2 only
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init \
  --no-default-features --features luks2,tpm2
```

Each `rooster-init` binary embeds its compiled-in feature list. You can inspect it directly on the host (`rooster-init --features`) or inside an image (`rooster inspect`), and `rooster build` checks that the selected `init_bin` has all features required by your generator configuration.

## Usage

### Build an initramfs image

Host-only image for the current kernel (zstd compressed):

```sh
rooster build \
  --output /boot/initramfs-rooster.img \
  --init-bin target/x86_64-unknown-linux-musl/release/rooster-init
```

Universal image with custom options:

```sh
rooster build \
  --output /boot/initramfs-universal.img \
  --universal \
  --compression zstd \
  --add-module nvme \
  --force-load virtio_blk \
  --enable-network \
  --ssh-authorized-keys /root/.ssh/authorized_keys \
  --ssh-host-key /etc/ssh/ssh_host_ecdsa_key \
  --ssh-port 22 \
  --enable-verity \
  --verity-root-hash-sig /etc/rooster/root.p7s \
  --enable-ab \
  --enable-lvm \
  --enable-mdraid \
  --enable-zfs \
  --enable-clevis \
  --enable-emergency-shell \
  --add-firmware "rtl_nic/*" \
  --debug
```

Using a TOML configuration file (`rooster.toml`):

```toml
compression = "zstd"
universal = false
# init_bin = "/usr/local/lib/rooster/rooster-init-minimal"
modules = ["nvme", "ext4", "-nouveau"]
modules_force_load = ["ahci"]
mount_timeout_secs = 10
extra_files = ["/etc/modprobe.d/custom.conf:etc/modprobe.d/custom.conf"]
bundle_firmware = true
firmware = ["rtl_nic/rtl8168h-2.fw", "-amdgpu/*"]
debug = false

[lvm]
enable = false

[mdraid]
enable = false

[zfs]
enable = false
# pool = "rpool"
# cachefile = "/etc/zfs/zpool.cache"
# hostid = "/etc/hostid"
force_import = false

[clevis]
enable = false

[emergency_shell]
enable = false
# busybox = "/usr/bin/busybox"

[network]
enable = true
dhcp = true
# interface = "eth0"
# static_ip = "192.168.1.50/24"
# gateway = "192.168.1.1"
timeout_secs = 15

[ssh]
enable = true
port = 22
authorized_keys = "/root/.ssh/authorized_keys"
host_key = "/etc/ssh/ssh_host_ecdsa_key" # recommended: ecdsa-sha2-nistp384 (`ssh-keygen -t ecdsa -b 384`)

[verity]
enable = true
name = "root"
# data_device = "PARTLABEL=root_a"
# hash_device = "PARTLABEL=verity_a"
# root_hash = "<hex>"
# root_hash_sig = "/etc/rooster/root.p7s" # or "base64:<b64>" or "key:<desc>"
# hash_offset = 0
options = ["ignore_corruption"]

[ab]
enable = true
default_slot = "a"
state_device = "PARTLABEL=ab_state"
fallback = true

[ab.slot_a]
data_device = "PARTLABEL=root_a"
hash_device = "PARTLABEL=verity_a"
# root_hash_sig = "/etc/rooster/slot_a.p7s"

[ab.slot_b]
data_device = "PARTLABEL=root_b"
hash_device = "PARTLABEL=verity_b"
```

```sh
rooster build --output /boot/initramfs-rooster.img --config rooster.toml
```

### Inspect an initramfs image

```sh
rooster inspect /boot/initramfs-rooster.img
rooster inspect /boot/initramfs-rooster.img --list
```

### Read or unpack files from an initramfs image

```sh
rooster cat /boot/initramfs-rooster.img etc/rooster.init.json
rooster extract /boot/initramfs-rooster.img -o /tmp/initramfs-unpacked
rooster extract /boot/initramfs-rooster.img -o /tmp/initramfs-unpacked etc/rooster.init.json usr/lib/modules
```

### Manage A/B boot-control state

```sh
rooster ab init /dev/disk/by-partlabel/ab_state --active a --priority-a 15 --priority-b 14 --successful-a
rooster ab inspect /dev/disk/by-partlabel/ab_state
rooster ab mark-good /dev/disk/by-partlabel/ab_state --slot b
```

## Supported Kernel Command Line Options

| Parameter | Description |
| --- | --- |
| `root=<spec>` | Device path (`/dev/nvme0n1p2`), `UUID=...`, `PARTUUID=...`, `LABEL=...`, `PARTLABEL=...`, `maj:min`, 4-hex `MMmm`, `gpt-auto` (or omitted when GPT autodiscovery is enabled), or `ZFS=<pool>/<dataset>` (`zfs:AUTO`) |
| `rd.gpt.auto=0\|1` / `systemd.gpt_auto=0\|1` / `rooster.gpt_auto=0\|1` | Enable (default `1`) or disable (`0`) Discoverable Partitions Spec GPT root autodiscovery when `root=` is omitted |
| `resume=<spec>` | Hibernation resume swap/suspend device (`UUID=...`, `PARTUUID=...`, `LABEL=...`, `PARTLABEL=...`, path, or `maj:min`) |
| `resume_offset=<sectors>` | Physical swapfile offset in pages/sectors for `/sys/power/resume_offset` |
| `noresume` | Disable hibernation resume even when `resume=` is set |
| `rootfstype=<fs>` | Override probed root filesystem type (e.g. `ext4`, `btrfs`, `xfs`) |
| `rootflags=<opts>` | Comma-separated mount flags/options |
| `ro` / `rw` | Mount root read-only (default) or read-write; last flag wins |
| `init=<path>` | Real init executable path inside rootfs (default `/sbin/init`) |
| `rootdelay=<secs>` | Sleep before probing for root block device |
| `rooster.debug` / `rd.debug` | Enable verbose debug logging to `/dev/kmsg` |
| `module_blacklist=<a,b>` / `rd.driver.blacklist=<a,b>` | Comma-separated list of modules not to load |
| `<mod>.<param>=<val>` | Module parameters passed to `finit_module(2)` |
| `rd.luks.name=<spec>=<name>` | Unlock LUKS1/LUKS2 device (`<uuid>`, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, or path) as `/dev/mapper/<name>` |
| `rd.luks.uuid=<uuid>` | Unlock LUKS1/LUKS2 device by UUID as `/dev/mapper/luks-<uuid>` |
| `rd.luks.options=[<uuid>=]<opts>` | Comma-separated LUKS1/LUKS2 dm-crypt options (`discard`/`allow-discards`, `no-read-workqueue`, `no-write-workqueue`, `header=<spec>`, `keyfile-offset=<bytes>`, `keyfile-size=<bytes>`) |
| `rd.luks.key=<path>[:<dev>[:<luksdev>]]` | Unlock LUKS1/LUKS2 volume using a keyfile in the initramfs or on an external filesystem (`<dev>`) |
| `rd.luks.header=[<uuid>=]<spec>` | Detached LUKS1/LUKS2 header (`<path>`, `rootfs:<path>`, `<path>:<dev>`, `<dev>:<fstype>:<path>`, or block device spec) |
| `cryptdevice=<spec>:<name>[:<opts>]` | Unlock LUKS1/LUKS2 device as `/dev/mapper/<name>` with optional comma-separated dm-crypt options |
| `cryptkey=rootfs:<path>` / `<dev>:<fstype>:<path>` / `<dev>:<offset>:<size>` | Unlock LUKS1/LUKS2 volume from an initramfs file, external filesystem file, or raw block-device slice |
| `cryptheader=<spec>` | Detached LUKS1/LUKS2 header applied to configured mappings |
| `rd.luks.tpm2=0\|1` | Enable (default `1`) or disable (`0`) TPM2 auto-unlock for LUKS2 `systemd-tpm2` tokens |
| `rd.luks.fido2=0\|1` | Enable (default `1`) or disable (`0`) FIDO2 unlock for LUKS2 `systemd-fido2` tokens |
| `rd.luks.clevis=0\|1` | Enable (default `1`) or disable (`0`) Clevis Tang (NBDE) auto-unlock for LUKS1/LUKS2 bindings |
| `selinux=0\|1` | Enable (default `1`) or disable (`0`) SELinux first-boot relabeling check |
| `autorelabel` / `autorelabel=0\|1` | Force or suppress first-boot SELinux `setfiles` relabeling regardless of `/.autorelabel` |
| `rd.selinux.relabel=0\|1` / `rooster.selinux.relabel=0\|1` | Alias for `autorelabel` to force or suppress first-boot SELinux relabeling |
| `ip=<spec>` | Early IPv4 network configuration: `off`/`none`, `dhcp` (`[<iface>:]dhcp`), `<ip>/<prefix>`, or `<client>:<server>:<gw>:<mask>:<host>:<dev>:<autoconf>` |
| `rd.neednet=0\|1` | Force early network bring-up (defaults to `ip=dhcp` if `ip=` is unset) |
| `rd.ssh=0\|1` / `rooster.ssh=0\|1` | Enable or disable the initramfs SSH-2.0 unlock server for LUKS1/LUKS2 and encrypted ZFS roots (`mlkem768x25519-sha256` / `ecdh-sha2-nistp384` KEX, `ecdsa-sha2-nistp384` keys; deprecated 256-bit `ssh-ed25519` / `ecdsa-sha2-nistp256` / `ecdh-sha2-nistp256` emit warnings) |
| `rd.ssh.port=<port>` / `rooster.ssh.port=<port>` | Override SSH unlock server TCP listening port (default `22`) |
| `roothash=<hex>` | `dm-verity` root digest (forces read-only verified mount) |
| `systemd.verity_root_hash_sig=<spec>` / `verity.roothashsig=<spec>` / `rooster.verity.roothashsig=<spec>` | `dm-verity-sig` PKCS#7 root hash signature (`base64:<b64>`, `key:<desc>`, or path inside initramfs) |
| `systemd.verity=0\|1` / `rd.verity=0\|1` / `rooster.verity=0\|1` | Enable or disable `dm-verity` verification |
| `systemd.verity_root_data=<spec>` / `verity.datadev=<spec>` | `dm-verity` data device specification |
| `systemd.verity_root_hash=<spec>` / `verity.hashdev=<spec>` | `dm-verity` hash tree device specification |
| `systemd.verity_root_options=<opts>` / `verity.options=<opts>` | Comma-separated `dm-verity` options (`ignore-corruption`, `restart-on-corruption`, `panic-on-corruption`, `ignore-zero-blocks`, `check-at-most-once`, `hash-offset=<bytes>`, `root-hash-signature=<spec>`, `root-hash-sig-key-desc=<desc>`) |
| `verity.name=<name>` / `rooster.verity.name=<name>` | Device-mapper target name for `dm-verity` (default `root`) |
| `verity.hashoffset=<bytes>` | Byte offset of `dm-verity` superblock/hash tree on hash device |
| `rooster.ab=0\|1` | Enable or disable A/B rootfs slot selection |
| `rooster.slot=<a\|b>` / `rauc.slot=<a\|b>` / `androidboot.slot_suffix=<_a\|_b>` | Explicitly select A/B slot (`a` or `b`) |
| `rooster.ab.state=<spec>` | Block device/partition holding the 512-byte CRC32-protected A/B state |
| `rooster.ab.fallback=0\|1` | Enable (default `1`) or disable (`0`) automatic fallback to the other slot on failure |
| `rooster.slot.<a\|b>=<spec>` | Override slot A or B root data device (defaults to `PARTLABEL=root_a` / `PARTLABEL=root_b`) |
| `rooster.slot.<a\|b>.hash=<spec>` | Override slot A or B verity hash device (defaults to `PARTLABEL=verity_a` / `PARTLABEL=verity_b`) |
| `rooster.slot.<a\|b>.roothash=<hex>` | `dm-verity` root hash for slot A or B |
| `rooster.slot.<a\|b>.roothashsig=<spec>` | `dm-verity-sig` PKCS#7 signature (`base64:<b64>`, `key:<desc>`, or path) for slot A or B |
| `rd.lvm=0\|1` | Enable (default `1`) or disable (`0`) LVM2 assembly |
| `rd.lvm.vg=<vg>` | Restrict LVM2 assembly to the specified volume group(s) |
| `rd.lvm.lv=<vg>/<lv>` | Restrict LVM2 assembly to the specified logical volume(s) |
| `rd.md=0\|1` | Enable (default `1`) or disable (`0`) Linux software RAID (`md`) assembly |
| `rd.md.uuid=<uuid>` | Restrict MD RAID assembly to the specified array UUID(s) |
| `rd.zfs=0\|1` | Enable (default `1`) or disable (`0`) ZFS pool import/mount |
| `zfs_force=0\|1` / `rd.zfs.force=0\|1` | Force ZFS pool import (`zpool import -f`) |
| `rd.shell` / `rd.shell=0\|1` / `rooster.shell` / `rooster.shell=0\|1` | Enable or disable dropping into the bundled emergency recovery shell on boot failure |

## Testing & CI

Run formatting, clippy, and unit/integration tests locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the end-to-end QEMU boot tests (requires `qemu-system-x86_64`, `e2fsprogs`, `sfdisk`, `cryptsetup` for LUKS2, `swtpm`/`tpm2-tools` for TPM2, `policycoreutils` (`setfiles`) for SELinux, `openssh-client` for SSH, `lvm2` for LVM2, `mdadm` for RAID, `zfsutils-linux` + `zfs.ko` for ZFS, `busybox-static` for emergency shell, and a readable kernel image in `/boot/vmlinuz-*`):

```sh
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init
cargo build --release -p rooster-gen
./tests/qemu-boot.sh
./tests/qemu-luks2.sh
./tests/qemu-luks-ext.sh
./tests/qemu-tpm2.sh
./tests/qemu-selinux.sh
./tests/qemu-ssh.sh
./tests/qemu-verity-ab.sh
./tests/qemu-lvm.sh
./tests/qemu-mdraid.sh
./tests/qemu-zfs.sh
./tests/qemu-emergency-shell.sh
```

GitHub Actions CI is configured in `.github/workflows/ci.yml` with three jobs: `lint-and-test`, `musl-build`, and `qemu-boot`.

## Roadmap / Planned Features

- ~~**LUKS2 / `dm-crypt` unlocking**~~ *(implemented)*: Passphrase unlock (`Argon2id`/`Argon2i`/`PBKDF2`, `AES-XTS`, LUKS1 AF-merge) and device-mapper (`dm-crypt`) volume activation via `/dev/mapper/control`.
- ~~**TPM2 auto-unlock**~~ *(implemented)*: PCR-bound / sealed LUKS2 `systemd-tpm2` token unlocking via `/dev/tpmrm0` with automatic passphrase fallback.
- ~~**FIDO2 hardware key unlock**~~ *(implemented)*: Pure-Rust P-256 ECDH + CTAP2/CTAPHID `hmac-secret` unlocking for LUKS2 `systemd-fido2` tokens over `/dev/hidraw*` with PIN, touch prompt, and passphrase fallback.
- ~~**Network bring-up & remote SSH unlock**~~ *(implemented)*: Early NIC link-up, pure-Rust DHCPv4 / static IPv4 (`ip=`, `rd.neednet=`), and pure-Rust SSH-2.0 remote unlocking (`mlkem768x25519-sha256`, `ecdh-sha2-nistp384`, `ecdsa-sha2-nistp384`, plus deprecated `ecdh-sha2-nistp256`/`ssh-ed25519`/`ecdsa-sha2-nistp256` with warnings, `aes*-ctr`, `hmac-sha2-256*`) of encrypted LUKS2 volumes (`ssh-var-luks`, etc.) with local console coexistence and interface teardown before `switch_root`.
- ~~**`dm-verity` / A/B verified rootfs**~~ *(implemented)*: Verified read-only `dm-verity` rootfs mounting (superblock parsing, `DM_READONLY_FLAG`, `roothash=` / `systemd.verity*`) and A/B slot selection (`rooster.ab=`, `rooster.slot=`, CRC32-protected `ab_state` partition with `tries_remaining` decrement and automatic fallback).
- ~~**First-boot SELinux relabeling**~~ *(implemented)*: Running `setfiles` on first boot when `/.autorelabel` or `autorelabel` is active, remounting `ro` rootfs temporarily `rw` and removing `/.autorelabel` on success.
- ~~**Additional storage, firmware & module formats**~~ *(implemented)*: Firmware bundling (`/lib/firmware` from `.modinfo` and explicit/glob configs), `.ko.xz` module decompression, pure-Rust LVM2 & software RAID (`md`) assembly, and ZFS pool import/root mounting (`root=ZFS=...`).
- ~~**Coordinated prompts, smoother FIDO2 boot, GPT autodiscovery & hibernation resume**~~ *(implemented)*: Silent CTAP2 FIDO2 credential pre-checking before PIN/touch prompts, concurrent cancellable unlock prompts across TPM2/FIDO2/console/SSH (including `CTAPHID_CANCEL`), Discoverable Partitions Spec GPT root autodiscovery (`root=gpt-auto`), and hibernation resume (`resume=`, `resume_offset=`, `noresume`).
- ~~**LUKS1, keyfiles, detached headers & Clevis bindings**~~ *(implemented)*: Legacy LUKS1 volume unlocking (`PBKDF2-HMAC-{SHA1,SHA256,SHA512}`, `AES-XTS`, `AES-CBC` plain/plain64/ESSIV), keyfile-based unlocking (`rd.luks.key=`, `cryptkey=`, `keyfile-offset=`, `keyfile-size=`), detached LUKS1/LUKS2 headers (`header=`, `rd.luks.header=`, `cryptheader=`), and pure-Rust Clevis Tang (NBDE) automatic unlock bindings (`ECDH-ES` + `ECMR` + `A128GCM`/`A256GCM`) across LUKS2 tokens and LUKS1 LUKSMeta.
- ~~**Remote SSH unlock for native encrypted ZFS roots**~~ *(implemented)*: Wire the initramfs SSH-2.0 unlock server into `zfs load-key` so encrypted ZFS root datasets can be unlocked remotely over SSH in addition to local passphrases and bundled keyfiles.
- ~~**Image file reading & unpacking commands**~~ *(implemented)*: Extend the `rooster` CLI beyond `inspect` / `--list` with built-in subcommands to read (`cat`) individual files from and unpack/extract (`extract`) initramfs images.
- **`/etc/crypttab` support**: Parse `/etc/crypttab` mappings and automatically bundle FIDO2 support when `fido2-device=` is configured.
- **Direct `root=` references to LUKS containers**: Auto-unlock when `root=<spec>` points directly to a LUKS volume without requiring `rd.luks.*` or `cryptdevice=` (in addition to GPT-autodiscovered LUKS partitions).
- **Shared passphrase caching**: Cache successfully entered passphrases across multiple related encrypted volumes during boot.
- **Additional Clevis policies**: Support `tpm2`, `sss` (Shamir's Secret Sharing), and other non-Tang Clevis pins (currently only `tang` is supported; TPM2 is handled via `systemd-tpm2` tokens).
- **Multi-device Btrfs scanning**: Register Btrfs member block devices via `/dev/btrfs-control` (`BTRFS_IOC_SCAN_DEV`) before mounting multi-device Btrfs roots.
- **`HWPATH=` and `WWID=` device specifiers**: Support hardware-path and WWID device matching alongside path, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, `major:minor`, `ZFS=`, and `gpt-auto`.
- ~~**Emergency shell**~~ *(implemented)*: Option to bundle `busybox` and drop into a recovery shell on boot failure (`--enable-emergency-shell`, `--busybox`, `[emergency_shell]`, `rd.shell=0|1` / `rooster.shell=0|1`), supporting manual `/newroot` recovery and `switch_root` on clean exit.
- **Configurable log destinations & network log retrieval**: Support `console` log sinks (e.g., `rooster.log=debug,console`) and network log retrieval for unbootable machines (currently `rooster.debug` / `rd.debug` logs to `/dev/kmsg` with `stderr` fallback).
- **Concurrent non-interactive token racing & FIDO2 hotplug waiting**: Race non-interactive tokens (TPM2, Clevis) concurrently in the background with delayed missing-token hints and hotplug waiting if a FIDO2 key is inserted after the initial scan.

### Differences from Booster

- **FIDO2 configuration**: Instead of a generator-side `enable_fido2` config option (or `crypttab` `fido2-device=` auto-bundling), FIDO2 support is compiled into `rooster-init` by default via the `fido2` Cargo feature and toggled at boot with `rd.luks.fido2=0|1`.
- **Image inspection CLI subcommands**: `rooster` uses `rooster inspect --list` (instead of `booster ls`), `rooster cat`, and `rooster extract` (instead of `booster unpack`).
- **Token orchestration order**: Non-interactive unlock paths (keyfiles, non-PIN TPM2, Clevis Tang) and FIDO2 credential pre-checking run sequentially before concurrent Phase 3 prompts (SSH, touch-only FIDO2, and console/PIN prompts) rather than racing non-interactive tokens in the background.
