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
  - Probes block devices in pure Rust (`ext2`/`ext3`/`ext4`, `btrfs`, `xfs`, `f2fs`, `vfat`, `erofs`, `squashfs`, `swap`/`swsuspend`, `crypto_LUKS` LUKS1/LUKS2, `LVM2_member`, `linux_raid_member`, plus GPT & MBR partition tables and Discoverable Partitions Spec GPT root autodiscovery) to match `root=` by path, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, `major:minor`, or `gpt-auto`, and triggers hibernation resume via `resume=` / `resume_offset=`.
  - Assembles software RAID arrays (`md` v1.x via kernel `md` sysfs/ioctls once all expected array members are present) and LVM2 volume groups/logical volumes (`linear` and `striped` targets via `/dev/mapper/control`).
  - Unlocks LUKS1 and LUKS2 encrypted volumes in pure Rust (`Argon2id`/`Argon2i`/`PBKDF2-HMAC-{SHA1,SHA256,SHA512}`, `AES-XTS`, `AES-CBC` plain/plain64/ESSIV, LUKS1 AF-merge) with keyfiles (`rd.luks.key=`, `cryptkey=`), detached LUKS headers (`header=`, `rd.luks.header=`, `cryptheader=`), and coordinated, cancellable prompts across Clevis Tang (NBDE) bindings over HTTP/1.1 (`ECDH-ES` + `ECMR` + `A128GCM`/`A256GCM` via LUKS2 tokens or LUKS1 LUKSMeta), PCR-bound `systemd-tpm2` TPM2.0 auto-unlock over `/dev/tpmrm0`, FIDO2 `systemd-fido2` (`hmac-secret`) CTAP2/CTAPHID unlock over `/dev/hidraw*` (with silent credential pre-checking before prompting for PIN/touch and `CTAPHID_CANCEL` support), local console passphrase, and remote SSH-2.0 unlocking over early NIC link-up + DHCPv4 / static IPv4 (using audited RustCrypto crates for ECC, Ed25519/X25519, ML-KEM-768, and AES-GCM), activating `dm-crypt` mappings directly via `/dev/mapper/control` `ioctl`s.
  - Verifies read-only rootfs images via `dm-verity` (`/dev/mapper/control` with `DM_READONLY_FLAG`), including signed root hashes (`dm-verity-sig` / `root_hash_sig_key_desc` loaded into the kernel keyring via `add_key`).
  - Mounts the root filesystem on `/newroot` and performs `switch_root` (moving virtual filesystems, cleaning old ramfs/tmpfs, `MS_MOVE` + `chroot`, and `execv` into real `init`).
- **`rooster-gen`**: Host CLI (`rooster`) to build, inspect, read (`cat`), and unpack (`extract`) initramfs images:
  - Detects the running kernel version, loaded modules, root filesystem type, and sysfs `modalias` entries (or builds a `--universal` image).
  - Decompresses `.ko.gz`, `.ko.zst`, and `.ko.xz` modules into uncompressed `.ko` inside the CPIO archive, optionally bundles `.modinfo`-referenced (`--bundle-firmware`) and explicitly configured `/lib/firmware` blobs, and generates pruned `modules.dep`, `modules.alias`, and `modules.softdep`.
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
| `net` | — | Early IPv4 / DHCPv4 network bring-up (`ip=`, active when `ssh` or `clevis` is enabled) |
| `ssh` | `net` | Initramfs SSH-2.0 server for remote LUKS1/LUKS2 unlock |
| `verity` | — | `dm-verity` verified read-only rootfs mounting |
| `lvm` | — | Pure-Rust LVM2 volume group / logical volume assembly via `/dev/mapper/control` |
| `mdraid` | — | Pure-Rust Linux software RAID (`md` v1.x) array assembly |

Example minimal build (plain block/filesystem root only) or tailored LUKS2 + TPM2 build:

```sh
# Bare-bones init (no crypto, network, verity, or SELinux)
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
  --enable-lvm \
  --enable-mdraid \
  --enable-clevis \
  --enable-emergency-shell \
  --bundle-firmware \
  --add-firmware "rtl_nic/*" \
  --mount "gpt-auto:var:/var:xfs:noatime" \
  --pre-switch-root-hook builtin:etc-overlay \
  --pre-switch-root-hook /usr/local/bin/mount-etc-overlay \
  --override-hook etc-overlay=/usr/local/bin/custom-etc-overlay \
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
pre_switch_root_hooks = ["/usr/local/bin/mount-etc-overlay"]
bundle_firmware = false
firmware = ["rtl_nic/rtl8168h-2.fw", "-amdgpu/*"]
debug = false

[[mounts]]
source = "gpt-auto:var"
target = "/var"
fstype = "xfs"
options = ["noatime"]
required = true

[lvm]
enable = false

[mdraid]
enable = false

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
authorized_keys = "/root/.ssh/authorized_keys" # or "gpt-auto:esp:/unlock/authorized_keys" / "PARTLABEL=esp:/unlock/authorized_keys"
# authorized_keys_files = ["gpt-auto:esp:/unlock/authorized_keys"]
host_key = "/etc/ssh/ssh_host_ecdsa_key" # recommended: ecdsa-sha2-nistp384 (`ssh-keygen -t ecdsa -b 384`)

[verity]
enable = true
name = "root"
# data_device = "PARTLABEL=root"
# hash_device = "PARTLABEL=verity"
# root_hash = "<hex>"
# root_hash_sig = "/etc/rooster/root.p7s" # or "base64:<b64>" or "key:<desc>"
# hash_offset = 0
options = ["ignore_corruption"]
```

```sh
rooster build --output /boot/initramfs-rooster.img --config rooster.toml
```

### Pre-`switch_root` Hooks (Built-in Actions & Overrides)

`pre_switch_root_hooks` runs in exact declared order after mounting `/` and `[[mounts]]`, right before `switch_root`. Each entry can be:

- **External executable or shorthand**: `"/path/to/hook"`, `"/host/path:usr/libexec/hook"`, `"initramfs:/usr/libexec/hook"`, or `"builtin:etc-overlay"` (expands to a `tmpfs`-backed overlay mount on `/etc` with `mode=0755,size=64m` and auto-bundles `overlay.ko`).
- **Built-in structured action** (`[[pre_switch_root_hooks]]` tables, or inline `{ ... }` tables if mixing strings and tables in the same TOML array):
  - `action = "tmpfiles"`: `tmpfiles.d`-style `entries` (`d`, `f`, `L`, `z`; supports `%random_uuid_hex` and `%random_uuid` for non-clobbering file creation when missing/empty), with optional `when_mounted = "/var"`.
  - `action = "mount"`: `systemd.mount`-style fields `what`, `where`, `type` (`"overlay"`, `"bind"`, `"tmpfs"`, etc.), `options` (comma-separated string or array), `directory_mode`, plus `when_mounted`, `only_if_exists`, and `only_if_nonempty`. For `type = "overlay"`, omitting `upperdir=`/`workdir=` auto-provisions a backing `tmpfs` (using `size=`/`mode=` from `options`, defaulting to `mode=0755,size=64m`).
  - `action = "exec"`: `program`, `args`, `chroot` (default `false`; when `true`, runs `program` inside `/newroot` without bundling from the host), `when_mounted`, `require_files`, `skip_if_missing`, `marker_file`, and `ignore_errors`.

```toml
pre_switch_root_hooks = [
  { name = "var-tmpfiles", action = "tmpfiles", when_mounted = "/var", entries = [
    "d /var/lib/ssh 0700 - - -",
    "f /var/lib/iota/machine-id 0444 - - - %random_uuid_hex",
  ] },
  { name = "relabel-var", action = "exec", chroot = true, when_mounted = "/var", program = "/usr/sbin/setfiles", args = ["-m", "-F", "/etc/selinux/targeted/contexts/files/file_contexts", "/var"], require_files = ["/etc/selinux/targeted/contexts/files/file_contexts"], skip_if_missing = true, marker_file = "/var/.selinux-labeled" },
  "builtin:etc-overlay",
  { name = "bind-machine-id", action = "mount", what = "/var/lib/iota/machine-id", where = "/etc/machine-id", type = "bind", options = "bind", when_mounted = "/var", only_if_nonempty = true },
]
```

Any named hook (using `name`, or the default action/shorthand name such as `etc-overlay`, `tmpfiles`, `mount`, `exec`) can be swapped or disabled at image build time:

- `--override-hook <name>=<hook_spec>` (or `override_hooks = [...]` in `rooster.toml`) replaces the matching hook in place with a custom script/binary or another `builtin:<name>`.
- `--disable-hook <name>` (or `disable_hooks = [...]` in `rooster.toml`) removes the matching hook.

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

## Supported Kernel Command Line Options

| Parameter | Description |
| --- | --- |
| `root=<spec>` | Device path (`/dev/nvme0n1p2`), `UUID=...`, `PARTUUID=...`, `LABEL=...`, `PARTLABEL=...`, `maj:min`, 4-hex `MMmm`, or `gpt-auto` (or omitted when GPT autodiscovery is enabled) |
| `rd.gpt.auto=0\|1` / `systemd.gpt_auto=0\|1` / `rooster.gpt_auto=0\|1` | Enable (default `1`) or disable (`0`) Discoverable Partitions Spec GPT autodiscovery (`root`, `root-verity`, and `root-verity-sig` partitions) when `root=` is omitted or `root=gpt-auto` |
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
| `ip=<spec>` | Early IPv4 network configuration (when SSH or Clevis is active): `off`/`none`, `dhcp` (`[<iface>:]dhcp`), `<ip>/<prefix>`, or `<client>:<server>:<gw>:<mask>:<host>:<dev>:<autoconf>` |
| `rd.ssh=0\|1` / `rooster.ssh=0\|1` | Enable or disable the initramfs SSH-2.0 unlock server for LUKS1/LUKS2 roots (`mlkem768x25519-sha256` / `ecdh-sha2-nistp384` KEX, `ecdsa-sha2-nistp384` keys; deprecated 256-bit `ssh-ed25519` / `ecdsa-sha2-nistp256` / `ecdh-sha2-nistp256` emit warnings) |
| `rd.ssh.port=<port>` / `rooster.ssh.port=<port>` | Override SSH unlock server TCP listening port (default `22`) |
| `rd.ssh.authorized_keys=<spec>` / `rooster.ssh.authorized_keys=<spec>` | Additional SSH `authorized_keys` source at boot (initramfs path or external device file such as `gpt-auto:esp:/unlock/authorized_keys` or `PARTLABEL=esp:/unlock/authorized_keys`) |
| `roothash=<hex>` | `dm-verity` root digest (forces read-only verified mount; automatically pairs with GPT `root` / `root-verity` partitions when `gpt_auto` is enabled without auto-attaching `root-verity-sig`) |
| `systemd.verity_root_hash_sig=<spec>` / `verity.roothashsig=<spec>` / `rooster.verity.roothashsig=<spec>` | `dm-verity-sig` PKCS#7 root hash signature (`base64:<b64>`, `key:<desc>`, or path inside initramfs; GPT `root-verity-sig` JSON `{rootHash, signature}` partitions are auto-discovered only for zero-cmdline GPT auto-discovery when `roothash=` is omitted, not implicitly attached on `roothash=` boots) |
| `systemd.verity=0\|1` / `rd.verity=0\|1` / `rooster.verity=0\|1` | Enable or disable `dm-verity` verification (including zero-cmdline GPT `root-verity` + `root-verity-sig` autodiscovery) |
| `systemd.verity_root_data=<spec>` / `verity.datadev=<spec>` | `dm-verity` data device specification (defaults to GPT `root` partition when `gpt_auto` is enabled) |
| `systemd.verity_root_hash=<spec>` / `verity.hashdev=<spec>` | `dm-verity` hash tree device specification (defaults to GPT `root-verity` sibling partition when `gpt_auto` is enabled) |
| `systemd.verity_root_options=<opts>` / `verity.options=<opts>` | Comma-separated `dm-verity` options (`ignore-corruption`, `restart-on-corruption`, `panic-on-corruption`, `ignore-zero-blocks`, `check-at-most-once`, `hash-offset=<bytes>`, `root-hash-signature=<spec>`, `root-hash-sig-key-desc=<desc>`) |
| `verity.name=<name>` / `rooster.verity.name=<name>` | Device-mapper target name for `dm-verity` (default `root`) |
| `verity.hashoffset=<bytes>` | Byte offset of `dm-verity` superblock/hash tree on hash device |
| `rd.lvm=0\|1` | Enable (default `1`) or disable (`0`) LVM2 assembly |
| `rd.lvm.vg=<vg>` | Restrict LVM2 assembly to the specified volume group(s) |
| `rd.lvm.lv=<vg>/<lv>` | Restrict LVM2 assembly to the specified logical volume(s) |
| `rd.md=0\|1` | Enable (default `1`) or disable (`0`) Linux software RAID (`md`) assembly |
| `rd.md.uuid=<uuid>` | Restrict MD RAID assembly to the specified array UUID(s) |
| `rd.shell` / `rd.shell=0\|1` / `rooster.shell` / `rooster.shell=0\|1` | Enable or disable dropping into the bundled emergency recovery shell on boot failure |
| `rooster.mount=<spec>` / `rd.mount=<spec>` | Mount an additional filesystem under `/newroot` after mounting root (`<source>:<target>[:<fstype>[:<options>]]`; `<source>` supports block specs including `gpt-auto:var`, pseudo-fs types like `tmpfs`/`overlay`, or `bind` sources, and `nofail` marks the mount optional) |

## Testing & CI

Run formatting, clippy, and unit/integration tests locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the end-to-end QEMU boot tests (requires `qemu-system-x86_64`, `e2fsprogs`, `sfdisk`, `cryptsetup` for LUKS2, `swtpm`/`tpm2-tools` for TPM2, `openssh-client` for SSH, `lvm2` for LVM2, `mdadm` for RAID, `busybox-static` for emergency shell, and a readable kernel image in `/boot/vmlinuz-*`):

```sh
cargo build --release --target x86_64-unknown-linux-musl -p rooster-init
cargo build --release -p rooster-gen
./tests/qemu-boot.sh
./tests/qemu-luks2.sh
./tests/qemu-luks-ext.sh
./tests/qemu-tpm2.sh
./tests/qemu-ssh.sh
./tests/qemu-verity.sh
./tests/qemu-lvm.sh
./tests/qemu-mdraid.sh
./tests/qemu-emergency-shell.sh
./tests/qemu-mounts-hooks.sh
```

GitHub Actions CI is configured in `.github/workflows/ci.yml` with three jobs: `lint-and-test`, `musl-build`, and `qemu-boot`.

## Roadmap / Planned Features

- ~~**LUKS2 / `dm-crypt` unlocking**~~ *(implemented)*: Passphrase unlock (`Argon2id`/`Argon2i`/`PBKDF2`, `AES-XTS`, LUKS1 AF-merge) and device-mapper (`dm-crypt`) volume activation via `/dev/mapper/control`.
- ~~**TPM2 auto-unlock**~~ *(implemented)*: PCR-bound / sealed LUKS2 `systemd-tpm2` token unlocking via `/dev/tpmrm0` with automatic passphrase fallback.
- ~~**FIDO2 hardware key unlock**~~ *(implemented)*: Pure-Rust P-256 ECDH + CTAP2/CTAPHID `hmac-secret` unlocking for LUKS2 `systemd-fido2` tokens over `/dev/hidraw*` with PIN, touch prompt, and passphrase fallback.
- ~~**Network bring-up & remote SSH unlock**~~ *(implemented)*: Early NIC link-up, pure-Rust DHCPv4 / static IPv4 (`ip=`), and pure-Rust SSH-2.0 remote unlocking (`mlkem768x25519-sha256`, `ecdh-sha2-nistp384`, `ecdsa-sha2-nistp384`, plus deprecated `ecdh-sha2-nistp256`/`ssh-ed25519`/`ecdsa-sha2-nistp256` with warnings, `aes*-ctr`, `hmac-sha2-256*`) of encrypted LUKS1/LUKS2 volumes (`ssh-var-luks`, etc.) with local console coexistence and interface teardown before `switch_root`.
- ~~**`dm-verity` verified rootfs**~~ *(implemented)*: Verified read-only `dm-verity` rootfs mounting (superblock parsing, `DM_READONLY_FLAG`, `roothash=` / `systemd.verity*`, and PKCS#7 `dm-verity-sig` keyring verification).
- ~~**Additional storage, firmware & module formats**~~ *(implemented)*: Opt-in firmware bundling (`/lib/firmware` from `.modinfo` via `--bundle-firmware` and explicit/glob configs), `.ko.xz` module decompression, and pure-Rust LVM2 & software RAID (`md`) assembly.
- ~~**Coordinated prompts, smoother FIDO2 boot, GPT autodiscovery & hibernation resume**~~ *(implemented)*: Silent CTAP2 FIDO2 credential pre-checking before PIN/touch prompts, concurrent cancellable unlock prompts across TPM2/FIDO2/console/SSH (including `CTAPHID_CANCEL`), Discoverable Partitions Spec GPT root autodiscovery (`root=gpt-auto`), and hibernation resume (`resume=`, `resume_offset=`, `noresume`).
- ~~**LUKS1, keyfiles, detached headers & Clevis bindings**~~ *(implemented)*: Legacy LUKS1 volume unlocking (`PBKDF2-HMAC-{SHA1,SHA256,SHA512}`, `AES-XTS`, `AES-CBC` plain/plain64/ESSIV), keyfile-based unlocking (`rd.luks.key=`, `cryptkey=`, `keyfile-offset=`, `keyfile-size=`), detached LUKS1/LUKS2 headers (`header=`, `rd.luks.header=`, `cryptheader=`), and pure-Rust Clevis Tang (NBDE) automatic unlock bindings (`ECDH-ES` + `ECMR` + `A128GCM`/`A256GCM`) across LUKS2 tokens and LUKS1 LUKSMeta.
- ~~**Image file reading & unpacking commands**~~ *(implemented)*: Extend the `rooster` CLI beyond `inspect` / `--list` with built-in subcommands to read (`cat`) individual files from and unpack/extract (`extract`) initramfs images.
- **`/etc/crypttab` support**: Parse `/etc/crypttab` mappings (respecting `x-initrd.attach` / root-only volumes) and automatically bundle FIDO2 support when `fido2-device=` is configured.
- **Direct `root=` references to LUKS containers**: Auto-unlock when `root=<spec>` points directly to a LUKS volume without requiring `rd.luks.*` or `cryptdevice=` (in addition to GPT-autodiscovered LUKS partitions).
- **Shared passphrase caching**: Cache successfully entered passphrases across multiple related encrypted volumes during boot.
- **Additional Clevis policies**: Support `tpm2`, `sss` (Shamir's Secret Sharing), and other non-Tang Clevis pins (currently only `tang` is supported; TPM2 is handled via `systemd-tpm2` tokens).
- **Multi-device Btrfs scanning**: Register Btrfs member block devices via `/dev/btrfs-control` (`BTRFS_IOC_SCAN_DEV`) before mounting multi-device Btrfs roots.
- **`HWPATH=` and `WWID=` device specifiers**: Support hardware-path and WWID device matching alongside path, `UUID=`, `PARTUUID=`, `LABEL=`, `PARTLABEL=`, `major:minor`, and `gpt-auto`.
- ~~**Emergency shell**~~ *(implemented)*: Option to bundle `busybox` and drop into a recovery shell on boot failure (`--enable-emergency-shell`, `--busybox`, `[emergency_shell]`, `rd.shell=0|1` / `rooster.shell=0|1`), supporting manual `/newroot` recovery and `switch_root` on clean exit.
- **Configurable log destinations & network log retrieval**: Support `console` log sinks (e.g., `rooster.log=debug,console`) and network log retrieval for unbootable machines (currently `rooster.debug` / `rd.debug` logs to `/dev/kmsg` with `stderr` fallback).
- **Concurrent non-interactive token racing & FIDO2 hotplug waiting**: Race non-interactive tokens (TPM2, Clevis) concurrently in the background with delayed missing-token hints and hotplug waiting if a FIDO2 key is inserted after the initial scan.

### Planned Performance Optimizations

- **Host-only sysfs modalias scan (`rooster-gen`)**: Filter `/sys/bus` directories by prefixes present in `modules.alias` (keeping cross-bus `platform`/`i2c`/`spi`/`amba`), scan buses in parallel across threads, and read `modalias` files via `openat` + stack buffer instead of sequential `fs::read_to_string`.
- **Faster compressed kernel module decoding (`rooster-gen`)**: Switch `.ko.zst` decoding to one-shot `ZSTD_decompressDCtx` (streaming fallback only for unknown size or multi-frame inputs) and reuse `flate2::Decompress` with trailing-ISIZE pre-allocation for `.ko.gz`.
- **Firmware pipelining & compression tuning (`rooster-gen`)**: Stream firmware blobs through the build worker pool instead of buffering all firmware in RAM after module workers finish, cache firmware directory listings to eliminate repeated `stat()` calls, tune libzstd multithread `JobSize`, and add parallel chunked `gzip` compression.
- **Module selection & CPIO writer overhead (`rooster-gen`, `rooster-common`)**: Use `HashSet`, host bus-prefix filtering, and `normalize_mod_name_cow` in `select_modules`, add an O(1) `rsplit_once('/')` fast path in `ensure_cpio_parent_dirs`, and coalesce/buffer `CpioWriter` headers to reduce compression FFI calls.
- **Trim `--universal` image bloat (`rooster-gen`)**: Exclude large enterprise FC/SAN/RBD/target drivers (`lpfc`, `qla2xxx`, `bfa`, `cxgb4` + firmware, `rbd`/`libceph`, `target_core_mod`) from `BOOT_PREFIXES` by default while keeping them opt-in via `--add-module` / config.
- **Metadata-only `inspect` & streaming `extract` (`rooster-gen`)**: Drain unneeded CPIO entry payloads directly to `io::sink()` in `inspect_image` instead of buffering them in memory, and stream files in `extract_image` with a reused buffer and `fchmod`.
- **LUKS1 PBKDF2-HMAC-SHA1 optimization (`rooster-init`)**: Delegate inline SHA-1 in `luks2.rs` to RustCrypto's `sha1` crate compiled at `opt-level = 3`.

### Differences from Booster

- **FIDO2 configuration**: Instead of a generator-side `enable_fido2` config option (or `crypttab` `fido2-device=` auto-bundling), FIDO2 support is compiled into `rooster-init` by default via the `fido2` Cargo feature and toggled at boot with `rd.luks.fido2=0|1`.
- **Image inspection CLI subcommands**: `rooster` uses `rooster inspect --list` (instead of `booster ls`), `rooster cat`, and `rooster extract` (instead of `booster unpack`).
- **Token orchestration order**: Non-interactive unlock paths (keyfiles, non-PIN TPM2, Clevis Tang) and FIDO2 credential pre-checking run sequentially before concurrent Phase 3 prompts (SSH, touch-only FIDO2, and console/PIN prompts) rather than racing non-interactive tokens in the background.
