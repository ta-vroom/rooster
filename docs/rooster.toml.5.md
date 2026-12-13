# rooster.toml(5)
<!-- man: manual="File Formats" -->

## NAME

rooster.toml - configuration file for the rooster initramfs generator

## SYNOPSIS

```sh
rooster build -o /boot/initramfs-rooster.img -c rooster.toml
```

## DESCRIPTION

**rooster.toml** is an optional TOML configuration file passed to **`rooster build --config`**. It controls archive compression, host-only vs. universal module selection, firmware bundling, early networking, SSH remote LUKS unlocking, *dm-verity*, LVM2, software RAID, Clevis NBDE, emergency shell recovery, extra mounts, and pre-**switch_root** hooks.

Every field is optional and defaults to the value shown below. Command-line flags passed to **`rooster build`** override scalar options or append to list options from the file.

## TOP-LEVEL OPTIONS

- **`compression`** *= "zstd"*

  CPIO archive compression algorithm: **"zstd"**, **"gzip"**, or **"none"**.

- **`universal`** *= false*

  When **true**, bundle all boot-relevant storage, filesystem, and input drivers instead of restricting to host-detected modules.

- **`init_bin`** *= "/path/to/rooster-init"*

  Optional path to the **rooster-init** binary to embed as */init*. Overridden by **`--init-bin`**.

- **`modules`** *= []*

  Array of additional module names to include. Prefix a module name with **`-`** (for example **"-nouveau"**) to exclude it.

- **`modules_force_load`** *= []*

  Array of module names loaded unconditionally early during **rooster-init** startup.

- **`mount_timeout_secs`** *= 10*

  Timeout in seconds when waiting for root and configured block devices.

- **`extra_files`** *= []*

  Array of extra files to embed into the archive, each formatted as *"<path>"* or *"<host_path>:<archive_path>"*.

- **`bundle_firmware`** *= false*

  When **true**, automatically bundle firmware blobs referenced in included modules' *.modinfo* sections.

- **`firmware`** *= []*

  Array of firmware paths or glob patterns relative to the firmware directory (for example *"rtl_nic/rtl8168h-2.fw"*). Prefix an entry with **`-`** (for example *"-amdgpu/\*"*) to exclude matching blobs.

- **`debug`** *= false*

  Enable verbose debug logging inside **rooster-init** to */dev/kmsg*.

- **`override_hooks`** *= []*

  Array of hook overrides formatted as *"<name>=<hook_spec>"*, replacing a matching named hook in *pre_switch_root_hooks* in place.

- **`disable_hooks`** *= []*

  Array of hook names to remove from *pre_switch_root_hooks*.

## EXTRA MOUNTS (`[[mounts]]`)

Each **[[mounts]]** table defines an additional filesystem mounted under */newroot* after mounting the root filesystem and before running *pre_switch_root_hooks*.

- **`source`**

  Source device or pseudo-filesystem specification (for example a block device path, *UUID=...*, *PARTLABEL=...*, *gpt-auto:var*, *tmpfs*, or a bind-mount source path).

- **`target`**

  Mount point relative to the new root (for example *"/var"*).

- **`fstype`**

  Optional filesystem type override (for example *"xfs"*).

- **`options`** *= []*

  Array of mount options (for example *["noatime"]*).

- **`required`** *= true*

  When **true**, a failure to mount this entry aborts boot (or drops to the emergency shell if enabled). Set to **false** for optional mounts.

## PRE-SWITCH-ROOT HOOKS (`pre_switch_root_hooks`)

*pre_switch_root_hooks* runs in exact declared order after mounting */* and all **[[mounts]]** entries, immediately before **switch_root**. Entries may be string shorthands, inline tables (**{ ... }**) when mixing strings and structured actions in the same array, or **[[pre_switch_root_hooks]]** tables.

### Shorthand Hook Strings

- *"/path/to/hook"*

  Copy a host executable into the initramfs and execute it before **switch_root**.

- *"/host/path:usr/libexec/hook"*

  Copy a host executable to a specific archive path inside the initramfs and execute it.

- *"initramfs:/usr/libexec/hook"*

  Execute an existing binary already present inside the initramfs image.

- *"builtin:etc-overlay"*

  Built-in shorthand that expands to a *tmpfs*-backed overlay mount on */etc* with options *mode=0755,size=64m* and automatically bundles *overlay.ko*.

### Structured Hook Actions

Every structured hook supports an optional **name** field used by *override_hooks* and *disable_hooks*. When omitted, the default name is the action type (**tmpfiles**, **mount**, or **exec**) or the basename/built-in name of a shorthand string.

- **`action = "tmpfiles"`**

  Create directories, files, symlinks, or adjust permissions using **tmpfiles.d**(5)-style entries.

  - **`when_mounted`**

    Optional target path (for example *"/var"*); skip this hook if that path is not currently mounted under */newroot*.

  - **`entries`**

    Array of strings formatted as *<type> <path> [mode] [uid] [gid] [age] [arg]*. Supported types are **d** (directory), **f** (non-clobbering file creation when missing or empty), **L** (symlink; requires non-empty *arg*), and **z** (adjust mode/ownership). UID and GID accept **`-`**, **root**, or numeric IDs; *age* must be **`-`** or omitted. File contents in *arg* expand **%random_uuid_hex** and **%random_uuid** tokens.

- **`action = "mount"`**

  Mount a filesystem or bind mount under */newroot*.

  - **`what`**

    Source path, device, or filesystem identifier (for example *"overlay"* or *"/var/lib/iota/machine-id"*).

  - **`where`**

    Mount target path (for example *"/etc"* or *"/etc/machine-id"*).

  - **`type`**

    Optional filesystem type such as **"overlay"**, **"bind"**, or **"tmpfs"**. For *type =* **"overlay"**, omitting *upperdir=* and *workdir=* from *options* automatically provisions a backing *tmpfs* using any *size=* and *mode=* from *options* (defaulting to *mode=0755,size=64m*).

  - **`options`**

    Comma-separated string or array of strings.

  - **`directory_mode`**

    Optional octal mode string for creating missing mount directories.

  - **`when_mounted`**

    Optional mount point required before running this hook.

  - **`only_if_exists`** *= false*

    Skip the mount if the source path does not exist.

  - **`only_if_nonempty`** *= false*

    Skip the mount if the source file or directory is missing or empty.

- **`action = "exec"`**

  Execute a program inside the initramfs environment or chrooted inside */newroot*.

  - **`program`**

    Executable path.

  - **`args`** *= []*

    Array of command-line arguments passed to *program*.

  - **`chroot`** *= false*

    When **true**, execute *program* inside */newroot* without bundling the binary from the host.

  - **`when_mounted`**

    Optional mount point required before running this hook.

  - **`require_files`** *= []*

    Array of paths that must exist before execution.

  - **`skip_if_missing`** *= false*

    When **true**, skip the hook silently instead of failing if *program* or any path in *require_files* is missing.

  - **`marker_file`**

    Optional path created on success; if this marker already exists, the hook is skipped.

  - **`ignore_errors`** *= false*

    When **true**, log non-zero exit status without aborting boot.

## SUBSYSTEM SECTIONS

### `[features]`

- **`lvm`** *= false*

  Bundle LVM2 device-mapper modules and enable pure-Rust LVM2 volume assembly.

- **`mdraid`** *= false*

  Bundle Linux software RAID (**md**) modules and enable *mdraid* assembly.

- **`clevis`** *= false*

  Enable Clevis Tang (NBDE) automatic LUKS1/LUKS2 unlocking over HTTP/1.1.

### `[emergency_shell]`

Presence of this section enables bundling **busybox** and dropping into a recovery shell on boot failure.

- **`enable`** *= true*

  Defaults to **true** when **`[emergency_shell]`** is present; set to **false** to disable without removing the section.

- **`busybox`**

  Optional host path to the **busybox** binary.

### `[network]`

- **`enable`** *= false*

  Include network drivers and bring up early IPv4 networking.

- **`dhcp`** *= true*

  Use DHCPv4 when *static_ip* is not set.

- **`interface`**

  Optional network interface name (for example *"eth0"*).

- **`static_ip`**

  Optional static IPv4 CIDR address (for example *"192.168.1.50/24"*).

- **`gateway`**

  Optional static IPv4 default gateway.

- **`timeout_secs`** *= 15*

  Timeout in seconds for link-up and DHCPv4 configuration.

- **`teardown`** *= true*

  Tear down the early-boot network interface (flush IPv4 and clear `IFF_UP`) before `switch_root`. Set to `false` to leave the interface up and configured for real-root network managers such as `systemd-networkd`.

### `[ssh]`

- **`enable`** *= false*

  Start the pure-Rust SSH-2.0 remote LUKS unlock server during boot.

- **`port`** *= 22*

  TCP listening port.

- **`authorized_keys`**

  Primary *authorized_keys* source: host path, *initramfs:<path>*, or external device file such as *"gpt-auto:esp:/unlock/authorized_keys"* or *"PARTLABEL=esp:/unlock/authorized_keys"*.

- **`authorized_keys_files`** *= []*

  Additional *authorized_keys* sources.

- **`host_key`**

  Path to an OpenSSH private host key file. **ecdsa-sha2-nistp384** keys (**ssh-keygen -t ecdsa -b 384**) are recommended.

### `[verity]`

- **`enable`** *= false*

  Include *dm-verity* modules and enable verified read-only rootfs mounting.

- **`name`** *= "root"*

  Device-mapper target name for the verified root device.

- **`data_device`**

  Data block device specification (for example *"PARTLABEL=root"*).

- **`hash_device`**

  Hash tree block device specification (for example *"PARTLABEL=verity"*).

- **`root_hash`**

  Hexadecimal *dm-verity* root digest.

- **`root_hash_sig`**

  PKCS#7 root hash signature for *dm-verity-sig* (file path, *"base64:<b64>"*, or *"key:<desc>"*).

- **`hash_offset`**

  Byte offset of the *dm-verity* superblock/hash tree on *hash_device*.

- **`options`** *= []*

  Array of *dm-verity* options (for example *["ignore_corruption"]*).

## EXAMPLES

Full configuration example:

```toml
compression = "zstd"
universal = false
# init_bin = "/usr/local/lib/rooster/rooster-init-minimal"
modules = ["nvme", "ext4", "-nouveau"]
modules_force_load = ["ahci"]
mount_timeout_secs = 10
extra_files = ["/etc/modprobe.d/custom.conf:etc/modprobe.d/custom.conf"]
bundle_firmware = false
firmware = ["rtl_nic/rtl8168h-2.fw", "-amdgpu/*"]
debug = false

[[mounts]]
source = "gpt-auto:var"
target = "/var"
fstype = "xfs"
options = ["noatime"]
required = true

[features]
lvm = false
mdraid = false
clevis = false

# [emergency_shell]
# enable = false
# busybox = "/usr/bin/busybox"

[network]
enable = true
dhcp = true
# interface = "eth0"
# static_ip = "192.168.1.50/24"
# gateway = "192.168.1.1"
timeout_secs = 15
teardown = true

[ssh]
enable = true
port = 22
authorized_keys = "/root/.ssh/authorized_keys"
host_key = "/etc/ssh/ssh_host_ecdsa_key"

[verity]
enable = true
name = "root"
# data_device = "PARTLABEL=root"
# hash_device = "PARTLABEL=verity"
# root_hash = "<hex>"
# root_hash_sig = "/etc/rooster/root.p7s"
# hash_offset = 0
options = ["ignore_corruption"]
```

Pre-**switch_root** hooks mixing structured tables and built-in shorthands:

```toml
pre_switch_root_hooks = [
  { name = "var-tmpfiles", action = "tmpfiles", when_mounted = "/var", entries = [
    "d /var/lib/ssh 0700 - - -",
    "f /var/lib/iota/machine-id 0444 - - - %random_uuid_hex",
  ] },
  { name = "relabel-var", action = "exec", chroot = true, when_mounted = "/var",
    program = "/usr/sbin/setfiles",
    args = ["-m", "-F", "/etc/selinux/targeted/contexts/files/file_contexts", "/var"],
    require_files = ["/etc/selinux/targeted/contexts/files/file_contexts"],
    skip_if_missing = true, marker_file = "/var/.selinux-labeled" },
  "builtin:etc-overlay",
  { name = "bind-machine-id", action = "mount",
    what = "/var/lib/iota/machine-id", where = "/etc/machine-id",
    type = "bind", options = "bind", when_mounted = "/var", only_if_nonempty = true },
]
```

## SEE ALSO

[rooster(1)](rooster.1.md), [rooster.cmdline(7)](rooster.cmdline.7.md)
