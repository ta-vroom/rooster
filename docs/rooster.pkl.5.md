# rooster.pkl(5)
<!-- man: manual="File Formats" -->

## NAME

rooster.pkl - configuration file for the rooster initramfs generator

## SYNOPSIS

```sh
rooster build -o /boot/initramfs-rooster.img -c rooster.pkl
```

## DESCRIPTION

**rooster.pkl** is a Pkl configuration file passed to **`rooster build --config`**. It controls archive compression, host-only vs. universal module selection, firmware bundling, early networking, SSH remote LUKS unlocking, *dm-verity*, LVM2, software RAID, Clevis NBDE, emergency shell recovery, extra mounts, and pre-**switch_root** hooks.

## DISCOVERY AND INHERITANCE

**--config FILE** or **--profile NAME** selects one entry module. Otherwise Rooster uses */etc/rooster/rooster.pkl* if present, then **rooster:default**. Invalid or unreadable files stop the build. Build flags override scalar values or append to lists.

- **rooster:schema** loads */usr/share/rooster/Rooster.pkl*, which declares the settings and baseline values.
- **rooster:default** loads */usr/share/rooster/default.pkl*, which amends the schema and can set distribution policy.
- **rooster:profiles/NAME** looks in */etc/rooster/profiles/* and then */usr/share/rooster/profiles/* for *NAME.pkl*. Names may contain ASCII letters, digits, underscores and hyphens.

Each missing packaged module falls back to its embedded copy. Built-in profiles include **minimal** (schema defaults), **universal** (portable drivers) and **rescue** (universal with debug logging, a longer timeout and a BusyBox emergency shell).

Use **amends "rooster:default"** to inherit distribution settings explicitly. A standalone file without a parent uses baseline Rust defaults for omitted fields. A relative reference such as **amends "base.pkl"** in a local file resolves beside that file. Local modules must be *.pkl* files under the entry directory or either configuration directory. Remote modules and resource reads are disabled. Use only trusted configurations because build settings can include host files in the image.

Run **rooster config sources** to inspect inheritance and **rooster config show** to inspect the resulting values. The defaults below describe the baseline schema.

## TOP-LEVEL OPTIONS

- **`compression`** *= "zstd"*

  CPIO archive compression algorithm: **"zstd"**, **"gzip"**, or **"none"**.

- **`compression_level`** *= null*

  Optional compression level (1–19 for zstd, 0–9 for gzip).

- **`universal`** *= false*

  When **true**, bundle all boot-relevant storage, filesystem, and input drivers instead of restricting to host-detected modules.

- **`init_bin`** *= "/path/to/rooster-init"*

  Optional path to the **rooster-init** binary to embed as */init*. Overridden by **`--init-bin`**.

- **`modules`** *= List()*

  List of additional module names to include. Prefix a module name with **`-`** (for example **"-nouveau"**) to exclude it.

- **`modules_force_load`** *= List()*

  List of module names loaded unconditionally early during **rooster-init** startup. Independent modules may load concurrently. Rooster waits for all forced loads before continuing.

- **`mount_timeout_secs`** *= 10*

  Timeout in seconds when waiting for root and configured block devices.

- **`extra_files`** *= List()*

  List of extra files to embed into the archive, each formatted as *"<path>"* or *"<host_path>:<archive_path>"*.

- **`bundle_firmware`** *= false*

  When **true**, automatically bundle firmware blobs referenced in included modules' *.modinfo* sections.

- **`firmware`** *= List()*

  List of firmware paths or glob patterns relative to the firmware directory (for example *"rtl_nic/rtl8168h-2.fw"*). Prefix an entry with **`-`** (for example *"-amdgpu/\*"*) to exclude matching blobs.

- **`debug`** *= false*

  Enable verbose debug logging inside **rooster-init** to */dev/kmsg*.

- **`override_hooks`** *= List()*

  List of hook overrides formatted as *"<name>=<hook_spec>"*, replacing a matching named hook in *pre_switch_root_hooks* in place.

- **`disable_hooks`** *= List()*

  List of hook names to remove from *pre_switch_root_hooks*.

## EXTRA MOUNTS (`mounts`)

Each object in **mounts** defines an additional filesystem mounted under */newroot* after mounting the root filesystem and before running *pre_switch_root_hooks*.

- **`source`**

  Source device or pseudo-filesystem specification (for example a block device path, *UUID=...*, *PARTLABEL=...*, *gpt-auto:var*, *tmpfs*, or a bind-mount source path).

- **`target`**

  Mount point relative to the new root (for example *"/var"*).

- **`fstype`**

  Optional filesystem type override (for example *"xfs"*).

- **`options`** *= List()*

  List of mount options (for example *List("noatime")*).

- **`required`** *= true*

  When **true**, a failure to mount this entry aborts boot (or drops to the emergency shell if enabled). Set to **false** for optional mounts.

## PRE-SWITCH-ROOT HOOKS (`pre_switch_root_hooks`)

*pre_switch_root_hooks* runs in exact declared order after mounting */* and all **mounts** entries, immediately before **switch_root**. Use a **List** containing string shorthands, **new Dynamic** objects, or both.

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

    List of strings formatted as *<type> <path> [mode] [uid] [gid] [age] [arg]*. Supported types are **d** (directory), **f** (non-clobbering file creation when missing or empty), **L** (symlink; requires non-empty *arg*), and **z** (adjust mode/ownership). UID and GID accept **`-`**, **root**, or numeric IDs; *age* must be **`-`** or omitted. File contents in *arg* expand **%random_uuid_hex** and **%random_uuid** tokens.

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

  - **`args`** *= List()*

    List of command-line arguments passed to *program*.

  - **`chroot`** *= false*

    When **true**, execute *program* inside */newroot* without bundling the binary from the host.

  - **`when_mounted`**

    Optional mount point required before running this hook.

  - **`require_files`** *= List()*

    List of paths that must exist before execution.

  - **`skip_if_missing`** *= false*

    When **true**, skip the hook silently instead of failing if *program* or any path in *require_files* is missing.

  - **`marker_file`**

    Optional path created on success; if this marker already exists, the hook is skipped.

  - **`ignore_errors`** *= false*

    When **true**, log non-zero exit status without aborting boot.

## SUBSYSTEM SECTIONS

### `features`

- **`lvm`** *= false*

  Bundle LVM2 device-mapper modules and enable pure-Rust LVM2 volume assembly.

- **`mdraid`** *= false*

  Bundle Linux software RAID (**md**) modules and enable *mdraid* assembly.

- **`clevis`** *= false*

  Enable Clevis Tang (NBDE) automatic LUKS1/LUKS2 unlocking over HTTP/1.1.

### `emergency_shell`

Presence of this section enables bundling **busybox** and dropping into a recovery shell on boot failure.

- **`enable`** *= true*

  Defaults to **true** when **`emergency_shell`** is present; set to **false** to disable without removing the section.

- **`busybox`**

  Optional host path to the **busybox** binary.

### `network`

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

  Shared timeout in seconds for driver loading, interface discovery, link carrier and DHCPv4 configuration. Carrier detection uses up to five seconds of the remaining time.

- **`teardown`** *= true*

  Tear down the early-boot network interface (flush IPv4 and clear `IFF_UP`) before `switch_root`. Set to `false` to leave the interface up and configured for real-root network managers such as `systemd-networkd`.

### `ssh`

- **`enable`** *= false*

  Start the pure-Rust SSH-2.0 remote LUKS unlock server during boot.

- **`port`** *= 22*

  TCP listening port.

- **`authorized_keys`**

  Primary *authorized_keys* source: host path, *initramfs:<path>*, or external device file such as *"gpt-auto:esp:/unlock/authorized_keys"* or *"PARTLABEL=esp:/unlock/authorized_keys"*.

- **`authorized_keys_files`** *= List()*

  Additional *authorized_keys* sources.

- **`host_key`**

  Path to an OpenSSH private host key file. **ecdsa-sha2-nistp384** keys (**ssh-keygen -t ecdsa -b 384**) are recommended.

### `verity`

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

- **`options`** *= List()*

  List of *dm-verity* options (for example *List("ignore_corruption")*).

## EXAMPLES

Local configuration with an extra filesystem and pre-**switch_root** hooks:

```pkl
amends "rooster:default"

compression = "zstd"
modules = List("nvme", "ext4", "-nouveau")
bundle_firmware = true

features {
  lvm = true
}

mounts = List(new Dynamic {
  source = "gpt-auto:var"
  target = "/var"
  fstype = "xfs"
  options = List("noatime")
  required = true
})

pre_switch_root_hooks = List(
  new Dynamic {
    name = "var-tmpfiles"
    action = "tmpfiles"
    when_mounted = "/var"
    entries = List("d /var/lib/ssh 0700 - - -")
  },
  "builtin:etc-overlay"
)
```

A local file can also customize a shipped profile:

```pkl
amends "rooster:profiles/rescue"

network {
  enable = true
  timeout_secs = 20
}
ssh {
  enable = true
  authorized_keys = "/root/.ssh/authorized_keys"
}
```

## SEE ALSO

[rooster(1)](rooster.1.md), [rooster.cmdline(7)](rooster.cmdline.7.md)
