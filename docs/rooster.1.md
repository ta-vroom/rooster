# rooster(1)
<!-- man: manual="User Commands" -->

## NAME

rooster - fast, udev-less Linux initramfs generator and image utility

## SYNOPSIS

```text
rooster build -o PATH [OPTIONS]
rooster config {validate|show|sources} [-c PATH | --profile NAME]
rooster config init
rooster inspect IMAGE [--list]
rooster cat IMAGE PATH
rooster extract IMAGE [-o DIR] [--force] [-v] [PATH...]
```

## DESCRIPTION

**rooster** builds, inspects, reads, and unpacks compressed Linux initramfs images paired with the minimal PID 1 **rooster-init** binary.

When building an image, **rooster** detects the target kernel version, resolves module hard and soft dependencies, decompresses *.ko.gz*, *.ko.zst*, and *.ko.xz* kernel modules into uncompressed *.ko* files inside an SVR4 portable *newc* CPIO archive, optionally bundles firmware blobs, writes */etc/rooster.init.json* with the compiled configuration, and compresses the resulting archive.

## SUBCOMMANDS

### config

**validate** checks Pkl evaluation, deserialization and hook selection without building an image. It does not check host files or kernel modules. **show** prints the settings before build flags as JSON (compact with **--json**). **sources** lists loaded modules. **init** creates */etc/rooster/rooster.pkl* without overwriting an existing file.

### build

- **`--profile`** *NAME*

  Use a named profile instead of discovery. Mutually exclusive with **--config**. See [rooster.pkl(5)](rooster.pkl.5.md).

Build a compressed initramfs image.

- **`-o`**, **`--output`** *PATH*

  Output initramfs image path (required). Rooster stages each image in the destination directory and renames it into place after finishing compression. A failed build leaves an existing image intact. Use a regular file as the destination. Rooster rejects symlinks and creates the replacement with owner-only permissions on Unix filesystems.

- **`--fallback-output`** *PATH*

  Write a supplemental archive containing the additional modules and firmware for universal boot and any changed module indexes. Load it last, only for fallback. Requires host-specific selection, including in the Pkl configuration.

- **`--common-output`** *PATH*

  Move */init*, configuration, bundled tools, hooks and bundled credentials to a shared archive. Load it first. Kernel module indexes, modules and **--extra-file** payloads stay in **--output**.

- **`--firmware-output`** *PATH*

  Move normal boot firmware to a shared archive. Select firmware with **--bundle-firmware**, **--add-firmware** or Pkl. With no selected firmware the archive is empty. Fallback-only firmware stays in **--fallback-output**.

- **`--kernel`** *VERSION*

  Target kernel version. Defaults to the currently running kernel (**uname**(2) release).

- **`--modules-dir`** *DIR*

  Override the kernel modules directory (defaults to */usr/lib/modules/<kernel>*).

- **`--init-bin`** *PATH*

  Path to the **rooster-init** binary to embed as */init*. Resolution order: **`--init-bin`**, then *init_bin* from the Pkl configuration file, then a sibling **rooster-init** next to the **rooster** executable, then */usr/lib/rooster/rooster-init*, and finally **rooster-init** in **PATH**.

- **`-c`**, **`--config`** *PATH*

  Path to a Pkl configuration file (see [rooster.pkl(5)](rooster.pkl.5.md)). Command-line flags override or extend settings loaded from the configuration file.

- **`--compression`** *ALGO*

  Archive compression algorithm: **zstd** (default), **gzip**, or **none**.

- **`--universal`**

  Include all boot-relevant storage, filesystem, and input drivers rather than scanning only host-specific *sysfs* *modalias* entries and loaded modules.

- **`--add-module`** *MOD*

  Include an extra kernel module (repeatable). Prefix a module name with **`-`** to exclude it.

- **`--force-load`** *MOD*

  Force-load a module unconditionally early during **rooster-init** startup (repeatable). Independent modules may load concurrently. Rooster waits for all forced loads before continuing.

- **`--extra-file`** *SPEC*

  Include an extra file in the archive (repeatable). *SPEC* may be *<path>* (preserving its path relative to root) or *<host_path>:<archive_path>*. Rooster streams the file into the archive. The first mapping for a destination wins. Each file must fit the newc size limit of 4 GiB minus one byte.

- **`--debug`**

  Enable verbose debug logging inside **rooster-init** to */dev/kmsg* (with fallback to *stderr*).

- **`--enable-network`**

  Include network drivers and enable early IPv4/DHCPv4 network bring-up.

- **`--ssh-authorized-keys`** *SPEC*

  SSH *authorized_keys* source (repeatable; implies **`--enable-network`** and enables SSH unlock). *SPEC* may be a host file path, *initramfs:<path>*, or an external device path such as *gpt-auto:esp:/unlock/authorized_keys* or *PARTLABEL=esp:/unlock/authorized_keys*.

- **`--ssh-host-key`** *PATH*

  Path to an OpenSSH private host key file for the initramfs SSH-2.0 unlock server. **ecdsa-sha2-nistp384** keys are recommended.

- **`--ssh-port`** *PORT*

  TCP listening port for the initramfs SSH unlock server (default **22**).

- **`--enable-verity`**

  Include *dm-verity* kernel modules and enable verified read-only rootfs support.

- **`--verity-root-hash-sig`** *SPEC*

  PKCS#7 root hash signature for *dm-verity-sig* (implies **`--enable-verity`**). *SPEC* may be a file path, *base64:<b64>*, or *key:<desc>*.

- **`--firmware-dir`** *DIR*

  Override the host firmware directory (defaults to */lib/firmware* and */usr/lib/firmware*).

- **`--add-firmware`** *GLOB*

  Include extra firmware path or glob pattern relative to the firmware directory (repeatable). Prefix with **`-`** to exclude matching firmware.

- **`--bundle-firmware`**

  Automatically bundle firmware blobs referenced in included modules' *.modinfo* sections.

- **`--no-firmware`**

  Disable automatic firmware bundling from *.modinfo* (overrides *bundle_firmware = true* in config).

- **`--enable-lvm`**

  Include LVM2 device-mapper modules and enable pure-Rust LVM2 volume assembly.

- **`--enable-mdraid`**

  Include Linux software RAID (**md**) modules and enable *mdraid* assembly.

- **`--enable-clevis`**

  Enable Clevis Tang (NBDE) automatic LUKS1/LUKS2 unlocking (implies **`--enable-network`**).

- **`--enable-emergency-shell`**

  Bundle **busybox** and drop into an emergency recovery shell on boot failure.

- **`--busybox`** *PATH*

  Path to the **busybox** binary for the emergency shell (implies **`--enable-emergency-shell`**).

- **`--mount`** *SPEC*

  Add an extra filesystem mount after mounting the root filesystem (repeatable). Format: *<source>:<target>[:<fstype>[:<options>]]*.

- **`--pre-switch-root-hook`** *SPEC*

  Add a hook to run after mounting */* and configured extra mounts, right before **switch_root** (repeatable). *SPEC* may be *<host_path>*, *<host_path>:<archive_path>*, *initramfs:<path>*, or *builtin:<name>* (such as *builtin:etc-overlay*). See [rooster.pkl(5)](rooster.pkl.5.md) for structured hook definitions.

- **`--override-hook`** *NAME=SPEC*

  Replace a named pre-switch-root hook in place with a custom script/binary or another *builtin:<name>* specification (repeatable).

- **`--disable-hook`** *NAME*

  Remove a named pre-switch-root hook from the configuration (repeatable).

### inspect

Inspect an existing initramfs image, printing archive compression, file and uncompressed CPIO sizes, entry/module/firmware counts, embedded **rooster-init** feature flags, and embedded */etc/rooster.init.json* settings.

- **`--list`**

  Print every entry inside the CPIO archive with its mode, byte size, and archive path.

### cat

Print the raw contents of a file inside an initramfs image to standard output.

- *IMAGE*

  Path to the initramfs image.

- *PATH*

  File path inside the archive (for example *etc/rooster.init.json*).

### extract

Unpack an initramfs image into a directory.

- **`-o`**, **`-C`**, **`--output`** *DIR*

  Destination directory to extract into (defaults to *.*).

- *PATH...*

  Optional specific file or directory paths inside the archive to extract. Extracts the entire archive if omitted.

- **`--force`**

  Overwrite existing files in the destination directory.

- **`-v`**, **`--verbose`**

  Print each extracted entry path.

## LAYERED IMAGES

Each output is a complete CPIO archive using the selected compression. Inspect each file separately. Use distinct output paths. Omit any optional output to keep its normal boot contents in **--output**.

```sh
rooster build --kernel "$KVER" -o "modules-$KVER.img" \
  --common-output common.img --bundle-firmware \
  --firmware-output firmware.img --fallback-output "fallback-$KVER.img"
```

For a Boot Loader Specification Type 1 entry, list the archives in this order, substituting the installed kernel version for VERSION. Use the last line only in the fallback entry.

```text
linux /vmlinuz-VERSION
initrd /common.img
initrd /modules-VERSION.img
initrd /firmware.img
initrd /fallback-VERSION.img
```

Build normal and fallback together for each kernel. The fallback depends on the corresponding normal files. It cannot recover from missing or damaged normal files. Use new versioned paths for updates and switch boot entries after the complete set is ready. Publication is atomic per file only.

Reuse the common or firmware path across kernels when the generated archive is byte-identical. If the bytes differ, including after a compression change, the build fails to protect existing entries. Choose a new path for the changed archive. Protect shared images like the original initramfs, since they can include SSH host keys and other sensitive files.

## ROOSTER-INIT FEATURES

By default, **rooster-init** compiles with all optional subsystems enabled. Smaller or more restricted binaries can be built with Cargo using **`--no-default-features`** and a subset of the following feature flags:

- **`luks2`**

  LUKS1/LUKS2 and *dm-crypt* volume unlocking (Argon2id/Argon2i/PBKDF2, AES-XTS, AES-CBC, keyfiles, detached headers).

- **`argon2-parallel`**

  Multi-threaded Argon2id/Argon2i key derivation (implies **luks2**; enabled by default).

- **`tpm2`**

  TPM2.0 (**systemd-tpm2**) auto-unlock over */dev/tpmrm0* (implies **luks2**).

- **`fido2`**

  FIDO2 (**systemd-fido2**) CTAP2/CTAPHID *hmac-secret* unlock over */dev/hidraw\** (implies **luks2**).

- **`clevis`**

  Clevis Tang (NBDE) auto-unlock for LUKS1 (LUKSMeta) and LUKS2 tokens (implies **net** and **luks2**).

- **`net`**

  Early IPv4 / DHCPv4 network bring-up (**ip=**; implied by **ssh** or **clevis**).

- **`ssh`**

  Initramfs SSH-2.0 server for remote LUKS1/LUKS2 unlock (implies **net**).

- **`verity`**

  *dm-verity* verified read-only rootfs mounting.

- **`lvm`**

  Pure-Rust LVM2 volume group and logical volume assembly via */dev/mapper/control*.

- **`mdraid`**

  Pure-Rust Linux software RAID (**md** v1.x) array assembly.

Each **rooster-init** binary embeds its compiled-in feature list. Inspect it on the host with **`rooster-init --features`** or inside an existing image with **`rooster inspect`**. During **`rooster build`**, **rooster** verifies that the selected *init_bin* provides every feature required by the generator configuration.

## EXAMPLES

Build a host-only image for the running kernel:

```sh
rooster build \
  --output /boot/initramfs-rooster.img \
  --init-bin /usr/lib/rooster/rooster-init
```

Build an image from a Pkl configuration file:

```sh
rooster build --output /boot/initramfs-rooster.img --config /etc/rooster/rooster.pkl
```

Inspect an image and read its embedded init configuration:

```sh
rooster inspect /boot/initramfs-rooster.img --list
rooster cat /boot/initramfs-rooster.img etc/rooster.init.json
```

Extract specific paths from an image:

```sh
rooster extract /boot/initramfs-rooster.img -o /tmp/unpacked etc/rooster.init.json usr/lib/modules
```

## FILES

- */usr/lib/rooster/rooster-init*

  Default system fallback path for the **rooster-init** binary.

- *etc/rooster.init.json*

  Generated init configuration embedded inside the initramfs CPIO archive.

## EXIT STATUS

**rooster** exits **0** on success and non-zero if an invalid argument, configuration error, or I/O error occurs.

## SEE ALSO

[rooster.pkl(5)](rooster.pkl.5.md), [rooster.cmdline(7)](rooster.cmdline.7.md)
