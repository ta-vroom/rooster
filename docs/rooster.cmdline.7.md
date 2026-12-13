# rooster.cmdline(7)
<!-- man: manual="Miscellaneous" -->

## NAME

rooster.cmdline - kernel command-line parameters recognized by rooster-init

## DESCRIPTION

**rooster-init** parses */proc/cmdline* at boot to locate and unlock the root filesystem, configure early networking, verify *dm-verity* images, assemble LVM2/MD RAID storage, mount extra filesystems, and control debugging or recovery behavior.

## ROOT FILESYSTEM AND BOOT

- **`root=`***<spec>*

  Root block device specification: device path (*/dev/nvme0n1p2*), *UUID=...*, *PARTUUID=...*, *LABEL=...*, *PARTLABEL=...*, *maj:min*, 4-hex *MMmm*, or *gpt-auto* (also used automatically when **`root=`** is omitted and GPT autodiscovery is enabled).

- **`rd.gpt.auto=0|1`**, **`systemd.gpt_auto=0|1`**, **`rooster.gpt_auto=0|1`**

  Enable (default **1**) or disable (**0**) Discoverable Partitions Spec GPT autodiscovery (*root*, *root-verity*, and *root-verity-sig* partitions) when **`root=`** is omitted or **`root=gpt-auto`**.

- **`rootfstype=`***<fs>*

  Override the probed root filesystem type (for example *ext4*, *btrfs*, or *xfs*).

- **`rootflags=`***<opts>*

  Comma-separated root filesystem mount flags or options.

- **`ro`**, **`rw`**

  Mount the root filesystem read-only (default) or read-write; the last flag on the command line wins.

- **`init=`***<path>*

  Path to the real init executable inside the root filesystem (default */sbin/init*).

- **`rootdelay=`***<secs>*

  Sleep for *secs* seconds before probing for the root block device.

## HIBERNATION RESUME

- **`resume=`***<spec>*

  Hibernation resume swap or suspend device (*UUID=...*, *PARTUUID=...*, *LABEL=...*, *PARTLABEL=...*, device path, or *maj:min*).

- **`resume_offset=`***<sectors>*

  Physical swapfile offset in pages/sectors written to */sys/power/resume_offset*.

- **`noresume`**

  Disable hibernation resume even when **`resume=`** is set.

## MODULES AND DEBUGGING

- **`rooster.debug`**, **`rd.debug`**

  Enable verbose debug logging to */dev/kmsg*.

- **`module_blacklist=`***<a,b>*, **`rd.driver.blacklist=`***<a,b>*

  Comma-separated list of kernel modules not to load.

- *`<mod>.<param>=<val>`*

  Module parameters passed directly to **finit_module**(2).

## LUKS1 / LUKS2 ENCRYPTION

- **`rd.luks.name=`***<spec>=<name>*

  Unlock a LUKS1 or LUKS2 device (*<uuid>*, *UUID=*, *PARTUUID=*, *LABEL=*, *PARTLABEL=*, or path) as */dev/mapper/<name>*.

- **`rd.luks.uuid=`***<uuid>*

  Unlock a LUKS1 or LUKS2 device by UUID as */dev/mapper/luks-<uuid>*.

- **`rd.luks.options=`***[<uuid>=]<opts>*

  Comma-separated LUKS1/LUKS2 *dm-crypt* options (*discard*/*allow-discards*, *no-read-workqueue*, *no-write-workqueue*, *header=<spec>*, *keyfile-offset=<bytes>*, *keyfile-size=<bytes>*).

- **`rd.luks.key=`***<path>[:<dev>[:<luksdev>]]*

  Unlock a LUKS1/LUKS2 volume using a keyfile inside the initramfs or on an external filesystem (*<dev>*).

- **`rd.luks.header=`***[<uuid>=]<spec>*

  Detached LUKS1/LUKS2 header (*<path>*, *rootfs:<path>*, *<path>:<dev>*, *<dev>:<fstype>:<path>*, or block device specification).

- **`cryptdevice=`***<spec>:<name>[:<opts>]*

  Unlock a LUKS1/LUKS2 device as */dev/mapper/<name>* with optional comma-separated *dm-crypt* options.

- **`cryptkey=`***rootfs:<path>* | *<dev>:<fstype>:<path>* | *<dev>:<offset>:<size>*

  Unlock a LUKS1/LUKS2 volume from an initramfs file, external filesystem file, or raw block-device slice.

- **`cryptheader=`***<spec>*

  Detached LUKS1/LUKS2 header applied to configured mappings.

- **`rd.luks.tpm2=0|1`**

  Enable (default **1**) or disable (**0**) TPM2 auto-unlock for LUKS2 *systemd-tpm2* tokens.

- **`rd.luks.fido2=0|1`**

  Enable (default **1**) or disable (**0**) FIDO2 unlock for LUKS2 *systemd-fido2* tokens.

- **`rd.luks.clevis=0|1`**

  Enable (default **1**) or disable (**0**) Clevis Tang (NBDE) auto-unlock for LUKS1/LUKS2 bindings.

## EARLY NETWORKING AND SSH UNLOCK

- **`ip=`***<spec>*

  Early IPv4 network configuration (active when SSH or Clevis is enabled): *off*/*none*, *dhcp* (*[<iface>:]dhcp*), *<ip>/<prefix>*, or *<client>:<server>:<gw>:<mask>:<host>:<dev>:<autoconf>*.

- **`rd.ssh=0|1`**, **`rooster.ssh=0|1`**

  Enable or disable the initramfs SSH-2.0 unlock server for LUKS1/LUKS2 roots (*mlkem768x25519-sha256* / *ecdh-sha2-nistp384* KEX, *ecdsa-sha2-nistp384* keys; deprecated 256-bit *ssh-ed25519*, *ecdsa-sha2-nistp256*, and *ecdh-sha2-nistp256* emit warnings).

- **`rd.ssh.port=`***<port>*, **`rooster.ssh.port=`***<port>*

  Override the SSH unlock server TCP listening port (default **22**).

- **`rd.ssh.authorized_keys=`***<spec>*, **`rooster.ssh.authorized_keys=`***<spec>*

  Additional SSH *authorized_keys* source at boot (initramfs path or external device file such as *gpt-auto:esp:/unlock/authorized_keys* or *PARTLABEL=esp:/unlock/authorized_keys*).

## DM-VERITY

- **`roothash=`***<hex>*

  *dm-verity* root digest. Forces a read-only verified mount and automatically pairs with GPT *root* and *root-verity* partitions when *gpt_auto* is enabled without implicitly attaching *root-verity-sig*.

- **`systemd.verity_root_hash_sig=`***<spec>*, **`verity.roothashsig=`***<spec>*, **`rooster.verity.roothashsig=`***<spec>*

  *dm-verity-sig* PKCS#7 root hash signature (*base64:<b64>*, *key:<desc>*, or path inside initramfs). GPT *root-verity-sig* JSON *{rootHash, signature}* partitions are auto-discovered only for zero-cmdline GPT auto-discovery when **`roothash=`** is omitted, not implicitly attached on **`roothash=`** boots.

- **`systemd.verity=0|1`**, **`rd.verity=0|1`**, **`rooster.verity=0|1`**

  Enable or disable *dm-verity* verification (including zero-cmdline GPT *root-verity* and *root-verity-sig* autodiscovery).

- **`systemd.verity_root_data=`***<spec>*, **`verity.datadev=`***<spec>*

  *dm-verity* data device specification (defaults to GPT *root* partition when *gpt_auto* is enabled).

- **`systemd.verity_root_hash=`***<spec>*, **`verity.hashdev=`***<spec>*

  *dm-verity* hash tree device specification (defaults to GPT *root-verity* sibling partition when *gpt_auto* is enabled).

- **`systemd.verity_root_options=`***<opts>*, **`verity.options=`***<opts>*

  Comma-separated *dm-verity* options (*ignore-corruption*, *restart-on-corruption*, *panic-on-corruption*, *ignore-zero-blocks*, *check-at-most-once*, *hash-offset=<bytes>*, *root-hash-signature=<spec>*, *root-hash-sig-key-desc=<desc>*).

- **`verity.name=`***<name>*, **`rooster.verity.name=`***<name>*

  Device-mapper target name for *dm-verity* (default **root**).

- **`verity.hashoffset=`***<bytes>*

  Byte offset of the *dm-verity* superblock and hash tree on the hash device.

## LVM2 AND MD RAID

- **`rd.lvm=0|1`**

  Enable (default **1**) or disable (**0**) LVM2 assembly.

- **`rd.lvm.vg=`***<vg>*

  Restrict LVM2 assembly to the specified volume group(s).

- **`rd.lvm.lv=`***<vg>/<lv>*

  Restrict LVM2 assembly to the specified logical volume(s).

- **`rd.md=0|1`**

  Enable (default **1**) or disable (**0**) Linux software RAID (**md**) assembly.

- **`rd.md.uuid=`***<uuid>*

  Restrict MD RAID assembly to the specified array UUID(s).

## EXTRA MOUNTS AND EMERGENCY SHELL

- **`rooster.mount=`***<spec>*, **`rd.mount=`***<spec>*

  Mount an additional filesystem under */newroot* after mounting root (*<source>:<target>[:<fstype>[:<options>]]*). *<source>* supports block specs including *gpt-auto:var*, pseudo-fs types such as *tmpfs* or *overlay*, and *bind* sources; *nofail* marks the mount optional.

- **`rd.shell`**, **`rd.shell=0|1`**, **`rooster.shell`**, **`rooster.shell=0|1`**

  Enable or disable dropping into the bundled emergency recovery shell on boot failure.

## SEE ALSO

[rooster(1)](rooster.1.md), [rooster.toml(5)](rooster.toml.5.md)
