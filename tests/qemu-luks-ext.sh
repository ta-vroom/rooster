#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
LUKS1_UUID="11111111-2222-4333-8444-555555555555"
LUKS1_PARTUUID="11111111-aaaa-4333-8444-555555555555"
LUKS2_DET_UUID="22222222-3333-4444-8555-666666666666"
LUKS2_CLEVIS_UUID="33333333-4444-4555-8666-777777777777"
INNER_UUID="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
PASSPHRASE="rooster-ext-pass"
CLEVIS_PASS="rooster-clevis-tang-secret"
DM_NAME="rooster_test_luks_ext_$$"

if [[ ! -x "$ROOSTER_BIN" ]]; then
    echo "error: ROOSTER_BIN not found or not executable: $ROOSTER_BIN" >&2
    exit 1
fi

if [[ ! -f "$ROOSTER_INIT_BIN" ]]; then
    echo "error: ROOSTER_INIT_BIN not found: $ROOSTER_INIT_BIN" >&2
    exit 1
fi

find_kernel() {
    if [[ -n "${KERNEL_IMAGE:-}" ]]; then
        if [[ ! -r "$KERNEL_IMAGE" ]]; then
            echo "error: KERNEL_IMAGE is not readable: $KERNEL_IMAGE" >&2
            exit 1
        fi
        local kver="${KERNEL_VERSION:-${KERNEL_IMAGE##*/vmlinuz-}}"
        echo "$KERNEL_IMAGE|$kver"
        return 0
    fi

    local cand kver
    while IFS= read -r cand; do
        [[ -r "$cand" ]] || continue
        kver="${cand##*/vmlinuz-}"
        if [[ -d "/lib/modules/$kver" || -d "/usr/lib/modules/$kver" ]]; then
            echo "$cand|$kver"
            return 0
        fi
    done < <(ls -1t /boot/vmlinuz-* 2>/dev/null || true)

    echo "error: no readable /boot/vmlinuz-* with matching modules directory found" >&2
    exit 1
}

IFS='|' read -r KIMAGE KVER < <(find_kernel)
echo "Using kernel=$KIMAGE (version=$KVER)"

WORKDIR="$(mktemp -d)"
cleanup() {
    if [[ -e "/dev/mapper/$DM_NAME" ]]; then
        sudo cryptsetup close "$DM_NAME" >/dev/null 2>&1 || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# 1. Build a minimal static Rust /sbin/init binary that verifies boot and powers off QEMU.
cat > "$WORKDIR/test_init.rs" <<'EOF'
use std::fs;
use std::io::{self, Write};

const RB_POWER_OFF: i32 = 0x4321_fedc;

unsafe extern "C" {
    fn sync();
    fn reboot(cmd: i32) -> i32;
}

fn emit(s: &str) {
    let mut out = io::stdout();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
    let mut err = io::stderr();
    let _ = err.write_all(s.as_bytes());
    let _ = err.flush();
}

fn main() {
    emit("\nROOSTER_BOOT_OK\n");

    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        emit(&format!("CMDLINE: {cmdline}\n"));
    }

    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
}
EOF

mkdir -p "$WORKDIR/rootfs/sbin" "$WORKDIR/rootfs/dev" "$WORKDIR/rootfs/proc" "$WORKDIR/rootfs/sys" "$WORKDIR/rootfs/run"

rustc \
    --edition 2024 \
    --target x86_64-unknown-linux-musl \
    -C opt-level=z \
    -C panic=abort \
    -C strip=symbols \
    -C target-feature=+crt-static \
    -o "$WORKDIR/rootfs/sbin/init" \
    "$WORKDIR/test_init.rs"
chmod 0755 "$WORKDIR/rootfs/sbin/init"

# 2. Build inner ext4 rootfs image (24 MiB).
truncate -s 24M "$WORKDIR/part.ext4"
mkfs.ext4 -q -F -U "$INNER_UUID" -L rooster-inner -d "$WORKDIR/rootfs" "$WORKDIR/part.ext4"

# 3. Create binary keyfile + external key partition (8 MiB ext4 containing /root.key).
head -c 64 /dev/urandom > "$WORKDIR/root.key"
chmod 0600 "$WORKDIR/root.key"
mkdir -p "$WORKDIR/keypart_fs"
cp "$WORKDIR/root.key" "$WORKDIR/keypart_fs/root.key"
truncate -s 8M "$WORKDIR/keypart.ext4"
mkfs.ext4 -q -F -L rooster-keys -d "$WORKDIR/keypart_fs" "$WORKDIR/keypart.ext4"

# 4. Build LUKS1 container with passphrase (slot 0) and binary keyfile (slot 1).
truncate -s 32M "$WORKDIR/luks1.img"
printf '%s' "$PASSPHRASE" | cryptsetup luksFormat \
    --type luks1 \
    --batch-mode \
    --uuid "$LUKS1_UUID" \
    --cipher aes-cbc-essiv:sha256 \
    --hash sha256 \
    --pbkdf-force-iterations 1000 \
    --key-file - \
    "$WORKDIR/luks1.img"
printf '%s' "$PASSPHRASE" | cryptsetup luksAddKey \
    --type luks1 \
    --batch-mode \
    --pbkdf-force-iterations 1000 \
    --key-file - \
    "$WORKDIR/luks1.img" \
    "$WORKDIR/root.key"

printf '%s' "$PASSPHRASE" | sudo cryptsetup open --type luks1 --key-file - "$WORKDIR/luks1.img" "$DM_NAME"
sudo dd if="$WORKDIR/part.ext4" of="/dev/mapper/$DM_NAME" bs=1M conv=fsync status=none
sudo cryptsetup close "$DM_NAME"

truncate -s 36M "$WORKDIR/disk_luks1.img"
sfdisk --quiet "$WORKDIR/disk_luks1.img" <<EOF
label: gpt
start=2048, size=65536, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$LUKS1_PARTUUID, name="rooster-luks1"
EOF
dd if="$WORKDIR/luks1.img" of="$WORKDIR/disk_luks1.img" bs=512 seek=2048 conv=notrunc status=none

# 5. Build LUKS2 detached-header setup:
#    Partition 1 ("encdata"): 24 MiB raw encrypted payload
#    Partition 2 ("lukshdr"): 16 MiB detached LUKS2 header
#    Partition 3 ("keypart"): 8 MiB ext4 filesystem holding /root.key
truncate -s 24M "$WORKDIR/det_data.img"
truncate -s 16M "$WORKDIR/det_hdr.img"
cryptsetup luksFormat \
    --type luks2 \
    --batch-mode \
    --uuid "$LUKS2_DET_UUID" \
    --pbkdf argon2id \
    --pbkdf-memory 32768 \
    --pbkdf-parallel 1 \
    --pbkdf-force-iterations 4 \
    --header "$WORKDIR/det_hdr.img" \
    --key-file "$WORKDIR/root.key" \
    "$WORKDIR/det_data.img"

sudo cryptsetup open --type luks2 --header "$WORKDIR/det_hdr.img" --key-file "$WORKDIR/root.key" "$WORKDIR/det_data.img" "$DM_NAME"
sudo dd if="$WORKDIR/part.ext4" of="/dev/mapper/$DM_NAME" bs=1M conv=fsync status=none
sudo cryptsetup close "$DM_NAME"

truncate -s 52M "$WORKDIR/disk_detached.img"
sfdisk --quiet "$WORKDIR/disk_detached.img" <<EOF
label: gpt
start=2048, size=49152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="encdata"
start=51200, size=32768, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="lukshdr"
start=83968, size=16384, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="keypart"
EOF
dd if="$WORKDIR/det_data.img" of="$WORKDIR/disk_detached.img" bs=512 seek=2048 conv=notrunc status=none
dd if="$WORKDIR/det_hdr.img" of="$WORKDIR/disk_detached.img" bs=512 seek=51200 conv=notrunc status=none
dd if="$WORKDIR/keypart.ext4" of="$WORKDIR/disk_detached.img" bs=512 seek=83968 conv=notrunc status=none

# 6. Build LUKS2 container for Clevis Tang boot test (token imported via Python).
truncate -s 40M "$WORKDIR/clevis.img"
printf '%s' "$CLEVIS_PASS" | cryptsetup luksFormat \
    --type luks2 \
    --batch-mode \
    --uuid "$LUKS2_CLEVIS_UUID" \
    --pbkdf argon2id \
    --pbkdf-memory 32768 \
    --pbkdf-parallel 1 \
    --pbkdf-force-iterations 4 \
    --key-file - \
    "$WORKDIR/clevis.img"

printf '%s' "$CLEVIS_PASS" | sudo cryptsetup open --type luks2 --key-file - "$WORKDIR/clevis.img" "$DM_NAME"
sudo dd if="$WORKDIR/part.ext4" of="/dev/mapper/$DM_NAME" bs=1M conv=fsync status=none
sudo cryptsetup close "$DM_NAME"

truncate -s 44M "$WORKDIR/disk_clevis.img"
sfdisk --quiet "$WORKDIR/disk_clevis.img" <<EOF
label: gpt
start=2048, size=81920, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="rooster-clevis"
EOF
dd if="$WORKDIR/clevis.img" of="$WORKDIR/disk_clevis.img" bs=512 seek=2048 conv=notrunc status=none

# 7. Build universal initramfs images (one with bundled key/header, one with --enable-clevis).
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --extra-file "$WORKDIR/root.key:etc/keys/luks1.key" \
    --extra-file "$WORKDIR/det_hdr.img:etc/keys/luks2.hdr" \
    --output "$WORKDIR/initramfs-ext.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --enable-clevis \
    --output "$WORKDIR/initramfs-clevis.img" \
    --compression zstd \
    --debug

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

run_qemu_case() {
    local label="$1"
    local initrd="$2"
    local disk="$3"
    local append_cmdline="$4"
    local passphrase="${5:-}"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU extended LUKS test: $label ==="
    echo "cmdline: $append_cmdline"

    python3 - "$KIMAGE" "$initrd" "$disk" "$append_cmdline" "$passphrase" "$log_file" "$KVM_ARGS" <<'PYEOF'
import os
import select
import subprocess
import sys
import time

kimage, initrd, disk, cmdline, passphrase, log_file, kvm_arg = sys.argv[1:8]

cmd = ["qemu-system-x86_64"]
if kvm_arg:
    cmd.append(kvm_arg)
cmd.extend([
    "-cpu", "max",
    "-m", "1024M",
    "-kernel", kimage,
    "-initrd", initrd,
    "-drive", f"file={disk},format=raw,if=virtio",
    "-append", cmdline,
    "-nographic",
    "-no-reboot",
])

proc = subprocess.Popen(
    cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)

deadline = time.monotonic() + 120.0
buf = bytearray()
sent_pass = False
fd = proc.stdout.fileno()

while time.monotonic() < deadline:
    remaining = max(0.1, deadline - time.monotonic())
    rlist, _, _ = select.select([fd], [], [], min(1.0, remaining))
    if rlist:
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if passphrase and not sent_pass and b"Enter passphrase" in buf:
            proc.stdin.write((passphrase + "\n").encode("utf-8"))
            proc.stdin.flush()
            sent_pass = True
        if b"ROOSTER_BOOT_OK" in buf:
            break
    elif proc.poll() is not None:
        break

try:
    proc.wait(timeout=10)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()

with open(log_file, "wb") as f:
    f.write(buf)

if b"ROOSTER_BOOT_OK" not in buf:
    sys.stderr.write(f"error: QEMU test '{label}' failed. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)
PYEOF

    echo "=== Passed QEMU extended LUKS test: $label ==="
}

# Case 1: LUKS1 passphrase unlock
run_qemu_case "luks1-passphrase" \
    "$WORKDIR/initramfs-ext.img" \
    "$WORKDIR/disk_luks1.img" \
    "console=ttyS0 rd.luks.name=$LUKS1_UUID=cryptroot root=/dev/mapper/cryptroot rw rooster.debug panic=1" \
    "$PASSPHRASE"

# Case 2: LUKS1 bundled keyfile unlock
run_qemu_case "luks1-keyfile" \
    "$WORKDIR/initramfs-ext.img" \
    "$WORKDIR/disk_luks1.img" \
    "console=ttyS0 rd.luks.name=$LUKS1_UUID=cryptroot rd.luks.key=/etc/keys/luks1.key root=/dev/mapper/cryptroot ro rooster.debug panic=1"

# Case 3: LUKS2 detached header partition + external device keyfile
run_qemu_case "luks2-detached-partition-ext-keyfile" \
    "$WORKDIR/initramfs-ext.img" \
    "$WORKDIR/disk_detached.img" \
    "console=ttyS0 rd.luks.name=PARTLABEL=encdata=cryptroot rd.luks.options=header=PARTLABEL=lukshdr rd.luks.key=/root.key:PARTLABEL=keypart root=/dev/mapper/cryptroot ro rooster.debug panic=1"

# Case 4: LUKS2 detached header bundled in initramfs + external device keyfile
run_qemu_case "luks2-detached-initramfs-ext-keyfile" \
    "$WORKDIR/initramfs-ext.img" \
    "$WORKDIR/disk_detached.img" \
    "console=ttyS0 cryptdevice=PARTLABEL=encdata:cryptroot:header=/etc/keys/luks2.hdr rd.luks.key=/root.key:PARTLABEL=keypart root=UUID=$INNER_UUID ro rooster.debug panic=1"

# Case 5: LUKS2 Clevis Tang auto-unlock over QEMU SLIRP (10.0.2.2 -> host 127.0.0.1:<port>)
echo "=== Running QEMU Clevis Tang auto-unlock test ==="
python3 - "$KIMAGE" "$WORKDIR/initramfs-clevis.img" "$WORKDIR/clevis.img" "$WORKDIR/disk_clevis.img" "$LUKS2_CLEVIS_UUID" "$CLEVIS_PASS" "$WORKDIR/qemu-clevis.log" "$KVM_ARGS" <<'PYEOF'
import base64
import hashlib
import http.server
import json
import os
import select
import socketserver
import subprocess
import sys
import threading
import time

kimage, initrd, clevis_img, disk_clevis, luks_uuid, clevis_pass, log_file, kvm_arg = sys.argv[1:9]

# Minimal pure-Python NIST P-256 + AES-256-GCM to build Clevis JWE & serve Tang ECMR /rec/<kid>
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def pt_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def pt_mul(k, pt):
    res = None
    cur = pt
    while k:
        if k & 1:
            res = pt_add(res, cur)
        cur = pt_add(cur, cur)
        k >>= 1
    return res

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def b64u_dec(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))

# Pure-Python AES-256 block cipher + GCM
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

def xtime(a): return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)

def aes256_expand(key: bytes):
    w = [list(key[i:i+4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [SBOX[t[1]] ^ RCON[i // 8 - 1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
        elif i % 8 == 4:
            t = [SBOX[x] for x in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r*4:r*4+4], [])) for r in range(15)]

def aes256_enc_block(rks, blk: bytes) -> bytes:
    s = list(blk)
    s = [s[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [SBOX[x] for x in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 14:
            ns = [0]*16
            for c in range(4):
                a, b, d, e = s[c*4:c*4+4]
                t = a ^ b ^ d ^ e
                ns[c*4]   = a ^ t ^ xtime(a ^ b)
                ns[c*4+1] = b ^ t ^ xtime(b ^ d)
                ns[c*4+2] = d ^ t ^ xtime(d ^ e)
                ns[c*4+3] = e ^ t ^ xtime(e ^ a)
            s = ns
        s = [s[i] ^ rks[r][i] for i in range(16)]
    return bytes(s)

def gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xe1000000000000000000000000000000
    return z

def ghash(h_bytes: bytes, aad: bytes, ct: bytes) -> bytes:
    h = int.from_bytes(h_bytes, "big")
    state = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off:off+16].ljust(16, b"\x00")
            state = gf_mul(state ^ int.from_bytes(blk, "big"), h)
    len_blk = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    state = gf_mul(state ^ int.from_bytes(len_blk, "big"), h)
    return state.to_bytes(16, "big")

def aes256_gcm_enc(key: bytes, iv: bytes, aad: bytes, pt: bytes):
    rks = aes256_expand(key)
    h = aes256_enc_block(rks, b"\x00" * 16)
    j0 = iv + (1).to_bytes(4, "big")
    ct = bytearray()
    ctr = 2
    for off in range(0, len(pt), 16):
        ks = aes256_enc_block(rks, iv + ctr.to_bytes(4, "big"))
        chunk = pt[off:off+16]
        ct.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
        ctr += 1
    s = ghash(h, aad, bytes(ct))
    ej0 = aes256_enc_block(rks, j0)
    tag = bytes(a ^ b for a, b in zip(s, ej0))
    return bytes(ct), tag

d_s = 0xC88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433
sx, sy = pt_mul(d_s, (GX, GY))
sx_b64 = b64u(sx.to_bytes(32, "big"))
sy_b64 = b64u(sy.to_bytes(32, "big"))
canon = f'{{"crv":"P-256","kty":"EC","x":"{sx_b64}","y":"{sy_b64}"}}'.encode("utf-8")
kid = b64u(hashlib.sha256(canon).digest())

d_e = 0xC6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53
ex, ey = pt_mul(d_e, (GX, GY))
zx, _ = pt_mul(d_e, (sx, sy))
z_bytes = zx.to_bytes(32, "big")

kdf_in = (1).to_bytes(4, "big") + z_bytes + (7).to_bytes(4, "big") + b"A256GCM" + (0).to_bytes(8, "big") + (256).to_bytes(4, "big")
cek = hashlib.sha256(kdf_in).digest()

class TangHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != f"/rec/{kid}":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        xx = int.from_bytes(b64u_dec(req["x"]), "big")
        xy = int.from_bytes(b64u_dec(req["y"]), "big")
        yx, yy = pt_mul(d_s, (xx, xy))
        resp = json.dumps({
            "kty": "EC",
            "crv": "P-256",
            "x": b64u(yx.to_bytes(32, "big")),
            "y": b64u(yy.to_bytes(32, "big")),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/jwk+json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)
    def log_message(self, format, *args):
        pass

httpd = socketserver.TCPServer(("127.0.0.1", 0), TangHandler)
tang_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

adv_payload = {
    "keys": [{
        "kty": "EC",
        "crv": "P-256",
        "x": sx_b64,
        "y": sy_b64,
        "alg": "ECMR",
        "key_ops": ["deriveKey"],
    }]
}
protected = {
    "alg": "ECDH-ES",
    "enc": "A256GCM",
    "kid": kid,
    "epk": {
        "kty": "EC",
        "crv": "P-256",
        "x": b64u(ex.to_bytes(32, "big")),
        "y": b64u(ey.to_bytes(32, "big")),
    },
    "clevis": {
        "pin": "tang",
        "tang": {
            "url": f"http://10.0.2.2:{tang_port}",
            "adv": {
                "payload": b64u(json.dumps(adv_payload).encode("utf-8")),
                "signatures": [],
            },
        },
    },
}
protected_b64 = b64u(json.dumps(protected).encode("utf-8"))
iv = b"\x42" * 12
ct, tag = aes256_gcm_enc(cek, iv, protected_b64.encode("ascii"), clevis_pass.encode("utf-8"))

token_json = json.dumps({
    "type": "clevis",
    "keyslots": ["0"],
    "jwe": {
        "protected": protected_b64,
        "iv": b64u(iv),
        "ciphertext": b64u(ct),
        "tag": b64u(tag),
    },
})

subprocess.run(["cryptsetup", "token", "import", clevis_img], input=token_json.encode("utf-8"), check=True)
# Re-embed updated LUKS2 header into GPT disk image
subprocess.run(["dd", f"if={clevis_img}", f"of={disk_clevis}", "bs=512", "seek=2048", "conv=notrunc", "status=none"], check=True)

cmdline = f"console=ttyS0 ip=dhcp rd.luks.name={luks_uuid}=cryptroot root=/dev/mapper/cryptroot ro rooster.debug panic=1"
cmd = ["qemu-system-x86_64"]
if kvm_arg:
    cmd.append(kvm_arg)
cmd.extend([
    "-cpu", "max",
    "-m", "1024M",
    "-kernel", kimage,
    "-initrd", initrd,
    "-drive", f"file={disk_clevis},format=raw,if=virtio",
    "-netdev", "user,id=net0",
    "-device", "virtio-net-pci,netdev=net0",
    "-append", cmdline,
    "-nographic",
    "-no-reboot",
])

proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
deadline = time.monotonic() + 120.0
buf = bytearray()
fd = proc.stdout.fileno()

while time.monotonic() < deadline:
    remaining = max(0.1, deadline - time.monotonic())
    rlist, _, _ = select.select([fd], [], [], min(1.0, remaining))
    if rlist:
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if b"ROOSTER_BOOT_OK" in buf:
            break
    elif proc.poll() is not None:
        break

try:
    proc.wait(timeout=10)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()

httpd.shutdown()

with open(log_file, "wb") as f:
    f.write(buf)

if b"ROOSTER_BOOT_OK" not in buf:
    sys.stderr.write("error: QEMU Clevis Tang boot test failed. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)
PYEOF
echo "=== Passed QEMU Clevis Tang auto-unlock test ==="

echo "All extended QEMU LUKS tests passed."
