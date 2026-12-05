#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
LUKS_UUID="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
LUKS_PARTUUID="11111111-2222-3333-4444-555555555555"
INNER_UUID="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
PASSPHRASE="rooster-test-pass"
DM_NAME="rooster_test_luks_$$"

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

# 2. Build inner ext4 rootfs image (30 MiB).
truncate -s 30M "$WORKDIR/part.ext4"
mkfs.ext4 -q -F -U "$INNER_UUID" -L rooster-inner -d "$WORKDIR/rootfs" "$WORKDIR/part.ext4"

# 3. Format 48 MiB LUKS2 container and write the ext4 payload inside it.
truncate -s 48M "$WORKDIR/luks.img"
printf '%s' "$PASSPHRASE" | cryptsetup luksFormat \
    --type luks2 \
    --batch-mode \
    --uuid "$LUKS_UUID" \
    --label "rooster-luks" \
    --pbkdf argon2id \
    --pbkdf-memory 32768 \
    --pbkdf-parallel 1 \
    --pbkdf-force-iterations 4 \
    --key-file - \
    "$WORKDIR/luks.img"

printf '%s' "$PASSPHRASE" | sudo cryptsetup open --type luks2 --key-file - "$WORKDIR/luks.img" "$DM_NAME"
sudo dd if="$WORKDIR/part.ext4" of="/dev/mapper/$DM_NAME" bs=1M conv=fsync status=none
sudo cryptsetup close "$DM_NAME"

# 4. Embed LUKS2 container into a 50 MiB GPT disk image.
truncate -s 50M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=98304, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$LUKS_PARTUUID, name="rooster-luks"
EOF
dd if="$WORKDIR/luks.img" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

# 5. Build universal initramfs with rooster.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

# 6. Boot QEMU for both rd.luks.name= and cryptdevice= cases.
KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

run_qemu_luks_case() {
    local label="$1"
    local append_cmdline="$2"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU LUKS2 boot test: $label ==="
    echo "cmdline: $append_cmdline"

    python3 - "$KIMAGE" "$WORKDIR/initramfs.img" "$WORKDIR/disk.img" "$append_cmdline" "$PASSPHRASE" "$log_file" "$KVM_ARGS" <<'PYEOF'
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
        if not sent_pass and b"Enter passphrase" in buf:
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
    sys.stderr.write(f"error: QEMU LUKS2 boot test failed. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)
PYEOF

    echo "=== Passed QEMU LUKS2 boot test: $label ==="
}

run_qemu_luks_case "luks2-rd-name" "console=ttyS0 rd.luks.name=$LUKS_UUID=cryptroot root=/dev/mapper/cryptroot rw rooster.debug panic=1"
run_qemu_luks_case "luks2-cryptdevice" "console=ttyS0 cryptdevice=PARTUUID=$LUKS_PARTUUID:cryptroot root=UUID=$INNER_UUID ro rooster.debug panic=1"

echo "All QEMU LUKS2 boot tests passed."
