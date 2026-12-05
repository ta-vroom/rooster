#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
LUKS_UUID="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
LUKS_PARTUUID="11111111-2222-3333-4444-555555555555"
INNER_UUID="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
PASSPHRASE="rooster-ssh-test-pass"
DM_NAME="rooster_test_ssh_luks_$$"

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

# 5. Generate SSH host key and client Ed25519 + ECDSA P-256 keys.
ssh-keygen -q -t ed25519 -N "" -f "$WORKDIR/ssh_host_ed25519_key"
ssh-keygen -q -t ed25519 -N "" -f "$WORKDIR/client_ed25519"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$WORKDIR/client_ecdsa"
cat "$WORKDIR/client_ed25519.pub" "$WORKDIR/client_ecdsa.pub" > "$WORKDIR/authorized_keys"

# 6. Build universal initramfs with network and SSH unlock enabled.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --enable-network \
    --ssh-authorized-keys "$WORKDIR/authorized_keys" \
    --ssh-host-key "$WORKDIR/ssh_host_ed25519_key" \
    --debug

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

run_qemu_ssh_case() {
    local label="$1"
    local append_cmdline="$2"
    local guest_port="$3"
    local client_key="$4"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU SSH unlock test: $label ==="
    echo "cmdline: $append_cmdline"

    python3 - "$KIMAGE" "$WORKDIR/initramfs.img" "$WORKDIR/disk.img" "$append_cmdline" "$guest_port" "$client_key" "$PASSPHRASE" "$log_file" "$KVM_ARGS" <<'PYEOF'
import os
import select
import socket
import subprocess
import sys
import time

kimage, initrd, disk, cmdline, guest_port, client_key, passphrase, log_file, kvm_arg = sys.argv[1:10]

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
host_port = sock.getsockname()[1]
sock.close()

cmd = ["qemu-system-x86_64"]
if kvm_arg:
    cmd.append(kvm_arg)
cmd.extend([
    "-cpu", "max",
    "-m", "1024M",
    "-kernel", kimage,
    "-initrd", initrd,
    "-drive", f"file={disk},format=raw,if=virtio",
    "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:{guest_port}",
    "-device", "virtio-net-pci,netdev=net0",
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
ssh_attempted = False
fd = proc.stdout.fileno()

def try_ssh_unlock():
    ssh_cmd = [
        "ssh",
        "-F", "/dev/null",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=5",
        "-p", str(host_port),
        "-i", client_key,
        "-T",
        "root@127.0.0.1",
    ]
    for _ in range(5):
        res = subprocess.run(
            ssh_cmd,
            input=(passphrase + "\n").encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        if res.returncode == 0 and b"Volume unlocked." in res.stdout:
            return
        time.sleep(0.5)
    raise RuntimeError(f"SSH unlock failed: rc={res.returncode}, stdout={res.stdout!r}, stderr={res.stderr!r}")

try:
    while time.monotonic() < deadline:
        remaining = max(0.1, deadline - time.monotonic())
        rlist, _, _ = select.select([fd], [], [], min(1.0, remaining))
        if rlist:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
            if not ssh_attempted and b"SSH unlock server listening" in buf:
                ssh_attempted = True
                try_ssh_unlock()
            if b"ROOSTER_BOOT_OK" in buf:
                break
        elif proc.poll() is not None:
            break
finally:
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

with open(log_file, "wb") as f:
    f.write(buf)

if b"ROOSTER_BOOT_OK" not in buf:
    sys.stderr.write("error: QEMU SSH unlock boot test failed. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)
PYEOF

    echo "=== Passed QEMU SSH unlock test: $label ==="
}

run_qemu_ssh_case \
    "ssh-dhcp-ed25519" \
    "console=ttyS0 ip=dhcp rd.luks.name=$LUKS_UUID=ssh-var-luks root=/dev/mapper/ssh-var-luks rw rooster.debug panic=1" \
    "22" \
    "$WORKDIR/client_ed25519"

run_qemu_ssh_case \
    "ssh-static-ecdsa" \
    "console=ttyS0 ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off rd.ssh.port=2222 rd.luks.name=$LUKS_UUID=ssh-var-luks root=/dev/mapper/ssh-var-luks ro rooster.debug panic=1" \
    "2222" \
    "$WORKDIR/client_ecdsa"

echo "All QEMU network & SSH unlock boot tests passed."
