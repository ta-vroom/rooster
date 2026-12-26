#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
FIXED_UUID="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FIXED_PARTUUID="11111111-2222-3333-4444-555555555555"

if [[ ! -x "$ROOSTER_BIN" ]]; then
    echo "error: ROOSTER_BIN not found or not executable: $ROOSTER_BIN" >&2
    exit 1
fi

if [[ ! -f "$ROOSTER_INIT_BIN" ]]; then
    echo "error: ROOSTER_INIT_BIN not found: $ROOSTER_INIT_BIN" >&2
    exit 1
fi

find_busybox() {
    if [[ -n "${BUSYBOX_BIN:-}" ]]; then
        if [[ ! -x "$BUSYBOX_BIN" ]]; then
            echo "error: BUSYBOX_BIN is not executable: $BUSYBOX_BIN" >&2
            exit 1
        fi
        echo "$BUSYBOX_BIN"
        return 0
    fi
    for cand in /usr/bin/busybox-static /bin/busybox-static /usr/lib/initcpio/busybox /usr/bin/busybox /bin/busybox; do
        if [[ -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done
    if command -v busybox-static >/dev/null 2>&1; then
        command -v busybox-static
        return 0
    fi
    if command -v busybox >/dev/null 2>&1; then
        command -v busybox
        return 0
    fi
    echo "error: busybox binary not found (install busybox-static/busybox or set BUSYBOX_BIN)" >&2
    exit 1
}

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

BUSYBOX_PATH="$(find_busybox)"
IFS='|' read -r KIMAGE KVER < <(find_kernel)
echo "Using kernel=$KIMAGE (version=$KVER), busybox=$BUSYBOX_PATH"

WORKDIR="$(mktemp -d)"
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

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

truncate -s 32M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=61440, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$FIXED_PARTUUID, name="rooster-root"
EOF

truncate -s 30M "$WORKDIR/part.ext4"
mkfs.ext4 -q -F -U "$FIXED_UUID" -L rooster-root -d "$WORKDIR/rootfs" "$WORKDIR/part.ext4"
dd if="$WORKDIR/part.ext4" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

cat > "$WORKDIR/rooster.pkl" <<'EOF'
amends "rooster:default"
mount_timeout_secs = 2
EOF

"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --config "$WORKDIR/rooster.pkl" \
    --force-load ext4 \
    --enable-emergency-shell \
    --busybox "$BUSYBOX_PATH" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

run_qemu_shell_case() {
    local mode="$1"
    local append_cmdline="$2"
    local log_file="$WORKDIR/qemu-${mode}.log"

    echo "=== Running QEMU emergency shell test: $mode ==="
    echo "cmdline: $append_cmdline"

    python3 - "$KIMAGE" "$WORKDIR/initramfs.img" "$WORKDIR/disk.img" "$append_cmdline" "$mode" "$log_file" "$KVM_ARGS" <<'PYEOF'
import os
import pty
import select
import subprocess
import sys
import termios
import time

kimage, initrd, disk, cmdline, mode, log_file, kvm_arg = sys.argv[1:8]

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

master_fd, slave_fd = pty.openpty()
attrs = termios.tcgetattr(slave_fd)
attrs[3] &= ~termios.ECHO
termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

proc = subprocess.Popen(
    cmd,
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    close_fds=True,
)
os.close(slave_fd)

deadline = time.monotonic() + 90.0
buf = bytearray()
sent_cmds = False
saw_boot_failed_at = None

try:
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        rlist, _, _ = select.select([master_fd], [], [], min(0.5, remaining))
        if rlist:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)

            if mode == "failure-shell":
                if not sent_cmds and b"(rooster-rescue) #" in buf:
                    os.write(master_fd, b"echo ROOSTER_SHELL_OK; ls /bin/busybox; poweroff -f\n")
                    sent_cmds = True
            elif mode == "manual-recovery":
                if not sent_cmds and b"(rooster-rescue) #" in buf:
                    os.write(master_fd, b"mount /dev/vda1 /newroot && exit\n")
                    sent_cmds = True
                if b"ROOSTER_BOOT_OK" in buf:
                    break
            elif mode == "rd-shell-disabled":
                if b"boot failed:" in buf and saw_boot_failed_at is None:
                    saw_boot_failed_at = time.monotonic()
                if saw_boot_failed_at is not None and time.monotonic() - saw_boot_failed_at >= 2.0:
                    proc.terminate()
                    break
        elif proc.poll() is not None:
            break
        elif mode == "rd-shell-disabled" and saw_boot_failed_at is not None:
            if time.monotonic() - saw_boot_failed_at >= 2.0:
                proc.terminate()
                break
finally:
    os.close(master_fd)

try:
    proc.wait(timeout=10)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()

with open(log_file, "wb") as f:
    f.write(buf)

def fail(msg):
    sys.stderr.write(f"error: {msg}. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)

if mode == "failure-shell":
    if b"ROOSTER_SHELL_OK" not in buf or b"/bin/busybox" not in buf:
        fail("emergency shell did not execute rescue commands")
elif mode == "manual-recovery":
    if b"ROOSTER_BOOT_OK" not in buf:
        fail("manual recovery in emergency shell did not reach real init")
elif mode == "rd-shell-disabled":
    if b"boot failed:" not in buf:
        fail("boot failure was not logged when rd.shell=0")
    if b"dropping into emergency shell" in buf or b"(rooster-rescue) #" in buf:
        fail("emergency shell ran even though rd.shell=0")
PYEOF

    echo "=== Passed QEMU emergency shell test: $mode ==="
}

MISSING_UUID="00000000-0000-4000-8000-000000000000"
run_qemu_shell_case "failure-shell" "console=ttyS0 root=UUID=$MISSING_UUID rooster.debug panic=1"
run_qemu_shell_case "manual-recovery" "console=ttyS0 root=UUID=$MISSING_UUID rooster.debug panic=1"
run_qemu_shell_case "rd-shell-disabled" "console=ttyS0 root=UUID=$MISSING_UUID rd.shell=0 rooster.debug panic=1"

echo "All QEMU emergency shell tests passed."
