#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"

if [[ ! -x "$ROOSTER_BIN" ]]; then
    echo "error: ROOSTER_BIN not found or not executable: $ROOSTER_BIN" >&2
    exit 1
fi

if [[ ! -f "$ROOSTER_INIT_BIN" ]]; then
    echo "error: ROOSTER_INIT_BIN not found: $ROOSTER_INIT_BIN" >&2
    exit 1
fi

VERITYSETUP_BIN=""
for cand in veritysetup /usr/sbin/veritysetup /sbin/veritysetup; do
    if command -v "$cand" >/dev/null 2>&1; then
        VERITYSETUP_BIN="$cand"
        break
    fi
done
if [[ -z "$VERITYSETUP_BIN" ]]; then
    echo "error: veritysetup not found in PATH" >&2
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
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# 1. Build a minimal static Rust /sbin/init binary that prints slot, verity, marker, and ro state.
cat > "$WORKDIR/test_init.rs" <<'EOF'
use std::fs;
use std::io::{self, Write};

const RB_POWER_OFF: i32 = 0x4321_fedc;

extern "C" {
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

fn read_trimmed(path: &str) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "none".to_string())
}

fn is_root_mounted_ro() -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let mountpoint = fields.next();
        let _fstype = fields.next();
        let opts = fields.next();
        if mountpoint == Some("/") {
            if let Some(opt_str) = opts {
                if opt_str.split(',').any(|o| o == "ro") {
                    return true;
                }
            }
        }
    }
    false
}

fn main() {
    emit("\nROOSTER_BOOT_OK\n");
    emit(&format!("ROOSTER_SLOT={}\n", read_trimmed("/run/rooster/slot")));
    emit(&format!("ROOSTER_VERITY={}\n", read_trimmed("/run/rooster/verity")));
    emit(&format!("ROOSTER_MARKER={}\n", read_trimmed("/etc/slot-marker")));
    emit(&format!(
        "ROOSTER_ROOT_RO={}\n",
        if is_root_mounted_ro() { "1" } else { "0" }
    ));

    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
}
EOF

mkdir -p "$WORKDIR/bin"
rustc \
    --edition 2021 \
    --target x86_64-unknown-linux-musl \
    -C opt-level=z \
    -C panic=abort \
    -C strip=symbols \
    -C target-feature=+crt-static \
    -o "$WORKDIR/bin/init" \
    "$WORKDIR/test_init.rs"
chmod 0755 "$WORKDIR/bin/init"

build_slot_rootfs() {
    local slot_name="$1"
    local marker="$2"
    local dir="$WORKDIR/rootfs_${slot_name}"
    local data_img="$WORKDIR/root_${slot_name}.ext4"
    local hash_img="$WORKDIR/verity_${slot_name}.img"

    mkdir -p "$dir/sbin" "$dir/etc" "$dir/dev" "$dir/proc" "$dir/sys" "$dir/run"
    cp "$WORKDIR/bin/init" "$dir/sbin/init"
    printf '%s\n' "$marker" > "$dir/etc/slot-marker"

    truncate -s 16M "$data_img"
    mkfs.ext4 -q -F -L "root_${slot_name}" -d "$dir" "$data_img"

    truncate -s 2M "$hash_img"
    "$VERITYSETUP_BIN" format "$data_img" "$hash_img" > "$WORKDIR/verity_${slot_name}.out"
}

build_slot_rootfs "a" "SLOT_A"
build_slot_rootfs "b" "SLOT_B"

ROOT_HASH_A="$(awk -F: '/Root hash:/ {gsub(/[ \t]/, "", $2); print $2}' "$WORKDIR/verity_a.out")"
ROOT_HASH_B="$(awk -F: '/Root hash:/ {gsub(/[ \t]/, "", $2); print $2}' "$WORKDIR/verity_b.out")"
echo "Root hash A: $ROOT_HASH_A"
echo "Root hash B: $ROOT_HASH_B"

# 2. Initialize A/B state partition image (slot B higher priority, 2 tries remaining, slot A successful).
truncate -s 1M "$WORKDIR/ab_state.img"
"$ROOSTER_BIN" ab init "$WORKDIR/ab_state.img" \
    --active b \
    --priority-a 10 \
    --priority-b 15 \
    --tries-a 0 \
    --tries-b 2 \
    --successful-a

# 3. Build 40 MiB GPT disk image with ab_state, root_a, verity_a, root_b, verity_b.
truncate -s 40M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048,  size=2048,  type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="ab_state"
start=4096,  size=32768, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="root_a"
start=36864, size=4096,  type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="verity_a"
start=40960, size=32768, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="root_b"
start=73728, size=4096,  type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="verity_b"
EOF

dd if="$WORKDIR/ab_state.img" of="$WORKDIR/disk.img" bs=512 seek=2048  conv=notrunc status=none
dd if="$WORKDIR/root_a.ext4"  of="$WORKDIR/disk.img" bs=512 seek=4096  conv=notrunc status=none
dd if="$WORKDIR/verity_a.img" of="$WORKDIR/disk.img" bs=512 seek=36864 conv=notrunc status=none
dd if="$WORKDIR/root_b.ext4"  of="$WORKDIR/disk.img" bs=512 seek=40960 conv=notrunc status=none
dd if="$WORKDIR/verity_b.img" of="$WORKDIR/disk.img" bs=512 seek=73728 conv=notrunc status=none

# 4. Build tampered copy where root_a has a corrupted byte inside block 0 (keeping ext4 magic intact).
cp "$WORKDIR/disk.img" "$WORKDIR/disk-tampered.img"
python3 - "$WORKDIR/disk-tampered.img" <<'PYEOF'
import sys

path = sys.argv[1]
offset = 4096 * 512 + 0x500  # inside root_a block 0 after ext4 superblock magic/UUID/label
with open(path, "r+b") as f:
    f.seek(offset)
    b = f.read(1)
    f.seek(offset)
    f.write(bytes([b[0] ^ 0xFF]))
PYEOF

# 5. Build universal initramfs with verity & A/B enabled.
"$ROOSTER_BIN" build \
    --universal \
    --enable-verity \
    --enable-ab \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

run_qemu_case() {
    local label="$1"
    local disk_path="$2"
    local append_cmdline="$3"
    local expect_mode="$4" # "ok" or "fail"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU dm-verity/A-B test: $label ==="
    echo "cmdline: $append_cmdline"

    python3 - "$KIMAGE" "$WORKDIR/initramfs.img" "$disk_path" "$append_cmdline" "$expect_mode" "$log_file" "$KVM_ARGS" <<'PYEOF'
import os
import select
import subprocess
import sys
import time

kimage, initrd, disk, cmdline, expect_mode, log_file, kvm_arg = sys.argv[1:8]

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
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)

deadline = time.monotonic() + 90.0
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
            # Give init a moment to emit trailing lines & power off
            if b"ROOSTER_ROOT_RO=" in buf:
                break
        if expect_mode == "fail" and b"boot failed:" in buf:
            proc.terminate()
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

if expect_mode == "ok" and b"ROOSTER_BOOT_OK" not in buf:
    sys.stderr.write("error: expected ROOSTER_BOOT_OK. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    sys.exit(1)

if expect_mode == "fail":
    if b"ROOSTER_BOOT_OK" in buf or b"boot failed:" not in buf:
        sys.stderr.write("error: expected dm-verity boot failure. Serial log:\n")
        sys.stderr.write(buf.decode("utf-8", errors="replace"))
        sys.exit(1)
PYEOF

    echo "=== Finished QEMU dm-verity/A-B test: $label ==="
}

assert_log_contains() {
    local label="$1"
    local needle="$2"
    local log_file="$WORKDIR/qemu-${label}.log"
    if ! grep -qF "$needle" "$log_file"; then
        echo "error: test '$label' log missing '$needle'. Log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
}

# Case 1: Single-slot dm-verity (rw on cmdline must still mount read-only)
run_qemu_case \
    "verity-single" \
    "$WORKDIR/disk.img" \
    "console=ttyS0 roothash=$ROOT_HASH_A systemd.verity_root_data=PARTLABEL=root_a systemd.verity_root_hash=PARTLABEL=verity_a rw rooster.debug panic=1" \
    "ok"
assert_log_contains "verity-single" "ROOSTER_MARKER=SLOT_A"
assert_log_contains "verity-single" "ROOSTER_ROOT_RO=1"

# Case 2: Tampered root_a must fail dm-verity verification
run_qemu_case \
    "verity-tampered-fails" \
    "$WORKDIR/disk-tampered.img" \
    "console=ttyS0 roothash=$ROOT_HASH_A systemd.verity_root_data=PARTLABEL=root_a systemd.verity_root_hash=PARTLABEL=verity_a ro rooster.debug panic=1" \
    "fail"

# Case 3: Explicit A/B slot B selection
run_qemu_case \
    "ab-explicit-slot-b" \
    "$WORKDIR/disk.img" \
    "console=ttyS0 rooster.ab=1 rooster.slot=b rooster.slot.a.roothash=$ROOT_HASH_A rooster.slot.b.roothash=$ROOT_HASH_B rooster.debug panic=1" \
    "ok"
assert_log_contains "ab-explicit-slot-b" "ROOSTER_SLOT=b"
assert_log_contains "ab-explicit-slot-b" "ROOSTER_MARKER=SLOT_B"
assert_log_contains "ab-explicit-slot-b" "ROOSTER_ROOT_RO=1"

# Case 4: Tampered slot A with fallback=1 must fall back to verified slot B
run_qemu_case \
    "ab-tampered-a-fallback-b" \
    "$WORKDIR/disk-tampered.img" \
    "console=ttyS0 rooster.ab=1 rooster.slot=a rooster.ab.fallback=1 rooster.slot.a.roothash=$ROOT_HASH_A rooster.slot.b.roothash=$ROOT_HASH_B rooster.debug panic=1" \
    "ok"
assert_log_contains "ab-tampered-a-fallback-b" "ROOSTER_SLOT=b"
assert_log_contains "ab-tampered-a-fallback-b" "ROOSTER_MARKER=SLOT_B"
assert_log_contains "ab-tampered-a-fallback-b" "ROOSTER_ROOT_RO=1"

# Case 5: Stateful A/B partition selects slot B and decrements tries_remaining from 2 -> 1
run_qemu_case \
    "ab-state-partition" \
    "$WORKDIR/disk.img" \
    "console=ttyS0 rooster.ab=1 rooster.ab.state=PARTLABEL=ab_state rooster.slot.a.roothash=$ROOT_HASH_A rooster.slot.b.roothash=$ROOT_HASH_B rooster.debug panic=1" \
    "ok"
assert_log_contains "ab-state-partition" "ROOSTER_SLOT=b"
assert_log_contains "ab-state-partition" "ROOSTER_MARKER=SLOT_B"
assert_log_contains "ab-state-partition" "ROOSTER_ROOT_RO=1"

dd if="$WORKDIR/disk.img" of="$WORKDIR/ab_state_after.img" bs=512 skip=2048 count=1 status=none
AB_INSPECT="$("$ROOSTER_BIN" ab inspect "$WORKDIR/ab_state_after.img")"
echo "Post-boot A/B state:"
echo "$AB_INSPECT"
if ! echo "$AB_INSPECT" | grep -q "slot_b: priority=15 tries_remaining=1 successful=false"; then
    echo "error: expected slot_b tries_remaining to decrement to 1" >&2
    exit 1
fi

echo "All QEMU dm-verity & A/B boot tests passed."
