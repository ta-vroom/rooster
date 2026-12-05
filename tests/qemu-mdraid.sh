#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
FIXED_UUID="dddddddd-eeee-4fff-8111-222222222222"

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
LOOP0=""
LOOP1=""
MD_DEV=""
cleanup() {
    if [[ -n "$MD_DEV" ]]; then
        sudo mdadm --stop "$MD_DEV" >/dev/null 2>&1 || true
    fi
    if [[ -n "$LOOP0" ]]; then
        sudo losetup -d "$LOOP0" >/dev/null 2>&1 || true
    fi
    if [[ -n "$LOOP1" ]]; then
        sudo losetup -d "$LOOP1" >/dev/null 2>&1 || true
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

# 2. Pick a free /dev/md12X node and assemble a 2-disk v1.2 RAID1 array.
for minor in $(seq 120 127); do
    if [[ ! -e "/sys/block/md${minor}" ]]; then
        MD_DEV="/dev/md${minor}"
        break
    fi
done
if [[ -z "$MD_DEV" ]]; then
    echo "error: no free /dev/md120..127 device found" >&2
    exit 1
fi

truncate -s 48M "$WORKDIR/disk0.img"
truncate -s 48M "$WORKDIR/disk1.img"
LOOP0="$(sudo losetup --find --show "$WORKDIR/disk0.img")"
LOOP1="$(sudo losetup --find --show "$WORKDIR/disk1.img")"

sudo mdadm --create "$MD_DEV" \
    --level=1 \
    --raid-devices=2 \
    --metadata=1.2 \
    --name=roosterraid \
    --run \
    --quiet \
    "$LOOP0" "$LOOP1"

MD_UUID="$(sudo mdadm --detail --export "$MD_DEV" | awk -F= '/^MD_UUID=/ {print $2}')"
echo "Created RAID1 array $MD_DEV (MD_UUID=$MD_UUID)"

sudo mkfs.ext4 -q -F -U "$FIXED_UUID" -L rooster-raid -d "$WORKDIR/rootfs" "$MD_DEV"

sudo mdadm --stop "$MD_DEV" >/dev/null
MD_DEV=""
sudo losetup -d "$LOOP0"
LOOP0=""
sudo losetup -d "$LOOP1"
LOOP1=""

# 3. Build universal initramfs with mdraid support enabled.
"$ROOSTER_BIN" build \
    --universal \
    --enable-mdraid \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

# 4. Boot QEMU with both virtio drives and verify UUID= and /dev/md/<name> + rd.md.uuid=.
KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

run_qemu_case() {
    local label="$1"
    local append_cmdline="$2"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU mdraid boot test: $label ==="
    echo "cmdline: $append_cmdline"

    set +e
    timeout 90s qemu-system-x86_64 \
        "${KVM_ARGS[@]}" \
        -cpu max \
        -m 1024M \
        -kernel "$KIMAGE" \
        -initrd "$WORKDIR/initramfs.img" \
        -drive "file=$WORKDIR/disk0.img,format=raw,if=virtio" \
        -drive "file=$WORKDIR/disk1.img,format=raw,if=virtio" \
        -append "$append_cmdline" \
        -nographic \
        -no-reboot \
        >"$log_file" 2>&1
    local rc=$?
    set -e

    if ! grep -q "ROOSTER_BOOT_OK" "$log_file"; then
        echo "error: QEMU mdraid boot test '$label' failed (exit=$rc). Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
    echo "=== Passed QEMU mdraid boot test: $label ==="
}

run_qemu_case "mdraid-uuid" "console=ttyS0 root=UUID=$FIXED_UUID rw rooster.debug panic=1"
run_qemu_case "mdraid-name-filter" "console=ttyS0 root=/dev/md/roosterraid rd.md.uuid=$MD_UUID ro rooster.debug panic=1"

echo "All QEMU mdraid boot tests passed."
