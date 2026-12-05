#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
POOL_NAME="roostertank$$"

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

MOD_DIR="/usr/lib/modules/$KVER"
if [[ ! -d "$MOD_DIR" ]]; then
    MOD_DIR="/lib/modules/$KVER"
fi

has_zfs_module() {
    grep -qE '(^|/)zfs\.ko' "$MOD_DIR/modules.dep" 2>/dev/null \
        || grep -qE '(^|/)zfs\.ko' "$MOD_DIR/modules.builtin" 2>/dev/null
}

if ! command -v zpool >/dev/null 2>&1 || ! command -v zfs >/dev/null 2>&1 || ! has_zfs_module; then
    if [[ "${REQUIRE_ZFS:-0}" == "1" ]]; then
        echo "error: zpool/zfs CLI or zfs kernel module for $KVER not available" >&2
        exit 1
    fi
    echo "skipping ZFS QEMU boot test: zpool/zfs CLI or zfs kernel module for $KVER not available"
    exit 0
fi

WORKDIR="$(mktemp -d)"
LOOP_DEV=""
POOL_CREATED=0
cleanup() {
    if [[ "$POOL_CREATED" -eq 1 ]]; then
        sudo zpool export "$POOL_NAME" >/dev/null 2>&1 || true
    fi
    if [[ -n "$LOOP_DEV" ]]; then
        sudo losetup -d "$LOOP_DEV" >/dev/null 2>&1 || true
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

mkdir -p "$WORKDIR/rootfs/sbin" "$WORKDIR/rootfs/dev" "$WORKDIR/rootfs/proc" "$WORKDIR/rootfs/sys" "$WORKDIR/rootfs/run" "$WORKDIR/mnt"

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

# 2. Create a 128 MiB raw disk image with a ZFS pool and root dataset.
truncate -s 128M "$WORKDIR/zfs.img"
LOOP_DEV="$(sudo losetup --find --show "$WORKDIR/zfs.img")"

sudo modprobe zfs
sudo zpool create -f \
    -o ashift=12 \
    -O mountpoint=none \
    -O canmount=off \
    -R "$WORKDIR/mnt" \
    "$POOL_NAME" "$LOOP_DEV"
POOL_CREATED=1

sudo zfs create -o mountpoint=/ -o canmount=noauto "$POOL_NAME/ROOT"
sudo zpool set "bootfs=$POOL_NAME/ROOT" "$POOL_NAME"
sudo zfs mount "$POOL_NAME/ROOT"
sudo cp -a "$WORKDIR/rootfs/." "$WORKDIR/mnt/"
sudo sync

sudo zpool export "$POOL_NAME"
POOL_CREATED=0
sudo losetup -d "$LOOP_DEV"
LOOP_DEV=""

# 3. Build universal initramfs with ZFS support enabled.
"$ROOSTER_BIN" build \
    --universal \
    --enable-zfs \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

# 4. Boot QEMU and verify root=ZFS=<pool>/<dataset> and root=zfs:AUTO.
KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

run_qemu_case() {
    local label="$1"
    local append_cmdline="$2"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU ZFS boot test: $label ==="
    echo "cmdline: $append_cmdline"

    set +e
    timeout 120s qemu-system-x86_64 \
        "${KVM_ARGS[@]}" \
        -cpu max \
        -m 1024M \
        -kernel "$KIMAGE" \
        -initrd "$WORKDIR/initramfs.img" \
        -drive "file=$WORKDIR/zfs.img,format=raw,if=virtio" \
        -append "$append_cmdline" \
        -nographic \
        -no-reboot \
        >"$log_file" 2>&1
    local rc=$?
    set -e

    if ! grep -q "ROOSTER_BOOT_OK" "$log_file"; then
        echo "error: QEMU ZFS boot test '$label' failed (exit=$rc). Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
    echo "=== Passed QEMU ZFS boot test: $label ==="
}

run_qemu_case "zfs-dataset" "console=ttyS0 root=ZFS=$POOL_NAME/ROOT zfs_force=1 rw rooster.debug panic=1"
run_qemu_case "zfs-auto" "console=ttyS0 root=zfs:AUTO zfs_force=1 ro rooster.debug panic=1"

echo "All QEMU ZFS boot tests passed."
