#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
ROOT_UUID="aaaaaaaa-bbbb-4ccc-8ddd-111111111111"
VAR_PART_TYPE="4D21B016-B534-45C2-A9FB-5C16E091FD2D"
VAR_PARTUUID="22222222-3333-4444-5555-666666666666"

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
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# 1. Build minimal static Rust /sbin/init and pre-switch_root hook binaries.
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
    let var_marker = fs::read_to_string("/var/var-marker").unwrap_or_default();
    let hook_marker = fs::read_to_string("/var/hook-ran").unwrap_or_default();
    emit(&format!("VAR_MARKER={}\n", var_marker.trim()));
    emit(&format!("HOOK_MARKER={}\n", hook_marker.trim()));

    if var_marker.trim() == "dps-var-ok" && hook_marker.trim() == "hook-ok" {
        emit("\nROOSTER_MOUNTS_HOOKS_OK\n");
    } else {
        emit("\nROOSTER_MOUNTS_HOOKS_FAIL\n");
    }

    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
}
EOF

cat > "$WORKDIR/test_hook.rs" <<'EOF'
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let arg_root = env::args().nth(1).expect("missing newroot argument");
    let env_root = env::var("ROOSTER_NEWROOT").expect("missing ROOSTER_NEWROOT env");
    assert_eq!(arg_root, env_root);

    let newroot = Path::new(&arg_root);
    let var_marker = fs::read_to_string(newroot.join("var/var-marker"))
        .expect("var/var-marker should already be mounted before hook runs");
    assert_eq!(var_marker.trim(), "dps-var-ok");

    fs::write(newroot.join("var/hook-ran"), "hook-ok\n")
        .expect("failed to write hook marker under newroot/var");
}
EOF

mkdir -p "$WORKDIR/rootfs/sbin" "$WORKDIR/rootfs/var" "$WORKDIR/rootfs/dev" "$WORKDIR/rootfs/proc" "$WORKDIR/rootfs/sys" "$WORKDIR/rootfs/run"
mkdir -p "$WORKDIR/varfs"
printf 'dps-var-ok\n' > "$WORKDIR/varfs/var-marker"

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

rustc \
    --edition 2024 \
    --target x86_64-unknown-linux-musl \
    -C opt-level=z \
    -C panic=abort \
    -C strip=symbols \
    -C target-feature=+crt-static \
    -o "$WORKDIR/pre-switch-hook" \
    "$WORKDIR/test_hook.rs"
chmod 0755 "$WORKDIR/pre-switch-hook"

# 2. Build a 64 MiB GPT disk image with root (p1) and DPS /var (p2).
truncate -s 64M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=61440, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="rooster-root"
start=63488, size=61440, type=$VAR_PART_TYPE, uuid=$VAR_PARTUUID, name="rooster-var"
EOF

truncate -s 30M "$WORKDIR/root.ext4"
mkfs.ext4 -q -F -U "$ROOT_UUID" -L rooster-root -d "$WORKDIR/rootfs" "$WORKDIR/root.ext4"
dd if="$WORKDIR/root.ext4" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

truncate -s 30M "$WORKDIR/var.ext4"
mkfs.ext4 -q -F -L rooster-var -d "$WORKDIR/varfs" "$WORKDIR/var.ext4"
dd if="$WORKDIR/var.ext4" of="$WORKDIR/disk.img" bs=512 seek=63488 conv=notrunc status=none

# 3. Build initramfs with pre-switch_root hook and extra mount.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --pre-switch-root-hook "$WORKDIR/pre-switch-hook" \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

# 4. Boot QEMU with rooster.mount=gpt-auto:var:/var.
KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

LOG_FILE="$WORKDIR/qemu-mounts-hooks.log"
set +e
timeout 90s qemu-system-x86_64 \
    "${KVM_ARGS[@]}" \
    -cpu max \
    -m 1024M \
    -kernel "$KIMAGE" \
    -initrd "$WORKDIR/initramfs.img" \
    -drive "file=$WORKDIR/disk.img,format=raw,if=virtio" \
    -append "console=ttyS0 root=UUID=$ROOT_UUID ro rooster.mount=gpt-auto:var:/var rooster.debug panic=1" \
    -nographic \
    -no-reboot \
    >"$LOG_FILE" 2>&1
rc=$?
set -e

if ! grep -q "ROOSTER_MOUNTS_HOOKS_OK" "$LOG_FILE"; then
    echo "error: QEMU mounts/hooks boot test failed (exit=$rc). Serial log:" >&2
    cat "$LOG_FILE" >&2
    exit 1
fi

echo "QEMU mounts & pre-switch_root hook test passed."
