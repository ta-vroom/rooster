#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
LUKS_UUID="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
LUKS_PARTUUID="11111111-2222-3333-4444-555555555555"
INNER_UUID="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
PASSPHRASE="rooster-ssh-test-pass"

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

# 3. Encrypt the private temporary file offline, without a host device mapper.
# Only this process accesses it, so no system-wide reencryption lock is needed.
mv "$WORKDIR/part.ext4" "$WORKDIR/luks.img"
truncate -s 48M "$WORKDIR/luks.img"
printf '%s' "$PASSPHRASE" | cryptsetup reencrypt --encrypt --disable-locks --reduce-device-size 16M \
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
module_args=()
if [[ -n "${MODULES_DIR:-}" ]]; then
    module_args=(--modules-dir "$MODULES_DIR")
fi
cat > "$WORKDIR/ssh.pkl" <<'EOF'
amends "rooster:default"
network { timeout_secs = 4 }
EOF
"$ROOSTER_BIN" build \
    --universal "${module_args[@]}" --config "$WORKDIR/ssh.pkl" \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --enable-network \
    --ssh-authorized-keys "$WORKDIR/authorized_keys" \
    --ssh-host-key "$WORKDIR/ssh_host_ed25519_key" \
    --debug

TMPDIR="$WORKDIR" python3 "$(dirname "$0")/qemu-ssh.py" \
    "$WORKDIR" "$KIMAGE" "$LUKS_UUID" "$PASSPHRASE"
