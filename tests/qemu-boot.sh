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

# 1. Build a minimal static C /sbin/init binary that verifies boot and powers off QEMU.
cat > "$WORKDIR/test_init.c" <<'EOF'
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <unistd.h>

static void emit(const char *s) {
    size_t len = strlen(s);
    (void)write(STDOUT_FILENO, s, len);
    (void)write(STDERR_FILENO, s, len);
}

int main(void) {
    emit("\nROOSTER_BOOT_OK\n");

    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        char buf[512];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            emit("CMDLINE: ");
            emit(buf);
            emit("\n");
        }
        close(fd);
    }

    sync();
    reboot(LINUX_REBOOT_CMD_POWER_OFF);
    return 0;
}
EOF

mkdir -p "$WORKDIR/rootfs/sbin" "$WORKDIR/rootfs/dev" "$WORKDIR/rootfs/proc" "$WORKDIR/rootfs/sys" "$WORKDIR/rootfs/run"

if command -v musl-gcc >/dev/null 2>&1; then
    musl-gcc -Os -static -o "$WORKDIR/rootfs/sbin/init" "$WORKDIR/test_init.c"
elif command -v gcc >/dev/null 2>&1; then
    gcc -Os -static -o "$WORKDIR/rootfs/sbin/init" "$WORKDIR/test_init.c"
else
    echo "error: neither musl-gcc nor gcc found to build test /sbin/init" >&2
    exit 1
fi
chmod 0755 "$WORKDIR/rootfs/sbin/init"

# 2. Build a 32 MiB GPT disk image with a 30 MiB ext4 partition (no root/loopback needed).
truncate -s 32M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=61440, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$FIXED_PARTUUID, name="rooster-root"
EOF

truncate -s 30M "$WORKDIR/part.ext4"
mkfs.ext4 -q -F -U "$FIXED_UUID" -L rooster-root -d "$WORKDIR/rootfs" "$WORKDIR/part.ext4"
dd if="$WORKDIR/part.ext4" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

# 3. Build & inspect initramfs with rooster.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

"$ROOSTER_BIN" inspect "$WORKDIR/initramfs.img"

# 4. Boot QEMU for both UUID= and PARTUUID= root specifications.
KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

run_qemu_case() {
    local label="$1"
    local append_cmdline="$2"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU boot test: $label ==="
    echo "cmdline: $append_cmdline"

    set +e
    timeout 90s qemu-system-x86_64 \
        "${KVM_ARGS[@]}" \
        -m 512M \
        -kernel "$KIMAGE" \
        -initrd "$WORKDIR/initramfs.img" \
        -drive "file=$WORKDIR/disk.img,format=raw,if=virtio" \
        -append "$append_cmdline" \
        -nographic \
        -no-reboot \
        >"$log_file" 2>&1
    local rc=$?
    set -e

    if ! grep -q "ROOSTER_BOOT_OK" "$log_file"; then
        echo "error: QEMU boot test '$label' failed (exit=$rc). Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
    echo "=== Passed QEMU boot test: $label ==="
}

run_qemu_case "uuid-rw" "console=ttyS0 root=UUID=$FIXED_UUID rw rooster.debug panic=1"
run_qemu_case "partuuid-ro" "console=ttyS0 root=PARTUUID=$FIXED_PARTUUID ro rooster.debug panic=1"

echo "All QEMU boot tests passed."
