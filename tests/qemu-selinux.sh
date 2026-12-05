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

SETFILES_BIN="$(command -v setfiles || true)"
if [[ -z "$SETFILES_BIN" ]]; then
    for cand in /sbin/setfiles /usr/sbin/setfiles; do
        if [[ -x "$cand" ]]; then
            SETFILES_BIN="$cand"
            break
        fi
    done
fi
if [[ -z "$SETFILES_BIN" || ! -x "$SETFILES_BIN" ]]; then
    echo "error: setfiles binary not found (install policycoreutils)" >&2
    exit 1
fi
echo "Using setfiles=$SETFILES_BIN"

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

# 1. Build a minimal static Rust /sbin/init binary that inspects SELinux labels and mount mode.
cat > "$WORKDIR/test_init.rs" <<'EOF'
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

const RB_POWER_OFF: i32 = 0x4321_fedc;

unsafe extern "C" {
    fn sync();
    fn reboot(cmd: i32) -> i32;
    fn lgetxattr(
        path: *const i8,
        name: *const i8,
        value: *mut u8,
        size: usize,
    ) -> isize;
}

fn emit(s: &str) {
    let mut out = io::stdout();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
    let mut err = io::stderr();
    let _ = err.write_all(s.as_bytes());
    let _ = err.flush();
}

fn read_selinux_xattr(path: &str) -> String {
    let c_path = CString::new(path).unwrap();
    let c_attr = CString::new("security.selinux").unwrap();
    let mut buf = [0u8; 512];
    let n = unsafe {
        lgetxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if n <= 0 {
        return "NONE".to_string();
    }
    let slice = &buf[..(n as usize)];
    let trimmed = slice.strip_suffix(b"\0").unwrap_or(slice);
    String::from_utf8_lossy(trimmed).into_owned()
}

fn read_root_mount_mode() -> String {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return "unknown".to_string();
    };
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let Some(mp) = fields.next() else { continue };
        let _fs = fields.next();
        let Some(opts) = fields.next() else { continue };
        if mp == "/" {
            for opt in opts.split(',') {
                if opt == "ro" || opt == "rw" {
                    return opt.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn main() {
    let autorelabel_exists = Path::new("/.autorelabel").exists();
    emit(&format!("\nAUTORELABEL_EXISTS={autorelabel_exists}\n"));

    for path in ["/sbin/init", "/etc/selinux/config", "/var/data/hello.txt"] {
        let val = read_selinux_xattr(path);
        emit(&format!("XATTR {path}={val}\n"));
    }

    let mode = read_root_mount_mode();
    emit(&format!("ROOT_MOUNT_MODE={mode}\n"));
    emit("ROOSTER_SELINUX_OK\n");

    unsafe {
        sync();
        reboot(RB_POWER_OFF);
    }
}
EOF

mkdir -p \
    "$WORKDIR/rootfs/sbin" \
    "$WORKDIR/rootfs/usr/sbin" \
    "$WORKDIR/rootfs/dev" \
    "$WORKDIR/rootfs/proc" \
    "$WORKDIR/rootfs/sys" \
    "$WORKDIR/rootfs/run" \
    "$WORKDIR/rootfs/etc/selinux/targeted/contexts/files" \
    "$WORKDIR/rootfs/var/data"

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

# Copy setfiles and its dynamic library dependencies into the rootfs.
cp -L "$SETFILES_BIN" "$WORKDIR/rootfs/usr/sbin/setfiles"
chmod 0755 "$WORKDIR/rootfs/usr/sbin/setfiles"
while IFS= read -r lib; do
    [[ -f "$lib" ]] || continue
    mkdir -p "$WORKDIR/rootfs$(dirname "$lib")"
    cp -L "$lib" "$WORKDIR/rootfs$lib"
done < <(ldd "$SETFILES_BIN" 2>/dev/null | grep -oE '/[^[:space:]]+' || true)

cat > "$WORKDIR/rootfs/etc/selinux/config" <<'EOF'
SELINUX=permissive
SELINUXTYPE=targeted
EOF

cat > "$WORKDIR/rootfs/etc/selinux/targeted/contexts/files/file_contexts" <<'EOF'
/.*                system_u:object_r:default_t:s0
/sbin(/.*)?        system_u:object_r:bin_t:s0
/etc(/.*)?         system_u:object_r:etc_t:s0
/var/data(/.*)?    system_u:object_r:var_t:s0
EOF

echo "hello selinux" > "$WORKDIR/rootfs/var/data/hello.txt"
touch "$WORKDIR/rootfs/.autorelabel"

build_gpt_ext4_disk() {
    local rootfs_dir="$1"
    local out_img="$2"
    local part_img="$WORKDIR/part.ext4"

    rm -f "$part_img" "$out_img"
    truncate -s 32M "$out_img"
    sfdisk --quiet "$out_img" <<EOF
label: gpt
start=2048, size=61440, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$FIXED_PARTUUID, name="rooster-root"
EOF

    truncate -s 30M "$part_img"
    mkfs.ext4 -q -F -U "$FIXED_UUID" -L rooster-root -d "$rootfs_dir" "$part_img"
    dd if="$part_img" of="$out_img" bs=512 seek=2048 conv=notrunc status=none
}

# 2. Build disk images (with and without /.autorelabel).
build_gpt_ext4_disk "$WORKDIR/rootfs" "$WORKDIR/disk-base.img"

cp -a "$WORKDIR/rootfs" "$WORKDIR/rootfs-nomarker"
rm -f "$WORKDIR/rootfs-nomarker/.autorelabel"
build_gpt_ext4_disk "$WORKDIR/rootfs-nomarker" "$WORKDIR/disk-nomarker.img"

# 3. Build initramfs with rooster.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
fi

run_qemu() {
    local label="$1"
    local disk_img="$2"
    local append_cmdline="$3"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU SELinux test: $label ==="
    echo "cmdline: $append_cmdline"

    set +e
    timeout 90s qemu-system-x86_64 \
        "${KVM_ARGS[@]}" \
        -cpu max \
        -m 1024M \
        -kernel "$KIMAGE" \
        -initrd "$WORKDIR/initramfs.img" \
        -drive "file=$disk_img,format=raw,if=virtio" \
        -append "$append_cmdline" \
        -nographic \
        -no-reboot \
        >"$log_file" 2>&1
    local rc=$?
    set -e

    if ! grep -q "ROOSTER_SELINUX_OK" "$log_file"; then
        echo "error: QEMU SELinux test '$label' failed to reach init (exit=$rc). Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
}

assert_log_contains() {
    local log_file="$1"
    local pattern="$2"
    if ! grep -qF "$pattern" "$log_file"; then
        echo "error: expected '$pattern' in $log_file. Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
}

assert_log_not_contains() {
    local log_file="$1"
    local pattern="$2"
    if grep -qF "$pattern" "$log_file"; then
        echo "error: did not expect '$pattern' in $log_file. Serial log:" >&2
        cat "$log_file" >&2
        exit 1
    fi
}

# Case 1: First boot with /.autorelabel and ro root mount.
cp "$WORKDIR/disk-base.img" "$WORKDIR/disk-ro.img"
run_qemu "ro-autorelabel" "$WORKDIR/disk-ro.img" \
    "console=ttyS0 root=UUID=$FIXED_UUID ro rooster.debug panic=1"
assert_log_contains "$WORKDIR/qemu-ro-autorelabel.log" "AUTORELABEL_EXISTS=false"
assert_log_contains "$WORKDIR/qemu-ro-autorelabel.log" "XATTR /sbin/init=system_u:object_r:bin_t:s0"
assert_log_contains "$WORKDIR/qemu-ro-autorelabel.log" "XATTR /etc/selinux/config=system_u:object_r:etc_t:s0"
assert_log_contains "$WORKDIR/qemu-ro-autorelabel.log" "XATTR /var/data/hello.txt=system_u:object_r:var_t:s0"
assert_log_contains "$WORKDIR/qemu-ro-autorelabel.log" "ROOT_MOUNT_MODE=ro"
echo "=== Passed QEMU SELinux test: ro-autorelabel ==="

# Case 2: Second boot on the same disk skips relabeling and preserves labels.
run_qemu "second-boot-skip" "$WORKDIR/disk-ro.img" \
    "console=ttyS0 root=UUID=$FIXED_UUID ro rooster.debug panic=1"
assert_log_contains "$WORKDIR/qemu-second-boot-skip.log" "AUTORELABEL_EXISTS=false"
assert_log_contains "$WORKDIR/qemu-second-boot-skip.log" "XATTR /var/data/hello.txt=system_u:object_r:var_t:s0"
assert_log_not_contains "$WORKDIR/qemu-second-boot-skip.log" "running SELinux first-boot relabeling"
echo "=== Passed QEMU SELinux test: second-boot-skip ==="

# Case 3: selinux=0 skips relabeling and leaves /.autorelabel untouched.
cp "$WORKDIR/disk-base.img" "$WORKDIR/disk-disabled.img"
run_qemu "selinux-disabled-skip" "$WORKDIR/disk-disabled.img" \
    "console=ttyS0 root=UUID=$FIXED_UUID ro selinux=0 rooster.debug panic=1"
assert_log_contains "$WORKDIR/qemu-selinux-disabled-skip.log" "AUTORELABEL_EXISTS=true"
assert_log_contains "$WORKDIR/qemu-selinux-disabled-skip.log" "XATTR /var/data/hello.txt=NONE"
echo "=== Passed QEMU SELinux test: selinux-disabled-skip ==="

# Case 4: autorelabel on cmdline without /.autorelabel file, rw root mount.
cp "$WORKDIR/disk-nomarker.img" "$WORKDIR/disk-cmdline.img"
run_qemu "cmdline-autorelabel" "$WORKDIR/disk-cmdline.img" \
    "console=ttyS0 root=UUID=$FIXED_UUID rw autorelabel rooster.debug panic=1"
assert_log_contains "$WORKDIR/qemu-cmdline-autorelabel.log" "AUTORELABEL_EXISTS=false"
assert_log_contains "$WORKDIR/qemu-cmdline-autorelabel.log" "XATTR /sbin/init=system_u:object_r:bin_t:s0"
assert_log_contains "$WORKDIR/qemu-cmdline-autorelabel.log" "XATTR /etc/selinux/config=system_u:object_r:etc_t:s0"
assert_log_contains "$WORKDIR/qemu-cmdline-autorelabel.log" "XATTR /var/data/hello.txt=system_u:object_r:var_t:s0"
assert_log_contains "$WORKDIR/qemu-cmdline-autorelabel.log" "ROOT_MOUNT_MODE=rw"
echo "=== Passed QEMU SELinux test: cmdline-autorelabel ==="

echo "All QEMU SELinux relabeling tests passed."
