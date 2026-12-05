#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_BIN="${ROOSTER_INIT_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
LUKS_UUID="cccccccc-dddd-4eee-8fff-000000000001"
LUKS_PARTUUID="22222222-3333-4444-5555-666666666666"
INNER_UUID="dddddddd-eeee-4fff-8000-111111111111"
FALLBACK_PASS="rooster-fallback-pass"
DM_NAME="rooster_test_tpm2_$$"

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
SWTPM_PID=""
cleanup() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" >/dev/null 2>&1 || true
        wait "$SWTPM_PID" >/dev/null 2>&1 || true
    fi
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

# 3. Format 48 MiB LUKS2 container with fallback passphrase (slot 0) and TPM2 key (slot 1).
head -c 32 /dev/urandom > "$WORKDIR/raw_secret.bin"
B64_SECRET="$(base64 -w0 "$WORKDIR/raw_secret.bin")"
printf '%s' "$FALLBACK_PASS" > "$WORKDIR/pw_file"
printf '%s' "$B64_SECRET" > "$WORKDIR/tpm_pw_file"

truncate -s 48M "$WORKDIR/luks.img"
cryptsetup luksFormat \
    --type luks2 \
    --batch-mode \
    --uuid "$LUKS_UUID" \
    --label "rooster-tpm2" \
    --pbkdf argon2id \
    --pbkdf-memory 32768 \
    --pbkdf-parallel 1 \
    --pbkdf-force-iterations 4 \
    --key-file "$WORKDIR/pw_file" \
    "$WORKDIR/luks.img"

cryptsetup luksAddKey \
    --type luks2 \
    --batch-mode \
    --key-slot 1 \
    --pbkdf argon2id \
    --pbkdf-memory 32768 \
    --pbkdf-parallel 1 \
    --pbkdf-force-iterations 4 \
    --key-file "$WORKDIR/pw_file" \
    "$WORKDIR/luks.img" \
    "$WORKDIR/tpm_pw_file"

sudo cryptsetup open --type luks2 --key-file "$WORKDIR/pw_file" "$WORKDIR/luks.img" "$DM_NAME"
sudo dd if="$WORKDIR/part.ext4" of="/dev/mapper/$DM_NAME" bs=1M conv=fsync status=none
sudo cryptsetup close "$DM_NAME"

# 4. Seal raw_secret.bin against PCR 15 using swtpm and import systemd-tpm2 token.
# (PCR 15 is untouched by SeaBIOS POST, unlike PCRs 0-7 which receive EV_SEPARATOR.)
mkdir -p "$WORKDIR/tpmstate"
swtpm socket \
    --tpm2 \
    --tpmstate "dir=$WORKDIR/tpmstate" \
    --server type=tcp,port=2321 \
    --ctrl type=tcp,port=2322 \
    --flags not-need-init,startup-clear \
    >"$WORKDIR/swtpm-seal.log" 2>&1 &
SWTPM_PID=$!

for _ in $(seq 1 30); do
    if python3 -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', 2321)); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
tpm2_createprimary \
    -C o \
    -g sha256 \
    -G ecc \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt' \
    -c "$WORKDIR/primary.ctx"
tpm2_startauthsession --policy-session -S "$WORKDIR/session.ctx"
tpm2_policypcr -S "$WORKDIR/session.ctx" -l sha256:15 -L "$WORKDIR/policy.digest"
tpm2_create \
    -C "$WORKDIR/primary.ctx" \
    -a 'fixedtpm|fixedparent|adminwithpolicy|noda' \
    -L "$WORKDIR/policy.digest" \
    -i "$WORKDIR/raw_secret.bin" \
    -u "$WORKDIR/seal.pub" \
    -r "$WORKDIR/seal.priv"
tpm2_flushcontext "$WORKDIR/session.ctx"

kill "$SWTPM_PID"
wait "$SWTPM_PID" >/dev/null 2>&1 || true
SWTPM_PID=""

cat "$WORKDIR/seal.priv" "$WORKDIR/seal.pub" > "$WORKDIR/tpm2_blob.bin"

python3 - "$WORKDIR/tpm2_blob.bin" "$WORKDIR/policy.digest" "$WORKDIR/token.json" <<'PYEOF'
import base64
import json
import sys

blob_path, policy_path, out_path = sys.argv[1:4]
with open(blob_path, "rb") as f:
    blob = f.read()
with open(policy_path, "rb") as f:
    policy = f.read()

token = {
    "type": "systemd-tpm2",
    "keyslots": ["1"],
    "tpm2-blob": base64.b64encode(blob).decode("ascii"),
    "tpm2-pcrs": [15],
    "tpm2-pcr-bank": "sha256",
    "tpm2-primary-alg": "ecc",
    "tpm2-policy-hash": policy.hex(),
    "tpm2-pin": False,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(token, f)
PYEOF

cryptsetup token import "$WORKDIR/luks.img" < "$WORKDIR/token.json"

# 5. Embed LUKS2 container into a 50 MiB GPT disk image.
truncate -s 50M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=98304, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$LUKS_PARTUUID, name="rooster-tpm2"
EOF
dd if="$WORKDIR/luks.img" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

# 6. Build universal initramfs with rooster.
"$ROOSTER_BIN" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_BIN" \
    --output "$WORKDIR/initramfs.img" \
    --compression zstd \
    --debug

KVM_ARGS=""
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS="-enable-kvm"
fi

start_swtpm_unix() {
    rm -f "$WORKDIR/swtpm.sock"
    swtpm socket \
        --tpm2 \
        --tpmstate "dir=$WORKDIR/tpmstate" \
        --ctrl "type=unixio,path=$WORKDIR/swtpm.sock" \
        --flags not-need-init,startup-clear \
        >"$WORKDIR/swtpm-qemu.log" 2>&1 &
    SWTPM_PID=$!
    for _ in $(seq 1 30); do
        if [[ -S "$WORKDIR/swtpm.sock" ]]; then
            return 0
        fi
        sleep 0.1
    done
    echo "error: swtpm unix socket did not appear" >&2
    cat "$WORKDIR/swtpm-qemu.log" >&2
    exit 1
}

stop_swtpm() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" >/dev/null 2>&1 || true
        wait "$SWTPM_PID" >/dev/null 2>&1 || true
        SWTPM_PID=""
    fi
}

run_qemu_tpm2_case() {
    local label="$1"
    local append_cmdline="$2"
    local expect_prompt="$3"
    local log_file="$WORKDIR/qemu-${label}.log"

    echo "=== Running QEMU TPM2 boot test: $label ==="
    echo "cmdline: $append_cmdline"

    start_swtpm_unix

    python3 - "$label" "$KIMAGE" "$WORKDIR/initramfs.img" "$WORKDIR/disk.img" "$WORKDIR/swtpm.sock" "$append_cmdline" "$FALLBACK_PASS" "$expect_prompt" "$log_file" "$WORKDIR/swtpm-qemu.log" "$KVM_ARGS" <<'PYEOF'
import os
import select
import subprocess
import sys
import time

label, kimage, initrd, disk, sock, cmdline, passphrase, expect_prompt_str, log_file, swtpm_log, kvm_arg = sys.argv[1:12]
expect_prompt = expect_prompt_str == "yes"

cmd = ["qemu-system-x86_64"]
if kvm_arg:
    cmd.append(kvm_arg)
cmd.extend([
    "-cpu", "max",
    "-m", "1024M",
    "-kernel", kimage,
    "-initrd", initrd,
    "-drive", f"file={disk},format=raw,if=virtio",
    "-chardev", f"socket,id=chrtpm,path={sock}",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-tis,tpmdev=tpm0",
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
saw_prompt = False
fd = proc.stdout.fileno()

while time.monotonic() < deadline:
    remaining = max(0.1, deadline - time.monotonic())
    rlist, _, _ = select.select([fd], [], [], min(1.0, remaining))
    if rlist:
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if b"Enter passphrase" in buf:
            saw_prompt = True
            if expect_prompt and not sent_pass:
                proc.stdin.write((passphrase + "\n").encode("utf-8"))
                proc.stdin.flush()
                sent_pass = True
            elif not expect_prompt:
                proc.kill()
                break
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

def dump_swtpm_log():
    if os.path.exists(swtpm_log):
        with open(swtpm_log, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        if content:
            sys.stderr.write(f"swtpm log ({swtpm_log}):\n{content}\n")

if not expect_prompt and saw_prompt:
    sys.stderr.write(f"error: QEMU TPM2 test '{label}' unexpectedly prompted for passphrase\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    dump_swtpm_log()
    sys.exit(1)

if b"ROOSTER_BOOT_OK" not in buf:
    sys.stderr.write(f"error: QEMU TPM2 test '{label}' failed. Serial log:\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    dump_swtpm_log()
    sys.exit(1)

if expect_prompt and not saw_prompt:
    sys.stderr.write(f"error: QEMU TPM2 test '{label}' did not prompt for fallback passphrase\n")
    sys.stderr.write(buf.decode("utf-8", errors="replace"))
    dump_swtpm_log()
    sys.exit(1)
PYEOF

    stop_swtpm
    echo "=== Passed QEMU TPM2 boot test: $label ==="
}

run_qemu_tpm2_case "tpm2-auto-unlock" "console=ttyS0 rd.luks.name=$LUKS_UUID=cryptroot root=/dev/mapper/cryptroot rw rooster.debug panic=1" "no"
run_qemu_tpm2_case "tpm2-disabled-fallback" "console=ttyS0 rd.luks.tpm2=0 rd.luks.name=$LUKS_UUID=cryptroot root=/dev/mapper/cryptroot ro rooster.debug panic=1" "yes"

echo "All QEMU TPM2 boot tests passed."
