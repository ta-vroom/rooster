# Sourced by the TPM and UKI tests with a private WORKDIR.
# Encrypt the private file offline. No loop device or system lock is needed.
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

mv "$WORKDIR/part.ext4" "$WORKDIR/luks.img"
truncate -s 48M "$WORKDIR/luks.img"
cryptsetup reencrypt --encrypt --reduce-device-size 16M --disable-locks \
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

# 4. Seal raw_secret.bin against PCR 15 using swtpm and import systemd-tpm2 token.
# (PCR 15 is untouched by SeaBIOS POST, unlike PCRs 0-7 which receive EV_SEPARATOR.)
mkdir -p "$WORKDIR/tpmstate"
swtpm socket \
    --tpm2 \
    --tpmstate "dir=$WORKDIR/tpmstate" \
    --server "type=unixio,path=$WORKDIR/seal.sock" \
    --ctrl "type=unixio,path=$WORKDIR/seal.sock.ctrl" \
    --flags not-need-init,startup-clear \
    >"$WORKDIR/swtpm-seal.log" 2>&1 &
SWTPM_PID=$!

for _ in $(seq 1 30); do
    if [[ -S "$WORKDIR/seal.sock" ]]; then
        break
    fi
    sleep 0.1
done

export TPM2TOOLS_TCTI="swtpm:path=$WORKDIR/seal.sock"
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
