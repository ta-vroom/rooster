#!/usr/bin/env bash
set -euo pipefail

ROOSTER_BIN="${ROOSTER_BIN:-target/release/rooster}"
ROOSTER_INIT_FULL_BIN="${ROOSTER_INIT_FULL_BIN:-target/x86_64-unknown-linux-musl/release/rooster-init}"
ROOSTER_INIT_MIN_BIN="${ROOSTER_INIT_MIN_BIN:-}"
BOOSTER_BIN="${BOOSTER_BIN:-booster}"
BOOSTER_INIT_BIN="${BOOSTER_INIT_BIN:-/usr/lib/booster/init}"
BOOSTER_VERSION="${BOOSTER_VERSION:-unknown}"
ITERATIONS="${ITERATIONS:-7}"
WARMUP_ITERATIONS="${WARMUP_ITERATIONS:-1}"
COMPRESSION="${COMPRESSION:-zstd}"
OUTPUT_JSON="${OUTPUT_JSON:-}"
OUTPUT_MD="${OUTPUT_MD:-}"

FIXED_UUID="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FIXED_PARTUUID="11111111-2222-3333-4444-555555555555"
case "${ROOT_MODE:-uuid}" in
    uuid) ROOT_SPEC="UUID=$FIXED_UUID" ;;
    partuuid) ROOT_SPEC="PARTUUID=$FIXED_PARTUUID" ;;
    path) ROOT_SPEC="/dev/vda1" ;;
    *) echo "ROOT_MODE must be uuid, partuuid or path" >&2; exit 1 ;;
esac

resolve_executable() {
    local bin="$1"
    if [[ -x "$bin" ]]; then
        printf '%s\n' "$bin"
        return 0
    fi
    if command -v "$bin" >/dev/null 2>&1; then
        command -v "$bin"
        return 0
    fi
    return 1
}

if ! ROOSTER_BIN_PATH="$(resolve_executable "$ROOSTER_BIN")"; then
    echo "error: ROOSTER_BIN not found or not executable: $ROOSTER_BIN" >&2
    exit 1
fi
if [[ ! -f "$ROOSTER_INIT_FULL_BIN" ]]; then
    echo "error: ROOSTER_INIT_FULL_BIN not found: $ROOSTER_INIT_FULL_BIN" >&2
    exit 1
fi
if ! BOOSTER_BIN_PATH="$(resolve_executable "$BOOSTER_BIN")"; then
    echo "error: BOOSTER_BIN not found or not executable: $BOOSTER_BIN" >&2
    exit 1
fi
if [[ ! -f "$BOOSTER_INIT_BIN" ]]; then
    echo "error: BOOSTER_INIT_BIN not found: $BOOSTER_INIT_BIN" >&2
    exit 1
fi

for cmd in rustc sfdisk mkfs.ext4 qemu-system-x86_64 zstd python3 timeout dd truncate stat wc date; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required command not found: $cmd" >&2
        exit 1
    fi
done

if ! [[ "$ITERATIONS" =~ ^[0-9]+$ ]] || (( ITERATIONS < 1 )); then
    echo "error: ITERATIONS must be a positive integer (got '$ITERATIONS')" >&2
    exit 1
fi
if ! [[ "$WARMUP_ITERATIONS" =~ ^[0-9]+$ ]]; then
    echo "error: WARMUP_ITERATIONS must be a non-negative integer (got '$WARMUP_ITERATIONS')" >&2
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

INCLUDE_MINIMAL=0
if [[ -n "$ROOSTER_INIT_MIN_BIN" ]]; then
    if [[ ! -f "$ROOSTER_INIT_MIN_BIN" ]]; then
        echo "error: ROOSTER_INIT_MIN_BIN was set but does not exist: $ROOSTER_INIT_MIN_BIN" >&2
        exit 1
    fi
    INCLUDE_MINIMAL=1
fi

WORKDIR="$(mktemp -d)"
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# 1. Build a minimal static Rust /sbin/init binary that records CLOCK_MONOTONIC and powers off QEMU.
cat > "$WORKDIR/bench_init.rs" <<'EOF'
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::mem::MaybeUninit;

const CLOCK_MONOTONIC: i32 = 1;
const RB_POWER_OFF: i32 = 0x4321_fedc;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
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
    let mut ts = MaybeUninit::<Timespec>::uninit();
    let monotonic_ms = unsafe {
        if clock_gettime(CLOCK_MONOTONIC, ts.as_mut_ptr()) == 0 {
            let ts = ts.assume_init();
            (ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) / 1_000_000.0
        } else {
            -1.0
        }
    };

    if let Ok(mut kmsg) = OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = kmsg.write_all(b"<2>BENCH_BOOT_KMSG\n");
    }

    emit(&format!("\nBENCH_BOOT_OK monotonic_ms={monotonic_ms:.3}\n"));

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
    "$WORKDIR/bench_init.rs"
chmod 0755 "$WORKDIR/rootfs/sbin/init"

# 2. Build a 32 MiB GPT disk image with a 30 MiB ext4 partition.
truncate -s 32M "$WORKDIR/disk.img"
sfdisk --quiet "$WORKDIR/disk.img" <<EOF
label: gpt
start=2048, size=61440, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$FIXED_PARTUUID, name="rooster-root"
EOF

truncate -s 30M "$WORKDIR/part.ext4"
mkfs.ext4 -q -F -U "$FIXED_UUID" -L rooster-root -d "$WORKDIR/rootfs" "$WORKDIR/part.ext4"
dd if="$WORKDIR/part.ext4" of="$WORKDIR/disk.img" bs=512 seek=2048 conv=notrunc status=none

# 3. Measure init binary sizes.
INIT_SIZES_TSV="$WORKDIR/init_sizes.tsv"
: > "$INIT_SIZES_TSV"

record_init_size() {
    local id="$1"
    local label="$2"
    local bin="$3"
    local raw_bytes zstd_bytes
    raw_bytes="$(stat -c%s "$bin")"
    zstd_bytes="$(zstd -c "$bin" | wc -c | tr -d '[:space:]')"
    printf '%s\t%s\t%s\t%s\n' "$id" "$label" "$raw_bytes" "$zstd_bytes" >> "$INIT_SIZES_TSV"
}

record_init_size "rooster-full" "rooster-init (full)" "$ROOSTER_INIT_FULL_BIN"
if (( INCLUDE_MINIMAL == 1 )); then
    record_init_size "rooster-minimal" "rooster-init (minimal)" "$ROOSTER_INIT_MIN_BIN"
fi
record_init_size "booster" "booster init" "$BOOSTER_INIT_BIN"

# 4. Build initramfs images and measure generation times and image sizes.
cat > "$WORKDIR/booster.yaml" <<'EOF'
universal: true
EOF

IMAGES_TSV="$WORKDIR/images.tsv"
: > "$IMAGES_TSV"

measure_build() {
    local id="$1"
    local label="$2"
    local img="$3"
    shift 3

    local metrics
    metrics="$(python3 "$(dirname "$0")/bench-command.py" --iterations "$ITERATIONS" "$@")"
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$label" "$img" "$(stat -c%s "$img")" "$metrics" >> "$IMAGES_TSV"
}

# Warm page cache before timing initramfs builds.
"$ROOSTER_BIN_PATH" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_FULL_BIN" \
    --output "$WORKDIR/warmup-rooster.img" \
    --compression "$COMPRESSION" >/dev/null
"$BOOSTER_BIN_PATH" build \
    --force \
    --universal \
    --compression "$COMPRESSION" \
    --init-binary "$BOOSTER_INIT_BIN" \
    --kernel-version "$KVER" \
    --config "$WORKDIR/booster.yaml" \
    "$WORKDIR/warmup-booster.img" >/dev/null
rm -f "$WORKDIR/warmup-rooster.img" "$WORKDIR/warmup-booster.img"

ROOSTER_FULL_IMG="$WORKDIR/initramfs-rooster-full.img"
measure_build "rooster-full" "rooster (full)" "$ROOSTER_FULL_IMG" \
    "$ROOSTER_BIN_PATH" build \
    --universal \
    --kernel "$KVER" \
    --init-bin "$ROOSTER_INIT_FULL_BIN" \
    --output "$ROOSTER_FULL_IMG" \
    --compression "$COMPRESSION"

if (( INCLUDE_MINIMAL == 1 )); then
    ROOSTER_MIN_IMG="$WORKDIR/initramfs-rooster-minimal.img"
    measure_build "rooster-minimal" "rooster (minimal)" "$ROOSTER_MIN_IMG" \
        "$ROOSTER_BIN_PATH" build \
        --universal \
        --kernel "$KVER" \
        --init-bin "$ROOSTER_INIT_MIN_BIN" \
        --output "$ROOSTER_MIN_IMG" \
        --compression "$COMPRESSION"
fi

BOOSTER_IMG="$WORKDIR/initramfs-booster.img"
measure_build "booster" "booster" "$BOOSTER_IMG" \
    "$BOOSTER_BIN_PATH" build \
    --force \
    --universal \
    --compression "$COMPRESSION" \
    --init-binary "$BOOSTER_INIT_BIN" \
    --kernel-version "$KVER" \
    --config "$WORKDIR/booster.yaml" \
    "$BOOSTER_IMG"

# 5. QEMU bootup speed benchmarks.
KVM_ARGS=()
KVM_ENABLED="false"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
    KVM_ENABLED="true"
fi
echo "QEMU KVM enabled: $KVM_ENABLED"

CANDIDATE_IDS=("rooster-full")
CANDIDATE_LABELS=("rooster (full)")
CANDIDATE_IMGS=("$ROOSTER_FULL_IMG")
if (( INCLUDE_MINIMAL == 1 )); then
    CANDIDATE_IDS+=("rooster-minimal")
    CANDIDATE_LABELS+=("rooster (minimal)")
    CANDIDATE_IMGS+=("$ROOSTER_MIN_IMG")
fi
CANDIDATE_IDS+=("booster")
CANDIDATE_LABELS+=("booster")
CANDIDATE_IMGS+=("$BOOSTER_IMG")

BOOT_RUNS_TSV="$WORKDIR/boot_runs.tsv"
: > "$BOOT_RUNS_TSV"

run_single_boot() {
    local id="$1"
    local img="$2"
    local phase="$3"
    local iter="$4"
    local log_file="$WORKDIR/qemu-${id}-${phase}-${iter}.log"
    local cmdline="console=ttyS0 root=$ROOT_SPEC rw panic=1 printk.time=1"

    local tsv_line
    tsv_line="$(
        python3 - \
            "$id" "$phase" "$iter" "$log_file" \
            "$KIMAGE" "$img" "$WORKDIR/disk.img" "$cmdline" "${KVM_ARGS[@]}" <<'PYEOF'
import re
import subprocess
import sys
import threading
import time

cand_id, phase, iter_str, log_path, kimage, initrd, disk_img, cmdline = sys.argv[1:9]
kvm_args = sys.argv[9:]

cmd = [
    "qemu-system-x86_64",
    *kvm_args,
    "-cpu", "max",
    "-m", "1024M",
    "-kernel", kimage,
    "-initrd", initrd,
    "-drive", f"file={disk_img},format=raw,if=virtio,snapshot=on",
    "-append", cmdline,
    "-nographic",
    "-no-reboot",
]

t0 = time.monotonic()
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
timed_out = threading.Event()


def on_timeout():
    timed_out.set()
    try:
        proc.kill()
    except OSError:
        pass


timer = threading.Timer(90.0, on_timeout)
timer.start()

boot_ok_time = None
chunks = []
try:
    assert proc.stdout is not None
    for raw_line in proc.stdout:
        if boot_ok_time is None and b"BENCH_BOOT_OK" in raw_line:
            boot_ok_time = time.monotonic()
        chunks.append(raw_line)
    rc = proc.wait()
finally:
    timer.cancel()

raw_log = b"".join(chunks)
with open(log_path, "wb") as lf:
    lf.write(raw_log)

text = raw_log.decode("utf-8", errors="replace")

if timed_out.is_set() or boot_ok_time is None:
    reason = "timed out after 90s" if timed_out.is_set() else f"exit={rc}"
    sys.stderr.write(f"error: QEMU boot failed for {cand_id} ({phase} #{iter_str}, {reason}). Serial log:\n")
    sys.stderr.write(text)
    sys.exit(1)

if phase == "timed":
    wall_ms = (boot_ok_time - t0) * 1000.0
    mono_match = re.search(r"BENCH_BOOT_OK\s+monotonic_ms=([0-9]+(?:\.[0-9]+)?)", text)
    if not mono_match:
        sys.stderr.write(f"error: failed to parse monotonic_ms from {log_path}\n")
        sys.exit(1)
    monotonic_ms = float(mono_match.group(1))

    init_match = re.search(r"\[\s*([0-9]+(?:\.[0-9]+)?)\]\s+Run /init as init process", text)
    kmsg_match = re.search(r"\[\s*([0-9]+(?:\.[0-9]+)?)\]\s+BENCH_BOOT_KMSG", text)
    if init_match and kmsg_match:
        run_init_ms = float(init_match.group(1)) * 1000.0
        kmsg_ms = float(kmsg_match.group(1)) * 1000.0
        initramfs_ms = f"{kmsg_ms - run_init_ms:.3f}"
    else:
        initramfs_ms = "null"

    print(f"{cand_id}\t{iter_str}\t{wall_ms:.3f}\t{monotonic_ms:.3f}\t{initramfs_ms}")
PYEOF
    )"

    if [[ "$phase" == "timed" && -n "$tsv_line" ]]; then
        printf '%s\n' "$tsv_line" >> "$BOOT_RUNS_TSV"
    fi
}

if (( WARMUP_ITERATIONS > 0 )); then
    echo "Running $WARMUP_ITERATIONS warmup iteration(s) per candidate..."
    for (( w = 1; w <= WARMUP_ITERATIONS; w++ )); do
        for i in "${!CANDIDATE_IDS[@]}"; do
            run_single_boot "${CANDIDATE_IDS[$i]}" "${CANDIDATE_IMGS[$i]}" "warmup" "$w"
        done
    done
fi

echo "Running $ITERATIONS timed iteration(s) per candidate (round-robin)..."
for (( iter = 1; iter <= ITERATIONS; iter++ )); do
    for i in "${!CANDIDATE_IDS[@]}"; do
        run_single_boot "${CANDIDATE_IDS[$i]}" "${CANDIDATE_IMGS[$i]}" "timed" "$iter"
    done
done

# 6. Aggregate metrics and generate Markdown & JSON reports.
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

python3 - \
    "$INIT_SIZES_TSV" \
    "$IMAGES_TSV" \
    "$BOOT_RUNS_TSV" \
    "$KVER" \
    "$COMPRESSION" \
    "$KVM_ENABLED" \
    "$ITERATIONS" \
    "$WARMUP_ITERATIONS" \
    "$BOOSTER_VERSION" \
    "$GIT_SHA" \
    "$OUTPUT_MD" \
    "$OUTPUT_JSON" "$ROOT_SPEC" <<'PYEOF'
import json
import math
import statistics
import sys

(
    init_sizes_path,
    images_path,
    boot_runs_path,
    kver,
    compression,
    kvm_enabled_str,
    iterations_str,
    warmup_str,
    booster_version,
    git_sha,
    output_md,
    output_json,
    root_spec,
) = sys.argv[1:]

kvm_enabled = kvm_enabled_str == "true"
iterations = int(iterations_str)
warmup_iterations = int(warmup_str)

init_sizes = {}
candidate_order = []
with open(init_sizes_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        cid, label, raw_b, zstd_b = line.split("\t")
        candidate_order.append(cid)
        init_sizes[cid] = {
            "id": cid,
            "label": label,
            "raw_bytes": int(raw_b),
            "zstd_bytes": int(zstd_b),
        }

images = {}
with open(images_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        cid, label, img_path, img_b, metrics = line.split("\t")
        stats = json.loads(metrics)
        images[cid] = {
            "id": cid,
            "label": label,
            "image_bytes": int(img_b),
            "build_ms": stats["median_ms"],
            "build_p95_ms": stats["p95_ms"],
            "build_runs_ms": stats["runs_ms"],
            "peak_rss_kib": stats["peak_rss_kib"],
            "build_cpu_ms": stats["cpu_ms"],
            "build_rss_kib": stats["rss_kib"],
        }

raw_runs = {cid: [] for cid in candidate_order}
with open(boot_runs_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        cid, iter_s, wall_s, mono_s, initramfs_s = line.split("\t")
        raw_runs[cid].append(
            {
                "iteration": int(iter_s),
                "wall_ms": float(wall_s),
                "monotonic_ms": float(mono_s),
                "initramfs_ms": None if initramfs_s == "null" else float(initramfs_s),
            }
        )


def calc_stats(values):
    if not values:
        return None
    return {
        "median": round(statistics.median(values), 3),
        "mean": round(statistics.fmean(values), 3),
        "p95": sorted(values)[math.ceil(0.95 * len(values)) - 1],
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


boot_stats = {}
for cid in candidate_order:
    runs = raw_runs[cid]
    initramfs_vals = [r["initramfs_ms"] for r in runs if r["initramfs_ms"] is not None]
    boot_stats[cid] = {
        "initramfs_ms": calc_stats(initramfs_vals) if len(initramfs_vals) == len(runs) else None,
        "monotonic_ms": calc_stats([r["monotonic_ms"] for r in runs]),
        "wall_ms": calc_stats([r["wall_ms"] for r in runs]),
    }


def fmt_bytes(n):
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MiB ({n:,} B)"
    if n >= 1024:
        return f"{n / 1024:.1f} KiB ({n:,} B)"
    return f"{n:,} B"


def fmt_vs_size(val, base):
    if base <= 0 or val <= 0:
        return "—"
    if val == base:
        return "baseline"
    pct = ((val - base) / base) * 100.0
    if val < base:
        return f"{pct:+.1f}% ({base / val:.2f}x smaller)"
    return f"{pct:+.1f}% ({val / base:.2f}x larger)"


def fmt_vs_time(val, base):
    if base <= 0 or val <= 0:
        return "—"
    if val == base:
        return "baseline"
    pct = ((val - base) / base) * 100.0
    if val < base:
        return f"{pct:+.1f}% ({base / val:.2f}x faster)"
    return f"{pct:+.1f}% ({val / base:.2f}x slower)"


def fmt_stat_cell(stat, base_stat):
    if stat is None:
        return "N/A", "—"
    cell = f"{stat['median']:.1f} ms [{stat['min']:.1f}–{stat['max']:.1f}]"
    if base_stat is None:
        return cell, "—"
    return cell, fmt_vs_time(stat["median"], base_stat["median"])


base_init_raw = init_sizes["booster"]["raw_bytes"]
base_init_zstd = init_sizes["booster"]["zstd_bytes"]
base_img_bytes = images["booster"]["image_bytes"]
base_boot = boot_stats["booster"]

lines = [
    "## Rooster vs Booster Benchmark",
    "",
    f"- **Rooster commit:** `{git_sha}`",
    f"- **Booster version:** `{booster_version}`",
    f"- **Root:** `{root_spec}`",
    f"- **Kernel:** `{kver}`",
    f"- **Compression:** `{compression}`",
    f"- **QEMU KVM:** `{str(kvm_enabled).lower()}`",
    f"- **Iterations:** `{iterations}` timed (`{warmup_iterations}` warmup)",
    "",
    "### 1. Init Binary Size",
    "",
    "| Binary | Raw ELF Size | vs Booster (Raw) | `zstd`-Compressed Size | vs Booster (`zstd`) |",
    "| --- | ---: | ---: | ---: | ---: |",
]

for cid in candidate_order:
    row = init_sizes[cid]
    vs_raw = "baseline" if cid == "booster" else fmt_vs_size(row["raw_bytes"], base_init_raw)
    vs_zstd = "baseline" if cid == "booster" else fmt_vs_size(row["zstd_bytes"], base_init_zstd)
    lines.append(
        f"| {row['label']} | {fmt_bytes(row['raw_bytes'])} | {vs_raw} | {fmt_bytes(row['zstd_bytes'])} | {vs_zstd} |"
    )

lines.extend([
    "",
    "### 2. Initramfs Image Size & Generation Time",
    "",
    "| Generator | Image Size | vs Booster (Size) | Build median | vs Booster (Time) | Build p95 | Peak RSS |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
])

base_build_ms = images["booster"]["build_ms"]
for cid in candidate_order:
    row = images[cid]
    vs_sz = "baseline" if cid == "booster" else fmt_vs_size(row["image_bytes"], base_img_bytes)
    vs_tm = "baseline" if cid == "booster" else fmt_vs_time(row["build_ms"], base_build_ms)
    lines.append(
        f"| {row['label']} | {fmt_bytes(row['image_bytes'])} | {vs_sz} | {row['build_ms']:.1f} ms | {vs_tm} | {row['build_p95_ms']:.1f} ms | {row['peak_rss_kib']/1024:.1f} MiB |"
    )

lines.extend([
    "",
    "### 3. QEMU Bootup Speed",
    "",
    "| Candidate | Initramfs (`Run /init` -> `/sbin/init`) | vs Booster | Kernel-to-Init (`CLOCK_MONOTONIC`) | vs Booster | Host Boot Wall Time (QEMU -> `/sbin/init`) | vs Booster |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
])

for cid in candidate_order:
    label = images[cid]["label"]
    st = boot_stats[cid]
    initramfs_cell, initramfs_vs = fmt_stat_cell(
        st["initramfs_ms"], None if cid == "booster" else base_boot["initramfs_ms"]
    )
    if cid == "booster" and st["initramfs_ms"] is not None:
        initramfs_vs = "baseline"
    mono_cell, mono_vs = fmt_stat_cell(
        st["monotonic_ms"], None if cid == "booster" else base_boot["monotonic_ms"]
    )
    if cid == "booster":
        mono_vs = "baseline"
    wall_cell, wall_vs = fmt_stat_cell(
        st["wall_ms"], None if cid == "booster" else base_boot["wall_ms"]
    )
    if cid == "booster":
        wall_vs = "baseline"
    lines.append(
        f"| {label} | {initramfs_cell} | {initramfs_vs} | {mono_cell} | {mono_vs} | {wall_cell} | {wall_vs} |"
    )

md_report = "\n".join(lines) + "\n"
print(md_report, end="")

if output_md:
    with open(output_md, "w", encoding="utf-8") as f:
        f.write(md_report)

if output_json:
    payload = {
        "environment": {
            "rooster_commit": git_sha,
            "booster_version": booster_version,
            "kernel_version": kver,
            "root": root_spec,
            "compression": compression,
            "kvm_enabled": kvm_enabled,
            "iterations": iterations,
            "warmup_iterations": warmup_iterations,
        },
        "init_sizes": init_sizes,
        "images": images,
        "boot_stats": boot_stats,
        "raw_runs": raw_runs,
    }
    with open(output_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
PYEOF
