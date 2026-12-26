"""Run the fixtures created by qemu-boot.sh and collect debug timing markers."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def attach_root(proc, log, deadline):
    # Synchronize with PID 1, not host startup time. Wait for two scans
    # even if a slow emulated machine exceeds the 200 ms cache lifetime.
    with log.open() as serial:
        retries = 0
        while retries < 2:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("guest never retried missing root")
            time.sleep(0.02)
            for line in serial:
                retries += "rooster: storage fallback full=" in line

    commands = [
        {"execute": "qmp_capabilities"},
        {"execute": "device_add", "arguments": {
            "driver": "virtio-blk-pci", "drive": "rootdisk",
        }},
    ]
    requests = b"".join(json.dumps(cmd).encode() + b"\n" for cmd in commands)
    replies, _ = proc.communicate(requests, timeout=max(0, deadline - time.monotonic()))
    responses = [json.loads(line) for line in replies.splitlines()]
    if sum("return" in obj for obj in responses) != len(commands):
        raise RuntimeError(f"QMP hotplug failed: {responses}")


def boot(work, kernel, accel, label, root, mode):
    delayed = label.endswith("-delayed")
    log = work / f"{label}.log"
    cmd = [
        "qemu-system-x86_64", "-accel", accel, "-cpu", "max", "-m", "1024M",
        "-kernel", kernel, "-initrd", str(work / "initramfs.img"),
        "-nic", "none", "-display", "none", "-serial", f"file:{log}", "-monitor", "none", "-no-reboot",
        "-append", f"console=ttyS0 root={root} {mode} rooster.debug loglevel=8 printk.devkmsg=on panic=1",
    ]
    decoys = {"uuid-rw": 1, "uuid-busy-delayed": 12}.get(label, 0)
    for _ in range(decoys):
        cmd += ["-drive", f"file={work}/other.img,format=raw,if=virtio,snapshot=on"]
    disk = f"file={work}/disk.img,format=raw,snapshot=on"
    if delayed:
        cmd += ["-drive", disk + ",if=none,id=rootdisk",
                "-qmp", "stdio"]
    else:
        cmd += ["-drive", disk + ",if=virtio"]

    print(f"Booting {label} ({accel}, root={root})", flush=True)
    log.touch()
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 90
            if delayed:
                attach_root(proc, log, deadline)
            else:
                proc.communicate(timeout=90)
            text = log.read_text(errors="replace")
            if "ROOSTER_BOOT_OK" not in text:
                raise RuntimeError(f"{label} failed (exit={proc.returncode})")
            result = {"case": label, "root": root, "other_disks": decoys,
                      "full_scans": text.count("rooster: storage fallback full=true"),
                      "short_retries": text.count("rooster: storage fallback full=false")}
            for key, pattern in [
                ("root_mount_ms", r"init\.root_mount took ([\d.]+) ms"),
                ("pre_switch_root_ms", r"init\.pre_switch_root \(t\+([\d.]+) ms\)"),
            ]:
                match = re.search(pattern, text)
                if not match:
                    raise RuntimeError(f"missing {key} marker")
                result[key] = float(match[1])
            print(json.dumps(result), flush=True)
            return result
        except BaseException:
            if proc.poll() is None:
                proc.kill()
            print(log.read_text(errors="replace"), file=sys.stderr)
            raise


def main():
    directory, kernel, version, uuid, partuuid = sys.argv[1:]
    accel = os.environ.get("QEMU_ACCEL") or (
        "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    )
    cases = [
        ("uuid-rw", f"UUID={uuid}", "rw"),
        ("partuuid-ro", f"PARTUUID={partuuid}", "ro"),
        ("path-ro", "/dev/vda1", "ro"),
        ("path-delayed", "/dev/vda1", "ro"),
        ("uuid-busy-delayed", f"UUID={uuid}", "ro"),
    ]
    runs = [boot(Path(directory), kernel, accel, *case) for case in cases]
    if output := os.environ.get("BOOT_METRICS_JSON"):
        Path(output).write_text(json.dumps({
            "kernel": version, "accel": accel, "runs": runs,
        }, indent=2) + "\n")


if __name__ == "__main__":
    main()
