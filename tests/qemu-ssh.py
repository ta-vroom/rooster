"""Run the network failure and concurrent SSH scenarios from qemu-ssh.sh."""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time


def wait_for(proc, log, marker, timeout):
    deadline = time.monotonic() + timeout
    while proc.poll() is None and time.monotonic() < deadline:
        if marker in log.read_bytes():
            return
        time.sleep(0.025)
    if marker not in log.read_bytes():
        raise RuntimeError(f"missing guest marker {marker!r}")


def timing(log, phase):
    match = re.search(re.escape(phase) + r" took ([\d.]+) ms", log.read_text(errors="replace"))
    if not match:
        raise RuntimeError(f"missing timing for {phase}")
    return float(match[1])


def test_timeout(proc, log):
    # Make discovery consume part of the four-second budget before DHCP.
    wait_for(proc, log, b"net.load_modules took", 90)
    time.sleep(1.5)
    for request in ({"execute": "qmp_capabilities"},
                    {"execute": "device_add", "arguments": {
                        "driver": "virtio-net-pci", "netdev": "net0"}}):
        proc.stdin.write(json.dumps(request).encode() + b"\n")
    proc.stdin.flush()
    wait_for(proc, log, b"init.network_bringup took", 10)
    elapsed = timing(log, "init.network_bringup")
    if b"DHCPv4 timed out waiting for DHCPOFFER" not in log.read_bytes():
        raise RuntimeError("guest did not reach DHCP timeout")
    if not 3900 <= elapsed <= 4800:
        raise RuntimeError(f"network setup took {elapsed} ms with a 4 s timeout")
    return {"network_ms": elapsed, "discovery_ms": timing(log, "net.find_iface")}


def test_unlock(proc, log, host_port, key, passphrase):
    wait_for(proc, log, b"SSH unlock server listening", 90)
    wait_for(proc, log, b"network ready on", 10)
    # Keep the first client stalled mid-packet through the real login and boot.
    with socket.create_connection(("127.0.0.1", host_port), timeout=5) as idle:
        if idle.recv(4, socket.MSG_WAITALL) != b"SSH-":
            raise RuntimeError("idle peer did not receive the SSH banner")
        idle.sendall(b"SSH-2.0-idle-test\r\n\x00\x00")
        result = subprocess.run([
            "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
            "-p", str(host_port), "-i", key, "-T", "root@127.0.0.1",
        ], input=passphrase + "\n", text=True, capture_output=True, timeout=30)
        if result.returncode or "Volume unlocked." not in result.stdout:
            raise RuntimeError(f"SSH unlock failed {result.stdout!r} {result.stderr!r}")
        wait_for(proc, log, b"ROOSTER_BOOT_OK", 15)
        elapsed = timing(log, "init.ssh_server_shutdown")
        if elapsed > 2000:
            raise RuntimeError(f"stalled SSH client delayed shutdown by {elapsed} ms")
        return {"shutdown_ms": elapsed}


def main():
    directory, kernel, uuid, passphrase = sys.argv[1:]
    work = Path(directory)
    accel = os.environ.get("QEMU_ACCEL") or (
        "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    )
    runs = []
    for label, ip, port, key in [
        ("no-dhcp", "dhcp", 22, None),
        ("ssh-dhcp-ed25519", "dhcp", 22, "client_ed25519"),
        ("ssh-static-ecdsa", "10.0.2.15::10.0.2.2:255.255.255.0::eth0:off", 2222, "client_ecdsa"),
    ]:
        log = work / f"{label}.log"
        log.touch()
        mode = "ro" if port == 2222 else "rw"
        cmdline = (f"console=ttyS0 ip={ip} rd.ssh.port={port} rd.luks.name={uuid}=ssh-var-luks "
                   f"root=/dev/mapper/ssh-var-luks {mode} rooster.debug loglevel=8 printk.devkmsg=on panic=1")
        cmd = [
            "qemu-system-x86_64", "-accel", accel, "-cpu", "max", "-m", "1024M",
            "-kernel", kernel, "-initrd", work / "initramfs.img",
            "-drive", f"file={work}/disk.img,format=raw,if=virtio,snapshot=on",
            "-append", cmdline, "-display", "none", "-monitor", "none",
            "-serial", f"file:{log}", "-no-reboot",
        ]
        if key:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                host_port = sock.getsockname()[1]
            cmd += ["-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:{port}",
                    "-device", "virtio-net-pci,netdev=net0"]
        else:
            # Isolated virtual hub with no DHCP server.
            cmd += ["-netdev", "hubport,id=net0,hubid=0", "-qmp", "stdio"]
        print(f"Booting {label} ({accel})", flush=True)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                if key:
                    metrics = test_unlock(proc, log, host_port, work / key, passphrase)
                    proc.wait(timeout=10)
                else:
                    metrics = test_timeout(proc, log)
                runs.append(dict(metrics, case=label))
                print(json.dumps(runs[-1]), flush=True)
            except BaseException:
                print(log.read_text(errors="replace"), file=sys.stderr)
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()
    if output := os.environ.get("SSH_METRICS_JSON"):
        Path(output).write_text(json.dumps({"accel": accel, "runs": runs}, indent=2) + "\n")


if __name__ == "__main__":
    main()
