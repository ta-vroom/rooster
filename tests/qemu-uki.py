"""Exercise signed entry-specific UKI add-ons on a disposable FAT ESP."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import time

work = Path(sys.argv[1])
modules = [Path(p).resolve() for p in sys.argv[2:]]
efi = Path(os.getenv("SYSTEMD_EFI", "/usr/lib/systemd/boot/efi"))
code = os.getenv("OVMF_CODE", "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd")
template = os.getenv("OVMF_VARS", "/usr/share/edk2/x64/OVMF_VARS.4m.fd")
accel = os.getenv("QEMU_ACCEL", "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg")
esp = work / "esp.img"
key, cert = work / "key.pem", work / "cert.pem"
cmdline = ("console=ttyS0 rd.luks.name=cccccccc-dddd-4eee-8fff-000000000001=cryptroot "
           "root=/dev/mapper/cryptroot rw rooster.debug loglevel=8 printk.devkmsg=on panic=1")


def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def sign(src, dest):
    run("sbsign", "--key", key, "--cert", cert, "--output", dest, src)
    run("sbverify", "--cert", cert, dest)


def build(dest, *args):
    raw = work / "unsigned.efi"
    run("ukify", "build", *args, "--output", raw)
    sign(raw, dest)


def copy(src, name):
    run("mcopy", "-o", "-i", esp, src, "::/" + name)


def free_bytes():
    listing = subprocess.check_output(["mdir", "-i", esp, "::/"], env=dict(os.environ, LC_ALL="C"), text=True)
    return int("".join(re.search(r"([0-9 ]+) bytes free", listing)[1].split()))


def generator(tree):
    return [os.getenv("ROOSTER_BIN", "target/release/rooster"), "build",
            "--config", "pkl/default.pkl", "--init-bin",
            os.getenv("ROOSTER_INIT_BIN", "target/x86_64-unknown-linux-musl/release/rooster-init"),
            "--modules-dir", tree, "--kernel", tree.name, "--debug",
            "--add-module", "dm_crypt", "--add-module", "aesni_intel",
            "--add-module", "virtio_pci", "--add-module", "virtio_blk", "--add-module", "ext4",
            "--firmware-dir", work, "--add-firmware", "fixture.bin"]


def prepare():
    run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "2", "-subj", "/CN=Rooster VM test/", "-keyout", key, "-out", cert)
    run("virt-fw-vars", "--input", template, "--output", work / "vars.fd",
        "--enroll-cert", cert, "--add-db", "11111111-2222-3333-4444-555555555555", cert, "--no-microsoft", "--secure-boot")
    sign(efi / "systemd-bootx64.efi", work / "boot.efi")
    run("truncate", "-s", "256M", esp)
    run("mkfs.fat", "-F", "32", "-s", "1", esp)
    empty = free_bytes()
    for name in ("EFI", "EFI/BOOT", "EFI/Rooster", "loader", "loader/entries"):
        run("mmd", "-i", esp, "::/" + name)
    copy(work / "boot.efi", "EFI/BOOT/BOOTX64.EFI")
    common = work / "common.img"
    firmware = work / "firmware.img"
    (work / "fixture.bin").write_bytes(b"Rooster test firmware")
    config = work / "loader.conf"
    config.write_text("default kernel-0-normal.conf\ntimeout 0\n")
    copy(config, "loader/loader.conf")
    base = empty - free_bytes()
    shared = []
    for idx, tree in enumerate(modules):
        normal = work / f"{idx}.img"
        delta = work / f"{idx}-fallback.img"
        run(*generator(tree), "--common-output", common, "--firmware-output", firmware,
            "--fallback-output", delta, "-o", normal)
        for archive, expected in [(normal, False), (delta, True)]:
            listing = subprocess.check_output([generator(tree)[0], "inspect", archive, "--list"], text=True)
            if any(line.endswith("/nvme.ko") for line in listing.splitlines()) != expected:
                raise RuntimeError(f"{tree.name} needs nvme.ko exclusively in the fallback image")
        if idx == 0:
            for role, image in [("common", common), ("firmware", firmware)]:
                addon = work / f"{role}.efi"
                build(addon, "--initrd", image, "--cmdline", f"rooster.{role}=1")
                name = role + "-" + hashlib.sha256(addon.read_bytes()).hexdigest() + ".addon.efi"
                copy(addon, "EFI/Rooster/" + name)
                shared.append(name)
        uki = work / f"{idx}.efi"
        build(uki, "--linux", tree / "vmlinuz", "--uname", tree.name,
              "--cmdline", cmdline, "--initrd", normal)
        copy(uki, f"EFI/Rooster/{idx}.efi")
        addon = work / f"{idx}.addon.efi"
        build(addon, "--uname", tree.name, "--initrd", delta, "--cmdline", "rooster.fallback=1")
        copy(addon, f"EFI/Rooster/{idx}.addon.efi")
        for fallback in (False, True):
            name = f"kernel-{idx}-" + ("fallback" if fallback else "normal")
            entry = work / (name + ".conf")
            extras = shared + ([addon.name] if fallback else [])
            entry.write_text(f"title {name}\nuki /EFI/Rooster/{idx}.efi\n" +
                             "".join(f"extra /EFI/Rooster/{n}\n" for n in extras))
            copy(entry, "loader/entries/" + entry.name)
    return shared[0], base, empty - free_bytes()


def boot(label, idx=0, fallback=False, negative=None, standalone=False):
    name = f"kernel-{idx}-" + ("fallback" if fallback else "normal")
    if standalone:
        name = f"single-{idx}-normal"
    config = work / "loader.conf"
    config.write_text(f"default {name}.conf\ntimeout 0\neditor no\nauto-entries no\n")
    copy(config, "loader/loader.conf")
    shutil.copyfile(work / "vars.fd", work / "boot.fd")
    sock = work / "tpm.sock"
    sock.unlink(missing_ok=True)
    log = work / (label + ".log")
    print("Booting", label, modules[idx].name, flush=True)
    with subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={work}/tpmstate",
                           "--ctrl", f"type=unixio,path={sock}", "--flags", "not-need-init"]) as tpm:
        try:
            for _ in range(100):
                if sock.exists():
                    break
                time.sleep(.02)
            args = ["qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", accel,
                    "-cpu", "host" if accel == "kvm" else "max", "-m", "1536", "-global", "driver=cfi.pflash01,property=secure,value=on",
                    "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
                    "-drive", f"if=pflash,format=raw,file={work}/boot.fd",
                    "-drive", f"if=none,id=esp,format=raw,snapshot=on,file={esp}",
                    "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                    "-drive", f"if=none,id=root,format=raw,snapshot=on,file={work}/luks.img",
                    "-device", "nvme,drive=root,serial=rooster" if fallback else "virtio-blk-pci,drive=root",
                    "-chardev", f"socket,id=chrtpm,path={sock}", "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                    "-device", "tpm-tis,tpmdev=tpm0", "-nic", "none", "-display", "none", "-vga", "none",
                    "-serial", f"file:{log}", "-monitor", "none", "-no-reboot"]
            start = time.monotonic()
            with subprocess.Popen(args) as vm:
                try:
                    vm.wait(timeout=150)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
            elapsed = round((time.monotonic() - start) * 1000)
        finally:
            tpm.terminate()
    text = log.read_text(errors="replace")
    if os.getenv("UKI_LOG_DIR"):
        shutil.copyfile(log, Path(os.environ["UKI_LOG_DIR"]) / log.name)
    markers = ["Linux version " + modules[idx].name, "Secure boot enabled",
               "via TPM2 token", "ROOSTER_BOOT_OK"]
    if not standalone:
        markers += ["rooster.common=1", "rooster.firmware=1"]
    if fallback:
        markers += ["rooster.fallback=1", "LUKS2 header on /dev/nvme0n1"]
    missing = [marker for marker in markers if marker not in text]
    if negative:
        if ("ROOSTER_BOOT_OK" in text or "Kernel panic" not in text or "rooster.common=" in text
                or not any("common-" in line and negative in line for line in text.splitlines())
                or "Secure boot enabled" not in text):
            raise RuntimeError(f"{label} did not fail as expected: {text[-1500:]}")
    elif missing or "Kernel panic" in text or vm.returncode or ("rooster.fallback=1" in text) != fallback:
        raise RuntimeError(f"{label} missing {missing}, last serial output: {text[-1500:]}")
    print(label, elapsed, "ms", flush=True)
    timing = re.search(r"init.pre_switch_root \(t\+([\d.]+) ms", text)
    return dict(case=label, kernel=modules[idx].name, vm_ms=elapsed,
                init_ms=float(timing[1]) if timing else None, expected_failure=negative)


def standalone_images():
    # Record the allocation cost of four complete, independently signed UKIs.
    before = free_bytes()
    for idx, tree in enumerate(modules):
        for profile, flags in [("normal", []), ("fallback", ["--universal"])]:
            image = work / "standalone.img"
            run(*generator(tree), *flags, "-o", image)
            name = f"single-{idx}-{profile}"
            signed = work / "single.efi"
            build(signed, "--linux", tree / "vmlinuz", "--uname", tree.name,
                  "--cmdline", cmdline, "--initrd", image)
            copy(signed, f"EFI/Rooster/{name}.efi")
            entry = work / "single.conf"
            entry.write_text(f"title {name}\nuki /EFI/Rooster/{name}.efi\n")
            copy(entry, f"loader/entries/{name}.conf")
    return before - free_bytes()


def exercise(shared, base, layered):
    # Compare equal numbers of boot entries on the same filesystem.
    single_files = standalone_images()
    report = dict(accel=accel, layered_esp_bytes=layered,
                  standalone_esp_bytes=base + single_files, runs=[])
    print(json.dumps(report), flush=True)
    runs = report["runs"]
    runs.append(boot("standalone", standalone=True))
    runs.append(boot("normal"))
    runs.append(boot("fallback", fallback=True))
    runs.append(boot("old-fallback", 1, True))
    name = "EFI/Rooster/" + shared
    original = (work / "common.efi").read_bytes()
    changed = original.replace(b"rooster.common=1", b"rooster.common=2")
    if changed == original:
        raise RuntimeError("signed command line not found")
    bad = work / "modified.efi"
    bad.write_bytes(changed)
    copy(bad, name)
    runs.append(boot("tampered", negative="Access denied"))
    run("mdel", "-i", esp, "::/" + name)
    runs.append(boot("missing", negative="Not found"))
    runs.append(boot("rescue", 1, standalone=True))
    copy(work / "common.efi", name)
    runs.append(boot("rollback", 1))
    output = json.dumps(report, indent=2)
    print(output)
    if os.getenv("UKI_METRICS_JSON"):
        Path(os.environ["UKI_METRICS_JSON"]).write_text(output + "\n")


if __name__ == "__main__":
    if os.getenv("UKI_LOG_DIR"):
        Path(os.environ["UKI_LOG_DIR"]).mkdir(parents=True, exist_ok=True)
    exercise(*prepare())
