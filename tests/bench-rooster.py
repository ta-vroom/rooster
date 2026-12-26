"""Compare universal builds, large-file generation and extraction on a Linux host or VM."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from bench_utils import measure


def cpio_digest(image):
    with subprocess.Popen(["zstd", "-dc", image], stdout=subprocess.PIPE) as proc:
        digest = hashlib.file_digest(proc.stdout, "sha256").hexdigest()
        if proc.wait():
            raise RuntimeError("could not decompress image")
        return digest


def make_blob(blob, mib):
    # Sparse with distinct ends to catch truncation and misplaced data.
    with blob.open("wb") as stream:
        stream.write(b"start")
        stream.seek(mib * 1024 * 1024 - 3)
        stream.write(b"end")


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rooster", default="target/release/rooster")
    parser.add_argument("--baseline", help="optional second generator using the same init")
    parser.add_argument("--init-bin", default="target/x86_64-unknown-linux-musl/release/rooster-init")
    parser.add_argument("--modules-dir", type=Path, default=Path("/lib/modules") / os.uname().release)
    parser.add_argument("--iterations", type=int, default=7)
    parser.add_argument("--large-files", action="store_true",
                        help="also measure generation with 64, 256 and 512 MiB extra files")
    parser.add_argument("--cpus", type=int, nargs="+")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    affinity = sorted(os.sched_getaffinity(0))
    available = len(affinity)
    counts = args.cpus or sorted({min(available, n) for n in (2, 4, 8, 16)})
    if args.iterations < 1 or any(n < 1 or n > available for n in counts):
        parser.error(f"expected positive iterations and CPU counts in 1..{available}")

    generators = {"current": args.rooster}
    if args.baseline:
        generators["baseline"] = args.baseline
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        images = {key: work / f"{key}.img" for key in generators}
        config = Path(__file__).resolve().parents[1] / "pkl/default.pkl"
        build = ["build", "--universal", "--init-bin", args.init_bin,
                 "--config", config, "--modules-dir", args.modules_dir,
                 "--compression", "zstd", "--compression-level", "3"]
        expected = None
        commands = {key: [binary, *build, "-o", images[key]]
                    for key, binary in generators.items()}
        for n in counts:
            os.sched_setaffinity(0, affinity[:n])
            for label, stats in measure(commands, args.iterations).items():
                image = images[label]
                digest = cpio_digest(image)
                if expected is not None and expected != digest:
                    raise RuntimeError(f"CPIO mismatch for {label} with {n} CPUs")
                expected = digest
                runs.append(dict(stats, case="build", generator=label, cpus=n,
                                 image_bytes=image.stat().st_size, cpio_sha256=digest))

        # Use the same archive for every extractor, with a single large member.
        os.sched_setaffinity(0, affinity[:max(counts)])
        image = work / "extract.img"
        blob = work / "blob"
        make_blob(blob, 64)
        subprocess.run([args.rooster, *build, "--extra-file", f"{blob}:blob",
                        "-o", image], check=True, stdout=subprocess.DEVNULL)
        extract = {key: [binary, "extract", image, "blob", "--force", "-o", work / key]
                   for key, binary in generators.items()}
        for label, stats in measure(extract, args.iterations).items():
            if file_digest(blob) != file_digest(work / label / "blob"):
                raise RuntimeError(f"incorrect extracted payload for {label}")
            runs.append(dict(stats, case="extract-64MiB", generator=label, cpus=max(counts)))

        if args.large_files:
            for mib in (64, 256, 512):
                make_blob(blob, mib)
                # A second mapping to the same destination must be skipped.
                extra = ["--extra-file", f"{blob}:blob", "--extra-file", f"{blob}:/blob"]
                builds = {key: [*command, *extra] for key, command in commands.items()}
                expected = None
                expected_blob = file_digest(blob)
                for label, stats in measure(builds, args.iterations).items():
                    image = images[label]
                    digest = cpio_digest(image)
                    if expected is not None and expected != digest:
                        raise RuntimeError(f"CPIO mismatch for {label} with {mib} MiB")
                    expected = digest
                    subprocess.run([args.rooster, "extract", image, "blob", "--force",
                                    "-o", work / label], check=True, stdout=subprocess.DEVNULL)
                    if file_digest(work / label / "blob") != expected_blob:
                        raise RuntimeError(f"incorrect {mib} MiB payload for {label}")
                    runs.append(dict(stats, case=f"build-{mib}MiB", generator=label,
                                     cpus=max(counts), image_bytes=image.stat().st_size,
                                     cpio_sha256=digest))

    report = json.dumps({"modules_dir": str(args.modules_dir), "init_bin": args.init_bin,
                         "generators": generators, "runs": runs}, indent=2) + "\n"
    if args.output:
        args.output.write_text(report)
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
