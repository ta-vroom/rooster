"""Linux child process measurements shared by Rooster's benchmark drivers."""

import math
import os
import statistics
import subprocess
import time


def measure(commands, iterations, warmups=1):
    """Alternate candidate order each round to reduce bias from changes in host load."""
    samples = {key: [] for key in commands}
    order = list(commands)
    for i in range(warmups + iterations):
        for key in order:
            start = time.perf_counter_ns()
            with subprocess.Popen(commands[key], stdout=subprocess.DEVNULL) as proc:
                _, status, usage = os.wait4(proc.pid, 0)
                proc.returncode = os.waitstatus_to_exitcode(status)
                if proc.returncode:
                    raise subprocess.CalledProcessError(proc.returncode, commands[key])
            if i >= warmups:
                samples[key].append((
                    round((time.perf_counter_ns() - start) / 1e6, 3),
                    round((usage.ru_utime + usage.ru_stime) * 1000, 3),
                    usage.ru_maxrss,
                ))
        order.reverse()

    results = {}
    for key, runs in samples.items():
        elapsed, cpu, rss = zip(*runs)
        results[key] = {
            "median_ms": statistics.median(elapsed),
            "p95_ms": sorted(elapsed)[math.ceil(0.95 * len(elapsed)) - 1],
            "runs_ms": elapsed,
            "median_cpu_ms": statistics.median(cpu),
            "cpu_ms": cpu,
            "peak_rss_kib": max(rss),
            "rss_kib": rss,
        }
    return results
