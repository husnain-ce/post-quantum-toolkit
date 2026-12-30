# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the local kit benchmarks with python3 -B measure.py [--quick].

One worker runs at a time. Abort on any invalid observation, keep every
completed timing. For C cases, R rounds and S sizes the parent keeps O(CRS)
numbers, never file contents. Each worker uses O(largest file) space.
"""

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from model import (
    LANGUAGES,
    MIB,
    PURPOSE,
    SEED,
    SIZES,
    SUITES,
    check_sizes,
    describe,
    peaks,
    rotate,
    schedule,
    summary,
)
from show import display

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
PYTHON = [sys.executable, "-B"]
NODE = [
    os.getenv("NODE", "node"),
    "--single-threaded",
    "--v8-pool-size=1",
    "--disable-warning=ExperimentalWarning",
]
MEMORY_CASE = (SUITES[0], 1, False)
EDGES = (0, 1, 65535, 65536, 65537)


class Run:
    def __init__(self, folder, quick):
        self.start = time.monotonic()
        self.limit = 60 if quick else 600
        self.quick = quick
        self.folder = folder
        self.env = dict(
            os.environ,
            GOPROXY="off",
            GOSUMDB="off",
            GOTOOLCHAIN="local",
            GOWORK="off",
            GOFLAGS="-mod=readonly -p=1",
            GOMAXPROCS="2",
            GOMEMLIMIT="512MiB",
            UV_THREADPOOL_SIZE="1",
            PYTHONPATH=str(KIT / "python/src"),
        )
        self.workers = {
            "go": [folder / "worker"],
            "python": [*PYTHON, HERE / "worker.py"],
            "typescript": [*NODE, folder / "measure/worker.mjs"],
        }
        self.cli = {
            "go": [folder / "hfc"],
            "python": [*PYTHON, "-m", "hybrid_file_crypto"],
            "typescript": [*NODE, folder / "typescript/src/cli.js"],
        }
        self.load = []
        self.high_water = 0

    def command(self, argv, data=None, cwd=None):
        return subprocess.run(
            argv,
            input=data,
            text=True,
            check=True,
            stdout=subprocess.PIPE,
            env=self.env,
            cwd=cwd or self.folder,
            timeout=self.limit - (time.monotonic() - self.start),
        ).stdout.strip()

    def build(self):
        print(
            "Node's post-quantum WebCrypto APIs are experimental. Repeated warnings suppressed.",
            file=sys.stderr,
        )
        ts = KIT / "typescript"
        compiler = ts / "node_modules/typescript/bin/tsc"
        if not compiler.is_file():
            raise SystemExit("The kit's local TypeScript compiler is required.")
        machine = json.loads(
            self.command(
                [
                    *NODE,
                    "-p",
                    """JSON.stringify({
            node:process.version, node_openssl:process.versions.openssl,
            cpu:require("os").cpus()[0]?.model, cpus:require("os").cpus().length,
            ram_bytes:require("os").totalmem()})""",
                ]
            )
        )
        machine.update(
            os="macOS " + platform.mac_ver()[0]
            if sys.platform == "darwin"
            else platform.system() + " " + platform.release(),
            arch=platform.machine(),
            python=platform.python_version(),
            cryptography=self.command(
                [*PYTHON, "-c", "import cryptography;print(cryptography.__version__)"]
            ),
            python_openssl=self.command(
                [
                    *PYTHON,
                    "-c",
                    "from cryptography.hazmat.backends.openssl import backend;print(backend.openssl_version_text())",
                ]
            ),
            go=self.command(["go", "version"]),
            tsc=self.command([*NODE, compiler, "--version"]),
        )
        self.command(["go", "build", "-o", self.folder / "worker", "."], cwd=HERE)
        self.command(["go", "build", "-o", self.folder / "hfc", "./cmd/hfc"], cwd=KIT / "go")
        (self.folder / "package.json").write_text('{"type":"module"}')
        self.command([*NODE, compiler, "-p", HERE, "--noEmit", "false", "--outDir", self.folder])
        return machine

    def worker(self, lang, mode, case, sizes):
        suite, recipients, signed = case
        job = dict(
            mode=mode,
            suite=suite,
            recipients=recipients,
            signed=signed,
            purpose=PURPOSE,
            sizes=sizes,
        )
        reply = json.loads(self.command(self.workers[lang], json.dumps(job)))
        if not 0 < reply["rss"] < 1800 * MIB:
            raise ValueError(f"Unexpected {lang} worker peak RSS {reply['rss']}")
        self.high_water = max(self.high_water, reply["rss"])
        if mode not in ("fixture", "profile"):
            check_sizes(case, sizes, reply["samples"])
        return reply

    def log(self, label):
        elapsed = round(time.monotonic() - self.start, 2)
        load = round(os.getloadavg()[0], 2)
        self.load.append(dict(stage=label, seconds=elapsed, load_1m=load))
        print(f"{label}  {elapsed}s  load {load}", file=sys.stderr, flush=True)

    def sizes(self):
        rows = []
        for case, _, langs in next(schedule(self.quick)):
            if case[0] == "aes":
                continue
            row = dict(suite=case[0], recipients=case[1], signed=case[2])
            for lang in langs:
                samples = self.worker(lang, "time", case, EDGES)["samples"]
                row[lang] = [s["wire"] for s in samples]
            rows.append(row)
        return rows

    def timing(self):
        cli = defaultdict(list)
        groups = defaultdict(lambda: defaultdict(list))
        for i, blocks in enumerate(schedule(self.quick)):
            for lang in rotate(i):
                start = time.perf_counter_ns()
                usage = self.command([*self.cli[lang], "--help"])
                elapsed = time.perf_counter_ns() - start
                if "keygen" not in usage:
                    raise ValueError(f"{lang} did not print its usage")
                cli[lang].append(elapsed)
            for case, sizes, langs in blocks:
                for lang in langs:
                    run = self.worker(lang, "time", case, sizes)
                    times = groups[lang, case]
                    if case[1]:
                        times["reader_ns"].append(run["reader_ns"])
                    if case[2]:
                        times["signer_ns"].append(run["signer_ns"])
                    for point in run["samples"]:
                        n = point["size"]
                        times["wire", n].append(point["wire"])
                        for op in ("seal", "open"):
                            times[op, n].append(point[op + "_ns"])
            self.log(f"time {i + 1}")
        return {lang: summary(values) for lang, values in cli.items()}, describe(groups)

    def repeat_open(self):
        # Separate paired observations. Never use these to replace a poor fit.
        case = (SUITES[2], 64, False)
        started = time.monotonic()
        rows = []
        sizes = SIZES[2:]
        for i in range(9):
            order = sizes if i % 2 == 0 else reversed(sizes)
            for n in order:
                result = self.worker("typescript", "repeat", case, [n])
                rows.append(
                    dict(
                        **result["samples"][0],
                        rss=result["rss"],
                        load_1m=round(os.getloadavg()[0], 2),
                    )
                )
        return dict(
            suite=case[0],
            recipients=64,
            signed=False,
            runs=rows,
            seconds=round(time.monotonic() - started, 2),
        )

    def memory(self):
        sizes = (0, *SIZES)
        self.worker("python", "fixture", MEMORY_CASE, sizes)
        values = defaultdict(list)
        for i in range(3 if self.quick else 5):
            for j, n in enumerate(sizes):
                for op in ("seal", "open"):
                    for lang in rotate(i + j):
                        run = self.worker(lang, op, MEMORY_CASE, [n])
                        values[lang, op, n].append(run["rss"])
                        if lang == "typescript":
                            values["node_buffers_at_return", op, n].append(run["buffers"])
            self.log(f"memory {i + 1}")

        def by_operation(name):
            return {op: [peaks(values[name, op, n]) for n in sizes] for op in ("seal", "open")}

        return dict(
            suite=MEMORY_CASE[0],
            recipients=1,
            signed=False,
            plain_bytes=sizes,
            peak_rss={lang: by_operation(lang) for lang in LANGUAGES},
            node_buffers_at_return=by_operation("node_buffers_at_return"),
        )


def collect(run):
    run.log("start")
    report = dict(
        started_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        quick=run.quick,
        machine=run.build(),
        purpose=PURPOSE,
        seed=SEED,
        method="One 1 KiB warmup per timed worker. Keep all timed samples. Abort on error.",
        fit="Weighted by inverse median squared. Residual = median minus prediction. Flag above both 15% and IQR, or negative coefficient.",
        edge_plain_bytes=EDGES,
        edges=run.sizes(),
        plain_bytes=SIZES,
    )
    run.log("sizes checked")
    report["cli_help"], report["cases"] = run.timing()
    report["memory"] = run.memory()
    if not run.quick:
        report["python_64_p384_profiles"] = [
            run.worker("python", "profile", (SUITES[1], 64, False), []) for _ in range(5)
        ]
        run.log("profile")
        report["node_repeat_open"] = run.repeat_open()
        run.log("repeat open")
    report.update(progress=run.load, largest_worker_rss_bytes=run.high_water)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="three cases and AES, three rounds")
    args = parser.parse_args()
    dest = HERE / ("quick.json" if args.quick else "results.json")
    (HERE / ".cache").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=HERE / ".cache") as tmp:
        run = Run(Path(tmp), args.quick)
        report = collect(run)
        # Interrupting a repeat should leave the last complete report intact.
        path = Path(tmp) / "report.json"
        path.write_text(json.dumps(report, separators=(",", ":"), allow_nan=False) + "\n")
        path.replace(dest)
    print(f"{dest.name} written in {time.monotonic() - run.start:.2f}s")
    display(report)


if __name__ == "__main__":
    main()
