"""Time report generation on 200 synthetic rows. No host probes or report files.

Run with Python 3.9 or later. Pass --before only for a trusted local copy of
the audit script. Bash sources both scripts and uses their row and report APIs.
"""
import argparse
import os
from pathlib import Path
from statistics import median
import subprocess
import time


SCRIPT = Path(__file__).resolve().parents[1] / "mac-posture-audit.sh"
WORKLOAD = r"""
source "$1" || exit 2
parse_args --json --redact
MACOS_VER=26.1
ARCH=arm64
hostname() { printf 'fixture'; }
for ((i=0; i<200; i++)); do
  case $((i % 10)) in
    0) st=fail ;;
    1|2) st=warn ;;
    3|4) st=skip ;;
    *) st=pass ;;
  esac
  _record "$st" "Check $i – synthetic & <demo> [one|two]" "Read \"setting_$i\"." "test.check.$i"
done
if [[ "$2" == md ]]; then emit_markdown_report; else _build_json_document; fi
"""


def measure(scripts, fmt, runs):
    samples = {name: [] for name, _ in scripts}
    expected = None
    for i in range(runs):
        # Alternate which version runs first. Check every output before reporting.
        for name, script in (scripts if i % 2 == 0 else reversed(scripts)):
            start = time.perf_counter()
            data = subprocess.check_output(
                ["/bin/bash", "-p", "-c", WORKLOAD, "benchmark", script, fmt],
                env=dict(os.environ, LC_ALL="C"),
            )
            samples[name].append(time.perf_counter() - start)
            if not data or (expected is not None and expected != data):
                raise SystemExit(f"{fmt} output is empty or differs between runs")
            expected = data
    current = median(samples["current"])
    if "before" in samples:
        before = median(samples["before"])
        print(f"{fmt}  {before:.4f} s → {current:.4f} s  {before/current:.1f}×  identical output")
    else:
        print(f"{fmt}  {current:.4f} s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, help="trusted earlier mac-posture-audit.sh to execute")
    parser.add_argument("--runs", type=int, default=5, help="runs per format and version (default 5)")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    scripts = [("current", SCRIPT)]
    if args.before:
        scripts.insert(0, ("before", args.before.resolve(strict=True)))
    print(f"Median of {args.runs} runs, 200 synthetic rows, no scan")
    for fmt in ("json", "md"):
        measure(scripts, fmt, args.runs)


if __name__ == "__main__":
    main()
