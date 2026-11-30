#!/usr/bin/env bats

load '../helpers'

@test "--json --quick --redact emits valid JSON with counter parity" {
  run bash -c '"$1" --json --quick --redact 2>/dev/null' _ "$REPO_ROOT/mac-posture-audit.sh"

  [[ "$status" -eq 0 || "$status" -eq 1 ]]
  printf '%s\n' "$output" >"$BATS_TEST_TMPDIR/posture.json"
  python3 - "$BATS_TEST_TMPDIR/posture.json" <<'PY'
import json
import sys

d = json.load(open(sys.argv[1]))
s = d["summary"]
assert s["pass"] + s["warn"] + s["fail"] + s["skip"] == len(d["results"]), (s, len(d["results"]))
assert d["host"] == "<HOST>", d["host"]
assert all(r["status"] in ("pass", "warn", "fail", "skip") for r in d["results"])
assert all({"status", "label", "hint"} <= set(r) for r in d["results"])
PY
}

@test "--quick skips sudo-required Remote Login check" {
  run bash -c '"$1" --json --quick 2>/dev/null' _ "$REPO_ROOT/mac-posture-audit.sh"

  [[ "$status" -eq 0 || "$status" -eq 1 ]]
  printf '%s\n' "$output" >"$BATS_TEST_TMPDIR/posture.json"
  python3 - "$BATS_TEST_TMPDIR/posture.json" <<'PY'
import json
import sys

d = json.load(open(sys.argv[1]))
assert any(
    r["status"] == "skip" and "Remote Login state (requires sudo)" in r["label"]
    for r in d["results"]
), "missing quick-mode Remote Login skip"
PY
}

@test "JSON stdout stays valid with a summary line on stderr" {
  local summary="$BATS_TEST_TMPDIR/summary.txt"
  run /bin/bash -c '"$1" --json --quick --redact --summary-line 2>"$2"' _ "$REPO_ROOT/mac-posture-audit.sh" "$summary"

  [[ "$status" -eq 0 || "$status" -eq 1 ]]
  printf '%s\n' "$output" | python3 -c 'import json, sys; assert json.load(sys.stdin)["host"] == "<HOST>"'
  grep -q '^mac-posture-audit summary version=' "$summary"
}

emit_report_to_closed_stdout() {
  emit_summary 1>&-
}

@test "report writer failure returns exit status 2" {
  load_script
  pass "Fixture check passed" fixture.id

  run emit_report_to_closed_stdout

  [[ "$status" -eq 2 ]]
  [[ "$output" == *'write error'* ]]
  [[ "$output" != *'unbound variable'* ]]
}

@test "JSON writer reports a closed pipe as a write failure" {
  python3 - "$REPO_ROOT/mac-posture-audit.sh" <<'PYTEST'
import os
import subprocess
import sys

read_fd, write_fd = os.pipe()
os.close(read_fd)
with os.fdopen(write_fd, "wb") as output:
    result = subprocess.run(
        ["/bin/bash", "-c", 'source "$1"; parse_args --json; '
         'MACOS_VER=fixture; ARCH=arm64; pass "Fixture check passed" fixture.id; '
         'emit_summary', "_", sys.argv[1]],
        stdout=output, stderr=subprocess.PIPE, text=True,
    )
assert result.returncode == 2, (result.returncode, result.stderr)
assert "Broken pipe" in result.stderr, result.stderr
assert "unbound variable" not in result.stderr, result.stderr
PYTEST
}


@test "terminal audit returns a write error when its reader closes" {
  python3 - "$REPO_ROOT/mac-posture-audit.sh" <<'PYTEST'
import os
import subprocess
import sys

read_fd, write_fd = os.pipe()
os.close(read_fd)
with os.fdopen(write_fd, "wb") as output:
    result = subprocess.run(
        ["/bin/bash", "-c", 'source "$1"; '
         'detect_runtime() { MACOS_VER=fixture; ARCH=arm64; }; '
         'run_all_sections() { pass "Fixture check passed" fixture.id; }; '
         'main --quick', "_", sys.argv[1]],
        stdout=output, stderr=subprocess.PIPE, text=True,
    )
assert result.returncode == 2, (result.returncode, result.stderr)
PYTEST
}
