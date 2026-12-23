#!/usr/bin/env python3
"""Render a mac-posture-audit --json document as a self-contained HTML report.

Opt-in companion (v1.4). The core auditor stays a single read-only shell script;
this tool is a separate, stdlib-only renderer so the report can be shared as one
HTML file with no external assets, no network, and no dependencies beyond an
installed Python 3 interpreter.

    ./mac-posture-audit.sh --json --redact > posture.json
    python3 tools/render_report.py posture.json --output report.html
    python3 tools/render_report.py posture.json --baseline prior.json --output changes.html
    # or pipe:
    ./mac-posture-audit.sh --json --redact | python3 tools/render_report.py --output report.html

Use --output report.html to create a private file without replacing an existing
path. Shell redirection uses the shell's permissions and overwrite rules.

Exit codes: 0 on success, 2 on input/output or usage error.
"""

from __future__ import annotations

import argparse
from collections import Counter
import errno
import html
import json
import math
import os
import re
import subprocess
import sys
import tempfile

_SURROGATE = re.compile(r"[\ud800-\udfff]")

TIER_ORDER = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
STATUS_LABEL = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "skip": "SKIP"}
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_ROWS = 10000
MAX_TEXT_LENGTH = 65536

CSS = """
:root {
  color-scheme: light dark;
  --paper: #fff; --ink: #172d3d; --muted: #516576; --line: #d9e1e6;
  --soft: #f3f6f8; --accent: #065b76;
  --fail: #b32e42; --warn: #955315; --pass: #087360; --skip: #607081;
}
* { box-sizing: border-box; }
body {
  margin: auto; padding: 2.6rem 5%; max-width: 72rem;
  background: var(--paper); color: var(--ink); overflow-wrap: anywhere;
  font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
}
@media screen and (prefers-color-scheme: dark) {
  :root {
    --paper: #121c26; --ink: #ecf2f6; --muted: #afc1cd; --line: #374757;
    --soft: #1e2c39; --accent: #83d8f7;
    --fail: #ff91a1; --warn: #ffbf78; --pass: #6edabf; --skip: #b1bfce;
  }
}
h1, h2, p { margin: 0; }
h1 { font-size: clamp(1.65rem, 4vw, 2.3rem); letter-spacing: -.045em; line-height: 1.18; }
h2 { font-size: 1.28rem; letter-spacing: -.025em; margin: 2rem 0 .65rem; }
header, .legend, .bar { display: flex; align-items: center; }
header { justify-content: space-between; flex-wrap: wrap; gap: .6rem; }
header { border-top: 4px solid var(--accent); padding-top: 1.4rem; }
.meta, code, footer, .note { color: var(--muted); font-size: .87rem; }
.meta { margin: .55rem 0 1.25rem; }
code, .number { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: .8rem; }
.priority, .status { font-size: .78rem; font-weight: 700; letter-spacing: .035em; }
.priority { padding: .35rem .7rem; border: 1px solid currentColor; border-radius: .3rem; }
.fail, .urgent, .high, .regressed { color: var(--fail); }
.warn, .medium { color: var(--warn); }
.pass, .improved { color: var(--pass); }
.skip { color: var(--skip); }
.legend { margin: 1.35rem 0 .4rem; font-variant-numeric: tabular-nums; }
.legend > div { flex: 1; }
.legend strong { font-size: 1.75rem; margin-right: .4rem; letter-spacing: -.04em; }
.legend span { font-size: .85rem; font-weight: 600; }
.bar { gap: 3px; height: .55rem; margin-bottom: .8rem; }
.bar span { background: currentColor; height: 100%; }
.risk { display: grid; grid-template-columns: 2rem 6rem 1fr; column-gap: .65rem; }
.risk, .check { padding: .95rem 0; border-top: 1px solid var(--line); }
.risk .status, .number, .check > .status { padding-top: .18rem; }
.risk .status { text-transform: uppercase; display: inline-block; }
.risk small { display: block; color: var(--muted); font-size: .78rem; margin-top: .25rem; }
.hint { margin: .25rem 0; white-space: pre-wrap; color: var(--muted); font-size: .93rem; }
.changes { border-block: 1px solid var(--line); padding: .85rem 0; }
.changes strong { display: inline-block; margin: 0 1.1rem .3rem 0; font-size: .93rem; }
fieldset { border: none; padding: 0; margin: .8rem 0 0; min-width: 0; }
input, .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
label {
  display: inline-block; background: var(--soft); padding: .45rem .8rem;
  margin: 0 .35rem .4rem 0; font-weight: 600; font-size: .86rem; cursor: pointer; border-radius: .32rem;
}
label:hover { text-decoration: underline; }
input:checked + label { background: var(--ink); color: var(--paper); }
input:focus-visible + label { outline: 3px solid var(--accent); outline-offset: 2px; }
.checks { margin-top: .5rem; }
.check { display: grid; grid-template-columns: 4.5rem minmax(0, 1fr) minmax(0, 2fr); gap: .8rem; }
.delta { font-size: .82rem; margin-top: .25rem; font-weight: 600; }
@media screen {
  #fail:checked ~ .checks .check:not(.is-fail),
  #warn:checked ~ .checks .check:not(.is-warn),
  #skip:checked ~ .checks .check:not(.is-skip),
  #pass:checked ~ .checks .check:not(.is-pass),
  #changed:checked ~ .checks .check:not(.changed) { display: none; }
}
footer { margin-top: 2rem; padding: 1rem 0; border-top: 1px solid var(--line); }
@media screen and (max-width: 42rem) {
  body { padding: 1.25rem 5%; }
  .legend strong { display: block; font-size: 1.5rem; }
  .risk, .check { grid-template-columns: auto 1fr; gap: .4rem .75rem; }
  .risk > div:last-child, .check > div:last-child { grid-column: 1 / -1; }
  .risk small { display: inline; margin-left: .6rem; }
}
@media print {
  body { padding: 0; font-size: 10pt; }
  input, label, .bar { display: none; }
  .risk, .check { break-inside: avoid; }
  h2 { break-after: avoid; }
}
"""


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _text(value: object, field: str, *, nonempty: bool = False) -> None:
    if not isinstance(value, str) or (nonempty and not value):
        raise ValueError(f"{field} must be a {'non-empty ' if nonempty else ''}string")
    if len(value) > MAX_TEXT_LENGTH:
        raise ValueError(f"{field} exceeds {MAX_TEXT_LENGTH} characters")
    # ASCII cannot contain surrogate code points; keep the same check for other text.
    if not value.isascii() and _SURROGATE.search(value):
        raise ValueError(f"{field} contains an invalid Unicode surrogate")


def _count(value: object, field: str) -> None:
    # bool is an int subclass, but is not an audit counter.
    if type(value) is not int or not 0 <= value <= MAX_ROWS:
        raise ValueError(f"{field} must be an integer from 0 to {MAX_ROWS}")


def validate(doc: object) -> dict:
    """Check fields used by the renderer; permit additive/legacy schema fields.

    Counts and top-risk references must agree with the check rows. Validation
    is also used by render(), so imported callers get the same protection as
    the command line. No input data is modified.
    """
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ValueError("input must be a mac-posture-audit object with a results array")
    results = doc["results"]
    if len(results) > MAX_ROWS:
        raise ValueError(f"results exceeds {MAX_ROWS} rows")
    for field in ("host", "macos", "arch"):
        if field in doc:
            _text(doc[field], field)

    counts = dict.fromkeys(STATUS_LABEL, 0)
    by_id = {}
    for index, row in enumerate(results):
        field = f"results[{index}]"
        if not isinstance(row, dict):
            raise ValueError(f"{field} must be an object")
        _text(row.get("id"), f"{field}.id", nonempty=True)
        _text(row.get("label"), f"{field}.label")
        if "hint" in row:
            _text(row["hint"], f"{field}.hint")
        status = row.get("status")
        if not isinstance(status, str) or status not in STATUS_LABEL:
            raise ValueError(f"{field}.status must be pass, warn, fail, or skip")
        if row["id"] in by_id:
            raise ValueError(f"{field}.id duplicates another check")
        by_id[row["id"]] = row
        counts[status] += 1
    counts["total"] = len(results)

    if "summary" in doc:
        summary = doc["summary"]
        if not isinstance(summary, dict):
            raise ValueError("summary must be an object")
        for status in STATUS_LABEL:
            _count(summary.get(status), f"summary.{status}")
            if summary[status] != counts[status]:
                raise ValueError(f"summary.{status} does not match results")
        if "total" in summary:
            _count(summary["total"], "summary.total")
            if summary["total"] != len(results):
                raise ValueError("summary.total does not match results")

    verdict = doc.get("executive_verdict", {})
    if not isinstance(verdict, dict):
        raise ValueError("executive_verdict must be an object")
    for field in ("profile", "text"):
        if field in verdict:
            _text(verdict[field], f"executive_verdict.{field}")
    if "tier" in verdict:
        tier = verdict["tier"]
        if not isinstance(tier, str) or tier not in (*TIER_ORDER, "none"):
            raise ValueError("executive_verdict.tier is not a valid priority")
        if tier == "none" and counts["warn"] + counts["fail"]:
            raise ValueError("executive_verdict.tier is none but results contain risks")

    top = doc.get("top_risks", [])
    if not isinstance(top, list) or len(top) > MAX_ROWS:
        raise ValueError(f"top_risks must be an array of at most {MAX_ROWS} rows")
    seen = set()
    ranks = set()
    for index, risk in enumerate(top):
        field = f"top_risks[{index}]"
        if not isinstance(risk, dict):
            raise ValueError(f"{field} must be an object")
        _text(risk.get("id"), f"{field}.id", nonempty=True)
        _text(risk.get("label"), f"{field}.label")
        if "hint" in risk:
            _text(risk["hint"], f"{field}.hint")
        if "effort" in risk and risk["effort"] not in ("low", "medium", "high"):
            raise ValueError(f"{field}.effort must be low, medium, or high")
        tier = risk.get("tier")
        if not isinstance(tier, str) or tier not in TIER_ORDER:
            raise ValueError(f"{field}.tier is not a valid risk priority")
        _count(risk.get("rank"), f"{field}.rank")
        if not 1 <= risk["rank"] <= len(top) or risk["rank"] in ranks:
            raise ValueError(f"{field}.rank must be unique and contiguous from 1")
        ranks.add(risk["rank"])
        if risk["id"] in seen:
            raise ValueError(f"{field}.id duplicates another top risk")
        seen.add(risk["id"])
        original = by_id.get(risk["id"])
        if original is None or original["status"] not in ("warn", "fail"):
            raise ValueError(f"{field} must refer to a warning or failure in results")
        if risk.get("status") != original["status"] or risk["label"] != original["label"]:
            raise ValueError(f"{field} does not match its result row")
    return counts


def _compare(doc: dict, baseline: dict) -> tuple[dict, str]:
    """Use only prior statuses for matched IDs. Never copy baseline text into the report."""
    previous = {row["id"]: row["status"] for row in baseline["results"]}
    old_profile = baseline.get("executive_verdict", {}).get("profile")
    profile = doc.get("executive_verdict", {}).get("profile")
    hosts = (baseline.get("host"), doc.get("host"))
    if all(host and host != "<HOST>" for host in hosts) and hosts[0] != hosts[1]:
        reason = "Host names differ."
    elif not profile or not old_profile or "unknown" in (profile, old_profile):
        reason = "A profile is unknown."
    elif profile != old_profile:
        reason = "Profiles differ."
    else:
        reason = ""

    severity = {"pass": 0, "warn": 1, "fail": 2}
    changes = {}
    for row in doc["results"]:
        old = previous.pop(row["id"], None)
        new = row["status"]
        if old == new:
            continue
        if old is None:
            kind = "Added"
        elif "skip" in (old, new):
            kind = "Coverage"
        elif reason:
            kind = "Changed"
        elif severity[new] > severity[old]:
            kind = "Regressed"
        else:
            kind = "Improved"
        changes[row["id"]] = (kind, old)

    counts = Counter(kind for kind, _ in changes.values())
    counts["Removed"] = len(previous)
    parts = []
    for kind in ("Regressed", "Improved", "Changed", "Coverage", "Added", "Removed"):
        count = counts[kind]
        if count:
            label = kind.lower()
            if kind == "Coverage":
                label = "coverage change" if count == 1 else "coverage changes"
            parts.append(f'<strong class="{kind.lower()}">{count} {label}</strong>')
    summary = "".join(parts)
    notes = []
    if reason:
        notes.append(f"{reason} The report marks status changes as unclassified.")
    if any(not host or host == "<HOST>" for host in hosts):
        notes.append("Confirm that both reports came from the same Mac.")
    if counts["Coverage"]:
        notes.append("A coverage change means that a check changed to or from SKIP.")
    if previous:
        notes.append("Only the earlier report contains the removed checks. This report omits their details.")
    if not summary:
        summary = "No check IDs or statuses changed."
    return changes, ('<h2>Changes since baseline</h2><div class="changes">' + summary
                     + f'<p class="note">{" ".join(notes)}</p></div>')


def _overview(summary: dict) -> str:
    # Keep the exact totals available as a single sentence to screen readers.
    text = " · ".join(f"{summary[key]} {key}" for key in STATUS_LABEL)
    out = [f'<p class="sr">{text} ({summary["total"]} total)</p>']
    if not summary["total"]:
        return "".join(out) + "<p>This report contains no checks.</p>"
    out.append('<div class="legend" aria-hidden="true">')
    bar = []
    for key, label in (("fail", "Failed"), ("warn", "Warnings"), ("pass", "Passed"), ("skip", "Skipped")):
        count = summary[key]
        out.append(f'<div class="{key}"><strong>{count}</strong><span>{label}</span></div>')
        if count:
            bar.append(f'<span class="{key}" style="flex:{count}"></span>')
    out.append('</div><div class="bar" aria-hidden="true">' + "".join(bar) + "</div>")
    if summary["skip"]:
        out.append('<p class="note">Skipped checks provide information or remain unverified.</p>')
    return "".join(out)


def _finding(row: dict) -> str:
    hint = f'<div class="hint">{esc(row["hint"])}</div>' if row.get("hint") else ""
    return esc(row["label"]) + hint


def _risks(doc: dict, summary: dict) -> str:
    top = sorted(doc.get("top_risks", []), key=lambda r: (TIER_ORDER[r["tier"]], r["rank"]))
    total = summary["fail"] + summary["warn"]
    out = ["<h2>Top risks to address</h2>"]
    if not top:
        if total:
            out.append("<p>No ranked risks were included. Review the warnings and failures below.</p>")
        else:
            out.append("<p>No warnings or failures.</p>")
        return "".join(out)
    if len(top) < total:
        out.append(f'<p class="note">The ranking covers {len(top)} of {total} warnings and failures.</p>')
    by_id = {row["id"]: row for row in doc["results"]}
    for risk in top:
        row = by_id[risk["id"]]
        tier = risk["tier"]
        effort = f'<small>{risk["effort"].capitalize()} effort</small>' if "effort" in risk else ""
        out.append(
            f'<article class="risk"><span class="number">{risk["rank"]:02}</span>'
            f'<div><div class="status {tier}">{tier}</div>{effort}</div>'
            f'<div>{_finding(row)}<code>{esc(row["id"])}</code></div></article>'
        )
    return "".join(out)


def _checks(results: list, summary: dict, changes: dict) -> str:
    out = ['<h2>All checks</h2>']
    if not results:
        return "".join(out) + "<p>No current results.</p>"
    order = ("fail", "warn", "skip", "pass")
    out.append('<p>Failures and warnings are listed first.</p>')
    out.append('<fieldset><legend class="sr">Filter checks</legend>')
    filters = [("all", "All", len(results)), ("changed", "New or changed", len(changes))]
    filters.extend((key, STATUS_LABEL[key].title(), summary[key]) for key in order)
    for key, name, count in filters:
        if count:
            selected = " checked" if key == "all" else ""
            out.append(f'<input type="radio" name="status" id="{key}"{selected}>'
                       f'<label for="{key}">{name} · {count}</label>')
    out.append('<div class="checks">')
    by_status = {status: [] for status in order}
    for row in results:
        by_status[row["status"]].append(row)
    for row in (item for status in order for item in by_status[status]):
        status = row["status"]
        change = changes.get(row["id"])
        delta = ""
        if change:
            kind, old = change
            transition = f" · {STATUS_LABEL[old]} → {STATUS_LABEL[status]}" if old else ""
            delta = f'<div class="delta {kind.lower()}">{kind}{transition}</div>'
        extra = " changed" if change else ""
        out.append(
            f'<article class="check is-{status}{extra}">'
            f'<span class="status {status}">{STATUS_LABEL[status]}</span>'
            f'<div><code>{esc(row["id"])}</code>{delta}</div>'
            f'<div>{_finding(row)}</div></article>'
        )
    out.append("</div></fieldset>")
    return "".join(out)


def render(doc: dict, *, baseline: dict | None = None) -> str:
    summary = validate(doc)
    changes, comparison = {}, ""
    if baseline is not None:
        validate(baseline)
        changes, comparison = _compare(doc, baseline)
    verdict = doc.get("executive_verdict", {})
    tier = verdict.get("tier", "not provided")
    tier_class = verdict.get("tier", "unknown")
    out = ["<!doctype html><html lang=en><head><meta charset=utf-8>"]
    out.append('<meta http-equiv="Content-Security-Policy" content="'
               "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
               "form-action 'none'\">")
    out.append('<meta name="referrer" content="no-referrer">')
    out.append('<meta name=viewport content="width=device-width, initial-scale=1">')
    out.append("<title>macOS Posture Audit</title>")
    out.append(f"<style>{CSS}</style></head><body>")
    out.append('<header><h1>macOS Posture Audit</h1>'
               f'<span class="priority {tier_class}">Action priority: {tier}</span></header>')
    out.append(
        f'<p class="meta">Host <code>{esc(doc.get("host", "?"))}</code> · '
        f'macOS {esc(doc.get("macos", "?"))} · {esc(doc.get("arch", "?"))} · '
        f'Profile&nbsp;<code>{esc(verdict.get("profile", "?"))}</code></p><main>'
    )
    if verdict.get("text"):
        out.append(f'<p>{esc(verdict["text"])}</p>')
    out.extend((_overview(summary), comparison, _risks(doc, summary),
                _checks(doc["results"], summary, changes)))
    out.append("</main><footer>Generated by mac-posture-audit. Run the audit with "
               "<code>--redact</code> and review the report before sharing. "
               "Printing includes all checks.</footer></body></html>")
    return "".join(out)


def _unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("input contains a duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("input contains a non-finite JSON number")


def _parse_number(value: str):
    # Bound numeric conversion on older macOS Python versions that do not have
    # the newer interpreter limit on integer-string conversion.
    if len(value) > 128:
        raise ValueError("input contains an excessively long JSON number")
    if any(char in value for char in ".eE"):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("input contains a non-finite JSON number")
        return number
    return int(value)


def read_document(stream) -> object:
    raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"input exceeds {MAX_INPUT_BYTES} bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant,
                      parse_int=_parse_number, parse_float=_parse_number)


def _clear_inherited_acl(fd: int) -> None:
    if sys.platform != "darwin":
        return
    # macOS mode 0600 does not restrict an inherited allow ACL. Clear the ACL
    # on the newly created file before writing content. Passing the open FD to
    # the stock utility avoids reopening a pathname that could be replaced.
    try:
        subprocess.run(["/bin/chmod", "-N", f"/dev/fd/{fd}"], pass_fds=(fd,),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as error:
        raise OSError("could not remove inherited ACL from the new output file") from error


def _write_new_file(path: str, text: str) -> None:
    """Make a complete private report visible without replacing an existing path."""
    parent = os.path.dirname(path) or "."
    # Stage on the same filesystem; the destination is never exposed on write
    # or close failure. A hard link publishes atomically without overwriting
    # another file or following an existing destination symlink.
    try:
        staging = tempfile.TemporaryDirectory(prefix=".render-report-", dir=parent)
    except OSError as error:
        raise OSError(error.errno, error.strerror, parent) from error
    try:
        staged = os.path.join(staging.name, "report")
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            _clear_inherited_acl(stream.fileno())
            stream.write(text)
        try:
            os.link(staged, path)
        except OSError as error:
            message = error.strerror or str(error)
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV):
                message = f"{message}; the output folder must support hard links"
            raise OSError(error.errno, message, path) from error
    finally:
        try:
            staging.cleanup()
        except OSError as error:
            # An error cleaning temporary output must not mask the write error
            # or report a complete, published file as failed.
            print(f"render_report: warning: could not clear staging directory: {error}", file=sys.stderr)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", nargs="?", help="posture JSON file (default: stdin)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="compare statuses with an earlier JSON report from the same Mac")
    parser.add_argument("--output", metavar="FILE",
                        help="create a private HTML file; refuse an existing path")
    args = parser.parse_args(argv[1:])
    try:
        if args.input:
            with open(args.input, "rb") as stream:
                doc = read_document(stream)
        else:
            doc = read_document(sys.stdin.buffer)
        baseline = None
        if args.baseline is not None:
            with open(args.baseline, "rb") as stream:
                baseline = read_document(stream)
            if baseline is None:
                raise ValueError("baseline must be a report object")
        output = render(doc, baseline=baseline)
    except (OSError, ValueError, RecursionError) as e:
        print(f"render_report: invalid input: {e}", file=sys.stderr)
        return 2
    try:
        if args.output:
            _write_new_file(args.output, output)
        else:
            sys.stdout.buffer.write(output.encode("utf-8"))
            sys.stdout.buffer.flush()
    except BrokenPipeError:
        # Prevent a second flush and an interpreter traceback on shutdown when
        # a consumer closes the pipe early (for example, piping into head).
        with open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        print("render_report: output pipe closed before the report was written", file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as e:
        print(f"render_report: could not write report: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
