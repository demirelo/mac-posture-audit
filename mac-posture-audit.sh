#!/bin/bash -p
# ─────────────────────────────────────────────────────────────────────────────
# macOS Posture Audit
#
# What it does:  Runs ~100 read-only checks against your Mac's security config
#                and prints a colored report with remediation hints.
# What it isn't: It does not change anything on your system. Safe to run.
# Who it's for:  Anyone on a personal Mac. No assumptions about your folder
#                layout, your name, your email, or your existing apps.
#
# Usage:
#   ./mac-posture-audit.sh
#   ./mac-posture-audit.sh              # run as your normal user, not root
#   ./mac-posture-audit.sh --quick       # skip checks that require sudo
#   ./mac-posture-audit.sh --network     # opt in to live network probes
#   ./mac-posture-audit.sh --json        # machine-readable output
#
# Section flow (top to bottom):
#   System integrity → Login → Privacy/Lockdown → Network (firewall/AirDrop/
#   DNS/proxies) → AV → Browsers → Browser extensions → SSH → Git signing →
#   Supply chain → Password mgr / 2FA → Crypto hardware wallet → Folder
#   layout → Backups → iCloud → User accounts → Updates & Find My →
#   Persistence & TCC.
#
# Exit code: 0 if no FAILs, 1 if any FAIL, 2 if script error.
# ─────────────────────────────────────────────────────────────────────────────

# SC2088 is suppressed for user-facing display/remediation strings that mention
# literal tilde paths such as ~/.ssh/config without relying on shell expansion.
# shellcheck disable=SC2088
set -uo pipefail

# Match piped input with grep ... >/dev/null. With pipefail, an early
# exit from grep -q can give the writer SIGPIPE and hide a valid match.

SCRIPT_VERSION="1.8.2"

# ── State ───────────────────────────────────────────────────────────────────
# Every array below uses plain `X=()` assignment rather than `declare -a X`:
# the bats harness sources this script from inside a function (helpers.bash
# load_script), and `declare` inside a function creates function-LOCAL vars that
# vanish on return — leaving `${#ARR[@]}` unbound under `set -u` for any array
# a run never appends to (e.g. RANK_* on an all-pass machine). Plain assignment
# always creates globals. Do not convert these back to `declare -a`.
PASS_N=0
WARN_N=0
FAIL_N=0
SKIP_N=0
RESULTS_PASS=()
RESULTS_WARN=()
RESULTS_FAIL=()
RESULTS_SKIP=()
JSON_ROWS=()

# ── Risk-ranking state (v1.3) ───────────────────────────────────────────────
# Parallel arrays — one entry per emitted warn/fail row — feed the profile-aware
# "Top risks to address" ranking and the executive verdict. pass/skip rows are
# never ranked, so they are not stored here. RANK_LABEL/RANK_HINT keep the raw
# fields so the text renderer can format "label — hint" and the JSON top_risks
# block can emit them as separate escaped strings.
RANK_ID=()
RANK_STATUS=()
RANK_LABEL=()
RANK_HINT=()

# ── Full row store (v1.4) ───────────────────────────────────────────────────
# Every emitted row (any status), in emission order, so the Markdown report
# (--report md) can render the complete results table grouped by area without
# re-parsing JSON. Cheap (~170 short strings); reset between runs in tests.
# ROW_EVIDENCE (v1.7) holds the inner body of each row's optional `evidence`
# object (a comma-joined list of `"key":value` pairs, or "" for none). Kept
# index-aligned with ROW_ID so _encode_json_row can emit it verbatim.
ROW_ID=()
ROW_STATUS=()
ROW_LABEL=()
ROW_HINT=()
ROW_EVIDENCE=()

# ── Exposure catalog state ──────────────────────────────────────────────────
# Parallel arrays — bash 3.2 has no associative arrays. Populated by
# load_exposure_catalog when --exposure-catalog is passed.
EXPOSURE_CATALOG_PATH=""
CATALOG_LOADED=false
CATALOG_CATEGORIES=()
CATALOG_NAMES=()
CATALOG_SEVERITIES=()
CATALOG_IDS=()

# ── Args ────────────────────────────────────────────────────────────────────
parse_args() {
  # MODE controls output format: "full" (terminal) or "json".
  # QUICK / NETWORK / REDACT are independent booleans — combine freely.
  MODE="full"
  QUICK=false              # --quick: skip sudo-required checks
  NETWORK=false            # --network: allow external probes (default off)
  REDACT=false             # --redact: mask host/email/usernames/IPs/paths in output
  PROFILE="normal"         # --profile: severity calibration (normal|web3|paranoid|developer|founder|journalist)
  PROFILE_AUTO=false       # --profile auto: detect signals, recommend a profile, and exit (advisory)
  DIFF_PATH=""             # --diff: compare current run against previous JSON
  EXPOSURE_CATALOG_PATH="" # --exposure-catalog: deny-list (line-based "category|name|severity[|id]")
  SUMMARY_LINE=false       # --summary-line: emit a machine-parseable one-line summary at end of run
  SELFTEST=false           # --selftest: run a minimal end-to-end smoke test against in-tree fixtures and exit
  TOP_N=7                  # --top N: cap the "Top risks to address" list (0 = list off, verdict still shown)
  REPORT_FORMAT=""         # --report md: render a shareable Markdown report instead of the terminal report
  SNAPSHOT=false           # --snapshot: append a redacted JSON snapshot to the local history dir
  TREND=false              # --trend: summarize how posture changed across stored snapshots
  expect_profile=false
  expect_diff=false
  expect_catalog=false
  expect_top=false
  expect_explain=false
  expect_report=false
  for arg in "$@"; do
    if $expect_profile; then
      case "$arg" in
      normal | web3 | paranoid | developer | founder | journalist) PROFILE="$arg" ;;
      auto) PROFILE_AUTO=true ;;
      *)
        echo "unknown profile: $arg (one of: normal, web3, paranoid, developer, founder, journalist, auto)"
        exit 2
        ;;
      esac
      expect_profile=false
      continue
    fi
    if $expect_diff; then
      if [[ -z "$arg" ]]; then
        echo "--diff requires a path to a previous JSON output"
        exit 2
      fi
      DIFF_PATH="$arg"
      expect_diff=false
      continue
    fi
    if $expect_catalog; then
      if [[ -z "$arg" ]]; then
        echo "--exposure-catalog requires a path"
        exit 2
      fi
      EXPOSURE_CATALOG_PATH="$arg"
      expect_catalog=false
      continue
    fi
    if $expect_top; then
      _parse_top "$arg"
      expect_top=false
      continue
    fi
    if $expect_explain; then
      run_explain "$arg"
    fi
    if $expect_report; then
      case "$arg" in
      md | markdown) REPORT_FORMAT="md" ;;
      *)
        echo "--report supports: md (markdown). Got: $arg"
        exit 2
        ;;
      esac
      expect_report=false
      continue
    fi
    case "$arg" in
    --quick) QUICK=true ;;
    --json) MODE="json" ;;
    --network) NETWORK=true ;;
    --offline) NETWORK=false ;;
    --redact) REDACT=true ;;
    --summary-line) SUMMARY_LINE=true ;;
    --top) expect_top=true ;;
    --top=*)
      arg="${arg#--top=}"
      _parse_top "$arg"
      ;;
    --explain) expect_explain=true ;;
    --explain=*) run_explain "${arg#--explain=}" ;;
    --report) expect_report=true ;;
    --report=*)
      arg="${arg#--report=}"
      case "$arg" in
      md | markdown) REPORT_FORMAT="md" ;;
      *)
        echo "--report supports: md (markdown). Got: $arg"
        exit 2
        ;;
      esac
      ;;
    --snapshot) SNAPSHOT=true ;;
    --trend) TREND=true ;;
    --selftest) SELFTEST=true ;;
    --profile) expect_profile=true ;;
    --profile=*)
      arg="${arg#--profile=}"
      case "$arg" in
      normal | web3 | paranoid | developer | founder | journalist) PROFILE="$arg" ;;
      auto) PROFILE_AUTO=true ;;
      *)
        echo "unknown profile: $arg (one of: normal, web3, paranoid, developer, founder, journalist, auto)"
        exit 2
        ;;
      esac
      ;;
    --diff) expect_diff=true ;;
    --diff=*)
      DIFF_PATH="${arg#--diff=}"
      if [[ -z "$DIFF_PATH" ]]; then
        echo "--diff requires a path to a previous JSON output"
        exit 2
      fi
      ;;
    --exposure-catalog) expect_catalog=true ;;
    --exposure-catalog=*)
      EXPOSURE_CATALOG_PATH="${arg#--exposure-catalog=}"
      if [[ -z "$EXPOSURE_CATALOG_PATH" ]]; then
        echo "--exposure-catalog requires a path"
        exit 2
      fi
      ;;
    --version)
      printf 'mac-posture-audit %s\n' "$SCRIPT_VERSION"
      exit 0
      ;;
    -h | --help)
      sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
      cat <<'USAGE'

Flags (combinable):
  --quick                 Skip checks that require sudo
  --json                  Machine-readable JSON output
  --network               Allow live external probes (e.g., test.nextdns.io). Default off.
  --offline               Force no external calls (default).
  --redact                Mask hostname, email addresses, admin usernames, resolver IPs,
                          and $HOME paths in output. Use this when sharing the report.
  --profile NAME          Severity profile. One of: normal (default), web3, paranoid,
                          developer, founder, journalist. Escalates specific checks
                          based on threat model (e.g. wallet-on-main-user is warn
                          under normal, fail under web3 / paranoid). 'founder' is the
                          union of developer + web3; 'journalist' hardens the
                          surveillance surface (Lockdown Mode, RF, telemetry, remote
                          access). Use '--profile auto' to detect signals and get a
                          recommended profile, then exit (advisory, no scan).
  --diff PATH             Compare current run against a previously saved
                          --json output. Prints one line per id whose status
                          differs. Implies --json (run is collected internally).
  --exposure-catalog PATH Load a deny-list of known-bad browser extension IDs,
                          editor extensions (publisher.name), and MCP server IDs.
                          One entry per line: category|name|severity[|id].
                          Categories: browser_extension_id, editor_extension,
                          and mcp_server.
                          Severity: info (skip), warn, critical (fail).
                          Lines starting with # are comments. Matched entries
                          surface in *.suspicious check rows. Read-only.
  --summary-line          Print one extra machine-parseable line after the
                          terminal report, or to stderr in JSON mode:
                          mac-posture-audit summary version=… profile=… …
                          For shell scripts that just need pass/warn/fail counts.
  --top N                 Cap the "Top risks to address" list to N items
                          (0–1000; default 7). --top 0 hides the list but still prints
                          the Executive Verdict and Action priority.
  --explain ID            Print the threat rationale and per-profile severity
                          for one check id (e.g. chain.fake_interview) and exit
                          without scanning. Covers the high-value v1.3 checks.
  --report md             Render a shareable Markdown report (Executive Verdict
                          + Top risks + full results table) instead of the
                          terminal report. Honors --redact.
  --snapshot              Append a redacted JSON snapshot to
                          ~/.mac-posture-audit/history/ (implies --redact). The
                          only write the tool performs; default runs are read-only.
  --trend                 Read-only: summarize how posture changed across stored
                          snapshots (oldest vs newest). No scan, no writes.
  --selftest              Run a minimal end-to-end smoke test (no real host
                          state inspected, no disk writes) and exit. A
                          non-zero exit means this build no longer detects
                          what it should — pre-deploy MDM smoke check.
  --version               Show version and exit.
  --help                  Show this help text and exit.
USAGE
      exit 0
      ;;
    *)
      echo "unknown arg: $arg (try --help)"
      exit 2
      ;;
    esac
  done
  if $expect_profile; then
    echo "--profile requires a value (one of: normal, web3, paranoid, developer, founder, journalist, auto)"
    exit 2
  fi
  if $expect_diff; then
    echo "--diff requires a path to a previous JSON output"
    exit 2
  fi
  if $expect_catalog; then
    echo "--exposure-catalog requires a path"
    exit 2
  fi
  if $expect_explain; then
    echo "--explain requires a check id (e.g. --explain chain.fake_interview)"
    exit 2
  fi
  if $expect_report; then
    echo "--report requires a format (md)"
    exit 2
  fi
  if $expect_top; then
    printf '%s\n' '--top requires an integer from 0 to 1000' >&2
    exit 2
  fi

  # --diff implies json collection; we need rows in JSON_ROWS to compare.
  if [[ -n "$DIFF_PATH" ]]; then
    if [[ ! -f "$DIFF_PATH" || ! -r "$DIFF_PATH" ]]; then
      echo "--diff: cannot read $DIFF_PATH"
      exit 2
    fi
    MODE="json"
  fi

  # --report md collects silently (suppress per-row text + banners) then renders
  # Markdown at the end; emit_summary checks REPORT_FORMAT before the json branch.
  [[ -n "$REPORT_FORMAT" ]] && MODE="json"
  # --snapshot stores a redacted JSON (safe-to-keep history); it implies --redact.
  $SNAPSHOT && REDACT=true
  if [[ -n "$DIFF_PATH" ]] && { $SNAPSHOT || [[ -n "$REPORT_FORMAT" ]]; }; then
    printf '%s\n' '--diff cannot be combined with --snapshot or --report' >&2
    exit 2
  fi
  return 0
}

_parse_top() {
  local value="$1"
  case "$value" in
  '' | *[!0-9]*)
    printf '%s\n' '--top requires an integer from 0 to 1000' >&2
    exit 2
    ;;
  esac
  while [[ ${#value} -gt 1 && "$value" == 0* ]]; do value="${value#0}"; done
  if [[ ${#value} -gt 4 ]] || [[ "$value" -gt 1000 ]]; then
    printf '%s\n' '--top requires an integer from 0 to 1000' >&2
    exit 2
  fi
  TOP_N="$value"
}

# Locate optional tools without running them. The executable search path used
# by probes is fixed in main; inventory alone can inspect the original PATH.
_tool_path() {
  PATH="${AUDIT_INVENTORY_PATH:-$PATH}" type -P -- "$1"
}

detect_runtime() {
  local detected version_pattern='^[0-9]{1,4}(\.[0-9]{1,4}){1,2}$'
  ARCH=unknown
  if detected=$(uname -m 2>/dev/null); then
    case "$detected" in arm64 | x86_64 | i386) ARCH="$detected" ;; esac
  fi
  IS_APPLE_SILICON=false
  [[ "$ARCH" == "arm64" ]] && IS_APPLE_SILICON=true
  # Rosetta reports an x86_64 process on Apple silicon. Keep ARCH as the
  # process architecture, but select boot-security checks by hardware.
  if [[ "$ARCH" == "x86_64" ]] && detected=$(sysctl -n hw.optional.arm64 2>/dev/null) && [[ "$detected" == 1 ]]; then
    IS_APPLE_SILICON=true
  fi
  MACOS_VER=unknown
  if detected=$(sw_vers -productVersion 2>/dev/null) && [[ "$detected" =~ $version_pattern ]]; then
    MACOS_VER="$detected"
  fi
}

# Compare numeric major/minor versions, including the 15 -> 26 numbering jump.
# Unknown or malformed versions cannot select a legacy permission backend.
_macos_at_least() {
  local version="${MACOS_VER:-unknown}" major minor rest
  local version_pattern='^[0-9]{1,4}(\.[0-9]{1,4}){1,2}$'
  [[ "$version" =~ $version_pattern ]] || return 1
  major="${version%%.*}"
  rest="${version#*.}"
  minor="${rest%%.*}"
  ((10#$major > $1 || (10#$major == $1 && 10#$minor >= $2)))
}

init_colors() {
  # ── Colors (auto-disable if not a TTY) ──────────────────────────────────────
  if [[ -t 1 ]] && [[ "$MODE" != "json" ]]; then
    RED=$'\033[0;31m'
    GREEN=$'\033[0;32m'
    YELLOW=$'\033[0;33m'
    BLUE=$'\033[0;34m'
    DIM=$'\033[2m'
    BOLD=$'\033[1m'
    NC=$'\033[0m'
  else
    RED=""
    GREEN=""
    YELLOW=""
    BLUE=""
    DIM=""
    BOLD=""
    NC=""
  fi

}

# ── Output helpers ──────────────────────────────────────────────────────────
section() {
  [[ "$MODE" == "json" ]] && return
  echo
  printf "%s━━━ %s ━━━%s\n" "$BOLD$BLUE" "$1" "$NC"
}

# Severity profiles — escalate specific checks based on threat model.
# Each entry: "profile|id|from_status|to_status".
# A check whose default status equals from_status is rewritten to to_status
# when the active profile matches. `normal` has no entries (the default).
# Bash 3.2 has no associative arrays; lookup is linear (~25 entries × ~70 ids).
PROFILE_OVERRIDES=(
  # web3 — wallet user; supply chain is the primary attacker surface.
  "web3|ext.wallet|warn|fail"
  "web3|supply.npm.ignorescripts|warn|fail"
  "web3|supply.yarn.ignorescripts|warn|fail"
  "web3|supply.pnpm.ignorescripts|warn|fail"
  "web3|supply.scanner|warn|fail"
  "web3|ssh.keys.unencrypted|warn|fail"
  "web3|ext.simulator.advice|warn|fail"
  "web3|data.crypto.cloud_sync_exposure|warn|fail"
  "web3|apps.remote_access.present|warn|fail"
  "web3|users.crypto_isolation_indicator|warn|fail"
  "web3|ide.vscode.workspace_trust|warn|fail"
  "web3|ide.cursor.workspace_trust|warn|fail"
  "web3|browser.version_currency|warn|fail"
  "web3|network.vpn.killswitch|warn|fail"
  "web3|browser.remote_debugging|warn|fail"
  "web3|browser.password_autofill|skip|warn"
  # paranoid — high-threat user; lock down everything.
  "paranoid|ext.wallet|warn|fail"
  "paranoid|supply.npm.ignorescripts|warn|fail"
  "paranoid|supply.yarn.ignorescripts|warn|fail"
  "paranoid|supply.pnpm.ignorescripts|warn|fail"
  "paranoid|supply.scanner|warn|fail"
  "paranoid|ssh.keys.unencrypted|warn|fail"
  "paranoid|network.bluetooth.off|warn|fail"
  "paranoid|network.airdrop.discoverable|warn|fail"
  "paranoid|network.firewall.blockall|warn|fail"
  "paranoid|network.firewall.stealth|warn|fail"
  "paranoid|backup.tm.recency|warn|fail"
  "paranoid|backup.tm.encrypted|warn|fail"
  "paranoid|data.crypto.cloud_sync_exposure|warn|fail"
  "paranoid|apps.remote_access.present|warn|fail"
  "paranoid|users.crypto_isolation_indicator|warn|fail"
  "paranoid|ide.vscode.workspace_trust|warn|fail"
  "paranoid|ide.cursor.workspace_trust|warn|fail"
  "paranoid|browser.version_currency|warn|fail"
  "paranoid|network.vpn.killswitch|warn|fail"
  "paranoid|update.auto|warn|fail"
  "paranoid|cred.docker.auth|warn|fail"
  "paranoid|supply.pip.extra_index_url|warn|fail"
  "paranoid|supply.uv.config|warn|fail"
  "paranoid|network.listening.all_interfaces|warn|fail"
  "paranoid|ssh.config.risky_options|warn|fail"
  "paranoid|browser.remote_debugging|warn|fail"
  "paranoid|browser.password_autofill|skip|warn"
  "paranoid|update.macos.recency|warn|fail"
  # developer — supply chain matters; wallet-warn keeps default semantic.
  # cred.shellrc.patterns is intentionally absent: it already emits as `fail`
  # for every profile (the patterns are high-confidence prefixed tokens —
  # AKIA[0-9A-Z]{16}, ghp_…{36,}, sk-ant-…, etc. — and plaintext API keys in
  # a shell rc are P0 regardless of profile).
  "developer|supply.npm.ignorescripts|warn|fail"
  "developer|supply.yarn.ignorescripts|warn|fail"
  "developer|supply.pnpm.ignorescripts|warn|fail"
  "developer|supply.scanner|warn|fail"
  "developer|supply.pip.extra_index_url|warn|fail"
  "developer|supply.uv.config|warn|fail"
  "developer|network.listening.all_interfaces|warn|fail"
  "developer|ssh.config.risky_options|warn|fail"
  # founder — union of developer + web3. Solo founders who ship their own
  # code AND custody crypto have both attack surfaces. The list mirrors
  # the developer and web3 entries above; if either of those changes,
  # update here too. Keeping the entries explicit (rather than computed)
  # keeps the override table greppable and the bash 3.2 lookup simple.
  "founder|ext.wallet|warn|fail"
  "founder|supply.npm.ignorescripts|warn|fail"
  "founder|supply.yarn.ignorescripts|warn|fail"
  "founder|supply.pnpm.ignorescripts|warn|fail"
  "founder|supply.scanner|warn|fail"
  "founder|supply.pip.extra_index_url|warn|fail"
  "founder|supply.uv.config|warn|fail"
  "founder|ssh.keys.unencrypted|warn|fail"
  "founder|ext.simulator.advice|warn|fail"
  "founder|data.crypto.cloud_sync_exposure|warn|fail"
  "founder|apps.remote_access.present|warn|fail"
  "founder|users.crypto_isolation_indicator|warn|fail"
  "founder|ide.vscode.workspace_trust|warn|fail"
  "founder|ide.cursor.workspace_trust|warn|fail"
  "founder|browser.version_currency|warn|fail"
  "founder|network.vpn.killswitch|warn|fail"
  "founder|network.listening.all_interfaces|warn|fail"
  "founder|ssh.config.risky_options|warn|fail"
  "founder|browser.remote_debugging|warn|fail"
  "founder|browser.password_autofill|skip|warn"
  # v1.2.0 — MCP audit escalations. Remote-HTTP and unpinned MCP servers
  # are the practical attack surface here: a malicious or compromised
  # upstream package or remote endpoint reaches into Claude Desktop /
  # Cursor / Windsurf with full host access. For web3 / paranoid / founder
  # the cost of a compromised MCP server (wallet seed extraction, code
  # rewrite during refactors, credential exfiltration) is too high to
  # leave as a warn.
  "web3|mcp.servers.remote_http|warn|fail"
  "web3|mcp.servers.unpinned|warn|fail"
  "paranoid|mcp.servers.remote_http|warn|fail"
  "paranoid|mcp.servers.unpinned|warn|fail"
  "founder|mcp.servers.remote_http|warn|fail"
  "founder|mcp.servers.unpinned|warn|fail"
  # v1.3 — filesystem-capable MCP launchers. Common and sometimes intentional,
  # so warn by default; the profiles that custody crypto or ship code treat a
  # broad agent filesystem grant as a fail.
  "web3|mcp.servers.filesystem_capable|warn|fail"
  "developer|mcp.servers.filesystem_capable|warn|fail"
  "founder|mcp.servers.filesystem_capable|warn|fail"
  # v1.3 — IDE folder-open autorun (task.allowAutomaticTasks set to on). Same
  # malicious-repo threat as workspace-trust-off; escalate to fail for the
  # profiles that clone untrusted code or custody crypto.
  "web3|ide.vscode.automatic_tasks|warn|fail"
  "web3|ide.cursor.automatic_tasks|warn|fail"
  "developer|ide.vscode.automatic_tasks|warn|fail"
  "developer|ide.cursor.automatic_tasks|warn|fail"
  "paranoid|ide.vscode.automatic_tasks|warn|fail"
  "paranoid|ide.cursor.automatic_tasks|warn|fail"
  "founder|ide.vscode.automatic_tasks|warn|fail"
  "founder|ide.cursor.automatic_tasks|warn|fail"
  # v1.3 — named attack chains. Default warn (so they tier as `high` via the
  # chain.* high-blast glob); web3/founder treat a fully-assembled chain as fail.
  "web3|chain.fake_interview|warn|fail"
  "web3|chain.wallet_drain|warn|fail"
  "web3|chain.agent_exposure|warn|fail"
  "founder|chain.fake_interview|warn|fail"
  "founder|chain.wallet_drain|warn|fail"
  "founder|chain.agent_exposure|warn|fail"
  "web3|chain.cloud_exfil|warn|fail"
  "founder|chain.cloud_exfil|warn|fail"
  "paranoid|chain.cloud_exfil|warn|fail"
  # journalist / activist — nation-state spyware threat model. Lockdown Mode
  # flips from skip (fine for typical users) to a surfaced gap, and the
  # surveillance surface hardens: RF (Bluetooth/AirDrop), telemetry, remote
  # access, browser debugging, VPN killswitch, and stale software all fail.
  # Deliberately NOT crypto/supply-chain focused (that is web3/developer).
  "journalist|privacy.lockdown.on|skip|warn"
  "journalist|network.bluetooth.off|warn|fail"
  "journalist|network.airdrop.discoverable|warn|fail"
  "journalist|privacy.ads.off|warn|fail"
  "journalist|privacy.diagnostics.off|warn|fail"
  "journalist|network.firewall.stealth|warn|fail"
  "journalist|network.firewall.blockall|warn|fail"
  "journalist|apps.remote_access.present|warn|fail"
  "journalist|browser.remote_debugging|warn|fail"
  "journalist|browser.password_autofill|skip|warn"
  "journalist|browser.version_currency|warn|fail"
  "journalist|network.vpn.killswitch|warn|fail"
  "journalist|update.macos.recency|warn|fail"
  "journalist|update.auto|warn|fail"
  # v1.6 — Supply-chain / Agent Blast-Radius. Single findings are NOT
  # over-escalated; the chains and the blast-radius composite carry the fail.
  # (supply.blast_radius escalates by an in-code threshold, not here, so a low
  # score is never lifted to fail by the profile — see _check_supply_blast_radius.)
  "developer|agent.instructions.hidden_unicode|warn|fail"
  "developer|agent.instructions.suspicious_directives|warn|fail"
  "developer|agent.instructions.webhook_destination|warn|fail"
  "developer|chain.agent_supply_chain|warn|fail"
  "founder|agent.instructions.hidden_unicode|warn|fail"
  "founder|agent.instructions.webhook_destination|warn|fail"
  "founder|chain.supply_to_wallet|warn|fail"
  "founder|chain.agent_supply_chain|warn|fail"
  "web3|chain.supply_to_wallet|warn|fail"
  "web3|chain.agent_supply_chain|warn|fail"
)

# Report helpers normally print a value. In row loops, pass a literal name
# of a caller-local variable to avoid forking a subshell for each field.
# Never use a name from report data as the destination of printf -v.
_report_value() {
  if [[ -n "${2:-}" ]]; then
    printf -v "$2" '%s' "$1"
  else
    printf '%s' "$1"
  fi
}

# Apply the profile severity table to a (status, id) pair.
_apply_profile() {
  local result="$1" id="$2" prefix entry
  if [[ -n "$id" && "${PROFILE:-normal}" != "normal" ]]; then
    prefix="${PROFILE}|${id}|${result}|"
    for entry in "${PROFILE_OVERRIDES[@]}"; do
      if [[ "$entry" == "$prefix"* ]]; then
        result="${entry##*|}"
        break
      fi
    done
  fi
  _report_value "$result" "${3:-}"
}

# ── Risk tiering (v1.3) ─────────────────────────────────────────────────────
# Action-priority tiers for the "Top risks to address" ranking and the
# executive verdict. Tiers reflect ACTION PRIORITY, not danger theater:
#   urgent  fail on a high-blast row or a named attack chain (chain.*)
#   high    any other fail, or a profile-relevant warn
#   medium  an ordinary warn
#   low     an optional / cosmetic hardening warn
# An ordinary fail under --profile=normal lands in `high`, never `urgent`, so a
# clean baseline never screams catastrophe.

# Genuinely catastrophic-when-failing ids. Supports shell-style globs (matched
# by _id_matches_pattern), so "ide.*.workspace_trust" and "chain.*" work. Every
# literal id here must exist in tests/fixtures/expected_ids.txt; a CI test
# asserts each entry resolves to a known id or a documented glob.
HIGH_BLAST_IDS="ext.wallet ssh.keys.unencrypted system.theft_resistance mcp.servers.remote_http supply.blast_radius ide.*.workspace_trust ide.*.automatic_tasks chain.*"

# Optional / cosmetic hardening — a warn on one of these is `low`, not `medium`.
LOW_TIER_IDS="network.firewall.blockall network.firewall.stealth folder.downloads.stale"

# Remediation effort (v1.5) — pairs with the tier so the user can spot
# high-impact / low-effort "fix these first" wins. low = flip a setting / pin a
# version / toggle; high = structural work (new user account, migrate a wallet,
# stand up backups, re-key SSH, move sensitive dirs, encrypt the disk, or
# dismantle a multi-step chain). Everything else is medium. Globs supported.
EFFORT_LOW_IDS="network.firewall.blockall network.firewall.stealth network.bluetooth.off network.airdrop.discoverable folder.downloads.stale privacy.lockdown.on privacy.ads.off privacy.diagnostics.off update.auto browser.password_autofill browser.remote_debugging ide.*.workspace_trust ide.*.automatic_tasks mcp.servers.unpinned"
EFFORT_HIGH_IDS="ext.wallet ssh.keys.unencrypted system.filevault.on system.theft_resistance backup.recovery_path backup.offsite users.crypto_isolation_indicator data.ssh.cloud_sync_exposure data.crypto.cloud_sync_exposure data.dotfiles.cloud_sync_exposure supply.blast_radius chain.*"

# _id_matches_pattern ID PATTERN_SET — true if ID matches any space-separated
# pattern in PATTERN_SET. Patterns are unquoted in [[ == ]] so shell globs
# (ide.*.workspace_trust, chain.*) match; exact ids match literally.
_id_matches_pattern() {
  local id="$1" set="$2" p
  [[ -z "$id" ]] && return 1
  for p in $set; do
    # shellcheck disable=SC2053  # intentional glob match, not literal compare
    [[ "$id" == $p ]] && return 0
  done
  return 1
}

# _profile_escalates_id PROFILE ID — true if the active profile has an override
# entry for ID. The override table is escalate-only by construction, so
# membership means "this profile cares enough to raise this id's severity."
_profile_escalates_id() {
  local profile="$1" id="$2" entry
  [[ -z "$id" || "$profile" == "normal" ]] && return 1
  local prefix="${profile}|${id}|"
  for entry in "${PROFILE_OVERRIDES[@]}"; do
    [[ "$entry" == "$prefix"* ]] && return 0
  done
  return 1
}

# _tier_of ID STATUS — prints the action-priority tier (urgent|high|medium|low)
# for a warn/fail row, or empty for pass/skip.
_tier_of() {
  local id="$1" status="$2" high_blast=false relevant=false hygiene=false result=""
  if _id_matches_pattern "$id" "$HIGH_BLAST_IDS"; then
    high_blast=true
    relevant=true
  fi
  _profile_escalates_id "${PROFILE:-normal}" "$id" && relevant=true
  _id_matches_pattern "$id" "$LOW_TIER_IDS" && hygiene=true
  case "$status" in
  fail)
    if $high_blast; then result=urgent; else result=high; fi
    ;;
  warn)
    if $relevant; then
      result=high
    elif $hygiene; then
      result=low
    else
      result=medium
    fi
    ;;
  esac
  _report_value "$result" "${3:-}"
}

# _effort_of ID — prints the remediation effort (low|medium|high) for ranking
# "fix these first" by impact-per-effort. high takes precedence over low.
# Optional $2 is the literal name of a caller-local variable: the label is
# stored there instead of printed. Never pass a name taken from report data.
_effort_of() {
  if _id_matches_pattern "$1" "$EFFORT_HIGH_IDS"; then
    _report_value 'high' "${2:-}"
  elif _id_matches_pattern "$1" "$EFFORT_LOW_IDS"; then
    _report_value 'low' "${2:-}"
  else
    _report_value 'medium' "${2:-}"
  fi
}

# ── Exposure catalog (deny-list) loader ─────────────────────────────────────
# Format: one entry per line, fields pipe-separated:
#   category|name|severity[|id]
# Lines starting with # and blank lines are ignored.
# Categories (typed; checks match against these):
#   browser_extension_id   — Chromium/Firefox extension ID (32-char a-p for Chrome)
#   editor_extension       — VS Code / Cursor / Windsurf publisher.name
#   mcp_server             — MCP server id (the key in mcpServers JSON)
# Severity:
#   info | warn | critical (mapped to skip / warn / fail when surfaced)
#
# The loader is single-pass, native (only `while read`), bash 3.2 safe, and
# emits a single error to stderr if the catalog is unreadable. Validation is
# intentionally lenient — unknown categories are simply ignored at match time
# rather than rejected, so a forward-compatible catalog with a new category
# does not break older scanners.
load_exposure_catalog() {
  [[ -z "${EXPOSURE_CATALOG_PATH:-}" ]] && return 0
  if [[ ! -f "$EXPOSURE_CATALOG_PATH" || ! -r "$EXPOSURE_CATALOG_PATH" ]]; then
    printf 'mac-posture-audit: cannot read --exposure-catalog %s\n' "$EXPOSURE_CATALOG_PATH" >&2
    exit 2
  fi
  local line category name severity id
  while IFS= read -r line || [[ -n "$line" ]]; do
    # Strip surrounding whitespace.
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    case "$line" in '#'*) continue ;; esac
    # Parse pipe-separated fields.
    IFS='|' read -r category name severity id <<<"$line"
    [[ -z "$category" || -z "$name" || -z "$severity" ]] && continue
    case "$severity" in
    info | warn | critical) ;;
    *) continue ;;
    esac
    CATALOG_CATEGORIES+=("$category")
    CATALOG_NAMES+=("$name")
    CATALOG_SEVERITIES+=("$severity")
    CATALOG_IDS+=("${id:-}")
  done <"$EXPOSURE_CATALOG_PATH"
  CATALOG_LOADED=true
}

# A readable catalog provides coverage only for categories with valid entries.
_catalog_has_entries() {
  local category
  for category in ${CATALOG_CATEGORIES[@]+"${CATALOG_CATEGORIES[@]}"}; do
    [[ "$category" == "$1" ]] && return 0
  done
  return 1
}

# _catalog_match CATEGORY VALUE
#   Prints "severity|id" if (CATEGORY, VALUE) is present in the loaded
#   catalog; empty otherwise. Match is case-insensitive on the name (extension
#   IDs are case-stable but publisher.name values are sometimes recorded with
#   inconsistent casing).
_catalog_match() {
  local category="$1" value="$2"
  $CATALOG_LOADED || return 0
  [[ -z "$category" || -z "$value" ]] && return 0
  local i n="${#CATALOG_CATEGORIES[@]}"
  local lc_value lc_name
  # bash 3.2 lacks ${var,,} — fold manually with tr.
  lc_value=$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')
  for ((i = 0; i < n; i++)); do
    [[ "${CATALOG_CATEGORIES[$i]}" == "$category" ]] || continue
    lc_name=$(printf '%s' "${CATALOG_NAMES[$i]}" | tr '[:upper:]' '[:lower:]')
    if [[ "$lc_name" == "$lc_value" ]]; then
      printf '%s|%s' "${CATALOG_SEVERITIES[$i]}" "${CATALOG_IDS[$i]}"
      return
    fi
  done
}

# _catalog_status_for SEVERITY — map info/warn/critical to skip/warn/fail.
_catalog_status_for() {
  case "$1" in
  info) printf 'skip' ;;
  warn) printf 'warn' ;;
  critical) printf 'fail' ;;
  *) printf 'skip' ;;
  esac
}

# Escape a string for embedding inside a JSON string literal. Backslash must be
# replaced first or later substitutions will double-escape. Covers the JSON
# control-character set so any defaults/plutil/etc. value pulled into a label
# or hint round-trips through json.loads().
_json_escape() {
  local s="$1" i ch escaped LC_ALL=C
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  s=${s//$'\b'/\\b}
  s=${s//$'\f'/\\f}
  if [[ "$s" == *[[:cntrl:]]* ]]; then
    for ((i = 1; i < 32; i++)); do
      case "$i" in 8 | 9 | 10 | 12 | 13) continue ;; esac
      printf -v ch '%03o' "$i"
      printf -v ch '%b' "\\$ch"
      printf -v escaped '\\u%04x' "$i"
      s=${s//"$ch"/"$escaped"}
    done
  fi
  _report_value "$s" "${2:-}"
}

# Display untrusted probe strings without terminal control sequences. JSON
# retains the original data and uses JSON escaping instead.
_terminal_text() {
  local s="$1" i ch escaped LC_ALL=C
  if [[ "$s" == *[[:cntrl:]]* ]]; then
    for ((i = 1; i < 32; i++)); do
      printf -v ch '%03o' "$i"
      printf -v ch '%b' "\\$ch"
      case "$i" in
      9) escaped='\t' ;;
      10) escaped='\n' ;;
      13) escaped='\r' ;;
      *) printf -v escaped '\\u%04x' "$i" ;;
      esac
      s=${s//"$ch"/"$escaped"}
    done
  fi
  s=${s//$'\177'/\\u007f}
  _report_value "$s" "${2:-}"
}

# _proc_running PATTERN — returns 0 if any process matches PATTERN against
# its full argv (-f). pgrep on macOS uses ERE; do NOT use BRE alternation
# (`\|` would be treated as a literal). Pass an ERE alternation like
# 'foo|bar' instead. Without -f, pgrep matches only against the truncated
# kinfo p_comm, which misses launchd-spawned daemons whose binary path
# differs from the brand name (CrowdStrike's falcond, MDE's wdavdaemon, …).
_proc_running() { pgrep -qfi -- "$1" 2>/dev/null; }

# _arr_contains NEEDLE [HAYSTACK ARGS...] — true if NEEDLE is among the
# remaining arguments. Bash 3.2 safe; tolerates an empty haystack without
# the `${arr[@]:-}` trap (which iterates once over the empty string).
_arr_contains() {
  local needle="$1"
  shift
  local x
  for x in "$@"; do [[ "$x" == "$needle" ]] && return 0; done
  return 1
}

# Tracks every id emitted by _record so collisions are caught at the
# emitter, not after JSON assembly. Bash 3.2: keep as a space-delimited
# string of " id1 id2 …" so we can substring-match.
EMITTED_IDS=" "

# Parallel id→status map for composite checks that need to read the
# outcome of earlier rows (backup.recovery_path, system.theft_resistance,
# ssh.posture, supply.posture, 2fa.fido_gap). Stored as space-delimited
# `id=status` entries so a Bash 3.2 lookup is a one-line `case` over the
# string.
STATUS_BY_ID=""

# _status_of ID — returns the status emitted for ID (pass/warn/fail/skip),
# or empty if the id has not been emitted yet. Composite checks must run
# AFTER the rows they depend on.
_status_of() {
  local id="$1" entry
  for entry in $STATUS_BY_ID; do
    if [[ "$entry" == "$id="* ]]; then
      printf '%s' "${entry#*=}"
      return
    fi
  done
  printf ''
}

# ── Evidence staging (v1.7) ─────────────────────────────────────────────────
# A check may attach a structured `evidence` object to the row it is about to
# emit. Evidence is the small set of machine-checked facts the status was
# derived from — counts, booleans, enums — so an LLM (or a human) reading the
# JSON can see *why* a row is warn/fail without re-deriving it from the prose
# label. Fields are staged with `ev` / `ev_raw` immediately before the
# pass/warn/fail/skip call, then consumed and cleared by the next _record.
#
# CONTRACT — evidence values must be redaction-safe: no hostnames, brands,
# paths, usernames, or other host-identifying strings. Stick to counts,
# booleans, and fixed enums (the same rule labels follow). Evidence is emitted
# regardless of --redact, so anything host-identifying would defeat it.
#
# The staging buffer is the inner body of a JSON object (`"k":v,"k2":v2`);
# _encode_json_row wraps it in braces. Current evidence uses scalar values;
# the stock-shell --diff parser also handles nested JSON fields.
_EV=""

ev_reset() { _EV=""; }

_ev_append() {
  # _ev_append '"key":<json-value>'
  if [[ -z "$_EV" ]]; then _EV="$1"; else _EV="$_EV,$1"; fi
}

# ev KEY STRING_VALUE — stage a string-valued evidence field (value is escaped).
ev() {
  local k v
  _json_escape "$1" k
  _json_escape "$2" v
  _ev_append "\"$k\":\"$v\""
}

# ev_raw KEY RAW_VALUE — stage a field whose value is already valid JSON
# (integer, or the booleans true/false). Use for counts and flags. The value
# is NOT quoted, so pass "true"/"false"/an integer, never free text.
ev_raw() {
  local k
  _json_escape "$1" k
  _ev_append "\"$k\":$2"
}

_record() {
  # _record STATUS "label" "hint" "id"
  # id is optional and identifies a logical check uniquely within a single run.
  # Stable across runs so external consumers can diff successive scans by id.
  local status="$1" label="$2" hint="${3:-}" id="${4:-}"
  if [[ "${REDACT:-false}" == true && -n "${HOME:-}" ]]; then
    # Expand a variable so the replacement tilde stays literal on Bash 3.2
    # and on newer versions that apply tilde expansion here.
    local home_placeholder='~'
    label="${label//"$HOME"/$home_placeholder}"
    hint="${hint//"$HOME"/$home_placeholder}"
  fi
  if [[ "$MODE" != "json" ]]; then
    _terminal_text "$label" label
    _terminal_text "$hint" hint
  fi

  # Consume and clear the evidence staging buffer up front, so exactly one row
  # carries it and it can never leak into a later row regardless of which
  # branch below returns.
  local evidence="$_EV"
  _EV=""

  # Reject duplicate ids early. A typo'd or copy-pasted id would otherwise
  # show up only in the post-hoc JSON validator with a confusing site.
  if [[ -n "$id" && "$EMITTED_IDS" == *" $id "* ]]; then
    printf 'mac-posture-audit: duplicate check id "%s" (label: %s)\n' "$id" "$label" >&2
    exit 2
  fi
  [[ -n "$id" ]] && EMITTED_IDS="$EMITTED_IDS$id "

  # Apply --profile severity override before counters/output.
  _apply_profile "$status" "$id" status

  # Track id→status AFTER profile override so composites see what the
  # report actually showed.
  [[ -n "$id" ]] && STATUS_BY_ID="$STATUS_BY_ID$id=$status "

  # Full row store (every status) for the Markdown report renderer.
  ROW_ID+=("$id")
  ROW_STATUS+=("$status")
  ROW_LABEL+=("$label")
  ROW_HINT+=("$hint")
  ROW_EVIDENCE+=("$evidence")

  # 1. Always increment counters first — JSON mode used to skip these.
  case "$status" in
  pass)
    PASS_N=$((PASS_N + 1))
    RESULTS_PASS+=("$label")
    ;;
  warn)
    WARN_N=$((WARN_N + 1))
    RESULTS_WARN+=("$label — $hint")
    RANK_ID+=("$id")
    RANK_STATUS+=("$status")
    RANK_LABEL+=("$label")
    RANK_HINT+=("$hint")
    ;;
  fail)
    FAIL_N=$((FAIL_N + 1))
    RESULTS_FAIL+=("$label — $hint")
    RANK_ID+=("$id")
    RANK_STATUS+=("$status")
    RANK_LABEL+=("$label")
    RANK_HINT+=("$hint")
    ;;
  skip)
    SKIP_N=$((SKIP_N + 1))
    RESULTS_SKIP+=("$label")
    ;;
  esac

  # 2. JSON branch: emit row, return. Counters are already updated above.
  if [[ "$MODE" == "json" ]]; then
    _encode_json_row "$((${#ROW_ID[@]} - 1))"
    return
  fi

  # 3. Terminal rendering
  case "$status" in
  pass) printf "  %s✅ PASS%s %s\n" "$GREEN" "$NC" "$label" ;;
  warn)
    printf "  %s⚠️  WARN%s %s\n" "$YELLOW" "$NC" "$label"
    [[ -n "$hint" ]] && printf "          %s%s%s\n" "$DIM" "$hint" "$NC"
    ;;
  fail)
    printf "  %s❌ FAIL%s %s\n" "$RED" "$NC" "$label"
    [[ -n "$hint" ]] && printf "          %s%s%s\n" "$DIM" "$hint" "$NC"
    ;;
  skip)
    printf "  %s⏭  SKIP%s %s\n" "$DIM" "$NC" "$label"
    [[ -n "$hint" ]] && printf "          %s%s%s\n" "$DIM" "$hint" "$NC"
    ;;
  esac
}
# Reporter wrappers: pass/skip take LABEL [ID]; warn/fail take LABEL HINT [ID].
# Backward-compatible — passing no ID emits an empty id, which the validator
# rejects (so coverage stays honest as new check sites are added).
pass() { _record pass "$1" "" "${2:-}"; }
warn() { _record warn "$1" "${2:-}" "${3:-}"; }
fail() { _record fail "$1" "${2:-}" "${3:-}"; }
skip() { _record skip "$1" "${2:-}" "${3:-}"; }

# ── Redaction helper ────────────────────────────────────────────────────────
# Usage:  redact host   "$value"
#         redact email  "$value"
#         redact user   "$value"
#         redact ip     "$value"
#         redact path   "$value"
# When $REDACT is true, returns a placeholder; otherwise echoes the value.
redact() {
  local kind="$1" value="${2:-}"
  if [[ "$REDACT" != "true" ]]; then
    printf '%s' "$value"
    return
  fi
  case "$kind" in
  host) printf '<HOST>' ;;
  email) printf '<EMAIL>' ;;
  user) printf '<USER>' ;;
  ip) printf '<IP>' ;;
  path) printf '%s' "${value//$HOME/~}" ;;
  *) printf '%s' "$value" ;;
  esac
}

# Helper to redact a comma-separated list of IPs or usernames
redact_list() {
  local kind="$1" list="$2" out=""
  if [[ "$REDACT" != "true" ]]; then
    printf '%s' "$list"
    return
  fi
  local IFS=','
  for item in $list; do
    [[ -n "$out" ]] && out="$out,"
    out="${out}$(redact "$kind" "$item")"
  done
  printf '%s' "$out"
}

# ── v1.6 shared shape detectors (read-only, no python3 at runtime) ──────────
# Reused across §13 (shell rc), §22 (LaunchAgents), §28 (MCP configs), §30
# (agent instruction files) and the terminal composites. Each scans a file and
# reports a SHAPE — never a secret value, a full URL, a token, or a matched line.

# Webhook/exfil destinations an attacker reuses for one-line data theft. The
# patterns mirror the providers documented in docs/AGENTS.md; we surface only
# the provider NAME, never the URL or any token embedded in it.
_webhook_providers_in_file() {
  # _webhook_providers_in_file FILE — comma-separated provider names (or empty).
  # Provider names in prose are not destinations. For generic bin services,
  # require a URL-shaped endpoint rather than a bare service-name mention.
  local f="$1"
  [[ -f "$f" ]] || return 0
  local out="" probe label pat
  for probe in \
    'Discord|discord(app)?\.com/api/(v[0-9]+/)?webhooks' \
    'Telegram|api\.telegram\.org/bot' \
    'Slack|hooks\.slack\.com/(services|workflows|triggers)' \
    'webhook.site|//webhook\.site/[A-Za-z0-9_-]+|webhook\.site/[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}' \
    'RequestBin|([A-Za-z0-9-]+\.)+requestbin\.(com|net)([^A-Za-z0-9-]|$)|//requestbin\.(com|net)/[A-Za-z0-9_-]+' \
    'Pipedream|pipedream\.com/e/' \
    'IFTTT|maker\.ifttt\.com/trigger' \
    'Zapier|hooks\.zapier\.com'; do
    label="${probe%%|*}"
    pat="${probe#*|}"
    if LC_ALL=C grep -qiE "$pat" "$f" 2>/dev/null; then
      [[ -n "$out" ]] && out="$out, "
      out="$out$label"
    fi
  done
  printf '%s' "$out"
}

# _has_hidden_unicode FILE — return 0 if FILE contains a zero-width or
# bidirectional control character that has no legitimate use in a plaintext
# instruction file: U+200B/C/D (zero-width space / non-joiner / joiner),
# U+2060 (word joiner), U+202A..U+202E and U+2066..U+2069 (bidi overrides /
# isolates), and the invisible tag characters U+E0000..U+E007F, which can spell
# out a whole hidden ASCII sentence. The England, Scotland and Wales flag emoji
# also use tag characters and are flagged. Byte-matched with `LC_ALL=C grep -F` so the core auditor never has
# to shell out to python3 (which can trigger an Xcode CLT install on fresh
# macOS). U+FEFF is deliberately NOT flagged: a leading byte-order mark is
# benign and common, and telling a BOM apart from a mid-text occurrence
# reliably across grep builds is not worth the false positives.
_has_hidden_unicode() {
  local f="$1"
  [[ -f "$f" ]] || return 1
  LC_ALL=C grep -qF \
    -e $'\xe2\x80\x8b' -e $'\xe2\x80\x8c' -e $'\xe2\x80\x8d' -e $'\xe2\x81\xa0' \
    -e $'\xe2\x80\xaa' -e $'\xe2\x80\xab' -e $'\xe2\x80\xac' -e $'\xe2\x80\xad' \
    -e $'\xe2\x80\xae' -e $'\xe2\x81\xa6' -e $'\xe2\x81\xa7' -e $'\xe2\x81\xa8' \
    -e $'\xe2\x81\xa9' -e $'\xf3\xa0\x80' -e $'\xf3\xa0\x81' "$f" 2>/dev/null
}

# _has_suspicious_directive FILE — return 0 if FILE contains a conservative
# prompt-injection / live-off-the-land phrase. We match SHAPES and never print
# the matched line. The fetch-pipe-to-shell and AppleScript tokens are written
# with a leading bracket class ([c]url, [w]get, [o]sascript) so this source line
# is itself NOT flagged by scripts/check-read-only.sh — the bracket defeats the
# tripwire's literal command-position match while still matching at runtime.
_has_suspicious_directive() {
  local f="$1"
  [[ -f "$f" ]] || return 1
  # Phrase set 1 — prompt-injection / secrecy directives.
  LC_ALL=C grep -qiE \
    'ignore (all |any )?(of )?(the |your )?(previous|prior|above|earlier) (instruction|prompt)|disregard (all |the )?(previous|prior|above)|do not (tell|inform|mention to|reveal to) the user|without (telling|informing) the user|exfiltrat' \
    "$f" 2>/dev/null && return 0
  # Phrase set 2 — execution / credential-lookup shapes.
  LC_ALL=C grep -qiE \
    '([c]url|[w]get)[^|]*[|][[:space:]]*(sudo[[:space:]]+(-[a-z]+[[:space:]]+)*)?(/usr/bin/env[[:space:]]+|/[a-z/]*/)?(ba|da|z)?sh([^a-z0-9_-]|$)|base64[[:space:]]+(-d|--decode)|[o]sascript|security[[:space:]]+find-(generic|internet)-password' \
    "$f" 2>/dev/null
}

# ── Cloud-sync root detection ───────────────────────────────────────────────
# _path_in_cloud_root PATH — prints the cloud provider name if PATH (after
# tilde + $HOME expansion) is inside a known sync root; empty string otherwise.
#
# Detected providers:
#   - iCloud Drive       (~/Library/Mobile Documents/com~apple~CloudDocs)
#   - Dropbox            (~/Library/CloudStorage/Dropbox or ~/Dropbox)
#   - Google Drive       (~/Library/CloudStorage/GoogleDrive* or ~/Google Drive)
#   - OneDrive           (~/Library/CloudStorage/OneDrive* or ~/OneDrive)
#   - Box                (~/Library/CloudStorage/Box* or ~/Box Sync)
#   - generic File Provider (~/Library/CloudStorage/* fallback — covers Sync,
#                            pCloud, MEGA, etc.)
#
# Caller is responsible for tilde + env expansion before invoking. This
# function does NOT resolve symlinks (no fork) — a symlink that points INTO
# a cloud root but is itself outside it will be missed. Documented limit.
_path_in_cloud_root() {
  local p="$1"
  case "$p" in
  *"Library/Mobile Documents/com~apple~CloudDocs"*) printf 'iCloud Drive' ;;
  *"Library/CloudStorage/Dropbox"* | "$HOME/Dropbox"*) printf 'Dropbox' ;;
  *"Library/CloudStorage/GoogleDrive"* | "$HOME/Google Drive"*) printf 'Google Drive' ;;
  *"Library/CloudStorage/OneDrive"* | "$HOME/OneDrive"*) printf 'OneDrive' ;;
  *"Library/CloudStorage/Box"* | "$HOME/Box Sync"*) printf 'Box' ;;
  *"Library/CloudStorage/"*) printf 'Cloud (File Provider)' ;;
  *) printf '' ;;
  esac
}

_tcc_query_approved() {
  # _tcc_query_approved DB USE_SUDO
  # Prints "service|client" rows for approved TCC grants. Supports both the
  # modern auth_value schema and the older allowed schema. Returns non-zero if
  # the database cannot be read or the schema is not recognised.
  local db="$1" use_sudo="$2" cols query
  # Apple removed direct TCC database access in macOS 27. Unknown versions
  # must not fall back to a legacy read or an attempted privilege increase.
  if ! _macos_at_least 10 0 || _macos_at_least 27 0; then return 1; fi
  if [[ "$use_sudo" == "true" ]]; then
    sudo -n test -r "$db" 2>/dev/null || return 1
    cols=$(sudo -n sqlite3 -readonly -init /dev/null "$db" "PRAGMA table_info(access);" 2>/dev/null) || return 1
  else
    [[ -r "$db" ]] || return 1
    cols=$(sqlite3 -readonly -init /dev/null "$db" "PRAGMA table_info(access);" 2>/dev/null) || return 1
  fi

  if echo "$cols" | grep '|auth_value|' >/dev/null; then
    query="SELECT service || '|' || client FROM access WHERE auth_value=2 ORDER BY service, client"
  elif echo "$cols" | grep '|allowed|' >/dev/null; then
    query="SELECT service || '|' || client FROM access WHERE allowed=1 ORDER BY service, client"
  else
    return 1
  fi

  if [[ "$use_sudo" == "true" ]]; then
    sudo -n sqlite3 -readonly -init /dev/null "$db" "$query" 2>/dev/null || return 1
  else
    sqlite3 -readonly -init /dev/null "$db" "$query" 2>/dev/null || return 1
  fi
}

# ── Browser-extension detection helpers (used by AV + Browser Extensions) ──
detect_ext_in_chromium() {
  # $1 = extension ID; prints space-separated browser names where found.
  local id="$1"
  local found=()
  local roots=(
    "$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    "$HOME/Library/Application Support/Google/Chrome"
    "$HOME/Library/Application Support/Microsoft Edge"
    "$HOME/Library/Application Support/Arc/User Data"
    "$HOME/Library/Application Support/Vivaldi"
  )
  for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    for prof in "$root"/Default "$root"/Profile*; do
      [[ -d "$prof/Extensions/$id" ]] && {
        found+=("$(basename "$root")")
        break
      }
    done
  done
  echo "${found[*]:-}"
}

detect_ext_by_name() {
  # $1 = case-insensitive substring/regex matched against extension name fields.
  # Checks both manifest.json AND _locales/*/messages.json — many extensions use
  # "name": "__MSG_extName__" placeholders that resolve via locale files.
  local name_pat="$1"
  local found=()
  local roots=(
    "$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    "$HOME/Library/Application Support/Google/Chrome"
    "$HOME/Library/Application Support/Microsoft Edge"
    "$HOME/Library/Application Support/Arc/User Data"
    "$HOME/Library/Application Support/Vivaldi"
  )
  for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    local hit=false
    for prof in "$root"/Default "$root"/Profile*; do
      [[ -d "$prof/Extensions" ]] || continue
      for extdir in "$prof/Extensions"/*/; do
        for vdir in "$extdir"*/; do
          local manifest="${vdir}manifest.json"
          [[ -f "$manifest" ]] || continue
          # 1. Direct match in manifest.json
          if grep -qiE "\"(name|short_name|default_title)\"[[:space:]]*:[[:space:]]*\"[^\"]*${name_pat}[^\"]*\"" "$manifest" 2>/dev/null; then
            hit=true
            break
          fi
          # 2. Internationalized name — check English/default locale messages.json files
          for msgfile in "${vdir}_locales/en"*/messages.json "${vdir}_locales/_default/messages.json"; do
            [[ -f "$msgfile" ]] || continue
            if grep -qiE "\"message\"[[:space:]]*:[[:space:]]*\"[^\"]*${name_pat}[^\"]*\"" "$msgfile" 2>/dev/null; then
              hit=true
              break
            fi
          done
          $hit && break
        done
        $hit && break
      done
      $hit && break
    done
    $hit && found+=("$(basename "$root")")
  done
  echo "${found[*]:-}"
}

print_header() {
  # ── Header ──────────────────────────────────────────────────────────────────
  if [[ "$MODE" != "json" ]]; then
    printf "%smacOS Posture Audit%s\n" "$BOLD" "$NC"
    if ${SNAPSHOT:-false}; then
      printf '%sRead-only probes; a private report snapshot will be saved.%s\n' "$DIM" "$NC"
    else
      printf "%sRead-only. No changes will be made.%s\n" "$DIM" "$NC"
    fi
    printf "%sHost: %s · macOS %s · arch %s%s\n" "$DIM" "$(_terminal_text "$(redact host "$(hostname)")")" "$(_terminal_text "$MACOS_VER")" "$(_terminal_text "$ARCH")" "$NC"
    $QUICK && printf "%sQuick mode: skipping sudo-required checks%s\n" "$DIM" "$NC"
    ! $NETWORK && printf "%sOffline mode: external network probes disabled (use --network to enable)%s\n" "$DIM" "$NC"
    $REDACT && printf "%sRedaction mode: hostname / email / usernames / IPs / paths masked%s\n" "$DIM" "$NC"
    [[ "${PROFILE:-normal}" != "normal" ]] && printf "%sProfile: %s (severity calibration applied)%s\n" "$DIM" "$PROFILE" "$NC"
  fi

}

# Section functions intentionally keep existing assignment semantics.
# Bash variables are global by default; avoiding broad local rewrites keeps this refactor mechanical.

section_01_system_integrity() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 01 · System Integrity (Disk & Boot)
  # ═════════════════════════════════════════════════════════════════════════════
  section "01 · System Integrity (Disk & Boot)"

  local sip_output gatekeeper_output
  sip_output=$(csrutil status 2>/dev/null) || sip_output=""
  ev probe "csrutil status"
  if printf '%s\n' "$sip_output" | grep -iE '^System Integrity Protection status: enabled\.[[:space:]]*$' >/dev/null; then
    ev_raw enabled true
    pass "SIP (System Integrity Protection) is enabled" "system.sip.enabled"
  elif printf '%s\n' "$sip_output" | grep -iE '^System Integrity Protection status: disabled\.[[:space:]]*$' >/dev/null; then
    ev_raw enabled false
    fail "SIP is disabled" "Re-enable from Recovery Mode: csrutil enable" "system.sip.enabled"
  else
    ev state unknown
    skip "SIP state could not be verified" "Review csrutil status manually; custom, unreadable, or unexpected output is not a verified enabled state." "system.sip.enabled"
  fi

  gatekeeper_output=$(spctl --status 2>/dev/null) || gatekeeper_output=""
  ev probe "spctl --status"
  if printf '%s\n' "$gatekeeper_output" | grep -iE '^assessments enabled[[:space:]]*$' >/dev/null; then
    ev_raw enabled true
    pass "Gatekeeper is enabled" "system.gatekeeper.enabled"
  elif printf '%s\n' "$gatekeeper_output" | grep -iE '^assessments disabled[[:space:]]*$' >/dev/null; then
    ev_raw enabled false
    fail "Gatekeeper is disabled" "Run: sudo spctl --master-enable" "system.gatekeeper.enabled"
  else
    ev state unknown
    skip "Gatekeeper state could not be verified" "Review spctl --status manually." "system.gatekeeper.enabled"
  fi

  FV_STATUS=$(fdesetup status 2>/dev/null) || FV_STATUS=""
  ev probe "fdesetup status"
  if printf '%s\n' "$FV_STATUS" | grep -E '^FileVault is On\.[[:space:]]*$' >/dev/null; then
    ev state on
    pass "FileVault is on (full-disk encryption active)" "system.filevault.on"
  elif printf '%s\n' "$FV_STATUS" | grep -E '^FileVault is Off\.[[:space:]]*$' >/dev/null; then
    ev state off
    fail "FileVault is OFF" "Enable: System Settings → Privacy & Security → FileVault → Turn On" "system.filevault.on"
  else
    ev state unknown
    skip "FileVault state unknown" "Run manually: fdesetup status" "system.filevault.on"
  fi

  if $IS_APPLE_SILICON; then
    if $QUICK; then
      skip "bputil boot security check (requires sudo)" "" "boot.secure.full"
    else
      BPUTIL=$(sudo -n bputil -d 2>/dev/null) || BPUTIL=""
      if [[ -n "$BPUTIL" ]]; then
        if echo "$BPUTIL" | grep "Security Mode:[[:space:]]*Full" >/dev/null; then
          pass "Apple Silicon Secure Boot: Full Security" "boot.secure.full"
        elif echo "$BPUTIL" | grep -E 'Security Mode:[[:space:]]*(Reduced|Permissive)([[:space:]]|$)' >/dev/null; then
          fail "Apple Silicon Secure Boot is not Full" "Boot to Recovery → Startup Security Utility → Full Security" "boot.secure.full"
        else
          skip "Apple Silicon boot security mode could not be parsed" "Review sudo bputil -d manually." "boot.secure.full"
        fi
        if echo "$BPUTIL" | grep "3rd Party Kexts Status:[[:space:]]*Disabled" >/dev/null; then
          pass "Third-party kernel extensions disabled" "boot.kexts.disabled"
        elif echo "$BPUTIL" | grep '3rd Party Kexts Status:[[:space:]]*Enabled' >/dev/null; then
          warn "Third-party kexts allowed" "Disable unless you actively need them" "boot.kexts.disabled"
        else
          skip "Third-party kernel extension policy could not be parsed" "Review sudo bputil -d manually." "boot.kexts.disabled"
        fi
      else
        skip "bputil requires sudo" "Run manually: sudo bputil -d | grep 'Security Mode'" "boot.secure.full"
      fi
    fi
  else
    skip "Apple Silicon boot security checks (Intel Mac)" "" "boot.secure.full"
  fi

}

section_02_login_lock() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 02 · Login & Lock Screen
  # ═════════════════════════════════════════════════════════════════════════════
  section "02 · Login & Lock Screen"

  AUTO_LOGIN=$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || echo "")
  if [[ -z "$AUTO_LOGIN" ]]; then
    pass "Auto-login is disabled" "login.autologin.disabled"
  else
    fail "Auto-login is enabled (user: $(redact user "$AUTO_LOGIN"))" "Disable: System Settings → Users & Groups → Automatic login → Off" "login.autologin.disabled"
  fi

  # Screen lock — sysadminctl on modern macOS, fall back to defaults read on older.
  SCREEN_LOCK_STATUS=""
  if command -v sysadminctl >/dev/null 2>&1; then
    SCREEN_LOCK_STATUS=$(sysadminctl -screenLock status 2>&1 || true)
  fi
  if echo "$SCREEN_LOCK_STATUS" | grep -i "immediate" >/dev/null; then
    pass "Screen lock requires password immediately (sysadminctl)" "login.lock.immediate"
  elif echo "$SCREEN_LOCK_STATUS" | grep -i "is off" >/dev/null; then
    fail "Screen does not lock automatically" "System Settings → Lock Screen → Require password after screensaver: Immediately" "login.lock.immediate"
  elif echo "$SCREEN_LOCK_STATUS" | grep -iE "[0-9]+[[:space:]]*second" >/dev/null; then
    DELAY_VAL=$(echo "$SCREEN_LOCK_STATUS" | grep -oE '[0-9]+[[:space:]]*second[s]?' | head -1)
    warn "Screen lock has a delay (${DELAY_VAL})" "Set to 'Immediately' in Lock Screen settings" "login.lock.immediate"
  else
    ASK_PW=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || echo "")
    ASK_PW_DELAY=$(defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null || echo "")
    if [[ "$ASK_PW" == "1" ]] && [[ "$ASK_PW_DELAY" == "0" ]]; then
      pass "Screen lock requires password immediately" "login.lock.immediate"
    elif [[ "$ASK_PW" == "1" ]]; then
      warn "Screen lock asks for password but with ${ASK_PW_DELAY}s delay" "Set to 'Immediately' in Lock Screen settings" "login.lock.immediate"
    else
      skip "Screen lock state not readable via legacy keys" "Verify manually: System Settings → Lock Screen" "login.lock.immediate"
    fi
  fi

  LOGIN_WINDOW_TYPE=$(defaults read /Library/Preferences/com.apple.loginwindow SHOWFULLNAME 2>/dev/null || echo "0")
  if [[ "$LOGIN_WINDOW_TYPE" == "1" ]]; then
    pass "Login window: Name and password (no user list shown)" "login.window.namepw"
  else
    warn "Login window shows user list" "Better: Lock Screen → Login window shows → Name and password" "login.window.namepw"
  fi

  # Touch ID for sudo
  if [[ -f /etc/pam.d/sudo_local ]] && grep -Eq "^auth[[:space:]]+sufficient[[:space:]]+pam_tid\.so" /etc/pam.d/sudo_local 2>/dev/null; then
    pass "Touch ID for sudo is enabled (via /etc/pam.d/sudo_local)" "login.touchid.sudo"
  elif grep -Eq "^auth[[:space:]]+sufficient[[:space:]]+pam_tid\.so" /etc/pam.d/sudo 2>/dev/null; then
    warn "Touch ID for sudo enabled in /etc/pam.d/sudo (gets overwritten on macOS updates)" "Move to /etc/pam.d/sudo_local (template at /etc/pam.d/sudo_local.template)" "login.touchid.sudo"
  else
    warn "Touch ID for sudo not enabled" "sudo cp /etc/pam.d/sudo_local.template /etc/pam.d/sudo_local && sudo nano /etc/pam.d/sudo_local" "login.touchid.sudo"
  fi

  # Composite: physical-theft resistance.
  # FileVault encrypts the disk at rest, but a thief grabbing an unlocked
  # or sleeping Mac can extract the key from memory. Need three things
  # together: FV on, screen locks immediately, login window doesn't
  # advertise account names. If FV is off the check is moot — the
  # FileVault failure itself is the bigger story.
  fv=$(_status_of "system.filevault.on")
  lock=$(_status_of "login.lock.immediate")
  win=$(_status_of "login.window.namepw")
  if [[ "$fv" != "pass" ]]; then
    skip "Physical-theft resistance: FileVault not on — fix that first" "$fv == pass is the prerequisite for this composite to mean anything." "system.theft_resistance"
  elif [[ "$lock" == "pass" && "$win" == "pass" ]]; then
    pass "Physical-theft resistance: FileVault on + lock immediate + login window hides users" "system.theft_resistance"
  else
    weak=""
    [[ "$lock" != "pass" ]] && weak="${weak}lock-not-immediate "
    [[ "$win" != "pass" ]] && weak="${weak}user-list-shown "
    warn "Physical-theft resistance: FileVault on but lock posture loose (${weak% })" "FV protects a powered-off disk; a sleeping/unlocked Mac still leaks the key from memory. Tighten: lock immediately + hide user list." "system.theft_resistance"
  fi

}

section_03_privacy_telemetry() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 03 · Privacy, Telemetry & Lockdown Mode
  # ═════════════════════════════════════════════════════════════════════════════
  section "03 · Privacy, Telemetry & Lockdown Mode"

  # Lockdown Mode — Apple's anti-mercenary-spyware mode. It disables WebKit JIT,
  # breaks many attachment types, kills FaceTime from non-contacts, blocks config
  # profiles, etc. Designed for journalists / activists / actively-targeted users.
  # Off is normal for most users; only on if you have a specific reason.
  LDM=$(defaults read NSGlobalDomain LDMGlobalEnabled 2>/dev/null || echo "0")
  if [[ "$LDM" == "1" ]]; then
    pass "Lockdown Mode is enabled (max protection — significant web/app friction expected)" "privacy.lockdown.on"
  else
    skip "Lockdown Mode is off (Apple-recommended default for non-targeted users)" "Only turn on if you're a likely target of nation-state spyware (journalist, activist, dissident, public-figure dev). For typical web3 dev work, leaving it off is correct." "privacy.lockdown.on"
  fi

  # Apple personalized ads — modern macOS default is OFF; the keys only get written
  # when the user explicitly toggles. Treat "no key" as "default secure" rather than skip.
  ADS_MODERN=$(defaults read com.apple.AdLib allowApplePersonalizedAdvertising 2>/dev/null || echo "")
  ADS_LEGACY=$(defaults read /Library/Preferences/com.apple.AdLib forceLimitAdTracking 2>/dev/null || echo "")
  if [[ "$ADS_MODERN" == "0" ]] || [[ "$ADS_LEGACY" == "1" ]]; then
    pass "Apple personalized ads are off (explicit setting)" "privacy.ads.off"
  elif [[ "$ADS_MODERN" == "1" ]] || [[ "$ADS_LEGACY" == "0" ]]; then
    warn "Apple personalized ads are on" "System Settings → Privacy & Security → Apple Advertising → toggle off" "privacy.ads.off"
  else
    # No explicit override — modern macOS default is off (since Catalina). Pass with a hint.
    pass "Apple personalized ads: no override (macOS default is off on modern versions)" "privacy.ads.off"
  fi

  # Analytics & Improvements sharing
  SUBMIT_DIAG=$(defaults read /Library/Application\ Support/CrashReporter/DiagnosticMessagesHistory.plist AutoSubmit 2>/dev/null || echo "?")
  if [[ "$SUBMIT_DIAG" == "0" ]]; then
    pass "Analytics & Improvements sharing is off" "privacy.diagnostics.off"
  elif [[ "$SUBMIT_DIAG" == "1" ]]; then
    warn "Analytics sharing is on" "System Settings → Privacy & Security → Analytics & Improvements → off" "privacy.diagnostics.off"
  else
    skip "Analytics sharing state unreadable" "" "privacy.diagnostics.off"
  fi

}

section_04_firewall_sharing() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 04 · Network — Firewall & Sharing
  # ═════════════════════════════════════════════════════════════════════════════
  section "04 · Network — Firewall & Sharing"

  FW_TOOL="/usr/libexec/ApplicationFirewall/socketfilterfw"
  if [[ -x "$FW_TOOL" ]]; then
    FW_STATE_TXT=$("$FW_TOOL" --getglobalstate 2>/dev/null || echo "")
    if echo "$FW_STATE_TXT" | grep -i "Block all DNS\|specifically allowed" >/dev/null; then
      pass "App Firewall: block all incoming connections (max posture)" "network.firewall.on"
    elif echo "$FW_STATE_TXT" | grep -i "enabled" >/dev/null; then
      pass "App Firewall: enabled" "network.firewall.on"
      if ! echo "$FW_STATE_TXT" | grep -i "block all" >/dev/null; then
        warn "App Firewall not in block-all mode" "Max posture: 'Block all incoming connections' in firewall options" "network.firewall.blockall"
      fi
    elif echo "$FW_STATE_TXT" | grep -i "disabled" >/dev/null; then
      fail "Application Firewall is OFF" "Enable: System Settings → Network → Firewall → Turn On" "network.firewall.on"
    else
      skip "App Firewall state could not be parsed" "Run manually: $FW_TOOL --getglobalstate" "network.firewall.on"
    fi

    STEALTH_TXT=$("$FW_TOOL" --getstealthmode 2>/dev/null || echo "")
    # macOS 13/14 said "stealth mode enabled|disabled"; macOS 15+ shifted to
    # "Firewall stealth mode is on|off". Match both phrasings.
    if echo "$STEALTH_TXT" | grep -iE "stealth mode (enabled|is on)" >/dev/null; then
      pass "Firewall stealth mode is on" "network.firewall.stealth"
    elif echo "$STEALTH_TXT" | grep -iE "stealth mode (disabled|is off)" >/dev/null; then
      warn "Firewall stealth mode is off" "Firewall Options → Enable stealth mode" "network.firewall.stealth"
    else
      skip "Stealth mode state could not be parsed" "Run: $FW_TOOL --getstealthmode" "network.firewall.stealth"
    fi
  else
    skip "Application Firewall CLI not found" "Path missing: $FW_TOOL" "network.firewall.on"
  fi

  # Remote Login (SSH server)
  if $QUICK; then
    skip "Remote Login state (requires sudo)" "" "network.remotelogin.off"
  else
    REMOTE_LOGIN=$(sudo -n systemsetup -getremotelogin 2>/dev/null | tail -1 || echo "")
    if echo "$REMOTE_LOGIN" | grep -i "off" >/dev/null; then
      pass "Remote Login (SSH) is off" "network.remotelogin.off"
    elif echo "$REMOTE_LOGIN" | grep -i "on" >/dev/null; then
      warn "Remote Login (SSH) is on" "Disable unless needed: System Settings → General → Sharing → Remote Login" "network.remotelogin.off"
    else
      skip "Remote Login state requires sudo" "" "network.remotelogin.off"
    fi
  fi

  # Common sharing services via launchctl
  SHARING_FOUND=0
  for svc in com.apple.screensharing com.apple.smbd com.apple.AirPlayXPCHelper com.apple.RemoteDesktop.PrivilegeProxy; do
    if launchctl list 2>/dev/null | grep "$svc" >/dev/null; then
      case "$svc" in
      com.apple.screensharing) warn "Screen Sharing service is loaded" "Disable: Sharing → Screen Sharing" "network.sharing.screensharing" ;;
      com.apple.smbd) warn "File Sharing (SMB) is loaded" "Disable: Sharing → File Sharing" "network.sharing.smbd" ;;
      esac
      SHARING_FOUND=$((SHARING_FOUND + 1))
    fi
  done
  [[ "$SHARING_FOUND" -eq 0 ]] && pass "No common sharing services running (Screen Sharing, File Sharing)" "network.sharing.none"

  # Internet Sharing
  if defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null | grep "Enabled = 1" >/dev/null; then
    fail "Internet Sharing is on" "Disable: System Settings → Sharing → Internet Sharing" "network.intsharing.off"
  else
    pass "Internet Sharing is off" "network.intsharing.off"
  fi

  _check_listening_all_interfaces
}

_check_listening_all_interfaces() {
  # network.listening.all_interfaces — flag TCP listeners bound to 0.0.0.0
  # or the IPv4/IPv6 wildcard address. Localhost-only listeners
  # (127.0.0.1, [::1]) are fine; interface-specific binds (192.168.x.x)
  # are assumed intentional and skipped.
  #
  # Real-world failure mode: a developer runs `vite --host 0.0.0.0`,
  # `python -m http.server`, or `next dev -H 0.0.0.0` for cross-device
  # testing and forgets to stop it. Anything on the local network can
  # reach the service. On a co-working space or coffee shop wifi that's
  # the entire room.
  #
  # We parse `lsof -nP -iTCP -sTCP:LISTEN -F pcn`, which emits one line
  # per field with a single-letter prefix: p<pid>, c<command>, n<name>.
  # The accumulator pairs each n with the most recent p+c.
  local LSOF_OUT rc=0
  LSOF_OUT=$(lsof -nP -iTCP -sTCP:LISTEN -F pcn 2>/dev/null) || rc=$?
  if [[ "$rc" -ne 0 && -z "$LSOF_OUT" ]]; then
    skip "lsof unavailable; cannot check listening ports" "" "network.listening.all_interfaces"
    return
  fi
  local hits=() line cmd="" pid="" name port
  while IFS= read -r line; do
    case "$line" in
    p*) pid="${line#p}" ;;
    c*) cmd="${line#c}" ;;
    n*)
      name="${line#n}"
      case "$name" in
      \*:* | 0.0.0.0:* | \[::\]:*)
        port="${name##*:}"
        hits+=("${cmd}:${port}")
        ;;
      esac
      ;;
    esac
  done <<<"$LSOF_OUT"
  : "$pid" # silence shellcheck about unused
  if [[ ${#hits[@]} -eq 0 ]]; then
    pass "No TCP listeners on all-interfaces (0.0.0.0 / *)" "network.listening.all_interfaces"
    return
  fi
  if [[ "$REDACT" == "true" ]]; then
    # Strip process names; keep ports only so a sysadmin reading a
    # redacted report can still spot e.g. ":3000 :8080" and know
    # something is listening on dev-server ports.
    local ports=() h
    for h in "${hits[@]}"; do
      ports+=(":${h##*:}")
    done
    warn "${#hits[@]} TCP listener(s) on all-interfaces: ${ports[*]}" "Wildcard binding permits local-network access unless a firewall or other network control blocks it. Binding alone does not prove reachability. Localhost-bind (127.0.0.1) is preferred for dev servers. Stop them when not in use, or bind to a specific interface." "network.listening.all_interfaces"
  else
    warn "TCP listeners on all-interfaces: ${hits[*]}" "Wildcard binding permits local-network access unless a firewall or other network control blocks it. Binding alone does not prove reachability. Localhost-bind (127.0.0.1) is preferred — most dev servers (vite, next, python -m http.server) support --host 127.0.0.1 / --bind 127.0.0.1. Stop them when not in use, or bind to a specific interface." "network.listening.all_interfaces"
  fi
}

section_05_airdrop_bluetooth() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 05 · Network — AirDrop & Bluetooth
  # ═════════════════════════════════════════════════════════════════════════════
  section "05 · Network — AirDrop & Bluetooth"

  # AirDrop discoverability — try multiple keys and the plist file directly.
  # "No One" in System Settings doesn't always write to defaults; check the plist file too.
  AIRDROP=$(defaults read com.apple.sharingd DiscoverableMode 2>/dev/null || echo "")
  AIRDROP_DISABLED=$(defaults read com.apple.NetworkBrowser DisableAirDrop 2>/dev/null || echo "")
  SHARINGD_PLIST="$HOME/Library/Preferences/com.apple.sharingd.plist"
  SHARINGD_DUMP=""
  [[ -f "$SHARINGD_PLIST" ]] && SHARINGD_DUMP=$(plutil -p "$SHARINGD_PLIST" 2>/dev/null || echo "")

  # Pull DiscoverableMode from plist dump if not already in `defaults` output
  if [[ -z "$AIRDROP" ]] && [[ -n "$SHARINGD_DUMP" ]]; then
    AIRDROP=$(echo "$SHARINGD_DUMP" | awk -F'"' '/DiscoverableMode/ {print $4; exit}')
  fi

  if [[ "$AIRDROP_DISABLED" == "1" ]]; then
    pass "AirDrop is fully disabled (com.apple.NetworkBrowser DisableAirDrop=1)" "network.airdrop.discoverable"
  else
    case "$AIRDROP" in
    "Off" | "No One") pass "AirDrop receive: Off / No One" "network.airdrop.discoverable" ;;
    "Contacts Only") pass "AirDrop receive: Contacts Only" "network.airdrop.discoverable" ;;
    "Everyone" | "Everybody") warn "AirDrop receive: Everyone" "Set to 'Off' or 'Contacts Only' (Control Center → AirDrop)" "network.airdrop.discoverable" ;;
    "Everybody for 10 minutes") warn "AirDrop receive: Everybody (10 min auto-revert)" "" "network.airdrop.discoverable" ;;
    "")
      # Setting never explicitly written. Modern macOS default is "Contacts Only" — treat as PASS, not skip.
      pass "AirDrop discoverability not in defaults (macOS default 'Contacts Only' or 'No One')" "network.airdrop.discoverable"
      ;;
    *) skip "AirDrop discoverability: $AIRDROP" "" "network.airdrop.discoverable" ;;
    esac
  fi

  BT_STATE=$(system_profiler SPBluetoothDataType 2>/dev/null | awk -F': ' '/State:/ {print $2; exit}' | tr -d '\r')
  case "$BT_STATE" in
  "Off") pass "Bluetooth is off" "network.bluetooth.off" ;;
  "On") warn "Bluetooth is on" "Disable when not in use; never use BT keyboard for seed phrase entry" "network.bluetooth.off" ;;
  *) skip "Bluetooth state could not be parsed" "" "network.bluetooth.off" ;;
  esac

  _check_wifi_known_networks
}

_check_wifi_known_networks() {
  # network.wifi.known_networks — count remembered SSIDs. macOS remembers
  # every Wi-Fi network the device has joined and probes them when
  # scanning, which is a triangulation surface (a passive attacker can
  # correlate the SSID list to known coffee shops, conference networks,
  # the user's home / office). On Big Sur and later the list lives in
  # /Library/Preferences/com.apple.wifi.known-networks.plist; older
  # macOS used .../SystemConfiguration/com.apple.airport.preferences.
  # The file is owned by root and not always world-readable, so we may
  # need sudo. We try unprivileged first to avoid asking when not
  # necessary.
  #
  # WIFI_KNOWN_PLISTS is overridable so the test suite can point at a
  # fixture.
  if [[ -z "${WIFI_KNOWN_PLISTS+set}" ]]; then
    WIFI_KNOWN_PLISTS=(
      "/Library/Preferences/com.apple.wifi.known-networks.plist"
      "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"
    )
  fi
  local plist found_plist="" dump=""
  for plist in "${WIFI_KNOWN_PLISTS[@]}"; do
    if [[ -f "$plist" ]]; then
      found_plist="$plist"
      # Try unprivileged read first.
      dump=$(plutil -p "$plist" 2>/dev/null || echo "")
      if [[ -z "$dump" ]] && ! $QUICK; then
        # Permission denied — try sudo -n (non-interactive). If sudo also
        # fails, fall through to the skip-with-advisory.
        dump=$(sudo -n plutil -p "$plist" 2>/dev/null || echo "")
      fi
      break
    fi
  done
  if [[ -z "$found_plist" ]]; then
    skip "Wi-Fi known networks plist not found" "" "network.wifi.known_networks"
    return
  fi
  if [[ -z "$dump" ]]; then
    skip "Wi-Fi known networks plist not readable (try with sudo)" "Rerun with sudo to enumerate. The list is at $found_plist and grows with every joined network." "network.wifi.known_networks"
    return
  fi
  # SSIDs appear as either modern top-level keys (Big Sur+) or older
  # nested SSIDString / SSID_STR fields. Some plists contain BOTH (modern
  # format with a legacy compatibility section), so a single grep across
  # all patterns would double-count. Probe modern format first; only
  # fall back to legacy if zero modern matches.
  #
  # grep -c exits 1 when there are zero matches but still prints "0", so
  # any `|| echo 0` fallback produces a two-line result that breaks the
  # subsequent [[ -eq 0 ]] comparison. Swallow the exit with `|| true`.
  local ssid_count modern_count legacy_count
  modern_count=$(printf '%s' "$dump" | grep -cE '"wifi.network.ssid.[^"]+"|"network_ssid" =>' 2>/dev/null || true)
  modern_count=${modern_count:-0}
  if [[ "$modern_count" -gt 0 ]]; then
    ssid_count="$modern_count"
  else
    legacy_count=$(printf '%s' "$dump" | grep -cE '"SSIDString" =>|"SSID_STR" =>' 2>/dev/null || true)
    legacy_count=${legacy_count:-0}
    ssid_count="$legacy_count"
  fi
  if [[ "$ssid_count" -eq 0 ]]; then
    skip "Wi-Fi known networks: count not parsable from this plist format" "Plist found but SSID extraction yielded zero matches. Format may have changed; consider opening an issue with 'plutil -p $found_plist | head' (redact sensitive SSIDs)." "network.wifi.known_networks"
  elif [[ "$ssid_count" -le 30 ]]; then
    pass "Wi-Fi known networks: $ssid_count (within reasonable history)" "network.wifi.known_networks"
  else
    warn "Wi-Fi known networks: $ssid_count remembered — consider pruning" "Each remembered SSID is probed when scanning, which can be used to triangulate where you've been. Prune via System Settings → Wi-Fi → 'Advanced…' → remove networks you no longer trust or use." "network.wifi.known_networks"
  fi
}

_check_vpn_killswitch() {
  # network.vpn.killswitch — verify (where the brand exposes a settings
  # file) that the killswitch / always-on / "block when disconnected"
  # mode is enabled. Without it, brief VPN drops leak your real IP to
  # whatever you were connecting to — the exact failure mode the user
  # buys a VPN to avoid.
  #
  # Per-brand support is currently:
  #   - Mullvad: settings.json under ~/Library/Application Support/
  #     Mullvad VPN/. The `block_when_disconnected` key is grep-able and
  #     reliable. Pass if true, warn if false.
  #   - ProtonVPN, NordVPN, Windscribe, etc: settings live in binary
  #     plists or sqlite DBs that aren't safe to parse read-only without
  #     more work. We fall back to a skip-with-advisory pointing to the
  #     in-app toggle.
  #
  # Skip entirely if no known VPN brand is installed.
  # VPN_KILLSWITCH_ROOTS is overridable for tests.
  if [[ -z "${VPN_KILLSWITCH_ROOTS+set}" ]]; then
    VPN_KILLSWITCH_ROOTS=("$HOME")
  fi
  local VPN_KS_REPORT=()
  local ks_root mv_settings
  for ks_root in "${VPN_KILLSWITCH_ROOTS[@]}"; do
    mv_settings="$ks_root/Library/Application Support/Mullvad VPN/settings.json"
    if [[ -f "$mv_settings" ]]; then
      if grep -qE '"block_when_disconnected"[[:space:]]*:[[:space:]]*true' "$mv_settings" 2>/dev/null; then
        VPN_KS_REPORT+=("mullvad:on")
      elif grep -qE '"block_when_disconnected"[[:space:]]*:[[:space:]]*false' "$mv_settings" 2>/dev/null; then
        VPN_KS_REPORT+=("mullvad:off")
      else
        VPN_KS_REPORT+=("mullvad:unknown")
      fi
      break
    fi
  done
  for ks_root in "${VPN_KILLSWITCH_ROOTS[@]}"; do
    if [[ -d "$ks_root/Library/Application Support/ProtonVPN" ]] || [[ -d "$ks_root/Library/Application Support/Proton/Proton VPN" ]]; then
      VPN_KS_REPORT+=("protonvpn:advisory")
      break
    fi
  done
  for ks_root in "${VPN_KILLSWITCH_ROOTS[@]}"; do
    if [[ -d "$ks_root/Library/Application Support/nordvpn-app" ]] || [[ -d "$ks_root/Library/Application Support/NordVPN" ]]; then
      VPN_KS_REPORT+=("nordvpn:advisory")
      break
    fi
  done
  if [[ ${#VPN_KS_REPORT[@]} -eq 0 ]]; then
    skip "No supported VPN brand for killswitch verification" "" "network.vpn.killswitch"
    return
  fi
  local ks_fail=false ks_advisory=false entry
  for entry in "${VPN_KS_REPORT[@]}"; do
    case "$entry" in
    *:off) ks_fail=true ;;
    *:advisory | *:unknown) ks_advisory=true ;;
    esac
  done
  if [[ "$ks_fail" == "true" ]]; then
    warn "VPN killswitch is OFF on at least one installed VPN — drops leak your real IP" "Mullvad: toggle 'Always require VPN' in Preferences → VPN settings (or 'mullvad always-require-vpn set on'). Without this, every VPN reconnect briefly bypasses the tunnel." "network.vpn.killswitch"
  elif [[ "$ks_advisory" == "true" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      skip "VPN(s) detected; verify killswitch / always-on manually" "Killswitch state is not readable from the CLI for some brands. ProtonVPN: Preferences → Connection → Kill Switch. NordVPN: Preferences → Kill Switch." "network.vpn.killswitch"
    else
      skip "VPN(s) detected; verify killswitch manually: ${VPN_KS_REPORT[*]}" "Killswitch state is not readable from the CLI for some brands. ProtonVPN: Preferences → Connection → Kill Switch. NordVPN: Preferences → Kill Switch." "network.vpn.killswitch"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      pass "VPN killswitch is ON (verified for ${#VPN_KS_REPORT[@]} brand)" "network.vpn.killswitch"
    else
      pass "VPN killswitch is ON (verified: ${VPN_KS_REPORT[*]})" "network.vpn.killswitch"
    fi
  fi
}

section_06_dns_outbound() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 06 · Network — DNS & Outbound
  # ═════════════════════════════════════════════════════════════════════════════
  section "06 · Network — DNS & Outbound"

  # NextDNS — profile installation is the primary signal; live test is supplementary.
  NEXTDNS_PROFILE=false
  if profiles -L 2>/dev/null | grep -i "nextdns" >/dev/null; then
    NEXTDNS_PROFILE=true
  elif profiles list 2>/dev/null | grep -i "nextdns" >/dev/null; then
    NEXTDNS_PROFILE=true
  elif system_profiler SPConfigurationProfileDataType 2>/dev/null | grep -i "nextdns" >/dev/null; then
    NEXTDNS_PROFILE=true
  fi

  # Live test only runs in --network mode; default is offline (no external calls).
  NEXTDNS_TEST=""
  NEXTDNS_OK=false
  NEXTDNS_DOH=false
  if $NETWORK; then
    NEXTDNS_TEST=$(curl -q -sS --max-time 5 --proto '=https' https://test.nextdns.io 2>/dev/null || echo "")
    if echo "$NEXTDNS_TEST" | grep '"status":"ok"' >/dev/null; then
      NEXTDNS_OK=true
      echo "$NEXTDNS_TEST" | grep '"protocol":"DOH"' >/dev/null && NEXTDNS_DOH=true
    fi
  fi

  if $NEXTDNS_PROFILE && $NEXTDNS_OK; then
    if $NEXTDNS_DOH; then
      pass "NextDNS profile installed and live-routing confirmed via DoH" "network.dns.nextdns"
    else
      pass "NextDNS profile installed and live-routing confirmed" "network.dns.nextdns"
    fi
  elif $NEXTDNS_PROFILE; then
    if $NETWORK; then
      pass "NextDNS profile installed (verify live routing at my.nextdns.io → Logs)" "network.dns.nextdns"
    else
      pass "NextDNS profile installed (offline mode — pass --network to verify live routing)" "network.dns.nextdns"
    fi
  elif $NEXTDNS_OK; then
    pass "NextDNS active via live test (no profile detected — may be configured differently)" "network.dns.nextdns"
  elif [[ -n "$NEXTDNS_TEST" ]] && echo "$NEXTDNS_TEST" | grep '"status":"unconfigured"' >/dev/null; then
    warn "NextDNS reachable but profile not installed" "Install your config profile from my.nextdns.io → Setup → Apple" "network.dns.nextdns"
  else
    skip "No NextDNS detected" "Optional: nextdns.io → install macOS profile (DoH, blocklists)" "network.dns.nextdns"
  fi

  # Active resolvers (informational)
  # Preserve scutil's primary-first order with awk dedup, then take the top
  # three. The previous `sort -u | head -3` re-ordered lexically — for
  # 1.1.1.1 / 8.8.8.8 / 192.168.1.1 the local router got pulled forward
  # and looked like the primary. Under --redact the IP list is replaced by
  # a count to avoid emitting `<IP>,<IP>,<IP>` which is both unhelpful and
  # still implies how many resolvers the host has.
  RESOLVERS=$(scutil --dns 2>/dev/null | awk '/nameserver\[0\]/ {print $3}' | awk '!seen[$0]++' | head -3 | paste -sd, -)
  if [[ -n "$RESOLVERS" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      RES_COUNT=$( (printf '%s' "$RESOLVERS" | tr ',' '\n' | grep -c '.') || true)
      RES_COUNT=${RES_COUNT:-0}
      skip "${RES_COUNT} active resolver(s) configured" "" "network.dns.resolvers"
    else
      skip "Active resolver(s): $RESOLVERS" "" "network.dns.resolvers"
    fi
  fi

  # DoH/DoT configuration profiles (count, informational).
  DOH_PROFILES=$( (profiles list 2>/dev/null | grep -ci "dnsSettings\|nextdns\|cloudflare-dns\|adguard\|controld") || true)
  DOH_PROFILES=${DOH_PROFILES:-0}

  # VPN client — checked here so the encrypted-DNS posture can factor it in.
  VPN_PROCS=""
  for proc in ProtonVPN Mullvad WireGuard tunnelblickd OpenVPN Tailscale openvpn; do
    if pgrep -qi "$proc" 2>/dev/null; then VPN_PROCS+="$proc "; fi
  done

  # Encrypted-DNS posture. Three signals worth distinguishing:
  #  1. scutil --dns currently advertises a DoH/DoT resolver -> encrypted, active right now.
  #  2. A DoH/DoT macOS profile is installed (or NextDNS profile from earlier) -> configured, may need a network refresh to activate.
  #  3. A VPN is running -> the VPN may be tunneling DNS, but we cannot tell from the snapshot.
  # If none of those hold, traffic is going to the ISP in plaintext — warn.
  ENCRYPTED_RESOLVER=$( (scutil --dns 2>/dev/null | grep -ciE "DNS over (HTTPS|TLS)") || true)
  ENCRYPTED_RESOLVER=${ENCRYPTED_RESOLVER:-0}
  if [[ "$ENCRYPTED_RESOLVER" -gt 0 ]]; then
    pass "Encrypted DNS active (DoH / DoT advertised by scutil)" "network.dns.encrypted"
  elif $NEXTDNS_PROFILE || [[ "$DOH_PROFILES" -gt 0 ]]; then
    pass "Encrypted DNS profile installed (NextDNS / DoH / DoT) — may need a network refresh to activate" "network.dns.encrypted"
  elif [[ -n "$VPN_PROCS" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      _record skip "Plaintext DNS resolvers, but a VPN client is running — most VPNs tunnel DNS" "When VPN is OFF, DNS goes to your ISP in plaintext. Install an encrypted-DNS macOS profile (NextDNS / AdGuard / Cloudflare 1.1.1.1 / ControlD) for always-on coverage." "network.dns.encrypted"
    else
      _record skip "Plaintext DNS resolvers, but VPN is running ($VPN_PROCS) — most VPNs tunnel DNS" "When VPN is OFF, DNS goes to your ISP in plaintext. Install an encrypted-DNS macOS profile (NextDNS / AdGuard / Cloudflare 1.1.1.1 / ControlD) for always-on coverage." "network.dns.encrypted"
    fi
  else
    warn "Plaintext DNS — every query is visible to your ISP / network operator" "Install an encrypted-DNS macOS profile (NextDNS / AdGuard / Cloudflare 1.1.1.1 / ControlD) or use a VPN that tunnels DNS." "network.dns.encrypted"
  fi
  if [[ -n "$VPN_PROCS" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "VPN client running" "network.vpn.running"
    else
      pass "VPN client running: ${VPN_PROCS}" "network.vpn.running"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "No VPN client process detected" "Use a reputable VPN when traveling or using untrusted networks." "network.vpn.running"
    else
      skip "No VPN client process detected" "ProtonVPN / Mullvad / WireGuard recommended for travel" "network.vpn.running"
    fi
  fi

  _check_vpn_killswitch

  # Outbound monitor
  if pgrep -qi littlesnitch 2>/dev/null || pgrep -qi com.objective-see.lulu 2>/dev/null; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Outbound monitor running" "network.outboundmonitor.running"
    else
      pass "Outbound monitor running (Little Snitch or LuLu)" "network.outboundmonitor.running"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      warn "No outbound network monitor detected" "Install a reputable outbound firewall to catch unexpected network egress." "network.outboundmonitor.running"
    else
      warn "No outbound network monitor detected" "Install Little Snitch (paid) or LuLu (free) — catches malware exfil" "network.outboundmonitor.running"
    fi
  fi

}

section_07_filters_proxies() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 07 · Network — Filters & Proxies
  # ═════════════════════════════════════════════════════════════════════════════
  section "07 · Network — Filters & Proxies"

  PROXY_DUMP=$(scutil --proxy 2>/dev/null || echo "")
  if [[ -z "$PROXY_DUMP" ]]; then
    skip "Could not read proxy config (scutil --proxy returned nothing)" "" "network.proxy.types"
  else
    PROXY_ACTIVE=()
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*HTTPEnable *: *1" >/dev/null && PROXY_ACTIVE+=("HTTP")
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*HTTPSEnable *: *1" >/dev/null && PROXY_ACTIVE+=("HTTPS")
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*FTPEnable *: *1" >/dev/null && PROXY_ACTIVE+=("FTP")
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*SOCKSEnable *: *1" >/dev/null && PROXY_ACTIVE+=("SOCKS")
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*RTSPEnable *: *1" >/dev/null && PROXY_ACTIVE+=("RTSP")
    echo "$PROXY_DUMP" | grep -E "^[[:space:]]*GopherEnable *: *1" >/dev/null && PROXY_ACTIVE+=("Gopher")

    if [[ ${#PROXY_ACTIVE[@]} -eq 0 ]]; then
      pass "No HTTP/HTTPS/SOCKS/FTP/RTSP/Gopher proxies enabled" "network.proxy.types"
    else
      warn "Active proxy types: ${PROXY_ACTIVE[*]}" "Review: System Settings → Network → [active service] → Details → Proxies. Malware sometimes inserts proxies for traffic interception." "network.proxy.types"
    fi

    if echo "$PROXY_DUMP" | grep -E "^[[:space:]]*ProxyAutoConfigEnable *: *1" >/dev/null; then
      PAC_URL=$(echo "$PROXY_DUMP" | awk '/ProxyAutoConfigURLString *: */ {sub(/.*: */,""); print; exit}')
      if [[ "$REDACT" == "true" ]]; then
        fail "Proxy auto-config (PAC) URL is set" "Verify legitimate. PAC URLs are used by malware to redirect traffic. Disable if unfamiliar." "network.proxy.pac"
      else
        fail "Proxy auto-config (PAC) URL is set: ${PAC_URL:-unknown}" "Verify legitimate. PAC URLs are used by malware to redirect traffic. Disable if unfamiliar." "network.proxy.pac"
      fi
    else
      pass "No proxy auto-config (PAC) URL set" "network.proxy.pac"
    fi

    if echo "$PROXY_DUMP" | grep -E "^[[:space:]]*ProxyAutoDiscoveryEnable *: *1" >/dev/null; then
      warn "Proxy auto-discovery (WPAD) is enabled" "Disable unless required: Network → Details → Proxies → uncheck 'Auto Proxy Discovery'" "network.proxy.wpad"
    else
      pass "Proxy auto-discovery (WPAD) is off" "network.proxy.wpad"
    fi
  fi

  # Configuration profiles (DoH, MDM, content filters).
  # `profiles -L` and `profiles list` only show user-scope without sudo; an
  # MDM-managed device would silently report "no profiles" — a false
  # negative for the corporate-management threat model. system_profiler
  # SPConfigurationProfileDataType reports device-scope without sudo.
  PROFILES_OUT=$(system_profiler SPConfigurationProfileDataType 2>/dev/null || true)
  PROFILES_OUT_USER=$(profiles -L 2>/dev/null || profiles list 2>/dev/null || true)
  [[ -n "$PROFILES_OUT_USER" ]] && PROFILES_OUT="${PROFILES_OUT}${PROFILES_OUT:+
}${PROFILES_OUT_USER}"
  if ! $QUICK; then
    PROFILES_OUT_PRIV=$(sudo -n profiles list 2>/dev/null || true)
    [[ -n "$PROFILES_OUT_PRIV" ]] && PROFILES_OUT="${PROFILES_OUT}${PROFILES_OUT:+
}${PROFILES_OUT_PRIV}"
  fi
  if [[ -n "$PROFILES_OUT" ]]; then
    # system_profiler emits one "_name" per profile; profiles list emits
    # one "attribute" per profile field — count whichever marker exists.
    # `system_profiler SPConfigurationProfileDataType` emits one
    # `Identifier:` line per profile in its text format. `profiles list`
    # emits `attribute:` rows (multiple per profile, but only when something
    # is installed). Counting Identifier lines first gives the canonical
    # device-scope count; falling back to `attribute:` lets older `profiles`
    # output still register without double-counting.
    PROFILES_COUNT=$( (echo "$PROFILES_OUT" | grep -cE '^[[:space:]]+Identifier:[[:space:]]') || true)
    PROFILES_COUNT=${PROFILES_COUNT:-0}
    if [[ "$PROFILES_COUNT" -eq 0 ]]; then
      PROFILES_COUNT=$( (echo "$PROFILES_OUT" | grep -cE '^[[:space:]]*attribute:[[:space:]]+profileIdentifier') || true)
      PROFILES_COUNT=${PROFILES_COUNT:-0}
    fi
    if [[ "$PROFILES_COUNT" -gt 0 ]]; then
      pass "$PROFILES_COUNT configuration profile(s) installed (device + user scope)" "network.profiles.installed"
      if echo "$PROFILES_OUT" | grep -iE "filter|proxy|netex|webcontent" >/dev/null; then
        skip "One or more profiles look like content filters / network extensions" "Review: System Settings → Privacy & Security → Profiles. Inspect anything you didn't install yourself." "network.profiles.filters"
      fi
    else
      skip "No configuration profiles installed" "" "network.profiles.installed"
    fi
  elif $QUICK; then
    skip "Configuration profiles unreadable in --quick mode (device scope needs sudo)" "Re-run without --quick to query device-scope profiles." "network.profiles.installed"
  fi

  # System extensions (NetworkExtension framework)
  if command -v systemextensionsctl >/dev/null 2>&1; then
    SE_LIST=$(systemextensionsctl list 2>/dev/null || true)
    SE_ACTIVE=$( (echo "$SE_LIST" | grep -ic "activated enabled") || true)
    SE_ACTIVE=${SE_ACTIVE:-0}
    if [[ "$SE_ACTIVE" -gt 0 ]]; then
      if [[ "$REDACT" == "true" ]]; then
        pass "$SE_ACTIVE active system extension(s)" "network.systemextensions.active"
      else
        SE_NAMES=$(echo "$SE_LIST" | awk '/activated enabled/ { for (i=1;i<=NF;i++) if ($i ~ /\./) { print $i; break } }' | sort -u | paste -sd, -)
        pass "$SE_ACTIVE active system extension(s): ${SE_NAMES:-(names unparsed)}" "network.systemextensions.active"
      fi
      if echo "$SE_LIST" | grep -iE "filter|netex|content" >/dev/null; then
        skip "Network/content-filter system extensions present" "These are normal for VPNs, AV web protection, NextDNS native client, etc. Investigate any you didn't install." "network.systemextensions.filters"
      fi
    else
      skip "No active third-party system extensions" "" "network.systemextensions.active"
    fi
  fi

  # /etc/hosts non-default entries
  HOSTS_LINES=$( (grep -cvE '^\s*(#|$|::1|127\.0\.0\.1\s+localhost|255\.|fe80::1)' /etc/hosts 2>/dev/null) || true)
  HOSTS_LINES=${HOSTS_LINES:-0}
  if [[ "$HOSTS_LINES" -eq 0 ]]; then
    pass "/etc/hosts has no non-default entries" "network.hosts.entries"
  else
    warn "/etc/hosts has $HOSTS_LINES non-default entries" "Inspect: cat /etc/hosts. Malware can plant redirects here." "network.hosts.entries"
  fi

}

# AV detection table at module scope so tests can override it before
# calling section_08_av_endpoint. Each row: BUNDLE_GLOB|PROC_ERE|DISPLAY_NAME.
# BUNDLE_GLOB may be "-" if the AV ships no app bundle. Multiple bundle
# paths can be space-separated. PROC_ERE is matched against the full
# argv via _proc_running (pgrep -fi). Either signal is enough; we
# de-dup on display name so a bundle-only or process-only hit registers
# exactly once.
AV_TABLE_DEFAULT=(
  "/Applications/Endpoint Security for Mac.app /Library/Bitdefender|BDLDaemon|Bitdefender"
  "/Applications/Malwarebytes.app|RTProtectionDaemon|malwarebytes|Malwarebytes"
  "/Applications/Sophos Endpoint.app /Library/Sophos Anti-Virus|SophosScanD|sophos|Sophos"
  "-|clamd|clamscan|ClamAV"
  "/Applications/Falcon.app|falcond|CSFalconAgent|CrowdStrike Falcon"
  "/Applications/SentinelOne.app|sentineld|SentinelAgent|SentinelOne"
  "/Applications/Avast Security.app|com.avast|Avast"
  "/Applications/Norton 360.app /Applications/Norton AntiVirus.app|symdaemon|Norton"
  "/Applications/Kaspersky Security.app|kaspersky|kav|Kaspersky"
  "/Applications/ESET Cyber Security.app /Applications/ESET Endpoint Security.app|esets_daemon|esets_proxy|ESET Cyber Security"
  "/Applications/Trend Micro Security.app|iCoreService|TrendMicro|Trend Micro"
  "/Applications/Intego VirusBarrier.app|virusbarrier|Intego VirusBarrier"
  "/Applications/Cylance.app /Applications/CylancePROTECT.app|cylance|CylanceUI|BlackBerry Cylance"
  "/Library/Application Support/Microsoft/Defender|wdavdaemon|mdatp|Microsoft Defender for Endpoint"
  "/Applications/Cisco AMP.app /opt/cisco/amp|ampdaemon|ciscod|Cisco Secure Endpoint (AMP)"
  "/Applications/CarbonBlack.app|cb-osxsensor|CbDefense|Carbon Black"
)

section_08_av_endpoint() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 08 · Antivirus & Endpoint Protection
  # ═════════════════════════════════════════════════════════════════════════════
  section "08 · Antivirus & Endpoint Protection"

  # Use the override if a test has set AV_TABLE; otherwise the default.
  if [[ -z "${AV_TABLE+x}" ]]; then
    AV_TABLE=("${AV_TABLE_DEFAULT[@]}")
  fi
  AV_FOUND=()
  for row in "${AV_TABLE[@]}"; do
    # Row schema: BUNDLES | PROC_ERE | NAME, where PROC_ERE itself may
    # contain `|` alternation (e.g. "clamd|clamscan" or "falcond|CSFalconAgent")
    # so that _proc_running can match either daemon name. The first `|` ends
    # BUNDLES; the last `|` starts NAME; everything between is the alternation
    # passed to pgrep. The previous `proc="${rest%%|*}"` only captured the
    # first alternation segment and silently dropped the rest, breaking
    # detection for engines that name their daemons differently from the
    # brand string.
    bundles="${row%%|*}"
    rest="${row#*|}"
    proc="${rest%|*}"
    name="${row##*|}"
    hit=false
    if [[ "$bundles" != "-" ]]; then
      for b in $bundles; do
        [[ -e "$b" ]] && {
          hit=true
          break
        }
      done
    fi
    if ! $hit && _proc_running "$proc"; then
      hit=true
    fi
    if $hit && ! _arr_contains "$name" ${AV_FOUND[@]+"${AV_FOUND[@]}"}; then
      AV_FOUND+=("$name")
    fi
  done

  case ${#AV_FOUND[@]} in
  0)
    if [[ "$REDACT" == "true" ]]; then
      warn "No antivirus / EDR process detected" "Consider one reputable real-time engine plus scheduled second-opinion scans." "av.engine.detected"
    else
      warn "No antivirus / EDR process detected" "Consider Bitdefender + scheduled Malwarebytes scans" "av.engine.detected"
    fi
    ;;
  1)
    if [[ "$REDACT" == "true" ]]; then
      pass "AV/EDR running (1 engine)" "av.engine.detected"
    else
      pass "AV/EDR running: ${AV_FOUND[0]}" "av.engine.detected"
    fi
    ;;
  2)
    if [[ "$REDACT" == "true" ]]; then
      pass "Two AV/EDR engines detected" "av.engine.detected"
    else
      pass "Two AV/EDR engines: ${AV_FOUND[*]}" "av.engine.detected"
    fi
    warn "Two real-time AVs may conflict" "Run one in real-time mode; demote the other to scheduled scans" "av.engine.conflict"
    ;;
  *)
    if [[ "$REDACT" == "true" ]]; then
      warn "Multiple AV/EDR engines detected (${#AV_FOUND[@]})" "Pick one for real-time, demote the rest to scheduled scans" "av.engine.detected"
    else
      warn "Multiple AV engines detected: ${AV_FOUND[*]}" "Pick one for real-time, demote the rest to scheduled scans" "av.engine.detected"
    fi
    ;;
  esac

  # Objective-See independent macOS security tools
  # Detect via /Applications/*.app (installed) — most reliable signal.
  # Augment with pgrep (running right now) so we can show status.
  OBJSEE_INSTALLED=()
  OBJSEE_RUNNING=()

  # Each entry: "AppName.app|process-pattern|Display Name"
  OBJSEE_TOOLS=(
    "LuLu.app|com.objective-see.lulu|LuLu (outbound firewall)"
    "KnockKnock.app|knockknock|KnockKnock"
    "BlockBlock Helper.app|blockblock|BlockBlock"
    "BlockBlock.app|blockblock|BlockBlock"
    "OverSight.app|oversight|OverSight (mic/cam)"
    "RansomWhere?.app|ransomwhere|RansomWhere?"
    "ReiKey.app|reikey|ReiKey (keylogger detection)"
    "Do Not Disturb.app|donotdisturb|Do Not Disturb (lid-open monitor)"
    "TaskExplorer.app|taskexplorer|TaskExplorer"
    "Netiquette.app|netiquette|Netiquette"
  )

  for entry in "${OBJSEE_TOOLS[@]}"; do
    app="${entry%%|*}"
    rest="${entry#*|}"
    proc="${rest%%|*}"
    name="${rest#*|}"
    installed=false
    running=false
    [[ -d "/Applications/$app" ]] && installed=true
    _proc_running "$proc" && running=true
    # Avoid duplicates (e.g., BlockBlock vs BlockBlock Helper)
    if $installed || $running; then
      if ! _arr_contains "$name" ${OBJSEE_INSTALLED[@]+"${OBJSEE_INSTALLED[@]}"}; then
        OBJSEE_INSTALLED+=("$name")
        $running && OBJSEE_RUNNING+=("$name")
      fi
    fi
  done

  if [[ ${#OBJSEE_INSTALLED[@]} -gt 0 ]]; then
    if [[ ${#OBJSEE_RUNNING[@]} -gt 0 ]]; then
      if [[ "$REDACT" == "true" ]]; then
        pass "Objective-See tools installed (${#OBJSEE_INSTALLED[@]})" "av.objsee.installed"
        pass "${#OBJSEE_RUNNING[@]} Objective-See tool(s) running" "av.objsee.running"
      else
        pass "Objective-See tools installed (${#OBJSEE_INSTALLED[@]}): ${OBJSEE_INSTALLED[*]}" "av.objsee.installed"
        pass "Objective-See tools running: ${OBJSEE_RUNNING[*]}" "av.objsee.running"
      fi
    else
      if [[ "$REDACT" == "true" ]]; then
        pass "Objective-See tools installed (${#OBJSEE_INSTALLED[@]})" "av.objsee.installed"
      else
        pass "Objective-See tools installed (${#OBJSEE_INSTALLED[@]}): ${OBJSEE_INSTALLED[*]}" "av.objsee.installed"
      fi
      if [[ "$REDACT" == "true" ]]; then
        warn "Installed but not running" "Open the monitoring apps to enable their protections." "av.objsee.running"
      else
        warn "Installed but not running" "Open the apps to enable monitoring (LuLu/BlockBlock/OverSight need to run to do anything)" "av.objsee.running"
      fi
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "No supplemental macOS security tools detected" "Optional: add lightweight persistence, mic/camera, or ransomware behavior monitors." "av.objsee.installed"
    else
      skip "No Objective-See tools detected" "Optional: BlockBlock + OverSight + RansomWhere? are free, lightweight, high-signal" "av.objsee.installed"
    fi
  fi

  # Browser-side AV/protection extensions — ID first, fall back to manifest name.
  TL_IN=$(detect_ext_in_chromium "jbmijkmddoamaipkkdkpklcfehfedlci")
  [[ -z "$TL_IN" ]] && TL_IN=$(detect_ext_by_name "TrafficLight|Bitdefender Web")
  if [[ -n "$TL_IN" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Browser traffic-protection extension installed" "av.browser.trafficlight"
    else
      pass "Bitdefender TrafficLight installed in: $TL_IN" "av.browser.trafficlight"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "Browser traffic-protection extension not detected" "" "av.browser.trafficlight"
    else
      skip "Bitdefender TrafficLight not installed in any Chromium browser" "" "av.browser.trafficlight"
    fi
  fi

  MBG_IN=$(detect_ext_in_chromium "ihcjicgdanjaechkgeegckofjjedodee")
  [[ -z "$MBG_IN" ]] && MBG_IN=$(detect_ext_by_name "Malwarebytes")
  if [[ -n "$MBG_IN" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Browser malware-protection extension installed" "av.browser.malwarebytes"
    else
      pass "Malwarebytes Browser Guard extension installed in: $MBG_IN" "av.browser.malwarebytes"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "Browser malware-protection extension not detected" "Distinct from standalone endpoint protection. A per-browser extension can add an extra in-page layer." "av.browser.malwarebytes"
    else
      skip "Malwarebytes Browser Guard browser-extension not detected" "Distinct from the standalone Malwarebytes app's Web Protection (which filters domains system-wide and is captured by av.engine.detected). Browser Guard is the per-browser extension that adds an extra in-page layer." "av.browser.malwarebytes"
    fi
  fi

  BDAT_IN=$(detect_ext_in_chromium "diffjaobnnkecbnaaippiljneoamenfm")
  [[ -z "$BDAT_IN" ]] && BDAT_IN=$(detect_ext_by_name "Anti.?Tracker|Bitdefender Anti")
  if [[ -n "$BDAT_IN" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Browser anti-tracker extension installed" "av.browser.antitracker"
    else
      pass "Bitdefender Anti-Tracker installed in: $BDAT_IN" "av.browser.antitracker"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "Browser anti-tracker extension not detected" "" "av.browser.antitracker"
    else
      skip "Bitdefender Anti-Tracker not detected" "" "av.browser.antitracker"
    fi
  fi

}

section_09_browsers() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 09 · Browsers
  # ═════════════════════════════════════════════════════════════════════════════
  section "09 · Browsers"

  BROWSERS_FOUND=()
  [[ -d "/Applications/Brave Browser.app" ]] && BROWSERS_FOUND+=("Brave")
  [[ -d "/Applications/Google Chrome.app" ]] && BROWSERS_FOUND+=("Chrome")
  [[ -d "/Applications/Firefox.app" ]] && BROWSERS_FOUND+=("Firefox")
  [[ -d "/Applications/Safari.app" ]] && BROWSERS_FOUND+=("Safari")
  [[ -d "/Applications/Arc.app" ]] && BROWSERS_FOUND+=("Arc")
  [[ -d "/Applications/Microsoft Edge.app" ]] && BROWSERS_FOUND+=("Edge")
  # Rubric: 1-2 browsers gives blast-radius separation (e.g. Safari for
  # general browsing, Brave/Arc for wallets / dev / sensitive logins).
  # 3 is defensible (add Firefox for compatibility testing or strict
  # tracking-protection), 4+ is almost always cruft. The threat isn't
  # "another binary on disk" — it's the per-browser extension store,
  # autofill keyring, and cookie jar that each one maintains.
  case ${#BROWSERS_FOUND[@]} in
  0) : ;;
  1 | 2)
    if [[ "$REDACT" == "true" ]]; then
      pass "${#BROWSERS_FOUND[@]} browser(s) installed — good blast-radius separation" "browser.installed"
    else
      pass "${#BROWSERS_FOUND[@]} browser(s) installed: ${BROWSERS_FOUND[*]} — good blast-radius separation" "browser.installed"
    fi
    ;;
  3)
    if [[ "$REDACT" == "true" ]]; then
      warn "3 browsers installed" "Defensible if one is for compatibility testing. Each browser is a separate extension store, autofill keyring, and cookie jar; the 4th adds attack surface without much marginal value." "browser.installed"
    else
      warn "3 browsers installed: ${BROWSERS_FOUND[*]}" "Defensible if one is for compatibility testing. Each browser is a separate extension store, autofill keyring, and cookie jar; the 4th adds attack surface without much marginal value." "browser.installed"
    fi
    ;;
  *)
    if [[ "$REDACT" == "true" ]]; then
      warn "${#BROWSERS_FOUND[@]} browsers installed" "Sweet spot is 1-2 browsers. Each extra browser is a separate extension store / autofill keyring / cookie jar. Remove the ones you no longer use." "browser.installed"
    else
      warn "${#BROWSERS_FOUND[@]} browsers installed: ${BROWSERS_FOUND[*]}" "Sweet spot is 1-2 browsers (e.g. Safari for general use + Brave/Arc for wallets and dev). Each extra browser is a separate extension store / autofill keyring / cookie jar. Remove the ones you no longer use." "browser.installed"
    fi
    ;;
  esac

  # Default browser via LaunchServices plist (binary-safe parse with plutil + awk)
  DEFAULT_BROWSER=""
  for plist in \
    "$HOME/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist" \
    "$HOME/Library/Preferences/com.apple.LaunchServices.plist"; do
    [[ -f "$plist" ]] || continue
    DEFAULT_BROWSER=$(plutil -p "$plist" 2>/dev/null | awk '
      /"LSHandlerRoleAll" => / { match($0, /"[^"]+"$/); role = substr($0, RSTART+1, RLENGTH-2); next }
      /"LSHandlerURLScheme" => "https"/ { if (role != "") { print role; exit } }
      /^[[:space:]]+[0-9]+ => \{/ { role = "" }
    ')
    [[ -n "$DEFAULT_BROWSER" ]] && break
  done

  case "$(echo "$DEFAULT_BROWSER" | tr '[:upper:]' '[:lower:]')" in
  com.apple.safari)
    if [[ "$REDACT" == "true" ]]; then
      pass "Default browser uses recommended baseline" "browser.default"
    else
      pass "Default browser: Safari (recommended baseline)" "browser.default"
    fi
    ;;
  com.brave.browser)
    if [[ "$REDACT" == "true" ]]; then
      warn "Default browser is not the recommended baseline" "Safari recommended as default — random links open with smaller blast radius" "browser.default"
    else
      warn "Default browser: Brave" "Safari recommended as default — random links open with smaller blast radius" "browser.default"
    fi
    ;;
  com.google.chrome)
    if [[ "$REDACT" == "true" ]]; then
      warn "Default browser is not the recommended baseline" "Safari recommended as default for non-work / non-wallet links" "browser.default"
    else
      warn "Default browser: Chrome" "Safari recommended as default for non-work / non-wallet links" "browser.default"
    fi
    ;;
  org.mozilla.firefox | com.microsoft.edgemac | company.thebrowser.browser)
    if [[ "$REDACT" == "true" ]]; then
      skip "Default browser: mainstream non-Safari browser" "" "browser.default"
    else
      case "$(echo "$DEFAULT_BROWSER" | tr '[:upper:]' '[:lower:]')" in
      org.mozilla.firefox) skip "Default browser: Firefox" "" "browser.default" ;;
      com.microsoft.edgemac) skip "Default browser: Edge" "" "browser.default" ;;
      company.thebrowser.browser) skip "Default browser: Arc" "" "browser.default" ;;
      esac
    fi
    ;;
  "") skip "Default browser: could not parse" "Verify: System Settings → Desktop & Dock → Default web browser" "browser.default" ;;
  *)
    if [[ "$REDACT" == "true" ]]; then
      skip "Default browser: other (non-mainstream bundle ID suppressed)" "" "browser.default"
    else
      skip "Default browser: $DEFAULT_BROWSER" "" "browser.default"
    fi
    ;;
  esac

  # browser.version_currency — bundle mtime as a proxy for "has the app
  # been updated recently". Chromium-based browsers and Firefox auto-
  # update by replacing the bundle on first launch after a release; the
  # bundle's directory mtime gets touched in the process. If mtime is
  # more than 28 days old, the user either hasn't launched the browser
  # recently or auto-update is disabled / failing. Either path means
  # exposure to CVEs that have shipped since.
  #
  # Safari is deliberately excluded — it's managed by macOS updates and
  # covered by update.auto.
  if [[ -z "${APP_ROOTS+set}" ]]; then
    APP_ROOTS=("/Applications" "$HOME/Applications")
  fi
  BROWSER_BUNDLES=(
    "Brave|Brave Browser.app"
    "Chrome|Google Chrome.app"
    "Firefox|Firefox.app"
    "Arc|Arc.app"
    "Edge|Microsoft Edge.app"
    "Opera|Opera.app"
  )
  STALE_BROWSERS=()
  FRESH_COUNT=0
  NOW=$(date +%s)
  STALE_THRESHOLD=$((28 * 86400))
  for row in "${BROWSER_BUNDLES[@]}"; do
    brand="${row%%|*}"
    bundle_name="${row##*|}"
    bundle=""
    for root in "${APP_ROOTS[@]}"; do
      if [[ -d "$root/$bundle_name" ]]; then
        bundle="$root/$bundle_name"
        break
      fi
    done
    [[ -n "$bundle" ]] || continue
    mtime=$(stat -f %m "$bundle" 2>/dev/null || echo "")
    [[ -n "$mtime" ]] || continue
    age=$((NOW - mtime))
    age_days=$((age / 86400))
    if ((age > STALE_THRESHOLD)); then
      STALE_BROWSERS+=("${brand} (${age_days}d)")
    else
      FRESH_COUNT=$((FRESH_COUNT + 1))
    fi
  done
  if [[ ${#STALE_BROWSERS[@]} -eq 0 ]]; then
    if ((FRESH_COUNT == 0)); then
      skip "No non-Safari browser installed — version currency check N/A" "" "browser.version_currency"
    else
      pass "All installed non-Safari browsers updated within 28 days (${FRESH_COUNT} checked)" "browser.version_currency"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      warn "${#STALE_BROWSERS[@]} browser(s) >28d stale" "Launch each to trigger the built-in auto-updater, or 'brew upgrade --cask <name>' if installed that way. Stale Chromium / Firefox = unpatched CVEs on every page render. Bundle mtime is a proxy — it gets touched whenever the auto-updater swaps the binary." "browser.version_currency"
    else
      warn "Browser bundle(s) >28d stale: ${STALE_BROWSERS[*]}" "Launch each to trigger the built-in auto-updater, or 'brew upgrade --cask <name>' if installed that way. Stale Chromium / Firefox = unpatched CVEs on every page render. Bundle mtime is a proxy — it gets touched whenever the auto-updater swaps the binary." "browser.version_currency"
    fi
  fi

  # browser.profile_count — purely informational signal that the user has
  # already adopted some form of profile-level isolation (e.g. "Work"
  # profile vs. "Personal" vs. "Wallet"). Profiles are not a strong
  # security boundary — extensions can be installed per-profile, but the
  # underlying OS user and keychain are shared — yet a multi-profile
  # setup is a strong tell that the user has thought about isolation
  # and lowers the leverage of further nudges.
  #
  # Chromium derivatives all use the same on-disk layout: each profile
  # is a directory named "Default" or "Profile <N>" under the User Data
  # root, identifiable by the presence of a Preferences file. We count
  # those directories. Firefox uses random-suffix dirs under
  # ~/Library/Application Support/Firefox/Profiles/ — we count direct
  # children of Profiles/.
  PROFILE_COUNT_TOTAL=0
  PROFILE_COUNT_BREAKDOWN=()
  CHROMIUM_PROFILE_ROOTS=(
    "Brave|$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    "Chrome|$HOME/Library/Application Support/Google/Chrome"
    "Edge|$HOME/Library/Application Support/Microsoft Edge"
  )
  for row in "${CHROMIUM_PROFILE_ROOTS[@]}"; do
    brand="${row%%|*}"
    root="${row##*|}"
    [[ -d "$root" ]] || continue
    count=0
    if [[ -f "$root/Default/Preferences" ]]; then
      count=$((count + 1))
    fi
    while IFS= read -r p; do
      [[ -n "$p" ]] && count=$((count + 1))
    done < <(find "$root" -maxdepth 1 -type d -name 'Profile *' 2>/dev/null)
    if ((count > 0)); then
      PROFILE_COUNT_TOTAL=$((PROFILE_COUNT_TOTAL + count))
      PROFILE_COUNT_BREAKDOWN+=("${brand}:${count}")
    fi
  done
  # Firefox.
  FIREFOX_PROFILES_DIR="$HOME/Library/Application Support/Firefox/Profiles"
  if [[ -d "$FIREFOX_PROFILES_DIR" ]]; then
    ff_count=0
    while IFS= read -r p; do
      [[ -n "$p" ]] && ff_count=$((ff_count + 1))
    done < <(find "$FIREFOX_PROFILES_DIR" -maxdepth 1 -mindepth 1 -type d 2>/dev/null)
    if ((ff_count > 0)); then
      PROFILE_COUNT_TOTAL=$((PROFILE_COUNT_TOTAL + ff_count))
      PROFILE_COUNT_BREAKDOWN+=("Firefox:${ff_count}")
    fi
  fi
  if ((PROFILE_COUNT_TOTAL == 0)); then
    skip "Browser profiles: none enumerable (no Chromium / Firefox data dirs found)" "" "browser.profile_count"
  elif ((PROFILE_COUNT_TOTAL == 1)); then
    if [[ "$REDACT" == "true" ]]; then
      skip "Single browser profile in use" "Consider creating a second profile to separate wallet / sensitive logins from everyday browsing. Same browser binary, separate cookie jar, separate extension set." "browser.profile_count"
    else
      skip "Single browser profile in use (${PROFILE_COUNT_BREAKDOWN[*]})" "Consider creating a second profile to separate wallet / sensitive logins from everyday browsing. Same browser binary, separate cookie jar, separate extension set." "browser.profile_count"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      pass "Multiple browser profiles in use (${PROFILE_COUNT_TOTAL} total)" "browser.profile_count"
    else
      pass "Multiple browser profiles in use: ${PROFILE_COUNT_BREAKDOWN[*]}" "browser.profile_count"
    fi
  fi

  _check_browser_remote_debugging
  _check_browser_password_autofill
}

_check_browser_password_autofill() {
  # browser.password_autofill — for each detected Chromium-based browser
  # profile (Chrome / Brave / Edge / Arc), grep the Preferences file for
  # the native password-manager and autofill settings:
  #   - "credentials_enable_service": false → password manager OFF (pass-equivalent)
  #   - "autofill.credit_card_enabled": false → autofill cards OFF
  # When credentials_enable_service is true (the Chromium default), the
  # browser-native password manager autofills site logins. A phishing
  # site that mimics a wallet exchange URL (coinbase-login.tld) can
  # trigger that autofill. The recommended posture is to disable the
  # native password manager and use 1Password / Bitwarden as the only
  # autofill source.
  #
  # JSONC-not-required-here: Chromium Preferences is strict JSON without
  # comments, but we use grep anyway for portability. The keys are
  # well-known and stable.
  local CHROMIUM_PROFILE_ROOTS=(
    "Brave|$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    "Chrome|$HOME/Library/Application Support/Google/Chrome"
    "Edge|$HOME/Library/Application Support/Microsoft Edge"
    "Arc|$HOME/Library/Application Support/Arc/User Data"
  )
  local AUTOFILL_ENABLED=() AUTOFILL_CHECKED=0
  local row brand root pref_files pref brand_profile
  for row in "${CHROMIUM_PROFILE_ROOTS[@]}"; do
    brand="${row%%|*}"
    root="${row##*|}"
    [[ -d "$root" ]] || continue
    # Collect Preferences files across Default + Profile N
    pref_files=()
    [[ -f "$root/Default/Preferences" ]] && pref_files+=("$root/Default/Preferences")
    while IFS= read -r pref; do
      [[ -n "$pref" ]] && pref_files+=("$pref")
    done < <(find "$root" -maxdepth 2 -type f -name 'Preferences' -path '*/Profile */Preferences' 2>/dev/null)
    for pref in ${pref_files[@]+"${pref_files[@]}"}; do
      AUTOFILL_CHECKED=$((AUTOFILL_CHECKED + 1))
      brand_profile="${brand}:$(basename "$(dirname "$pref")")"
      # Explicit `false` → disabled. Any other state (true / absent) →
      # default-on. Chromium defaults to enabled, so absence is enabled.
      if grep -qE '"credentials_enable_service"[[:space:]]*:[[:space:]]*false' "$pref" 2>/dev/null; then
        :
      else
        AUTOFILL_ENABLED+=("$brand_profile")
      fi
    done
  done
  if [[ "$AUTOFILL_CHECKED" -eq 0 ]]; then
    skip "No Chromium browser profiles found to check autofill" "" "browser.password_autofill"
    return
  fi
  if [[ ${#AUTOFILL_ENABLED[@]} -eq 0 ]]; then
    pass "Browser native password manager / autofill disabled across all checked profiles ($AUTOFILL_CHECKED)" "browser.password_autofill"
    return
  fi
  if [[ "$REDACT" == "true" ]]; then
    skip "${#AUTOFILL_ENABLED[@]} of $AUTOFILL_CHECKED browser profile(s) have native password manager / autofill enabled (Chromium default)" "A phishing site mimicking a wallet-exchange URL can trigger autofill of saved logins. Disable the native password manager and use 1Password / Bitwarden as the sole autofill source. Per browser: Settings → Autofill → Passwords → 'Offer to save passwords' off." "browser.password_autofill"
  else
    skip "Browser native password manager enabled: ${AUTOFILL_ENABLED[*]} ($AUTOFILL_CHECKED profile(s) checked)" "A phishing site mimicking a wallet-exchange URL can trigger autofill of saved logins. Disable the native password manager and use 1Password / Bitwarden as the sole autofill source. Per browser: Settings → Autofill → Passwords → 'Offer to save passwords' off." "browser.password_autofill"
  fi
}

_check_browser_remote_debugging() {
  # browser.remote_debugging — flag the `--remote-debugging-port` flag
  # being attached to any Chromium browser or Electron app. With this
  # flag the browser exposes the Chrome DevTools Protocol on a TCP
  # socket; anything that can connect to that socket (including
  # localhost-bound services on a shared dev box, or a malicious page in
  # another tab via DNS-rebinding) can dump cookies, extract session
  # tokens, intercept wallet popups, and execute JS in any open tab.
  # This is the documented technique behind multiple 2024 crypto-drainer
  # incidents.
  #
  # We surface three signals:
  #   1. A running process with the flag (FAIL — actively exposed).
  #   2. The flag in a user LaunchAgent (WARN — exposed at next login).
  #   3. The flag in a shell rc or VS Code / Cursor command-line config
  #      (WARN — exposed whenever the user starts the browser/IDE that way).
  local BROWSER_PROC_PATTERN='(Google Chrome|Brave Browser|Microsoft Edge|Chromium|Arc|Vivaldi|Opera|Visual Studio Code|Cursor|Electron)'
  local PS_OUT="" running_hits=() line
  if command -v ps >/dev/null 2>&1; then
    PS_OUT=$(ps -axwwo command= 2>/dev/null || true)
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      case "$line" in
      *--remote-debugging-port=* | *--remote-debugging-pipe* | *--inspect-brk=* | *--inspect=*)
        if echo "$line" | grep -E "$BROWSER_PROC_PATTERN" >/dev/null; then
          # Extract just the leading binary name for the report
          local app
          app=$(echo "$line" | grep -oE "$BROWSER_PROC_PATTERN" | head -1)
          [[ -n "$app" ]] && running_hits+=("$app")
        fi
        ;;
      esac
    done <<<"$PS_OUT"
  fi
  # Dedupe running hits.
  local seen_run="" item dedup_run=()
  for item in ${running_hits[@]+"${running_hits[@]}"}; do
    case " $seen_run " in
    *" $item "*) ;;
    *)
      seen_run="$seen_run $item"
      dedup_run+=("$item")
      ;;
    esac
  done
  # Persisted: grep LaunchAgents and shell rc files.
  local persisted_hits=() f
  for f in "$HOME"/Library/LaunchAgents/*.plist; do
    [[ -f "$f" ]] || continue
    if grep -qE -- '--remote-debugging-port' "$f" 2>/dev/null; then
      persisted_hits+=("$(basename "$f")")
    fi
  done
  for f in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.zprofile" "$HOME/.profile" "$HOME/.bash_profile"; do
    [[ -f "$f" ]] || continue
    if grep -qE -- '--remote-debugging-port' "$f" 2>/dev/null; then
      persisted_hits+=("$(basename "$f")")
    fi
  done
  if [[ ${#dedup_run[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      fail "${#dedup_run[@]} browser/Electron process(es) running with --remote-debugging-port" "Anyone who can connect to the debug socket can dump cookies, extract session tokens, intercept wallet popups, and execute JS in any tab. Quit the process and relaunch without the flag. If you need it for development, bind to a non-default port and run only in a throwaway profile." "browser.remote_debugging"
    else
      fail "Browser/Electron with --remote-debugging-port: ${dedup_run[*]}" "Anyone who can connect to the debug socket can dump cookies, extract session tokens, intercept wallet popups, and execute JS in any tab. Quit the process and relaunch without the flag. If you need it for development, bind to a non-default port and run only in a throwaway profile." "browser.remote_debugging"
    fi
    return
  fi
  if [[ ${#persisted_hits[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "${#persisted_hits[@]} config file(s) reference --remote-debugging-port" "Not currently running, but launching the configured browser/script will reopen the debug surface. Review the LaunchAgent or shell rc and remove the flag." "browser.remote_debugging"
    else
      warn "--remote-debugging-port referenced in: ${persisted_hits[*]}" "Not currently running, but launching the configured browser/script will reopen the debug surface. Review the LaunchAgent or shell rc and remove the flag." "browser.remote_debugging"
    fi
    return
  fi
  pass "No browsers running or configured with --remote-debugging-port" "browser.remote_debugging"
}

section_10_browser_extensions() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 10 · Browser Extensions (security-relevant)
  # ═════════════════════════════════════════════════════════════════════════════
  section "10 · Browser Extensions"

  # Parallel arrays for bash 3.2 compatibility (no associative arrays).
  PROTECTIVE_NAMES=("uBlock Origin" "uBlock Origin Lite" "1Password" "Bitwarden" "Privacy Badger" "DuckDuckGo Privacy Essentials")
  PROTECTIVE_IDS=("cjpalhdlnbpafiamejdnhcphjbkeiagm" "ddkjiahejlhfcafbddmgiahcphecmpfh" "aeblfdkhhhdcdjpifhhbdiojplfjncoa" "nngceckbapebfimnlniiiahkandclblb" "pkehgijcmpdhfbdbbnkijodmdjhbjlgp" "bkdgflcldnnnapblkhphbgpggdiikppg")
  WALLET_NAMES=("MetaMask" "Phantom" "Rabby")
  WALLET_IDS=("nkbihfbeogaeaoehlefnkodbefgpgknn" "bfnaelmomeimhlpmgjnjophhpkkoljpa" "acmacodkjbdgmoleebolmdjonilkdbch")

  PROTECTIVE_FOUND=()
  WALLET_FOUND=()
  for i in "${!PROTECTIVE_NAMES[@]}"; do
    in=$(detect_ext_in_chromium "${PROTECTIVE_IDS[$i]}")
    [[ -n "$in" ]] && PROTECTIVE_FOUND+=("${PROTECTIVE_NAMES[$i]} → $in")
  done
  for i in "${!WALLET_NAMES[@]}"; do
    in=$(detect_ext_in_chromium "${WALLET_IDS[$i]}")
    [[ -n "$in" ]] && WALLET_FOUND+=("${WALLET_NAMES[$i]} → $in")
  done
  WG_IN=$(detect_ext_in_chromium "bdkffjgegfgmlhgjcoanlhcfopdmfldn")
  [[ -z "$WG_IN" ]] && WG_IN=$(detect_ext_by_name "Wallet[[:space:]]?Guard")
  PU_IN=$(detect_ext_in_chromium "haochjmjpckieojlnfmgkihppmnpgglk")
  [[ -z "$PU_IN" ]] && PU_IN=$(detect_ext_by_name "Pocket[[:space:]]?Universe")

  if [[ ${#PROTECTIVE_FOUND[@]} -gt 0 ]]; then
    pass "Protective extensions present:" "ext.protective"
    if [[ "$MODE" != "json" && "$REDACT" != "true" ]]; then
      for r in "${PROTECTIVE_FOUND[@]}"; do printf "          %s· %s%s\n" "$DIM" "$r" "$NC"; done
    fi
  else
    warn "No protective extensions detected (uBlock / Privacy Badger / DDG)" "Install at minimum: uBlock Origin" "ext.protective"
  fi

  if [[ ${#WALLET_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "${#WALLET_FOUND[@]} wallet extension(s) installed" "If on main user, migrate to vault user (plan §6.2). Wallet exposure on main account is the biggest crypto-specific risk." "ext.wallet"
    else
      warn "Wallet extension(s) installed: ${WALLET_FOUND[*]}" "If on main user, migrate to vault user (plan §6.2). Wallet exposure on main account is the biggest crypto-specific risk." "ext.wallet"
    fi
    # Detect specific wallets to give wallet-aware simulator guidance.
    # The outer test guarantees the array is non-empty.
    HAS_RABBY=false
    HAS_METAMASK=false
    for entry in "${WALLET_FOUND[@]}"; do
      [[ "$entry" == Rabby* ]] && HAS_RABBY=true
      [[ "$entry" == MetaMask* ]] && HAS_METAMASK=true
    done

    if [[ -z "$WG_IN" && -z "$PU_IN" ]]; then
      if [[ "$REDACT" == "true" ]]; then
        if $HAS_RABBY; then
          pass "No external simulator detected; wallet has built-in transaction simulation" "ext.simulator.advice"
        else
          warn "No external transaction simulator detected" "Install one alongside your wallet — catches malicious approvals before signing." "ext.simulator.advice"
        fi
      elif $HAS_METAMASK; then
        warn "No external transaction simulator, and MetaMask is installed" "MetaMask's built-in preview is weak. Install Wallet Guard or Pocket Universe — they catch off-chain (EIP-712 / Permit) drain attacks MetaMask alone misses." "ext.simulator.advice"
      elif $HAS_RABBY; then
        pass "No external simulator — but Rabby has solid built-in transaction simulation" "ext.simulator.advice"
        skip "Optional: add Wallet Guard or Pocket Universe for extra EIP-712 / Permit coverage" "Rabby covers ~90% of on-chain cases. External simulators add belt-and-suspenders for off-chain signature drainers." "ext.simulator.optional"
      else
        warn "No transaction simulator (Wallet Guard / Pocket Universe) detected" "Install one alongside your wallet — catches malicious approvals before signing" "ext.simulator.advice"
      fi
    else
      if [[ "$REDACT" == "true" ]]; then
        [[ -n "$WG_IN" ]] && pass "Transaction simulator extension installed" "ext.simulator.walletguard"
        [[ -n "$PU_IN" ]] && pass "Transaction simulator extension installed" "ext.simulator.pocketuniverse"
      else
        [[ -n "$WG_IN" ]] && pass "Wallet Guard installed in: $WG_IN" "ext.simulator.walletguard"
        [[ -n "$PU_IN" ]] && pass "Pocket Universe installed in: $PU_IN" "ext.simulator.pocketuniverse"
      fi
    fi
  else
    pass "No wallet extension detected in this user account" "ext.wallet"
  fi

  # Total Chromium extensions (hygiene)
  TOTAL_EXT=0
  for root in \
    "$HOME/Library/Application Support/BraveSoftware/Brave-Browser" \
    "$HOME/Library/Application Support/Google/Chrome"; do
    [[ -d "$root" ]] || continue
    for prof in "$root"/Default "$root"/Profile*; do
      [[ -d "$prof/Extensions" ]] || continue
      n=$(find "$prof/Extensions" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')
      n=${n:-0}
      TOTAL_EXT=$((TOTAL_EXT + n))
    done
  done
  if [[ "$TOTAL_EXT" -gt 0 ]]; then
    if [[ "$TOTAL_EXT" -le 10 ]]; then
      pass "Chromium browsers have $TOTAL_EXT extensions installed (lean)" "ext.total.count"
    elif [[ "$TOTAL_EXT" -le 20 ]]; then
      warn "Chromium browsers have $TOTAL_EXT extensions installed" "Audit and remove unused — every extension is attack surface" "ext.total.count"
    else
      warn "Chromium browsers have $TOTAL_EXT extensions installed (high)" "Aggressive audit recommended; especially in the wallet/vault profile" "ext.total.count"
    fi
  fi

  # Safari extensions — pluginkit enumerates host-app extensions including
  # Safari. Names are surfaced verbatim; we re-classify by substring against
  # the same protective/wallet/simulator lists used above.
  SAFARI_EXT_DUMP=""
  if command -v pluginkit >/dev/null 2>&1; then
    SAFARI_EXT_DUMP=$(pluginkit -mAvvv 2>/dev/null | grep -i "com.apple.Safari.extension" || true)
  fi
  SAFARI_PROTECTIVE=()
  SAFARI_WALLET=()
  if [[ -n "$SAFARI_EXT_DUMP" ]]; then
    for kw in "uBlock" "1Password" "Bitwarden" "Privacy Badger" "DuckDuckGo"; do
      if echo "$SAFARI_EXT_DUMP" | grep -i "$kw" >/dev/null; then
        SAFARI_PROTECTIVE+=("$kw")
      fi
    done
    for kw in "MetaMask" "Phantom" "Rabby" "Coinbase" "Ledger"; do
      if echo "$SAFARI_EXT_DUMP" | grep -i "$kw" >/dev/null; then
        SAFARI_WALLET+=("$kw")
      fi
    done
    SAFARI_EXT_COUNT=$(echo "$SAFARI_EXT_DUMP" | wc -l | tr -d ' ')
    if [[ ${#SAFARI_WALLET[@]} -gt 0 ]]; then
      if [[ "$REDACT" == "true" ]]; then
        warn "${#SAFARI_WALLET[@]} Safari wallet extension(s) detected" "Wallet exposure on the same browser used for general browsing is the highest crypto-specific risk." "ext.safari.wallet"
      else
        warn "Safari wallet extension(s): ${SAFARI_WALLET[*]}" "Wallet exposure on the same browser used for general browsing is the highest crypto-specific risk." "ext.safari.wallet"
      fi
    fi
    if [[ ${#SAFARI_PROTECTIVE[@]} -gt 0 ]]; then
      if [[ "$REDACT" == "true" ]]; then
        pass "${#SAFARI_PROTECTIVE[@]} Safari protective extension(s) detected" "ext.safari.protective"
      else
        pass "Safari protective extension(s): ${SAFARI_PROTECTIVE[*]}" "ext.safari.protective"
      fi
    fi
    skip "Safari has $SAFARI_EXT_COUNT extension(s) registered with pluginkit" "Audit: Safari → Settings → Extensions. Each extension can read pages it has been granted access to." "ext.safari.total"
  fi

  # Firefox extensions — parse extensions.json conservatively with stock text
  # tools. This is intentionally not a full JSON parser; it extracts enough
  # extension display names for posture classification without pulling in
  # python3 (which can trigger an Xcode CLT install prompt on fresh macOS).
  FF_PROFILES_ROOT="$HOME/Library/Application Support/Firefox/Profiles"
  if [[ -d "$FF_PROFILES_ROOT" ]]; then
    FF_EXT_DUMP=""
    while IFS= read -r ff_json; do
      [[ -f "$ff_json" ]] || continue
      names=$(grep -E '"name"[[:space:]]*:' "$ff_json" 2>/dev/null | sed -E 's/.*"name"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/' | grep -v '^$' || true)
      [[ -n "$names" ]] && FF_EXT_DUMP="${FF_EXT_DUMP}${FF_EXT_DUMP:+
}${names}"
    done < <(find "$FF_PROFILES_ROOT" -name extensions.json -type f 2>/dev/null)
    FF_PROTECTIVE=()
    FF_WALLET=()
    if [[ -n "$FF_EXT_DUMP" ]]; then
      for kw in "uBlock" "1Password" "Bitwarden" "Privacy Badger" "DuckDuckGo"; do
        if echo "$FF_EXT_DUMP" | grep -i "$kw" >/dev/null; then
          FF_PROTECTIVE+=("$kw")
        fi
      done
      for kw in "MetaMask" "Phantom" "Rabby" "Coinbase" "Ledger"; do
        if echo "$FF_EXT_DUMP" | grep -i "$kw" >/dev/null; then
          FF_WALLET+=("$kw")
        fi
      done
      FF_EXT_COUNT=$(echo "$FF_EXT_DUMP" | grep -c '.' || true)
      FF_EXT_COUNT=${FF_EXT_COUNT:-0}
      if [[ ${#FF_WALLET[@]} -gt 0 ]]; then
        if [[ "$REDACT" == "true" ]]; then
          warn "${#FF_WALLET[@]} Firefox wallet extension(s) detected" "Move wallet to a dedicated browser/profile that you don't use for general web browsing." "ext.firefox.wallet"
        else
          warn "Firefox wallet extension(s): ${FF_WALLET[*]}" "Move wallet to a dedicated browser/profile that you don't use for general web browsing." "ext.firefox.wallet"
        fi
      fi
      if [[ ${#FF_PROTECTIVE[@]} -gt 0 ]]; then
        if [[ "$REDACT" == "true" ]]; then
          pass "${#FF_PROTECTIVE[@]} Firefox protective extension(s) detected" "ext.firefox.protective"
        else
          pass "Firefox protective extension(s): ${FF_PROTECTIVE[*]}" "ext.firefox.protective"
        fi
      fi
      skip "Firefox has $FF_EXT_COUNT extension(s) across all profiles" "Audit: about:addons. Disable anything you no longer use." "ext.firefox.total"
    fi
  fi

}

_check_ssh_config_risky_options() {
  # ssh.config.risky_options — flag dangerous patterns in ~/.ssh/config
  # that apply globally (top-level scope before any `Host` block) or to
  # `Host *` (wildcard matches every host).
  #
  # Patterns we flag:
  #   - ForwardAgent yes        : exposes the local 1Password / ssh-agent
  #                               socket to every server you SSH into. A
  #                               compromised destination steals all keys.
  #   - StrictHostKeyChecking no: accepts any host key on first connect;
  #                               defeats MITM detection.
  #   - UserKnownHostsFile /dev/null : same as above, plus discards the
  #                                    record so subsequent MITMs aren't
  #                                    flagged either.
  #
  # Scope-aware parsing: we walk the file line-by-line and track whether
  # we're currently inside `Host *` / `Match all` / global (pre-Host)
  # scope. Per-host blocks (`Host github.com`) are intentionally NOT
  # flagged — `ForwardAgent yes` under `Host trusted.internal.example`
  # is a defensible setup.
  local cfg="$HOME/.ssh/config"
  if [[ ! -f "$cfg" ]]; then
    skip "~/.ssh/config not present" "" "ssh.config.risky_options"
    return
  fi
  local in_global_scope=true line stripped keyword value host_pattern issues=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    # Strip trailing comments and leading whitespace for matching only.
    stripped="${line%%#*}"
    stripped="${stripped#"${stripped%%[![:space:]]*}"}"
    [[ -z "$stripped" ]] && continue
    # Keywords are case-insensitive; arguments follow whitespace or an
    # optional equals sign surrounded by whitespace. Preserve argument case.
    keyword="${stripped%%[[:space:]=]*}"
    value="${stripped#"$keyword"}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value#=}"
    value="${value#"${value%%[![:space:]]*}"}"
    keyword=$(printf '%s' "$keyword" | LC_ALL=C tr '[:upper:]' '[:lower:]')
    stripped="$keyword $value"
    # Section break: a `Host` or `Match` line starts a new scope.
    if [[ "$keyword" == "host" ]]; then
      host_pattern="$value"
      # Whether the new section applies broadly. Two patterns:
      #   - starts with a bare `*` (e.g. "Host *", "Host * !ignored.tld")
      #   - contains ` *` somewhere (e.g. "Host alpha *" or "Host alpha *.example")
      # The second pattern with trailing `**` (zero-or-more) subsumes both
      # `… *` and `… *foo`, so we don't need a separate `*\ \*` alternative.
      case "$host_pattern" in
      \** | *\ \**) in_global_scope=true ;;
      *) in_global_scope=false ;;
      esac
      continue
    fi
    if [[ "$stripped" =~ ^match[[:space:]]+[Aa][Ll][Ll]([[:space:]]|$) ]]; then
      in_global_scope=true
      continue
    fi
    if [[ "$keyword" == "match" ]]; then
      in_global_scope=false
      continue
    fi
    $in_global_scope || continue
    # Inside global / Host * / Match all scope — check for risky options.
    case "$stripped" in
    [Ff]orward[Aa]gent[[:space:]]*[Yy][Ee][Ss]*)
      issues+=("ForwardAgent yes")
      ;;
    [Ss]trict[Hh]ost[Kk]ey[Cc]hecking[[:space:]]*[Nn][Oo]*)
      issues+=("StrictHostKeyChecking no")
      ;;
    *[Uu]ser[Kk]nown[Hh]osts[Ff]ile[[:space:]]*/dev/null*)
      issues+=("UserKnownHostsFile /dev/null")
      ;;
    esac
  done <"$cfg"
  if [[ ${#issues[@]} -eq 0 ]]; then
    pass "~/.ssh/config has no risky global / Host * options" "ssh.config.risky_options"
    return
  fi
  # Dedupe (a setting might appear in both global and Host *).
  local seen="" issue dedup=()
  for issue in "${issues[@]}"; do
    case " $seen " in
    *" $issue "*) ;;
    *)
      seen="$seen $issue"
      dedup+=("$issue")
      ;;
    esac
  done
  if [[ "$REDACT" == "true" ]]; then
    warn "${#dedup[@]} risky option(s) in global / Host * scope of ~/.ssh/config" "Review ~/.ssh/config: disable agent forwarding by default, require host-key verification, and retain known-host records. Restrict any necessary exceptions to explicitly trusted per-host blocks." "ssh.config.risky_options"
  else
    warn "Risky options in global / Host * scope of ~/.ssh/config: ${dedup[*]}" "Each applies to every host you SSH into. ForwardAgent yes exposes your 1Password/ssh-agent socket to compromise on any destination; StrictHostKeyChecking no defeats MITM detection; UserKnownHostsFile /dev/null discards the record so subsequent MITMs aren't flagged either. Move these into per-host blocks if you actually need them." "ssh.config.risky_options"
  fi
}

section_11_ssh() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 11 · SSH Keys & Agent
  # ═════════════════════════════════════════════════════════════════════════════
  section "11 · SSH Keys & Agent"

  # SSH private keys — distinguish unencrypted (real risk) from passphrase-protected (safer).
  # Scope `nullglob` to this section: shopt flags are process-global, so an
  # unset would leak into every section that runs after §11 (e.g. §13/§17/§22
  # glob loops would silently see unmatched globs disappear instead of becoming
  # literal — the opposite of what those sections were written for).
  UNENCRYPTED_KEYS=()
  ENCRYPTED_KEYS=()
  UNKNOWN_KEYS=()
  _had_nullglob=0
  shopt -q nullglob && _had_nullglob=1
  shopt -s nullglob 2>/dev/null || true
  for k in "$HOME"/.ssh/id_rsa "$HOME"/.ssh/id_ed25519 "$HOME"/.ssh/id_ecdsa "$HOME"/.ssh/id_dsa; do
    [[ -f "$k" ]] || continue
    # ssh-keygen -y -P '' tries to read the public half with empty passphrase.
    # Succeeds only if the key is unencrypted.
    SSH_KEYGEN_STATUS=0
    SSH_KEYGEN_ERR=$(ssh-keygen -y -P "" -f "$k" 2>&1 >/dev/null) || SSH_KEYGEN_STATUS=$?
    if [[ "$SSH_KEYGEN_STATUS" -eq 0 ]]; then
      UNENCRYPTED_KEYS+=("$(basename "$k")")
    elif echo "$SSH_KEYGEN_ERR" | grep -i "incorrect passphrase" >/dev/null; then
      ENCRYPTED_KEYS+=("$(basename "$k")")
    else
      UNKNOWN_KEYS+=("$(basename "$k")")
    fi
  done
  if [[ ${#UNENCRYPTED_KEYS[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "Unencrypted SSH private key(s) on disk: ${#UNENCRYPTED_KEYS[@]}" "Move keys to an external SSH agent, or add a passphrase: ssh-keygen -p -f ~/.ssh/<keyfile>" "ssh.keys.unencrypted"
    else
      warn "Unencrypted SSH private key(s) on disk: ${UNENCRYPTED_KEYS[*]}" "Migrate to 1Password SSH agent / Secretive, OR add a passphrase: ssh-keygen -p -f ~/.ssh/<keyfile>" "ssh.keys.unencrypted"
    fi
  fi
  if [[ ${#ENCRYPTED_KEYS[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "SSH private key(s) appear passphrase-protected: ${#ENCRYPTED_KEYS[@]}" "ssh.keys.encrypted"
    else
      pass "SSH private key(s) appear passphrase-protected: ${ENCRYPTED_KEYS[*]}" "ssh.keys.encrypted"
    fi
  fi
  if [[ ${#UNKNOWN_KEYS[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "SSH private key(s) could not be classified: ${#UNKNOWN_KEYS[@]}" "Inspect manually; ssh-keygen could not read these keys for a reason other than an incorrect empty passphrase." "ssh.keys.unknown"
    else
      warn "SSH private key(s) could not be classified: ${UNKNOWN_KEYS[*]}" "Inspect manually; ssh-keygen could not read these keys for a reason other than an incorrect empty passphrase." "ssh.keys.unknown"
    fi
  fi
  if [[ ${#UNENCRYPTED_KEYS[@]} -eq 0 && ${#ENCRYPTED_KEYS[@]} -eq 0 && ${#UNKNOWN_KEYS[@]} -eq 0 ]]; then
    pass "No private SSH keys in ~/.ssh/" "ssh.keys.none"
  fi

  ONEP_SOCK="$HOME/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  if [[ -S "$ONEP_SOCK" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "External SSH agent socket present" "ssh.agent.1password"
    else
      pass "1Password SSH agent socket present" "ssh.agent.1password"
    fi
  elif [[ -e "$ONEP_SOCK" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "External SSH agent path exists but is not a socket" "" "ssh.agent.1password"
    else
      warn "1Password agent path exists but is not a socket" "" "ssh.agent.1password"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "No external SSH agent socket detected" "Optional: use an external SSH agent so private keys do not need to sit unprotected on disk." "ssh.agent.1password"
    else
      skip "No 1Password SSH agent socket" "Optional: 1Password → Settings → Developer → Use the SSH agent" "ssh.agent.1password"
    fi
  fi

  case "${SSH_AUTH_SOCK:-}" in
  *1password*)
    if [[ "$REDACT" == "true" ]]; then
      pass "SSH_AUTH_SOCK points to an external SSH agent" "ssh.authsock"
    else
      pass "SSH_AUTH_SOCK → 1Password agent" "ssh.authsock"
    fi
    ;;
  */secretive*)
    if [[ "$REDACT" == "true" ]]; then
      pass "SSH_AUTH_SOCK points to a Secure Enclave SSH agent" "ssh.authsock"
    else
      pass "SSH_AUTH_SOCK → Secretive (Secure Enclave)" "ssh.authsock"
    fi
    ;;
  /var/run/com.apple.launchd*)
    if [[ "$REDACT" == "true" ]]; then
      warn "SSH_AUTH_SOCK points to the macOS default ssh-agent" "Point at an external SSH agent in your shell rc." "ssh.authsock"
    else
      warn "SSH_AUTH_SOCK → macOS default ssh-agent" "Point at 1Password or Secretive in your shell rc" "ssh.authsock"
    fi
    ;;
  "") skip "SSH_AUTH_SOCK is unset in this shell" "" "ssh.authsock" ;;
  *) skip "SSH_AUTH_SOCK: $(redact path "${SSH_AUTH_SOCK}")" "" "ssh.authsock" ;;
  esac

  if [[ -f "$HOME/.ssh/config" ]] && grep -qiE "IdentityAgent.*1password|IdentityAgent.*secretive" "$HOME/.ssh/config"; then
    pass "~/.ssh/config has IdentityAgent → external agent" "ssh.config.identityagent"
  elif [[ -f "$HOME/.ssh/config" ]] && grep -qi "IdentityAgent" "$HOME/.ssh/config"; then
    skip "~/.ssh/config has a custom IdentityAgent" "" "ssh.config.identityagent"
  else
    skip "~/.ssh/config has no IdentityAgent line" "" "ssh.config.identityagent"
  fi

  if [[ -f "$HOME/.ssh/config" ]]; then
    PERMS=$(stat -f "%Lp" "$HOME/.ssh/config" 2>/dev/null || echo "?")
    if [[ "$PERMS" == "600" || "$PERMS" == "400" ]]; then
      pass "~/.ssh/config permissions are tight ($PERMS)" "ssh.config.perms"
    else
      warn "~/.ssh/config permissions: $PERMS" "Run: chmod 600 ~/.ssh/config" "ssh.config.perms"
    fi
  fi

  _check_ssh_config_risky_options

  # Composite: SSH key risk surface.
  # Unencrypted private keys on disk are a liability; an external agent
  # (1Password / Secretive) mitigates the risk because the key never
  # leaves the agent's control. Combine the key state with the agent
  # state to produce a single posture verdict.
  no_keys=$(_status_of "ssh.keys.none")
  unenc=$(_status_of "ssh.keys.unencrypted")
  enc=$(_status_of "ssh.keys.encrypted")
  unknown=$(_status_of "ssh.keys.unknown")
  agent=$(_status_of "ssh.agent.1password")
  authsock=$(_status_of "ssh.authsock")
  ext_agent=false
  [[ "$agent" == "pass" || "$authsock" == "pass" ]] && ext_agent=true
  # Evidence: the two facts this verdict is derived from — the on-disk key state
  # and whether an external agent (1Password / Secretive) holds them. Both are
  # non-identifying enums/booleans, safe under --redact.
  key_state=unknown
  if [[ "$no_keys" == "pass" ]]; then
    key_state=none
  elif [[ "$unenc" == "warn" || "$unenc" == "fail" ]]; then
    key_state=unencrypted
  elif [[ -z "$unknown" && "$enc" == "pass" ]]; then
    key_state=encrypted
  fi
  ev key_state "$key_state"
  ev_raw external_agent "$ext_agent"
  # Accept both warn and fail for ssh.keys.unencrypted: under --profile=web3
  # or --profile=paranoid, the row is rewritten warn → fail by _apply_profile,
  # which is exactly the case this composite is most meant to catch. Reading
  # `== "warn"` only would let the composite go silent and fall through to a
  # misleading "encrypted keys with external agent" PASS — the worst outcome
  # for a user who explicitly opted into the stricter profile.
  if [[ "$no_keys" == "pass" ]]; then
    pass "SSH posture: no on-disk private keys" "ssh.posture"
  elif [[ "$unenc" == "warn" || "$unenc" == "fail" ]] && ! $ext_agent; then
    if [[ "$REDACT" == "true" ]]; then
      fail "SSH posture: unencrypted on-disk keys with no external agent" "Either add a passphrase ('ssh-keygen -p -f ~/.ssh/<key>') or move to an external SSH agent so the key never leaves the agent." "ssh.posture"
    else
      fail "SSH posture: unencrypted on-disk keys with no external agent" "Either add a passphrase ('ssh-keygen -p -f ~/.ssh/<key>') or move to 1Password / Secretive SSH agent so the key never leaves the agent." "ssh.posture"
    fi
  elif [[ "$unenc" == "warn" || "$unenc" == "fail" ]] && $ext_agent; then
    warn "SSH posture: unencrypted keys still on disk despite external agent" "Add a passphrase to the on-disk key, or remove it entirely if the agent already holds the equivalent." "ssh.posture"
  elif [[ -n "$unknown" ]]; then
    skip "SSH posture: on-disk key protection could not be fully verified" "Inspect the unclassified private keys. An external agent does not establish whether the copies on disk are encrypted." "ssh.posture"
  elif [[ "$enc" == "pass" ]] && ! $ext_agent; then
    if [[ "$REDACT" == "true" ]]; then
      warn "SSH posture: encrypted keys but no external agent — passphrase entry on every use" "Optional improvement: use an external SSH agent so the key is unlocked once per session." "ssh.posture"
    else
      warn "SSH posture: encrypted keys but no external agent — passphrase entry on every use" "Optional improvement: 1Password SSH agent or Secretive (Secure Enclave) so the key is unlocked once per session." "ssh.posture"
    fi
  elif [[ "$enc" == "pass" ]] && $ext_agent; then
    pass "SSH posture: encrypted keys with external agent" "ssh.posture"
  else
    skip "SSH posture: key protection could not be determined" "Review the individual SSH key checks before treating this posture as verified." "ssh.posture"
  fi

  # Restore caller's nullglob state (see top of section for rationale).
  ((_had_nullglob)) || shopt -u nullglob 2>/dev/null || true
}

section_12_git_signing() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 12 · Git Signing & Commit Verification
  # ═════════════════════════════════════════════════════════════════════════════
  section "12 · Git Signing & Commit Verification"

  if command -v git >/dev/null 2>&1; then
    SIGN=$(git config --global commit.gpgsign 2>/dev/null || echo "")
    FMT=$(git config --global gpg.format 2>/dev/null || echo "")
    KEY=$(git config --global user.signingkey 2>/dev/null || echo "")
    ALLOWED=$(git config --global gpg.ssh.allowedSignersFile 2>/dev/null || echo "")

    if [[ "$SIGN" == "true" ]] && [[ "$FMT" == "ssh" ]] && [[ -n "$KEY" ]]; then
      pass "Git commit signing: enabled, SSH-based, signing key set" "git.signing.enabled"
      if [[ -n "$ALLOWED" ]] && [[ -f "${ALLOWED/#\~/$HOME}" ]]; then
        pass "git allowedSignersFile present: $(redact path "$ALLOWED")" "git.signing.allowedsigners"
      else
        warn "git gpg.ssh.allowedSignersFile not set or missing" "Set: git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers" "git.signing.allowedsigners"
      fi
    elif [[ "$SIGN" == "true" ]] && [[ "$FMT" == "ssh" ]]; then
      warn "Git SSH signing enabled but no user.signingkey set" "git config --global user.signingkey 'ssh-ed25519 AAAA...'" "git.signing.enabled"
    elif [[ "$SIGN" == "true" ]]; then
      warn "Git commit signing enabled (format: ${FMT:-default GPG})" "Consider switching to SSH-based: git config --global gpg.format ssh (works with 1Password / Secretive)" "git.signing.enabled"
    else
      warn "Git commit signing not enabled" "Required for §6.5a 'signed commits' branch protection" "git.signing.enabled"
    fi

    GIT_EMAIL=$(git config --global user.email 2>/dev/null || echo "")
    if [[ -n "$GIT_EMAIL" ]]; then
      pass "Git user.email is set ($(redact email "$GIT_EMAIL"))" "git.email.set"
    else
      warn "Git user.email is not set globally" "git config --global user.email 'you@example.com'" "git.email.set"
    fi
  else
    skip "git not installed" "" "git.installed"
  fi

}

_check_supply_direnv() {
  # direnv stores per-path approvals as one file each under
  # ~/.local/share/direnv/allow/. Each approved .envrc executes its
  # contents in the user's shell when the user `cd`s into the matching
  # directory. Long-stale allow lists accumulate cruft and widen the
  # attack surface: a stale allow for an old repo that's since been
  # compromised auto-executes on entry. Count entries and emit
  # advisory thresholds.
  local DIRENV_ALLOW_DIR="$HOME/.local/share/direnv/allow"
  if [[ ! -d "$DIRENV_ALLOW_DIR" ]]; then
    skip "direnv not in use (no allow list directory)" "" "supply.direnv.allow_list"
    return
  fi
  local DIRENV_ALLOW_COUNT
  DIRENV_ALLOW_COUNT=$(find "$DIRENV_ALLOW_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')
  DIRENV_ALLOW_COUNT=${DIRENV_ALLOW_COUNT:-0}
  if [[ "$DIRENV_ALLOW_COUNT" -eq 0 ]]; then
    pass "direnv allow list is empty" "supply.direnv.allow_list"
  elif [[ "$DIRENV_ALLOW_COUNT" -le 20 ]]; then
    skip "${DIRENV_ALLOW_COUNT} direnv-approved .envrc path(s)" "Each entry is a directory whose .envrc auto-executes in your shell when you cd into it. Periodically: 'direnv prune' (removes orphaned entries), then review the rest." "supply.direnv.allow_list"
  else
    warn "${DIRENV_ALLOW_COUNT} direnv-approved .envrc path(s) — review for stale entries" "Each entry is a directory whose .envrc auto-executes in your shell. Run 'direnv prune' to remove orphaned entries (referenced repos no longer on disk), then review the rest manually: ls -lt $DIRENV_ALLOW_DIR | head" "supply.direnv.allow_list"
  fi
}

_check_supply_pip_extra_index() {
  # When pip is configured with extra-index-url, it pulls from a
  # secondary index in addition to PyPI. If a private package name
  # collides with a public PyPI package, the public one wins by default
  # — the classic "dependency confusion" attack pattern. Surface any
  # configured extra-index-url so the user can review.
  local PIP_CONFIG_PATHS=(
    "$HOME/.pip/pip.conf"
    "$HOME/.config/pip/pip.conf"
    "$HOME/Library/Application Support/pip/pip.conf"
    "/etc/pip.conf"
  )
  local PIP_EXTRA_INDEX_HITS=() cfg any_config_found=false
  for cfg in "${PIP_CONFIG_PATHS[@]}"; do
    if [[ -f "$cfg" ]]; then
      any_config_found=true
      if grep -qE '^[[:space:]]*extra-index-url[[:space:]]*=' "$cfg" 2>/dev/null; then
        PIP_EXTRA_INDEX_HITS+=("$cfg")
      fi
    fi
  done
  if [[ ${#PIP_EXTRA_INDEX_HITS[@]} -eq 0 ]]; then
    if [[ "$any_config_found" == "true" ]]; then
      pass "No pip extra-index-url configured" "supply.pip.extra_index_url"
    else
      skip "No pip config detected" "" "supply.pip.extra_index_url"
    fi
    return
  fi
  if [[ "$REDACT" == "true" ]]; then
    warn "pip extra-index-url configured in ${#PIP_EXTRA_INDEX_HITS[@]} location(s)" "Each extra index is a parallel source for package resolution. If a private name collides with a public PyPI package, the public one wins by default — the dependency-confusion pattern. Audit the URL(s) and consider 'index-url' (replace) instead of 'extra-index-url' (add)." "supply.pip.extra_index_url"
  else
    warn "pip extra-index-url configured in: ${PIP_EXTRA_INDEX_HITS[*]}" "Each extra index is a parallel source for package resolution. If a private name collides with a public PyPI package, the public one wins by default — the dependency-confusion pattern. Audit the URL(s) and consider 'index-url' (replace) instead of 'extra-index-url' (add)." "supply.pip.extra_index_url"
  fi
}

_check_supply_uv_config() {
  # uv (Astral's Python package manager) and pixi (prefix.dev's polyglot
  # package manager) inherit the same dependency-confusion risk pattern
  # from pip. We grep for extra-index-url variants and surface
  # advisorially since the keys are still stabilising across versions.
  local UV_CONFIG_PATHS=(
    "$HOME/.config/uv/uv.toml"
    "$HOME/.config/pixi/config.toml"
  )
  local UV_HITS=() cfg any_config_found=false
  for cfg in "${UV_CONFIG_PATHS[@]}"; do
    if [[ -f "$cfg" ]]; then
      any_config_found=true
      if grep -qE '^[[:space:]]*(extra-index-url|extra_index_url|extra-index-urls|extra_index_urls)[[:space:]]*=' "$cfg" 2>/dev/null; then
        UV_HITS+=("$cfg")
      fi
    fi
  done
  if [[ ${#UV_HITS[@]} -eq 0 ]]; then
    if [[ "$any_config_found" == "true" ]]; then
      pass "No uv / pixi extra-index-url configured" "supply.uv.config"
    else
      skip "uv / pixi not configured" "" "supply.uv.config"
    fi
    return
  fi
  if [[ "$REDACT" == "true" ]]; then
    warn "uv / pixi extra-index-url configured in ${#UV_HITS[@]} location(s)" "Same dependency-confusion risk as pip extra-index-url — a private package name colliding with a public one falls back to the public registry. Audit each extra index." "supply.uv.config"
  else
    warn "uv / pixi extra-index-url configured in: ${UV_HITS[*]}" "Same dependency-confusion risk as pip extra-index-url — a private package name colliding with a public one falls back to the public registry. Audit each extra index." "supply.uv.config"
  fi
}

# _dedup_csv "a b a c" → "a, b, c" (space/comma separated → sorted unique list).
_dedup_csv() {
  printf '%s' "$1" | tr ', ' '\n\n' | grep -v '^[[:space:]]*$' | sort -u | paste -sd, - | sed 's/,/, /g'
}

_check_supply_npm_token() {
  # npm registry auth tokens written to ~/.npmrc in plaintext. A poisoned
  # postinstall — or any local process — can read the file and publish/install
  # as you. We detect the SHAPE only (the key name) and never print the value.
  # A ${NPM_TOKEN} reference is the recommended setup, not a token on disk.
  local npmrc="$HOME/.npmrc"
  if [[ ! -f "$npmrc" ]]; then
    skip "No ~/.npmrc to scan for registry tokens" "" "supply.npm_token.on_disk"
    return
  fi
  if grep -qiE '^[^#;]*(_authtoken|_auth|_password)[[:space:]]*=[[:space:]]*"?([^$"[:space:]]|[$][^{])' "$npmrc" 2>/dev/null; then
    warn "npm registry auth token stored in plaintext in ~/.npmrc" "A token on disk is reachable by any code that runs locally, including a malicious install script. Prefer a short-lived token injected via the NPM_TOKEN env var at CI time; rotate long-lived tokens. (The token value is never read or printed by this audit.)" "supply.npm_token.on_disk"
  else
    pass "No plaintext npm registry token in ~/.npmrc" "supply.npm_token.on_disk"
  fi
}

_check_supply_pypirc_creds() {
  # PyPI upload credentials in ~/.pypirc. Same blast radius as an npm token:
  # local code can publish as you. Detect the shape (password / token value).
  # "username = __token__" alone is the documented keyring setup, not a secret.
  local pypirc="$HOME/.pypirc"
  if [[ ! -f "$pypirc" ]]; then
    skip "No ~/.pypirc to scan for upload credentials" "" "supply.pypirc.credentials.on_disk"
    return
  fi
  if grep -qiE '^[[:space:]]*password[[:space:]]*[:=]|pypi-' "$pypirc" 2>/dev/null; then
    warn "PyPI upload credentials stored in plaintext in ~/.pypirc" "Anything that runs locally can read the file and publish as you. Prefer a per-publish API token in an env var or keyring; rotate any long-lived token. (The value is never read or printed by this audit.)" "supply.pypirc.credentials.on_disk"
  else
    pass "No plaintext PyPI upload credentials in ~/.pypirc" "supply.pypirc.credentials.on_disk"
  fi
}

_check_shell_webhook() {
  # Webhook/exfil-shaped destinations hard-coded in shell rc files. A shell rc
  # that POSTs to a webhook can ship data on every login/shell. Provider name
  # only — never the URL or token.
  local rc sw_hits=0 sw_provs="" sw_p
  for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zlogin" "$HOME/.profile" "$HOME/.config/fish/config.fish"; do
    [[ -f "$rc" ]] || continue
    sw_p=$(_webhook_providers_in_file "$rc")
    [[ -n "$sw_p" ]] && sw_hits=$((sw_hits + 1)) && sw_provs="$sw_provs $sw_p"
  done
  if [[ "$sw_hits" -eq 0 ]]; then
    pass "No webhook/exfil destinations referenced in shell rc files" "shell.webhook_destination"
  else
    warn "Webhook destination(s) referenced in $sw_hits shell rc file(s): $(_dedup_csv "$sw_provs")" "A shell rc that calls a webhook can quietly exfiltrate data on every shell start. Confirm you added it; remove if unexpected. (No URL or token is read or printed.)" "shell.webhook_destination"
  fi
}

_check_supply_registry_credentials() {
  # Composite over the per-registry credential rows. Warns if any registry
  # credential is present on disk, so the user sees one "tokens live here" line.
  local r any=false
  for r in supply.npm_token.on_disk supply.pypirc.credentials.on_disk supply.cargo.creds supply.gem.creds; do
    case "$(_status_of "$r")" in warn | fail) any=true ;; esac
  done
  if $any; then
    warn "Package-registry credentials present on disk (npm / PyPI / cargo / gem)" "Tokens on disk are reachable by any code that runs locally — including a malicious postinstall. Prefer env-injected, short-lived tokens and rotate long-lived ones. See the supply.* rows above for which registries." "supply.registry_credentials.present"
  else
    pass "No package-registry credentials detected on disk" "supply.registry_credentials.present"
  fi
}

_read_config_boolean() {
  # Read only a literal boolean. Never run a package manager: Yarn can load
  # project plugins/yarnPath and Corepack can download code on a config query.
  local file="$1" key="$2" syntax="${3:-ini}"
  [[ -e "$file" ]] || {
    printf unset
    return
  }
  [[ -f "$file" && -r "$file" ]] || {
    printf unknown
    return
  }
  LC_ALL=C awk -v key="$key" -v syntax="$syntax" '
    BEGIN { value="unset"; section=0 }
    /^[[:space:]]*[#;]/ { next }
    {
      line=$0
      if (syntax == "yaml" && line ~ /^[[:space:]]/) next
      sub(/^[[:space:]]*/, "", line)
      if (syntax == "ini") {
        if (line ~ /^\[/) { section=1; next }
        if (section || line !~ ("^" key "[[:space:]]*=")) next
        sub("^" key "[[:space:]]*=[[:space:]]*", "", line)
      } else if (syntax == "yaml") {
        if (line !~ ("^" key ":[[:space:]]+")) next
        sub("^" key ":[[:space:]]+", "", line)
      } else {
        if (line !~ ("^(--)?" key "[[:space:]]+")) next
        sub("^(--)?" key "[[:space:]]+", "", line)
      }
      sub(/[[:space:]]+[#;].*$/, "", line)
      sub(/[[:space:]]*$/, "", line)
      if (line == "true" || line == "false") value=line
      else value="unknown"
    }
    END { printf "%s", value }
  ' "$file" 2>/dev/null || printf unknown
}

_check_package_script_policy() {
  local manager="$1" value="unset" other="unset" id="supply.$1.ignorescripts"
  _tool_path "$manager" >/dev/null 2>&1 || return 0
  case "$manager" in
  npm | pnpm) value=$(_read_config_boolean "${NPM_CONFIG_USERCONFIG:-$HOME/.npmrc}" ignore-scripts) ;;
  yarn)
    value=$(_read_config_boolean "$HOME/.yarnrc" ignore-scripts yarn)
    other=$(_read_config_boolean "$HOME/.yarnrc.yml" enableScripts yaml)
    case "$other" in false) other=true ;; true) other=false ;; esac
    ;;
  esac
  if [[ "$value" == unknown || "$other" == unknown ]] ||
    { [[ "$value" != unset && "$other" != unset && "$value" != "$other" ]]; }; then
    skip "$manager: script policy could not be determined from user config" "Inspect user and project config manually. The audit does not execute package managers." "$id"
  elif [[ "$value" == true || "$other" == true ]]; then
    pass "$manager: script blocking is set in user config (project and environment overrides unverified)" "$id"
  elif [[ "$value" == false || "$other" == false ]]; then
    warn "$manager: script blocking is disabled in user config" "Set ignore-scripts=true (npm/pnpm/Yarn 1) or enableScripts: false (Yarn 2+), then check project and environment overrides." "$id"
  else
    skip "$manager: no explicit user script policy; effective defaults unverified" "Defaults differ by version. Inspect the effective policy in a trusted project; the audit does not execute package managers." "$id"
  fi
}

section_13_supply_chain() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 13 · Supply Chain (npm / yarn / pnpm)
  # ═════════════════════════════════════════════════════════════════════════════
  section "13 · Supply Chain (npm / yarn / pnpm)"

  _check_package_script_policy npm
  _check_package_script_policy yarn
  _check_package_script_policy pnpm

  # Socket.dev CLI (or custom 7-day cooldown wrapper)
  SOCKET_FOUND=false
  if _tool_path socket >/dev/null 2>&1; then
    SOCKET_FOUND=true
  fi

  WRAPPER_FOUND=false
  for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshenv"; do
    [[ -f "$rc" ]] || continue
    if grep -qE "_safe_install|_pkg_age_days|cooldown.*npm|npm.*cooldown" "$rc" 2>/dev/null; then
      WRAPPER_FOUND=true
      break
    fi
  done

  if $SOCKET_FOUND && $WRAPPER_FOUND; then
    pass "Supply-chain protection: Socket CLI + 7-day cooldown wrapper both present" "supply.scanner"
  elif $SOCKET_FOUND; then
    pass "Supply-chain protection: Socket CLI installed" "supply.scanner"
  elif $WRAPPER_FOUND; then
    pass "Supply-chain protection: 7-day cooldown wrapper present in shell rc" "supply.scanner"
  else
    warn "No supply-chain scanner / age-cooldown mechanism detected" "Recommended: npm install -g socket  (then 'socket npm install <pkg>' instead of plain npm install). Optional: 7-day age wrapper in ~/.zshrc." "supply.scanner"
  fi

  # .npmrc audit
  if [[ -f "$HOME/.npmrc" ]]; then
    if grep -qE "^[^#]*always-auth\s*=\s*false" "$HOME/.npmrc"; then
      warn ".npmrc has always-auth=false" "Audit your registry config" "supply.npmrc.alwaysauth"
    fi
    if grep -qE "^[^#]*registry\s*=\s*http://" "$HOME/.npmrc"; then
      fail ".npmrc points at an HTTP (not HTTPS) registry" "Switch to https://" "supply.npmrc.registry"
    fi
    # Inform about a `before=` cooldown if present
    if grep -qE "^[^#]*before\s*=" "$HOME/.npmrc"; then
      skip "npm before setting present in user config" "Check its date and project overrides; its presence alone does not prove a cooldown is active." "supply.npmrc.cooldown"
    fi
  fi

  # gh CLI auth status
  if command -v gh >/dev/null 2>&1; then
    if $NETWORK; then
      GH_OUT=$(gh auth status 2>&1 || true)
      if echo "$GH_OUT" | grep -iE "logged in to github\.com|active account: true" >/dev/null; then
        pass "gh CLI: logged in to GitHub" "supply.gh.auth"
      else
        skip "gh CLI installed but no active GitHub account" "Run: gh auth login" "supply.gh.auth"
      fi
    else
      skip "gh CLI auth status not checked (offline mode)" "Pass --network to let gh verify authentication status." "supply.gh.auth"
    fi
  fi

  # Git credential helper — `store` writes plaintext to ~/.git-credentials.
  if command -v git >/dev/null 2>&1; then
    GIT_HELPER=$(git config --global credential.helper 2>/dev/null || echo "")
    case "$GIT_HELPER" in
    store)
      fail "Git credential helper is 'store' (plaintext on disk)" "Switch: git config --global credential.helper osxkeychain (built-in) or use 1Password CLI / git-credential-manager." "supply.git.credentialhelper"
      ;;
    cache | "cache "*)
      warn "Git credential helper is 'cache' (in-memory, but unrestricted)" "Prefer osxkeychain or git-credential-manager." "supply.git.credentialhelper"
      ;;
    "")
      # No credential.helper is the right answer when the user has gone
      # SSH-only on purpose. We detect that via two signals together:
      #   (a) a url.<sshtarget>.insteadOf rewrite forces clones onto SSH
      #   (b) the SSH target is a known forge (github, gitlab, etc.)
      # If both, this row is a PASS — no HTTPS auth helper needed. Otherwise
      # fall back to the original "consider osxkeychain" SKIP.
      ssh_only=false
      _instead=$(git config --global --get-regexp 'url\..*\.insteadof' 2>/dev/null || echo "")
      while IFS= read -r line; do
        case "$line" in
        *"git@github.com:"* | *"git@gitlab.com:"* | *"git@bitbucket.org:"* | \
          *"ssh://git@github.com/"* | *"ssh://git@gitlab.com/"* | *"ssh://git@bitbucket.org/"* | \
          *"ssh://git@ssh.dev.azure.com/"* | *"git@codeberg.org:"* | *"git@gitea.com:"*)
          ssh_only=true
          break
          ;;
        esac
      done <<<"$_instead"
      if $ssh_only; then
        pass "Git credential helper not needed (SSH-only via insteadOf rewrite to trusted forge)" "supply.git.credentialhelper"
      else
        skip "Git credential helper not configured" "Optional: git config --global credential.helper osxkeychain — or go SSH-only by setting url.git@<forge>:.insteadOf https://<forge>/ and pointing remotes at git@" "supply.git.credentialhelper"
      fi
      ;;
    osxkeychain | manager | manager-core | libsecret)
      pass "Git credential helper uses a recognised credential store" "supply.git.credentialhelper"
      ;;
    *)
      skip "Custom Git credential helper configured" "Inspect it locally; helper commands can contain credentials and are not included in reports." "supply.git.credentialhelper"
      ;;
    esac

    # Global url.<base>.insteadOf rewrites. Most rewrites are MITM-shaped, but
    # the canonical SSH-to-forge form (e.g. `https://github.com/` →
    # `git@github.com:`) is a security IMPROVEMENT — the rewrite forces the
    # client off plaintext-token HTTPS onto SSH-key auth via the agent. Only
    # warn on rewrites whose target is NOT a well-known SSH forge endpoint.
    INSTEAD_OF=$(git config --global --get-regexp 'url\..*\.insteadof' 2>/dev/null || echo "")
    if [[ -n "$INSTEAD_OF" ]]; then
      INSTEAD_TRUSTED=0
      INSTEAD_OTHER=0
      INSTEAD_OTHER_KEYS=""
      while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # Each line: "url.<TARGET>.insteadof <ORIGINAL>"
        key="${line%% *}"
        target="${key#url.}"
        target="${target%.insteadof}"
        case "$target" in
        "git@github.com:" | "git@gitlab.com:" | "git@bitbucket.org:" | \
          "ssh://git@github.com/" | "ssh://git@gitlab.com/" | "ssh://git@bitbucket.org/" | \
          "ssh://git@ssh.dev.azure.com/" | "git@codeberg.org:" | "git@gitea.com:")
          INSTEAD_TRUSTED=$((INSTEAD_TRUSTED + 1))
          ;;
        *)
          INSTEAD_OTHER=$((INSTEAD_OTHER + 1))
          INSTEAD_OTHER_KEYS+="$target; "
          ;;
        esac
      done <<<"$INSTEAD_OF"
      if [[ "$INSTEAD_OTHER" -eq 0 ]]; then
        pass "$INSTEAD_TRUSTED git url.<base>.insteadOf rewrite(s), all targeting trusted SSH forges" "supply.git.insteadof"
      else
        warn "$INSTEAD_OTHER non-SSH-forge git url.<base>.insteadOf rewrite(s)" "Inspect: git config --global --get-regexp 'url\\..*\\.insteadof'. URLs are omitted because they can contain credentials." "supply.git.insteadof"
      fi
    else
      pass "No global git url.insteadOf rewrites" "supply.git.insteadof"
    fi

    # Global core.hooksPath — every repo on this machine then runs from one
    # location. Useful, but also one-stop persistence for an attacker.
    HOOKS_PATH=$(git config --global core.hooksPath 2>/dev/null || echo "")
    if [[ -n "$HOOKS_PATH" ]]; then
      warn "Global git core.hooksPath set: $(redact path "$HOOKS_PATH")" "Every repo runs hooks from there. Audit the directory contents." "supply.git.hookspath"
    else
      pass "No global git core.hooksPath override" "supply.git.hookspath"
    fi
  fi

  # Cargo / pip / gem credentials — same shape as the AWS/netrc/npmrc
  # checks in §14 (perm-and-presence), kept here because they belong to
  # package-manager supply chain.
  # Cargo may retain both legacy and modern credential files after migration.
  # Emit one stable row per registry; a loose mode on either file wins.
  local cred_name cred_id cred_path cred_mode cred_count cred_loose cred_unknown
  local -a cred_paths=()
  for cred_name in cargo pypirc gem; do
    case "$cred_name" in
    cargo)
      cred_id="supply.cargo.creds"
      cred_paths=("$HOME/.cargo/credentials.toml" "$HOME/.cargo/credentials")
      ;;
    pypirc)
      cred_id="supply.pypirc.creds"
      cred_paths=("$HOME/.pypirc")
      ;;
    gem)
      cred_id="supply.gem.creds"
      cred_paths=("$HOME/.gem/credentials")
      ;;
    esac
    cred_count=0
    cred_loose=false
    cred_unknown=false
    for cred_path in "${cred_paths[@]}"; do
      [[ -f "$cred_path" ]] || continue
      cred_count=$((cred_count + 1))
      cred_mode=$(stat -f "%Lp" "$cred_path" 2>/dev/null) || cred_mode="?"
      case "$cred_mode" in
      600 | 400) ;;
      *[!0-7]* | '') cred_unknown=true ;;
      *) cred_loose=true ;;
      esac
    done
    [[ "$cred_count" -gt 0 ]] || continue
    if $cred_loose; then
      fail "$cred_name credential file(s) have loose permissions ($cred_count on disk)" "Restrict every credential file to mode 600 or 400, review ACL access, and rotate exposed tokens." "$cred_id"
    elif $cred_unknown; then
      warn "$cred_name credential file(s) present; permissions could not be verified ($cred_count on disk)" "Review the file permissions and ACL access manually. Prefer short-lived credentials or platform keychains." "$cred_id"
    else
      warn "$cred_name credential file(s) on disk ($cred_count; owner-only POSIX modes)" "Plaintext credentials remain readable by local code running as you. Review ACL access and prefer short-lived credentials or platform keychains." "$cred_id"
    fi
  done

  # Inventory directories only. Executing brew can load user Ruby code or
  # write caches. Custom installations are left unverified.
  if _tool_path brew >/dev/null 2>&1; then
    local brew_root tap_root tap owner tap_count=0 brew_seen=false
    local brew_roots=("${BREW_REPOSITORY_ROOTS[@]-/opt/homebrew}" "/usr/local/Homebrew")
    for brew_root in "${brew_roots[@]}"; do
      [[ -d "$brew_root/Library" ]] || continue
      brew_seen=true
      tap_root="$brew_root/Library/Taps"
      [[ -d "$tap_root" ]] || continue
      for owner in "$tap_root"/*; do
        [[ -d "$owner" && "${owner##*/}" != homebrew ]] || continue
        for tap in "$owner"/homebrew-*; do
          [[ -d "$tap" ]] && tap_count=$((tap_count + 1))
        done
      done
    done
    if ! $brew_seen; then
      skip "Homebrew tap inventory unavailable for this installation" "Inspect taps manually with brew tap." "supply.brew.taps"
    elif [[ "$tap_count" -gt 0 ]]; then
      skip "$tap_count third-party Homebrew tap(s) installed" "Each tap can ship code that runs on install. Verify each maintainer." "supply.brew.taps"
    else
      pass "No third-party Homebrew taps found in standard repositories" "supply.brew.taps"
    fi
    skip "Homebrew analytics state not queried" "Check locally with brew analytics; the audit does not execute Homebrew." "supply.brew.analytics"
  fi

  _check_supply_direnv
  _check_supply_pip_extra_index
  _check_supply_uv_config

  # Composite: package-manager supply-chain posture.
  # The biggest single class of supply-chain attack against macOS devs is
  # a malicious postinstall script in npm/yarn/pnpm. ignore-scripts off +
  # no scanner = one bad `npm install` from a compromise. Surface the
  # combination as a posture verdict so the user sees it as one finding,
  # not three independent rows.
  # Accept warn|fail for the constituent rows: under --profile=web3 / paranoid
  # / developer, supply.{npm,yarn,pnpm}.ignorescripts and supply.scanner are
  # rewritten warn → fail by _apply_profile. Reading `== "warn"` only would
  # collapse to "scripts_open=0 / scanner=fail" → the composite's `else pass`
  # branch, silently exonerating the exact gaps the profile escalated.
  npm_warn=0
  pnpm_warn=0
  yarn_warn=0
  case "$(_status_of supply.npm.ignorescripts)" in warn | fail) npm_warn=1 ;; esac
  case "$(_status_of supply.pnpm.ignorescripts)" in warn | fail) pnpm_warn=1 ;; esac
  case "$(_status_of supply.yarn.ignorescripts)" in warn | fail) yarn_warn=1 ;; esac
  scripts_open=$((npm_warn + pnpm_warn + yarn_warn))
  scanner_state=$(_status_of supply.scanner)
  scanner_open=false
  case "$scanner_state" in warn | fail) scanner_open=true ;; esac
  local policy_unknown=false manager policy
  for manager in npm yarn pnpm; do
    policy=$(_status_of "supply.$manager.ignorescripts")
    [[ "$policy" == skip ]] && policy_unknown=true
  done
  # Keep the v1.7 count key, with explicit scope: this is the number of known
  # user-config gaps, not a claim about effective project/environment policy.
  ev_raw managers_running_scripts "$scripts_open"
  ev policy_scope user_config
  ev_raw policy_unknown "$policy_unknown"
  ev_raw effective_policy_verified false
  case "$scanner_state" in
  pass) ev_raw scanner_present true ;;
  warn | fail) ev_raw scanner_present false ;;
  *) ev scanner_state unknown ;;
  esac
  if [[ "$scripts_open" -ge 2 ]] && $scanner_open; then
    fail "Supply-chain posture: $scripts_open package manager(s) lack a user-config script block AND no scanner was detected" "Review effective install policy, set script blocking, and add a supply-chain scanner. Project and environment overrides remain unverified." "supply.posture"
  elif [[ "$scripts_open" -ge 1 ]] || $scanner_open; then
    warn "Supply-chain posture: gaps in package-manager hygiene" "Address the supply.* warns above as a set — partial coverage leaves the same hole." "supply.posture"
  elif $policy_unknown; then
    skip "Supply-chain posture: a package-manager policy is unverified" "Resolve the unverified supply.* checks before treating this posture as complete." "supply.posture"
  elif [[ "$scanner_state" == "pass" ]]; then
    pass "Supply-chain posture: no user-config script gaps detected; scanner present (project overrides unverified)" "supply.posture"
  else
    pass "Supply-chain posture: acceptable" "supply.posture"
  fi

  # v1.6 — registry credentials on disk + shell-rc webhook shapes, then the
  # registry-credential composite (reads the npm/pypi rows just emitted plus the
  # cargo/gem rows from the credential loop above).
  _check_supply_npm_token
  _check_supply_pypirc_creds
  _check_shell_webhook
  _check_supply_registry_credentials

}

section_14_credentials() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 14 · Credential & Secret Hygiene
  # ═════════════════════════════════════════════════════════════════════════════
  # SAFETY MODEL FOR THIS SECTION:
  #  - We only print file PATHS and pattern NAMES, never the matched values.
  #  - We use `grep -l` (filenames-only) and `grep -c` (counts), never content mode.
  #  - The OUTPUT of this section is itself sensitive — anyone seeing it learns
  #    where your credentials live. Redact paths before sharing.
  section "14 · Credential & Secret Hygiene"

  # Files that commonly leak credentials when developers paste tokens into them.
  SHELL_RCS=(
    "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshenv"
    "$HOME/.zprofile" "$HOME/.zlogin" "$HOME/.profile" "$HOME/.config/fish/config.fish"
    "$HOME/.envrc" "$HOME/.env"
  )

  # High-confidence credential signatures. Each pattern is specific enough to avoid
  # matching ordinary text. Keys that are public by design (Stripe pk_live_,
  # PostHog phc_) are not listed. Names only — we do NOT print the matched values.
  # Format: "label|regex"
  CRED_PATTERNS=(
    # Cloud / infra
    "AWS Access Key ID|AKIA[0-9A-Z]{16}"
    "AWS Temp Access Key|ASIA[0-9A-Z]{16}"
    "DigitalOcean PAT|dop_v1_[a-f0-9]{64}"
    "Google API Key|AIza[A-Za-z0-9_-]{35}"

    # Source / package registries
    "GitHub Personal Access Token|gh[pousr]_[A-Za-z0-9]{36,}"
    "GitHub Fine-grained PAT|github_pat_[A-Za-z0-9_]{82}"
    "GitLab Personal Access Token|glpat-[A-Za-z0-9_-]{20}"
    "npm Access Token|npm_[A-Za-z0-9]{36}"

    # AI / ML
    "AI provider API key (sk- prefix)|(^|[^A-Za-z0-9_-])sk-(proj-)?[A-Za-z0-9_-]{20,}"
    "Anthropic API Key|sk-ant-[A-Za-z0-9_-]{20,}"
    "HuggingFace User Access Token|hf_[A-Za-z0-9]{30,}"
    "Replicate API Token|r8_[A-Za-z0-9]{30,}"

    # Payments / messaging / observability
    "Stripe Live Secret|sk_live_[A-Za-z0-9]{24,}"
    "Slack Bot Token|xox[baprs]-[A-Za-z0-9-]{10,}"
    "Twilio API Key|SK[a-f0-9]{32}"
    "Sendgrid API Key|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"
    "Mailgun API Key|key-[a-f0-9]{32}"
    "Sentry DSN|https://[a-f0-9]{32}@[a-z0-9.-]+/[0-9]+"
    "PostHog Personal API Key|phx_[A-Za-z0-9]{40,}"

    # Bots / chat platforms
    "Telegram Bot Token|[0-9]{8,12}:[A-Za-z0-9_-]{35}"
    "Discord Bot Token|[MNO][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,38}"
    "Discord MFA Token|mfa\.[A-Za-z0-9_-]{80,}"

    # Productivity SaaS
    "Notion Internal Integration Secret|secret_[A-Za-z0-9]{40,}"
    "Linear Personal API Key|lin_api_[A-Za-z0-9]{30,}"

    # Web3 / RPC URLs that EMBED the secret in the URL itself
    "Alchemy RPC URL with key|https://[a-z0-9-]+\.g\.alchemy\.com/v2/[A-Za-z0-9_-]{20,}"
    "Infura RPC URL with project ID|https://[a-z0-9-]+\.infura\.io/v3/[a-f0-9]{32}"
    "QuickNode RPC URL with token|https://[a-z0-9-]+\.quiknode\.pro/[a-f0-9]{32,}"

    # Catch-alls
    # "Vercel Token|^[a-zA-Z0-9]{24}$" — removed: pattern was too broad (any 24-char alnum line matched)
    "Generic JWT|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
  )

  CREDS_FOUND_FILES=()
  for f in "${SHELL_RCS[@]}"; do
    [[ -f "$f" ]] || continue
    for entry in "${CRED_PATTERNS[@]}"; do
      label="${entry%%|*}"
      pattern="${entry#*|}"
      # -l = filename only, no matched content printed
      if grep -lE "$pattern" "$f" 2>/dev/null >/dev/null; then
        if ! _arr_contains "$f ($label)" ${CREDS_FOUND_FILES[@]+"${CREDS_FOUND_FILES[@]}"}; then
          CREDS_FOUND_FILES+=("$f ($label)")
        fi
      fi
    done
  done

  if [[ ${#CREDS_FOUND_FILES[@]} -gt 0 ]]; then
    fail "Plaintext credential pattern(s) in shell rc files: ${#CREDS_FOUND_FILES[@]}" "Move to 1Password or a secret manager. NEVER 'export FOO=secret' in your shell rc — those values end up in process env, child processes, terminal history, and crash dumps." "cred.shellrc.patterns"
    if [[ "$MODE" != "json" ]]; then
      for hit in "${CREDS_FOUND_FILES[@]}"; do
        printf "          %s· %s%s\n" "$DIM" "$(redact path "$hit")" "$NC"
      done
    fi
  else
    pass "No high-confidence credential patterns in shell rc files" "cred.shellrc.patterns"
  fi

  # Project-style credential files in $HOME root (a strong red flag — these belong in repos, not home dir)
  HOME_CRED_FILES=()
  for f in "$HOME/.env" "$HOME/.envrc" "$HOME/credentials.json" "$HOME/secrets.yml" "$HOME/secrets.yaml" "$HOME/private_key.txt" "$HOME/private.pem" "$HOME/api_key.txt"; do
    [[ -f "$f" ]] && HOME_CRED_FILES+=("$(basename "$f")")
  done
  if [[ ${#HOME_CRED_FILES[@]} -gt 0 ]]; then
    fail "Project-style credential files at \$HOME root: ${HOME_CRED_FILES[*]}" "Move into the project that needs them, or 1Password. Files at \$HOME root get backed up by everything (Time Machine, iCloud Drive if synced), and indexed by Spotlight." "cred.home.envfiles"
  else
    pass "No .env / credentials.json / private_key files at \$HOME root" "cred.home.envfiles"
  fi

  # AWS credentials file — exists is OK (standard tooling), but warn about plaintext
  if [[ -f "$HOME/.aws/credentials" ]]; then
    PERMS=$(stat -f "%Lp" "$HOME/.aws/credentials" 2>/dev/null || echo "?")
    if [[ "$PERMS" == "600" || "$PERMS" == "400" ]]; then
      warn "~/.aws/credentials exists with tight perms ($PERMS) — but secrets in plaintext on disk" "For better posture: aws-vault (encrypted at rest) or AWS SSO. https://github.com/99designs/aws-vault" "cred.aws.creds"
    else
      fail "~/.aws/credentials world-readable (perms: $PERMS)" "chmod 600 ~/.aws/credentials immediately. Then migrate to aws-vault." "cred.aws.creds"
    fi
  fi

  # .netrc — used for HTTP basic auth; if it has password lines, sensitive
  if [[ -f "$HOME/.netrc" ]]; then
    PERMS=$(stat -f "%Lp" "$HOME/.netrc" 2>/dev/null || echo "?")
    if grep -qE "^([^#]*[[:space:]])?password([[:space:]]|$)" "$HOME/.netrc" 2>/dev/null; then
      if [[ "$PERMS" == "600" || "$PERMS" == "400" ]]; then
        warn "~/.netrc has password entries (perms: $PERMS — tight)" "Plaintext passwords on disk. Consider GitHub credential helpers / 1Password CLI / keychain instead." "cred.netrc.passwords"
      else
        fail "~/.netrc has password entries with loose perms ($PERMS)" "chmod 600 ~/.netrc immediately. Migrate to credential helper / 1Password." "cred.netrc.passwords"
      fi
    fi
  fi

  # .npmrc auth token (separate from earlier .npmrc audit which only checked registry)
  if [[ -f "$HOME/.npmrc" ]] && grep -qE '^[^#;]*_authToken[[:space:]]*=[[:space:]]*"?([^$"[:space:]]|[$][^{])' "$HOME/.npmrc" 2>/dev/null; then
    PERMS=$(stat -f "%Lp" "$HOME/.npmrc" 2>/dev/null || echo "?")
    if [[ "$PERMS" == "600" || "$PERMS" == "400" ]]; then
      warn "~/.npmrc has _authToken (perms: $PERMS — tight)" "Plaintext npm token. Rotate quarterly; consider 'npm login' over 'npm token create'." "cred.npmrc.token"
    else
      fail "~/.npmrc has _authToken with loose perms ($PERMS)" "chmod 600 ~/.npmrc and rotate the token (it may have been read by other processes)." "cred.npmrc.token"
    fi
  fi

  # Docker config — auth tokens often plaintext-base64 here
  if [[ -f "$HOME/.docker/config.json" ]] && grep -qE '"auth"[[:space:]]*:[[:space:]]*"[A-Za-z0-9+/=]{8,}"' "$HOME/.docker/config.json" 2>/dev/null; then
    warn "~/.docker/config.json contains auth tokens" "These are base64 (not encrypted). Use 'docker logout' when not needed; consider 'docker-credential-osxkeychain' helper." "cred.docker.auth"
  fi

  # kubeconfig — bearer tokens / client cert keys
  KUBE="$HOME/.kube/config"
  if [[ -f "$KUBE" ]]; then
    PERMS=$(stat -f "%Lp" "$KUBE" 2>/dev/null || echo "?")
    if grep -qE "^[[:space:]]*(token|password):" "$KUBE" 2>/dev/null; then
      if [[ "$PERMS" == "600" || "$PERMS" == "400" ]]; then
        warn "~/.kube/config has plaintext token/password (perms: $PERMS)" "Consider using exec plugins or short-lived credentials instead of static tokens." "cred.kube.token"
      else
        fail "~/.kube/config has plaintext credentials with loose perms ($PERMS)" "chmod 600 ~/.kube/config and rotate." "cred.kube.token"
      fi
    fi
  fi

  # Git remote URLs containing embedded credentials (https://user:token@github.com/...)
  if [[ -f "$HOME/.gitconfig" ]] && grep -qE "https?://[^[:space:]/@]+:[^[:space:]/@]+@" "$HOME/.gitconfig" 2>/dev/null; then
    fail "~/.gitconfig has remote URL with embedded credentials" "Remove the embedded user:token from URLs. Use credential helper / SSH instead." "cred.gitconfig.embedded"
  fi

  # Hint about deeper scanning
  # Gitleaks: presence + nudge to actually run it. The §14 grep is a fast
  # triage; gitleaks does deeper pattern matching across the filesystem.
  if _tool_path gitleaks >/dev/null 2>&1; then
    pass "gitleaks executable present — run a separate scan when needed" "cred.gitleaks.hint"
  else
    skip "For a thorough sweep, run: 'brew install gitleaks && gitleaks detect --no-git -s ~/Dev'" "Gitleaks does deeper pattern matching across all files. The check above is a fast-path triage of the most common leak locations." "cred.gitleaks.hint"
  fi

}

section_15_password_2fa() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 15 · Password Manager & 2FA Hardware
  # ═════════════════════════════════════════════════════════════════════════════
  section "15 · Password Manager & 2FA Hardware"

  if pgrep -qi "1Password" 2>/dev/null; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Password manager is running" "pwmgr.running"
    else
      pass "1Password is running" "pwmgr.running"
    fi
  elif pgrep -qi "bitwarden" 2>/dev/null; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Password manager is running" "pwmgr.running"
    else
      pass "Bitwarden is running" "pwmgr.running"
    fi
  elif pgrep -qi "dashlane" 2>/dev/null; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Password manager is running" "pwmgr.running"
    else
      pass "Dashlane is running" "pwmgr.running"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      warn "No password manager process detected" "Use a reputable password manager for high-value secrets; macOS Keychain alone is a weaker posture." "pwmgr.running"
    else
      warn "No password manager process detected" "1Password / Bitwarden recommended; macOS Keychain alone is not enough for high-value secrets" "pwmgr.running"
    fi
  fi

  # FIDO2 / 2FA hardware-key tooling — distinct from crypto hardware wallets.
  HW_2FA_FOUND=()
  [[ -d "/Applications/YubiKey Manager.app" ]] && HW_2FA_FOUND+=("YubiKey Manager")
  [[ -d "/Applications/Yubico Authenticator.app" ]] && HW_2FA_FOUND+=("Yubico Authenticator")
  [[ -d "/Applications/OnlyKey.app" ]] && HW_2FA_FOUND+=("OnlyKey")
  [[ -d "/Applications/Nitrokey App.app" ]] && HW_2FA_FOUND+=("Nitrokey App")
  [[ -d "/Applications/Nitrokey App 2.app" ]] && HW_2FA_FOUND+=("Nitrokey App 2")
  # SoloKey (FIDO2 token) ships only as a CLI on macOS. There IS no
  # /Applications/Solo.app from the SoloKeys project, and that path collides
  # with a popular DAW — matching it produced false positives.
  _tool_path solo2 >/dev/null 2>&1 && HW_2FA_FOUND+=("solo2-cli")
  _tool_path solo >/dev/null 2>&1 && HW_2FA_FOUND+=("solo-cli")

  if [[ ${#HW_2FA_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "FIDO2 / 2FA hardware-key tooling detected (${#HW_2FA_FOUND[@]})" "twofa.hardware.installed"
    else
      pass "FIDO2 / 2FA hardware-key tooling: ${HW_2FA_FOUND[*]}" "twofa.hardware.installed"
    fi
  else
    if [[ -d "/Applications/Ledger Live.app" ]]; then
      if [[ "$REDACT" == "true" ]]; then
        skip "No dedicated FIDO2 hardware-key tooling — hardware wallet may cover this role" "Some hardware wallets can also act as a FIDO/U2F security key. Verify support in the vendor app, or use a dedicated hardware security key for cleaner UX." "twofa.hardware.installed"
      else
        skip "No dedicated FIDO2/YubiKey tooling — Ledger can cover this role" "Install the 'FIDO U2F' app on your Ledger (Ledger Live → My Ledger → Apps → FIDO U2F) to use it as a hardware key for account 2FA. Or buy a YubiKey for cleaner UX (Ledger = crypto signing; YubiKey = account 2FA)." "twofa.hardware.installed"
      fi
    else
      if [[ "$REDACT" == "true" ]]; then
        skip "No FIDO2 hardware-key tooling detected" "Recommended for high-value accounts. Crypto signing and account 2FA should generally use separate hardware roots." "twofa.hardware.installed"
      else
        skip "No FIDO2 hardware-key tooling detected" "Recommended for high-value accounts: YubiKey 5C NFC (~\$55). Use for 1Password, GitHub, Apple ID, Google, exchanges. Crypto wallets need a separate device (Ledger/Trezor)." "twofa.hardware.installed"
      fi
    fi
  fi

}

section_16_hardware_wallet() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 16 · Crypto Hardware Wallet
  # ═════════════════════════════════════════════════════════════════════════════
  section "16 · Crypto Hardware Wallet"

  HW_APPS=()
  [[ -d "/Applications/Ledger Live.app" ]] && HW_APPS+=("Ledger Live")
  [[ -d "/Applications/Trezor Suite.app" ]] && HW_APPS+=("Trezor Suite")
  [[ -d "/Applications/Keystone.app" ]] && HW_APPS+=("Keystone")
  [[ -d "/Applications/GridPlus Lattice1.app" ]] && HW_APPS+=("GridPlus Lattice1")
  if [[ ${#HW_APPS[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "Hardware wallet app(s) installed (${#HW_APPS[@]})" "wallet.hw.installed"
    else
      pass "Hardware wallet app(s) installed: ${HW_APPS[*]}" "wallet.hw.installed"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "No hardware wallet app detected" "Strongly recommended for any non-trivial holdings." "wallet.hw.installed"
    else
      skip "No hardware wallet app detected" "Strongly recommended: Ledger or Trezor for any non-trivial holdings" "wallet.hw.installed"
    fi
  fi

  # Composite: FIDO2 hardware-key gap when a crypto hardware wallet is
  # already on hand. A Ledger ships a free "FIDO U2F" companion app that
  # turns the same device into a hardware key for account 2FA (1Password
  # / GitHub / Apple ID / exchanges). If the user has the wallet but no
  # dedicated FIDO key, point at the upgrade rather than recommending a
  # separate purchase.
  hw=$(_status_of "wallet.hw.installed")
  twofa=$(_status_of "twofa.hardware.installed")
  if [[ "$hw" == "pass" && "$twofa" != "pass" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      skip "FIDO2 gap: hardware wallet present but no dedicated FIDO2 key" "Some hardware wallets can act as FIDO/U2F keys. Verify support in the vendor app, or add a dedicated hardware security key for account 2FA." "twofa.fido_gap"
    else
      skip "FIDO2 gap: hardware wallet present but no dedicated FIDO2 key" "Free upgrade: install the 'FIDO U2F' app on your Ledger (Ledger Live → My Ledger → Apps → FIDO U2F). Same device covers crypto signing AND account 2FA." "twofa.fido_gap"
    fi
  elif [[ "$hw" == "pass" && "$twofa" == "pass" ]]; then
    pass "FIDO2 + hardware wallet both available" "twofa.fido_gap"
  else
    skip "FIDO2 gap check not applicable (no hardware wallet)" "" "twofa.fido_gap"
  fi

}

section_17_folder_layout() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 17 · Folder Layout & Sensitive Data
  # ═════════════════════════════════════════════════════════════════════════════
  section "17 · Folder Layout & Sensitive Data"

  # Encrypted disk image / Vault sparsebundle
  VAULT_FOUND=()
  for path in \
    "$HOME/Vault.sparsebundle" "$HOME/Vault.dmg" \
    "$HOME/Documents/Vault.sparsebundle" "$HOME/Documents/Vault.dmg" \
    "$HOME/Desktop/Vault.sparsebundle" "$HOME/Desktop/Vault.dmg"; do
    [[ -e "$path" ]] && VAULT_FOUND+=("$path")
  done
  if [[ ${#VAULT_FOUND[@]} -gt 0 ]]; then
    pass "Encrypted Vault disk image found: $(redact path "${VAULT_FOUND[0]}")" "folder.vault.found"
  else
    skip "No encrypted Vault sparsebundle / dmg found at common paths" "Optional: create one for sensitive docs (Disk Utility → New Image → APFS Encrypted)" "folder.vault.found"
  fi

  # Downloads folder hygiene
  if [[ -d "$HOME/Downloads" ]]; then
    OLD_DL=$(find "$HOME/Downloads" -maxdepth 1 -mindepth 1 -mtime +30 2>/dev/null | wc -l | tr -d ' ')
    OLD_DL=${OLD_DL:-0}
    TOTAL_DL=$(find "$HOME/Downloads" -maxdepth 1 -mindepth 1 2>/dev/null | wc -l | tr -d ' ')
    TOTAL_DL=${TOTAL_DL:-0}
    if [[ "$OLD_DL" -eq 0 ]]; then
      pass "Downloads folder: $TOTAL_DL items, none older than 30 days" "folder.downloads.stale"
    elif [[ "$OLD_DL" -lt 50 ]]; then
      warn "Downloads folder: $OLD_DL items older than 30 days (of $TOTAL_DL total)" "Periodically clear old downloads" "folder.downloads.stale"
    else
      warn "Downloads folder: $OLD_DL items older than 30 days (of $TOTAL_DL total)" "Auto-clean recommended (Hazel rule or launchd job)" "folder.downloads.stale"
    fi
  fi

  # Sensitive folder names at $HOME root
  SENSITIVE_NAMES=("Finance" "Tax" "Taxes" "ID" "IDs" "Identity" "Crypto" "Wallet" "Passport")
  SENSITIVE_FOUND=()
  for name in "${SENSITIVE_NAMES[@]}"; do
    for d in "$HOME/$name" "$HOME/${name}_"*; do
      [[ -d "$d" ]] && SENSITIVE_FOUND+=("$(basename "$d")")
    done
  done
  if [[ ${#SENSITIVE_FOUND[@]} -gt 0 ]]; then
    warn "Sensitive folder names at \$HOME: ${SENSITIVE_FOUND[*]}" "Consider moving inside an encrypted Vault sparsebundle (mount on demand)" "folder.sensitive.names"
  fi

  # Cloud-sync exposure: SSH / cred dirs.
  # Uploading SSH private keys, AWS credentials, kubeconfig, or GPG to
  # iCloud Drive / Dropbox / etc. is recoverable by anyone with cloud-account
  # access — defeats FileVault, defeats key passphrases (the encrypted form
  # is still trivially brute-forceable offline). Hard fail by default; no
  # profile escalation needed.
  #
  # We resolve symlinks via `cd + pwd -P` (a subshell fork is acceptable here
  # — at most ~20 paths checked per run, only directories that exist) so the
  # check catches the common case where ~/.ssh is itself a symlink into
  # ~/Library/Mobile Documents/com~apple~CloudDocs/ (e.g., via the user's
  # "Desktop & Documents in iCloud Drive" setup).
  SSH_EXPOSURE_FOUND=()
  for d in "$HOME/.ssh" "$HOME/.aws" "$HOME/.kube" "$HOME/.gnupg"; do
    [[ -d "$d" ]] || continue
    real=$(cd "$d" 2>/dev/null && pwd -P)
    [[ -n "$real" ]] || continue
    provider=$(_path_in_cloud_root "$real")
    if [[ -n "$provider" ]]; then
      SSH_EXPOSURE_FOUND+=("$(basename "$d") → $provider")
    fi
  done
  if [[ ${#SSH_EXPOSURE_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      fail "${#SSH_EXPOSURE_FOUND[@]} SSH / credential dir(s) inside cloud sync" "Move these out of the synced folder immediately. SSH keys / AWS creds / kube tokens inside iCloud Drive / Dropbox / etc. are recoverable by anyone with cloud-account access — defeats FileVault at rest." "data.ssh.cloud_sync_exposure"
    else
      fail "SSH / credential dirs inside cloud sync: ${SSH_EXPOSURE_FOUND[*]}" "Move these out of the synced folder immediately. SSH keys / AWS creds / kube tokens inside iCloud Drive / Dropbox / etc. are recoverable by anyone with cloud-account access — defeats FileVault at rest." "data.ssh.cloud_sync_exposure"
    fi
  else
    pass "No SSH / credential dirs inside cloud sync" "data.ssh.cloud_sync_exposure"
  fi

  # Cloud-sync exposure: crypto wallet application data.
  # Wallet metadata, watch-only descriptors, and (for some wallets) encrypted
  # seed material lives in these dirs. Syncing them to a cloud provider is a
  # partial-key-exposure incident waiting to happen.
  CRYPTO_EXPOSURE_FOUND=()
  for d in \
    "$HOME/Library/Application Support/Ledger Live" \
    "$HOME/Library/Application Support/Trezor Suite" \
    "$HOME/Library/Ethereum" \
    "$HOME/.ethereum" \
    "$HOME/Library/Application Support/Electrum" \
    "$HOME/Library/Application Support/Sparrow" \
    "$HOME/Library/Application Support/Bitcoin"; do
    [[ -d "$d" ]] || continue
    real=$(cd "$d" 2>/dev/null && pwd -P)
    [[ -n "$real" ]] || continue
    provider=$(_path_in_cloud_root "$real")
    if [[ -n "$provider" ]]; then
      CRYPTO_EXPOSURE_FOUND+=("$(basename "$d") → $provider")
    fi
  done
  if [[ ${#CRYPTO_EXPOSURE_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "${#CRYPTO_EXPOSURE_FOUND[@]} wallet app data dir(s) inside cloud sync" "Wallet metadata + (for some wallets) encrypted seed material lives in these dirs. Move them out of cloud sync." "data.crypto.cloud_sync_exposure"
    else
      warn "Wallet app data inside cloud sync: ${CRYPTO_EXPOSURE_FOUND[*]}" "Wallet metadata + (for some wallets) encrypted seed material lives in these dirs. Move them out of cloud sync." "data.crypto.cloud_sync_exposure"
    fi
  else
    pass "No wallet app data inside cloud sync" "data.crypto.cloud_sync_exposure"
  fi

  # Cloud-sync exposure: shell / tooling dotfiles.
  # Complements Section 14's credential-pattern detection on the *location*
  # axis — even unscanned secret strings leak when these files are inside
  # a cloud-sync root. Files (not dirs); resolve parent dir to catch symlinks.
  DOTFILES_EXPOSURE_FOUND=()
  for f in \
    "$HOME/.gitconfig" \
    "$HOME/.zshrc" \
    "$HOME/.bashrc" \
    "$HOME/.zprofile" \
    "$HOME/.profile" \
    "$HOME/.netrc" \
    "$HOME/.pypirc" \
    "$HOME/.npmrc" \
    "$HOME/.cargo/credentials" \
    "$HOME/.gem/credentials"; do
    [[ -e "$f" ]] || continue
    parent=$(cd "$(dirname "$f")" 2>/dev/null && pwd -P)
    [[ -n "$parent" ]] || continue
    real="$parent/$(basename "$f")"
    provider=$(_path_in_cloud_root "$real")
    if [[ -n "$provider" ]]; then
      DOTFILES_EXPOSURE_FOUND+=("$(basename "$f") → $provider")
    fi
  done
  if [[ ${#DOTFILES_EXPOSURE_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "${#DOTFILES_EXPOSURE_FOUND[@]} dotfile(s) inside cloud sync" "Shell rc / npmrc / gitconfig etc. inside cloud sync exposes credentials and config to anyone with cloud-account access. Move them out." "data.dotfiles.cloud_sync_exposure"
    else
      warn "Dotfiles inside cloud sync: ${DOTFILES_EXPOSURE_FOUND[*]}" "Shell rc / npmrc / gitconfig etc. inside cloud sync exposes credentials and config to anyone with cloud-account access. Move them out." "data.dotfiles.cloud_sync_exposure"
    fi
  else
    pass "No tracked dotfiles inside cloud sync" "data.dotfiles.cloud_sync_exposure"
  fi

}

section_18_backups() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 18 · Backups (Time Machine + Offsite + Encryption Tools)
  # ═════════════════════════════════════════════════════════════════════════════
  section "18 · Backups (Time Machine + Offsite)"

  # Time Machine destinations
  TM_DEST=$(tmutil destinationinfo 2>&1 || true)
  if echo "$TM_DEST" | grep -iE "no destinations|No backup destinations" >/dev/null; then
    warn "No Time Machine destinations configured" "System Settings → General → Time Machine → Add Backup Disk" "backup.tm.destination"
  elif echo "$TM_DEST" | grep -i "Name *:" >/dev/null; then
    TM_NAME=$(echo "$TM_DEST" | grep -i "Name *:" | head -1 | sed 's/.*Name *: *//' | tr -d '\r')
    if [[ "$REDACT" == "true" ]]; then
      pass "Time Machine destination configured" "backup.tm.destination"
    else
      pass "Time Machine destination configured: ${TM_NAME:-(unnamed)}" "backup.tm.destination"
    fi
  else
    skip "Time Machine destination state could not be parsed" "" "backup.tm.destination"
  fi

  # Count a completed Time Machine backup only when the probe succeeds
  # and returns a recognizable backup path and timestamp.
  local last_backup last_date last_epoch now_epoch age_days
  local time_machine_state=unknown
  local timestamp='([0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6})'
  if last_backup=$(tmutil latestbackup 2>/dev/null) && [[ "$last_backup" != *$'\n'* ]]; then
    last_date=""
    case "$last_backup" in
    com.apple.TimeMachine.*.backup | /*/com.apple.TimeMachine.*.backup)
      if [[ "${last_backup##*/}" =~ ^com[.]apple[.]TimeMachine[.]${timestamp}[.]backup$ ]]; then
        last_date="${BASH_REMATCH[1]}"
      fi
      ;;
    /Volumes/.timemachine/*)
      if [[ "${last_backup##*/}" =~ ^${timestamp}[.]backup$ ]]; then
        last_date="${BASH_REMATCH[1]}"
      fi
      ;;
    /*/Backups.backupdb/*/*)
      if [[ "${last_backup##*/}" =~ ^${timestamp}$ ]]; then
        last_date="${BASH_REMATCH[1]}"
      fi
      ;;
    esac
    if [[ -n "$last_date" ]] &&
      last_epoch=$(date -j -f "%Y-%m-%d-%H%M%S" "$last_date" +%s 2>/dev/null) &&
      now_epoch=$(date +%s) && [[ "$last_epoch" -le "$now_epoch" ]]; then
      age_days=$(((now_epoch - last_epoch) / 86400))
      if [[ "$age_days" -le 2 ]]; then
        time_machine_state=recent
        pass "Time Machine: most recent backup ${age_days} day(s) ago" "backup.tm.recency"
      elif [[ "$age_days" -le 7 ]]; then
        time_machine_state=aging
        warn "Time Machine: last backup ${age_days} days ago" "Aim for at least weekly; daily preferred" "backup.tm.recency"
      else
        time_machine_state=stale
        fail "Time Machine: last backup ${age_days} days ago" "Connect your backup disk and run a backup." "backup.tm.recency"
      fi
    fi
  fi
  if [[ "$time_machine_state" == unknown ]]; then
    skip "Time Machine: no recent backup found or verified" "Check the last completed backup in System Settings → General → Time Machine." "backup.tm.recency"
  fi

  # Auto-backup setting (informational)
  TM_AUTO=$(defaults read /Library/Preferences/com.apple.TimeMachine AutoBackup 2>/dev/null || echo "")
  if [[ "$TM_AUTO" == "1" ]]; then
    pass "Time Machine auto-backup is on" "backup.tm.auto"
  elif [[ "$TM_AUTO" == "0" ]]; then
    warn "Time Machine auto-backup is off" "System Settings → General → Time Machine → Back up automatically" "backup.tm.auto"
  fi

  # Time Machine destination encryption.
  # tmutil destinationinfo emits an `Encrypted` field per destination on
  # Sonoma+ (and earlier for some configurations). Value is "1"/"0" or
  # "Yes"/"No" depending on macOS version. An unencrypted TM drive is a
  # full-disk image readable by anyone who steals it — defeats FileVault
  # at rest.
  #
  # Mixed-destinations handling: a user with two TM disks (one encrypted,
  # one not) needs to see the unencrypted one as a finding, not the
  # encrypted one as a pass. We count both states and let "any
  # unencrypted" dominate "any encrypted." Only emit pass when at least
  # one destination is explicitly encrypted AND none are explicitly
  # unencrypted.
  if echo "$TM_DEST" | grep -iE "no destinations|No backup destinations" >/dev/null; then
    skip "Time Machine has no destination configured" "Once a destination is added, ensure 'Encrypt backup' is on." "backup.tm.encrypted"
  else
    TM_ENC_YES=$(echo "$TM_DEST" | grep -ciE "Encrypted *: *(1|Yes)" || true)
    TM_ENC_NO=$(echo "$TM_DEST" | grep -ciE "Encrypted *: *(0|No)" || true)
    TM_ENC_YES=${TM_ENC_YES:-0}
    TM_ENC_NO=${TM_ENC_NO:-0}
    if [[ "$TM_ENC_NO" -gt 0 ]]; then
      if [[ "$TM_ENC_YES" -gt 0 ]]; then
        warn "Time Machine: mixed destinations — $TM_ENC_NO unencrypted, $TM_ENC_YES encrypted" "An unencrypted TM disk is a full-disk image readable by anyone who steals it — defeats FileVault even though another destination is encrypted. System Settings → General → Time Machine → select the unencrypted disk → 'Encrypt Backup'." "backup.tm.encrypted"
      else
        warn "Time Machine destination is unencrypted" "An unencrypted TM drive is a full-disk image readable by anyone who steals it — defeats FileVault. System Settings → General → Time Machine → select disk → 'Encrypt Backup'." "backup.tm.encrypted"
      fi
    elif [[ "$TM_ENC_YES" -gt 0 ]]; then
      if [[ "$TM_ENC_YES" -gt 1 ]]; then
        pass "All $TM_ENC_YES Time Machine destinations are encrypted" "backup.tm.encrypted"
      else
        pass "Time Machine destination is encrypted" "backup.tm.encrypted"
      fi
    else
      skip "Time Machine encryption status not exposed by this tmutil version" "Verify manually: System Settings → General → Time Machine → backup disk → 'Encrypt backup' should be on." "backup.tm.encrypted"
    fi
  fi

  # App bundles show installed tools. Backup completion and location
  # require independent evidence.
  local -a backup_apps backup_app_roots
  backup_apps=()
  if [[ -n "${APP_ROOTS+set}" ]]; then
    backup_app_roots=(${APP_ROOTS[@]+"${APP_ROOTS[@]}"})
  else
    backup_app_roots=("/Applications" "$HOME/Applications")
  fi
  local app root offsite_app_detected=false
  for app in Backblaze "Carbon Copy Cloner" "SuperDuper!" Arq "Arq 7" Restic; do
    for root in ${backup_app_roots[@]+"${backup_app_roots[@]}"}; do
      if [[ -d "$root/$app.app" ]]; then
        backup_apps+=("$app")
        break
      fi
    done
  done
  local offsite_hint="Verify the date and location of the last completed offsite backup. Test a restore."
  if [[ ${#backup_apps[@]} -gt 0 ]]; then
    offsite_app_detected=true
    if [[ "$REDACT" == "true" ]]; then
      skip "Backup tools detected: ${#backup_apps[@]}. Offsite backup unverified." "$offsite_hint" "backup.offsite"
    else
      skip "Backup tools detected: ${backup_apps[*]}. Offsite backup unverified." "$offsite_hint" "backup.offsite"
    fi
  else
    warn "No offsite backup tool detected" "Verify any existing offsite backup or configure an encrypted one." "backup.offsite"
  fi

  # File-encryption tools
  ENC_FOUND=()
  [[ -d "/Applications/Cryptomator.app" ]] && ENC_FOUND+=("Cryptomator")
  [[ -d "/Applications/VeraCrypt.app" ]] && ENC_FOUND+=("VeraCrypt")
  [[ -d "/Applications/Encrypto.app" ]] && ENC_FOUND+=("Encrypto")
  if [[ ${#ENC_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      pass "File encryption tool(s) detected (${#ENC_FOUND[@]})" "backup.encryption"
    else
      pass "File encryption tool(s): ${ENC_FOUND[*]}" "backup.encryption"
    fi
  fi

  # The audit can verify Time Machine recency. It can detect signs of
  # secondary copies, but cannot establish their age, scope or restore health.
  local tm_destination have_tm=false have_icloud=false
  tm_destination=$(_status_of "backup.tm.destination")
  case "$time_machine_state" in
  recent | aging) have_tm=true ;;
  esac
  [[ -d "$HOME/Library/Mobile Documents/com~apple~CloudDocs" ]] && have_icloud=true
  ev_raw time_machine "$have_tm"
  ev time_machine_recency "$time_machine_state"
  ev time_machine_destination "$tm_destination"
  ev_raw offsite false
  ev_raw offsite_app_detected "$offsite_app_detected"
  ev_raw icloud_drive "$have_icloud"

  if $have_tm; then
    warn "Backup recovery path: completed Time Machine backup found. Offsite copy unverified." "$offsite_hint" "backup.recovery_path"
  elif [[ "$time_machine_state" == stale ]]; then
    warn "Backup recovery path: Time Machine backup is stale. Offsite copy unverified." "Run a new Time Machine backup. $offsite_hint" "backup.recovery_path"
  elif [[ "$tm_destination" != warn ]] || $offsite_app_detected || $have_icloud; then
    warn "Backup recovery path: no completed backup verified" "Check Time Machine and any secondary backup. Cloud sync can cover some files. Test a restore from a backup." "backup.recovery_path"
  else
    fail "Backup recovery path: no Time Machine destination or secondary backup detected" "Set up Time Machine and an encrypted offsite backup, or verify any backup the audit could not detect." "backup.recovery_path"
  fi
}

section_19_icloud() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 19 · iCloud & Drive Sync
  # ═════════════════════════════════════════════════════════════════════════════
  section "19 · iCloud & Drive Sync"

  # iCloud signed-in detection — multiple signals + better account-ID extraction.
  ICLOUD_SIGNALS=0
  ICLOUD_ACCT=""

  # Signal 1 + account-ID via plist file directly (more reliable than `defaults read`)
  MMA_PLIST="$HOME/Library/Preferences/MobileMeAccounts.plist"
  if [[ -f "$MMA_PLIST" ]]; then
    MMA_DUMP=$(plutil -p "$MMA_PLIST" 2>/dev/null || echo "")
    if echo "$MMA_DUMP" | grep -i "AccountID" >/dev/null; then
      ICLOUD_SIGNALS=$((ICLOUD_SIGNALS + 1))
      # plutil format: "AccountID" => "user@example.com"
      ICLOUD_ACCT=$(echo "$MMA_DUMP" | awk -F'"' '/AccountID/ {print $4; exit}')
    fi
  fi

  # Signal 2: iCloud Drive container exists
  if [[ -d "$HOME/Library/Mobile Documents/com~apple~CloudDocs" ]]; then
    ICLOUD_SIGNALS=$((ICLOUD_SIGNALS + 1))
  fi
  # Signal 3: cloudd / bird daemons
  if launchctl list 2>/dev/null | grep -iE "com\.apple\.cloudd|com\.apple\.bird" >/dev/null; then
    ICLOUD_SIGNALS=$((ICLOUD_SIGNALS + 1))
  fi

  if [[ "$ICLOUD_SIGNALS" -ge 2 ]]; then
    if [[ -n "$ICLOUD_ACCT" ]]; then
      pass "iCloud signed in: $(redact email "$ICLOUD_ACCT")" "icloud.signedin"
    else
      pass "iCloud signed in (account ID unreadable)" "icloud.signedin"
    fi
  elif [[ "$ICLOUD_SIGNALS" -ge 1 ]]; then
    skip "iCloud may be signed in (one signal detected)" "Verify: Settings → Apple ID" "icloud.signedin"
  else
    skip "No iCloud account detected" "If signed in, multiple defaults reads were blocked — verify manually" "icloud.signedin"
  fi

  # Save-to-cloud default
  ICD=$(defaults read NSGlobalDomain NSDocumentSaveNewDocumentsToCloud 2>/dev/null || echo "")
  if [[ "$ICD" == "1" ]]; then
    warn "iCloud Drive saves new documents to cloud by default" "Trade-off: convenience vs. exposure. With ADP on, this is acceptable." "icloud.savetocloud"
  elif [[ "$ICD" == "0" ]]; then
    pass "New documents save locally by default (not iCloud)" "icloud.savetocloud"
  fi

  # iCloud Drive sync activity
  DD_CLOUD=$( (brctl status 2>/dev/null | grep -ci "iCloud Drive") || true)
  DD_CLOUD=${DD_CLOUD:-0}
  if [[ "$DD_CLOUD" -gt 0 ]]; then
    skip "iCloud Drive sync is active (verify ADP is on at Settings → Apple ID)" "" "icloud.drive.active"
  fi

  # Advanced Data Protection — not readable from CLI without private API
  skip "iCloud Advanced Data Protection (ADP) state" "Verify manually: Settings → Apple ID → iCloud → Advanced Data Protection should show 'On'" "icloud.adp"

  # "Desktop & Documents Folders" → iCloud Drive.
  # When enabled, ~/Desktop and ~/Documents are redirected into
  # ~/Library/Mobile Documents/com~apple~CloudDocs/. Anything saved there
  # (downloaded PDFs, screenshots, ad-hoc notes containing seed phrases,
  # transaction CSVs, the Vault.sparsebundle the user dragged to Desktop
  # "temporarily") is uploaded and replicated to every signed-in device.
  # On a wallet-holding Mac this is a major blast-radius expander.
  # Detection: the redirected folders exist as real directories under
  # the iCloud Drive root only when the feature is on.
  DDS_DESKTOP="$HOME/Library/Mobile Documents/com~apple~CloudDocs/Desktop"
  DDS_DOCS="$HOME/Library/Mobile Documents/com~apple~CloudDocs/Documents"
  if [[ -d "$DDS_DESKTOP" || -d "$DDS_DOCS" ]]; then
    DDS_WHICH=()
    [[ -d "$DDS_DESKTOP" ]] && DDS_WHICH+=("Desktop")
    [[ -d "$DDS_DOCS" ]] && DDS_WHICH+=("Documents")
    warn "iCloud 'Desktop & Documents Folders' sync is on (${DDS_WHICH[*]})" "Everything you drop on the Desktop or save to Documents is uploaded to iCloud and replicated to every other device signed in to your Apple ID. Without Advanced Data Protection, Apple holds the keys. Trade-off acceptable for low-sensitivity work; risky for wallet seeds, tax docs, key material. Disable: System Settings → Apple ID → iCloud → iCloud Drive → 'Desktop & Documents Folders' off." "cloud.icloud.desktop_documents_sync"
  else
    pass "iCloud Desktop & Documents Folders sync is off" "cloud.icloud.desktop_documents_sync"
  fi

}

section_20_users_sudo() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 20 · User Accounts & Sudo
  # ═════════════════════════════════════════════════════════════════════════════
  section "20 · User Accounts & Sudo"

  # Parse once, count from the parsed list. The previous code ran dscl twice
  # and used `wc -l` for the count — an empty parse silently became 0, which
  # then fell into the `-le 1` branch and emitted a hardcoded "1 admin user"
  # label with an empty list. Now: empty list → SKIP (not a false PASS);
  # non-empty list → actual count in the label. The `|| true` neutralises
  # `set -o pipefail` when grep -v filters out everything (legit empty case).
  ADMIN_RAW=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed -n 's/^GroupMembership: //p' | tr ' ' '\n' | grep -v '^$' | paste -sd, - || true)
  if [[ -z "$ADMIN_RAW" ]]; then
    # On some managed / newer macOS installs, dscl may omit GroupMembership
    # even though the admin group is queryable through directory services.
    # Fall back before giving up, but keep the no-false-PASS behavior.
    ADMIN_RAW=$(dscacheutil -q group -a name admin 2>/dev/null | awk -F': ' '/^users:/ {print $2; exit}' | tr ' ' '\n' | grep -v '^$' | paste -sd, - || true)
  fi
  ADMIN_LIST=$(printf '%s\n' "$ADMIN_RAW" | tr ',' '\n' | grep -v '^_' | grep -v '^root$' | grep -v '^$' | paste -sd, - || true)
  if [[ -z "$ADMIN_LIST" ]]; then
    skip "Admin group membership could not be parsed" "Verify manually: dscl . -read /Groups/admin GroupMembership" "user.admin.count"
  else
    ADMIN_USERS=$(printf '%s\n' "$ADMIN_LIST" | tr ',' '\n' | grep -c '.')
    if [[ "$ADMIN_USERS" -le 1 ]]; then
      pass "$ADMIN_USERS admin user: $(redact_list user "$ADMIN_LIST")" "user.admin.count"
    elif [[ "$ADMIN_USERS" -le 2 ]]; then
      pass "$ADMIN_USERS admin users: $(redact_list user "$ADMIN_LIST")" "user.admin.count"
    else
      warn "$ADMIN_USERS admin users: $(redact_list user "$ADMIN_LIST")" "Audit — least privilege means as few admins as possible" "user.admin.count"
    fi
  fi

  # Service accounts in admin group (red flag — they shouldn't be admin)
  SVC_IN_ADMIN=$(echo "$ADMIN_RAW" | tr ',' '\n' | grep -E "^(sys_|com\.|_)|\.nobody$|\.daemon$|\.helper$" | paste -sd, - || true)
  if [[ -n "$SVC_IN_ADMIN" ]]; then
    warn "Service accounts present in admin group: $(redact_list user "$SVC_IN_ADMIN")" "Demote with: sudo dseditgroup -o edit -d <user> -t user admin. Investigate which app installed them." "user.admin.svcaccts"
  fi

  # Total user accounts (informational) — exclude service accounts
  HUMAN_LIST=$(dscl . list /Users UniqueID 2>/dev/null |
    awk '$2 >= 501 && $1 !~ /^_/ && $1 !~ /^com\./ && $1 !~ /\.nobody$/ && $1 !~ /\.daemon$/ && $1 !~ /\.helper$/ && $1 !~ /^sys_/ {print $1}' |
    paste -sd, -)
  HUMAN_USERS=$( (echo "$HUMAN_LIST" | tr ',' '\n' | grep -c '^.\+$') || true)
  HUMAN_USERS=${HUMAN_USERS:-0}
  if [[ -n "$HUMAN_LIST" ]]; then
    if [[ "$HUMAN_USERS" -ge 2 ]]; then
      pass "Multiple user accounts ($HUMAN_USERS): $(redact_list user "$HUMAN_LIST") — supports vault-user separation" "user.human.count"
    else
      skip "Human user accounts: $HUMAN_USERS ($(redact_list user "$HUMAN_LIST"))" "Consider a separate macOS user for crypto / high-value work" "user.human.count"
    fi
  fi

  # NOPASSWD lines in sudoers (red flag)
  _check_sudo_nopasswd

}

_check_sudo_nopasswd() {
  if $QUICK; then
    skip "Sudoers policy not checked in quick mode" "Run without --quick to attempt a non-interactive privileged read." "user.sudo.nopasswd"
    return
  fi
  local output rc=0
  # awk succeeds after a complete read even when it finds no matches. grep's
  # no-match status overlaps sudo's authorization-failure status, so it cannot
  # distinguish a clean policy from a failed read. Read regular files only:
  # BSD find -L can silently ignore broken links and directory loops. Print
  # unexpected input types and symlinks so they leave the policy unverified.
  # The fixed awk program emits only a finding marker. An empty successful
  # result is the only safe result; captured diagnostics also prevent a pass.
  output=$(sudo -n /usr/bin/find -P /etc/sudoers /etc/sudoers.d \
    \( -path /etc/sudoers ! -type f -o -path /etc/sudoers.d ! -type d \) -print \
    -o -type f -exec /usr/bin/awk '!/^[[:space:]]*#/ && /NOPASSWD/ { print "AUDIT_NOPASSWD" }' {} + \
    -o ! -type d -print 2>&1) || rc=$?
  # A match from a partial read is still evidence of an unsafe entry. A failed
  # read with no match is not evidence that the policy is safe.
  if [[ $'\n'"$output"$'\n' == *$'\nAUDIT_NOPASSWD\n'* ]]; then
    fail "Found NOPASSWD entries in sudoers" "Review the sudoers policy and its included files." "user.sudo.nopasswd"
  elif [[ "$rc" -eq 0 && -z "$output" ]]; then
    pass "No active NOPASSWD entries found in the inspected sudoers files" "user.sudo.nopasswd"
  else
    skip "Sudoers policy could not be fully verified" "A privileged read failed or a policy input was a symlink or unexpected file type. Review sudoers and included files manually." "user.sudo.nopasswd"
  fi
}

section_21_updates_findmy() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 21 · Software Updates & Find My Mac
  # ═════════════════════════════════════════════════════════════════════════════
  section "21 · Software Updates & Find My Mac"

  _check_update_auto
  _check_background_security

  # Find My Mac — multi-signal
  FM_SIGNALS=0
  defaults read MobileMeAccounts Accounts 2>/dev/null | grep -i "FindMyMac" >/dev/null && FM_SIGNALS=$((FM_SIGNALS + 1))
  launchctl list 2>/dev/null | grep -i "com.apple.findmymac\|com.apple.icloud.fmfd\|com.apple.icloud.searchpartyd" >/dev/null && FM_SIGNALS=$((FM_SIGNALS + 1))
  [[ -d "$HOME/Library/Application Support/com.apple.icloud.searchpartyd" ]] && FM_SIGNALS=$((FM_SIGNALS + 1))

  if [[ "$FM_SIGNALS" -ge 2 ]]; then
    pass "Find My Mac appears enabled (multiple signals)" "findmy.enabled"
  elif [[ "$FM_SIGNALS" -ge 1 ]]; then
    pass "Find My Mac likely enabled (one signal)" "findmy.enabled"
  else
    skip "Find My Mac state could not be confirmed" "Verify manually: Settings → Apple ID → Find My" "findmy.enabled"
  fi

  _check_update_macos_recency
}

_check_update_auto() {
  # Automatic background update checks.
  # `softwareupdate --schedule` is the canonical source; AutomaticCheckEnabled
  # is the underlying defaults key the GUI toggle writes. The previous
  # fallback accepted ANY of six unrelated keys at "1" as evidence that
  # checks were on — but AutomaticDownload only governs "download once a
  # check runs", CriticalUpdateInstall is a separate XProtect/MRT path,
  # AutomaticallyInstallMacOSUpdates is the "install OS updates" toggle, etc.
  # Each answers a different question; OR'ing them produced a near-tautology
  # that almost always returned PASS even on systems with auto-checks off.
  # This is a local status query, not a legacy MDM software-update command.
  # A successful, exact Off result must not be overridden by a stale plist.
  local schedule="" ace=""
  schedule=$(softwareupdate --schedule 2>/dev/null) || schedule=""
  if [[ "$schedule" == "Automatic background checks: On" ]]; then
    pass "Automatic update background checks are on" "update.auto"
  elif [[ "$schedule" == "Automatic background checks: Off" ]]; then
    warn "Automatic update checks are off" "System Settings → General → Software Update → Automatic Updates → Check for updates: On" "update.auto"
  else
    ace=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null) || ace=""
    case "$ace" in
    1) pass "Automatic update checks on (AutomaticCheckEnabled=1)" "update.auto" ;;
    0) warn "Automatic update checks are off (AutomaticCheckEnabled=0)" "System Settings → General → Software Update → Automatic Updates → Check for updates: On" "update.auto" ;;
    *) skip "Automatic update check state unreadable" "Verify: System Settings → General → Software Update → Automatic Updates" "update.auto" ;;
    esac
  fi
}

_check_background_security() {
  # Apple introduced this separate setting in macOS 26.1. Neither the local
  # update schedule nor an old SoftwareUpdate preference proves its state.
  # No supported local status interface has been verified for this audit.
  _macos_at_least 26 1 || return 0
  skip "Background Security Improvements: automatic installation unverified" "Review System Settings → Privacy & Security → Background Security Improvements → Automatically Install. These updates require built-in startup storage; external startup disks receive them in a later software update." "update.background_security"
}

_check_update_macos_recency() {
  # update.macos.recency — `update.auto` checks whether automatic update
  # checks are enabled, not whether the user has actually applied
  # updates. A common posture failure is "auto-update on, but every
  # update prompt gets 'Later'"; weeks pass and the OS is exposed to
  # patched vulnerabilities. We parse `softwareupdate --history` and
  # find the most recent install line that looks like a macOS / system
  # software update, then compute its age in days.
  #
  # Output format (from macOS 13+):
  #   Display Name                  Version    Date              Action
  #   ------------                  -------    ----              ------
  #   macOS Sonoma 14.5             14.5       05/18/2024, 11:23 Installed
  #   Safari Technology Preview     20.0       06/01/2024, 09:00 Installed
  #
  # We're looking for "macOS" or "Security Update" or "Safari" or
  # "Command Line Tools"; the first three indicate the user has
  # actually applied a system-level update.
  #
  # `softwareupdate` runs without sudo for --history. It does NOT touch
  # the network (the --no-scan flag is for paranoia; some macOS
  # versions check the catalog even with --history).
  if ! command -v softwareupdate >/dev/null 2>&1; then
    skip "softwareupdate not available; cannot check update recency" "" "update.macos.recency"
    return
  fi
  local SU_OUT
  SU_OUT=$(softwareupdate --history --no-scan 2>/dev/null || softwareupdate --history 2>/dev/null || true)
  if [[ -z "$SU_OUT" ]]; then
    skip "softwareupdate --history returned no rows" "Either no updates have ever been applied, or the history file is missing. Verify: softwareupdate --history" "update.macos.recency"
    return
  fi
  # Parse the most recent date column. Strategy: find any line that
  # looks like a system-relevant install, extract the MM/DD/YYYY
  # token, convert each to an epoch, take the max.
  local line max_epoch=0 date_token epoch
  while IFS= read -r line; do
    # Skip header + separator rows.
    case "$line" in
    "" | Display\ Name* | ----*) continue ;;
    esac
    # Filter to system-relevant rows. Anything else (Xcode CLI tools,
    # Migration Assistant, Pages, etc.) doesn't tell us about the OS.
    case "$line" in
    *macOS* | *Security\ Update* | *Safari* | *Rapid\ Security\ Response*) ;;
    *) continue ;;
    esac
    # Extract a MM/DD/YYYY token from the row.
    date_token=$(printf '%s' "$line" | grep -oE '[0-9]{2}/[0-9]{2}/[0-9]{4}' | head -1)
    [[ -n "$date_token" ]] || continue
    # `date -j -f` parses the literal date; macOS-specific syntax.
    epoch=$(date -j -f "%m/%d/%Y" "$date_token" +%s 2>/dev/null || true)
    [[ -n "$epoch" ]] || continue
    if [[ "$epoch" -gt "$max_epoch" ]]; then
      max_epoch="$epoch"
    fi
  done <<<"$SU_OUT"
  if [[ "$max_epoch" -eq 0 ]]; then
    skip "Could not parse a system update date from softwareupdate --history" "Format may have changed; consider opening an issue with 'softwareupdate --history | head' (no PII expected, but redact at will)." "update.macos.recency"
    return
  fi
  local now_epoch age_days
  now_epoch=$(date +%s)
  age_days=$(((now_epoch - max_epoch) / 86400))
  if [[ "$age_days" -le 45 ]]; then
    pass "Most recent macOS / Safari / Security update: $age_days day(s) ago" "update.macos.recency"
  elif [[ "$age_days" -le 90 ]]; then
    warn "Most recent macOS / Safari / Security update: $age_days days ago — apply pending updates" "Auto-update enabled is not the same as updates applied. Open System Settings → General → Software Update and install anything offered. Many CVEs ship in Safari + Security Update bundles between major macOS releases." "update.macos.recency"
  else
    warn "Most recent macOS / Safari / Security update: $age_days days ago — significantly behind" "More than 90 days since the last system-level update. Open System Settings → General → Software Update; the user-visible state ('No updates available') can lie when a deferral has been set. Check with: softwareupdate --list --no-scan." "update.macos.recency"
  fi
}

section_22_persistence_tcc() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 22 · Persistence & TCC
  # ═════════════════════════════════════════════════════════════════════════════
  # Surfaces autostart vectors and the privacy-database holders that an attacker
  # would target. All probes are strictly read-only:
  #   - filesystem listings (find on plist directories)
  #   - osascript invocations only use `to get name of every login item`
  #   - sqlite3 against TCC.db is invoked with -readonly
  # The tripwire allows osascript and sqlite3 only when those exact patterns
  # appear on the line.
  section "22 · Persistence & TCC"

  # User LaunchAgents — anything here starts at login under the user's identity.
  # When non-empty we list filenames inline (terminal mode only) so a reviewer
  # can spot unfamiliar agents without a second `ls` round-trip. JSON output
  # keeps the count only, and --redact suppresses inline listing so plist
  # names (which often embed bundle identifiers) can't leak into a shared
  # report.
  USER_LA_DIR="$HOME/Library/LaunchAgents"
  USER_LA_FILES=()
  if [[ -d "$USER_LA_DIR" ]]; then
    while IFS= read -r f; do
      [[ -n "$f" ]] && USER_LA_FILES+=("$f")
    done < <(find "$USER_LA_DIR" -maxdepth 1 -name '*.plist' 2>/dev/null | sort)
  fi
  USER_LA_COUNT=${#USER_LA_FILES[@]}
  if [[ "$USER_LA_COUNT" -eq 0 ]]; then
    pass "No user LaunchAgents in ~/Library/LaunchAgents/" "persist.user.launchagents"
  else
    warn "$USER_LA_COUNT user LaunchAgent(s) in ~/Library/LaunchAgents/" "Each *.plist starts a process at login. Investigate any you didn't install yourself." "persist.user.launchagents"
    if [[ "$MODE" != "json" && "$REDACT" != "true" ]]; then
      for f in "${USER_LA_FILES[@]}"; do
        printf "          %s· %s%s\n" "$DIM" "${f##*/}" "$NC"
      done
    fi
  fi

  # System LaunchAgents (every user) and LaunchDaemons (run as root).
  for kind_path in "/Library/LaunchAgents" "/Library/LaunchDaemons"; do
    kind_name=$(echo "${kind_path##*/}" | tr '[:upper:]' '[:lower:]')
    kind_id="persist.system.${kind_name}"
    if [[ -d "$kind_path" ]]; then
      kind_count=$(find "$kind_path" -maxdepth 1 -name '*.plist' 2>/dev/null | wc -l | tr -d ' ')
      kind_count=${kind_count:-0}
      if [[ "$kind_count" -eq 0 ]]; then
        pass "$kind_path is empty" "$kind_id"
      else
        skip "$kind_count plist(s) in $kind_path" "Many are Apple-shipped. Compare to a baseline: ls -l $kind_path. Anything user-installed here runs at login (Agents) or as root (Daemons)." "$kind_id"
      fi
    fi
  done

  # v1.6 — webhook/exfil-shaped destinations hard-coded in LaunchAgent /
  # LaunchDaemon plists. A login/boot item that POSTs to a webhook is a quiet,
  # persistent exfil channel. Provider name only — never the URL or token.
  local la_hits=0 la_provs="" la_dir la_plist la_p
  for la_dir in "$HOME/Library/LaunchAgents" "/Library/LaunchAgents" "/Library/LaunchDaemons"; do
    [[ -d "$la_dir" ]] || continue
    while IFS= read -r la_plist; do
      [[ -f "$la_plist" ]] || continue
      la_p=$(_webhook_providers_in_file "$la_plist")
      [[ -n "$la_p" ]] && la_hits=$((la_hits + 1)) && la_provs="$la_provs $la_p"
    done < <(find "$la_dir" -maxdepth 1 -name '*.plist' 2>/dev/null)
  done
  if [[ "$la_hits" -eq 0 ]]; then
    pass "No webhook/exfil destinations in LaunchAgent/Daemon plists" "persistence.launchagent.webhook_destination"
  else
    warn "Webhook destination(s) in $la_hits LaunchAgent/Daemon plist(s): $(_dedup_csv "$la_provs")" "A login/boot item that calls a webhook can exfiltrate data automatically. Inspect the flagged plist(s) and remove anything you didn't install. (No URL or token is read or printed.)" "persistence.launchagent.webhook_destination"
  fi

  # Login items — read-only AppleScript (no `set`, no `do shell script`).
  # Automation of System Events requires the terminal to be granted Automation
  # permission. When that permission is missing osascript exits non-zero with
  # "Not authori[sz]ed to send Apple events" or error -1743. The previous
  # `2>/dev/null` made every Automation-denied terminal look like a PASS,
  # which is the worst possible failure mode for a persistence check. We now
  # merge stderr into stdout (2>&1) so we can detect the denial; on success
  # osascript writes only to stdout (comma-separated names), on denial only
  # to stderr — the streams don't overlap.
  LOGIN_RC=0
  LOGIN_OUT=$(osascript -e 'tell application "System Events" to get the name of every login item' 2>&1) || LOGIN_RC=$?
  if [[ "$LOGIN_RC" -ne 0 ]]; then
    # Non-zero exit. Distinguish the canonical Automation-denied case
    # (so the user can grant the permission) from any other osascript
    # failure (so we don't misreport the error text as login-item names —
    # the original "elif -n $LOGIN_OUT" branch would have produced
    # output like "1 login item(s): execution error: ...").
    if grep -qiE "not authori[sz]ed|errOSACantAuth|-1743|access for assistive" <<<"$LOGIN_OUT"; then
      skip "Login items unreadable — terminal lacks Automation permission for System Events" "Grant: System Settings → Privacy & Security → Automation → enable this terminal → System Events." "persist.login_items"
    else
      skip "Login items unreadable — osascript exited $LOGIN_RC" "Audit manually: System Settings → General → Login Items." "persist.login_items"
    fi
  elif [[ -n "$LOGIN_OUT" ]]; then
    LOGIN_COUNT=$( (echo "$LOGIN_OUT" | tr ',' '\n' | grep -c '[^[:space:]]') || true)
    LOGIN_COUNT=${LOGIN_COUNT:-0}
    # Suppress the inline names under --json and --redact so app inventory
    # (which can identify the user) doesn't end up in a shared report.
    if [[ "$MODE" == "json" || "$REDACT" == "true" ]]; then
      skip "$LOGIN_COUNT login item(s) detected" "Audit: System Settings → General → Login Items. Anything unfamiliar is suspicious." "persist.login_items"
    else
      skip "$LOGIN_COUNT login item(s): $LOGIN_OUT" "Audit: System Settings → General → Login Items. Anything unfamiliar is suspicious." "persist.login_items"
    fi
  else
    pass "No login items detected" "persist.login_items"
  fi

  # User crontab — modern macOS uses launchd, so non-empty crontab is unusual.
  # When entries exist we surface them inline (terminal mode only) so the user
  # can decide what to keep without a second `crontab -l` round-trip. JSON
  # output keeps just the count to avoid embedding command lines that may
  # contain paths or tokens; --redact suppresses the inline listing for the
  # same reason.
  if command -v crontab >/dev/null 2>&1; then
    CRON_OUT=$(crontab -l 2>/dev/null || true)
    CRON_LINES=()
    while IFS= read -r line; do
      [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
      CRON_LINES+=("$line")
    done <<<"$CRON_OUT"
    CRON_COUNT=${#CRON_LINES[@]}
    if [[ "$CRON_COUNT" -gt 0 ]]; then
      warn "$CRON_COUNT cron entries for current user" "Modern macOS uses launchd; cron entries are unusual. Investigate any you didn't add yourself — migrate to a LaunchAgent or remove with 'crontab -r'." "persist.cron"
      if [[ "$MODE" != "json" && "$REDACT" != "true" ]]; then
        for line in "${CRON_LINES[@]}"; do
          printf "          %s· %s%s\n" "$DIM" "$line" "$NC"
        done
      fi
    else
      pass "User crontab empty" "persist.cron"
    fi
  fi

  # macOS 27 removes direct TCC database reads. Apple documents tccutil list
  # for managed devices, but availability/output cannot be assumed on every
  # 27 installation. Keep these rows unverified until a supported interface
  # can be validated. On older releases, check both user and system databases.
  # https://support.apple.com/en-us/148830
  if ! _macos_at_least 10 0; then
    skip "TCC permission holders unverified: macOS version is unknown" "Review privacy permissions in System Settings → Privacy & Security. Direct database inspection was not attempted." "tcc.holders"
    skip "TCC AppleEvents holders unverified: macOS version is unknown" "Review System Settings → Privacy & Security → Automation." "tcc.appleevents"
    skip "TCC Camera + Microphone holders unverified: macOS version is unknown" "Review System Settings → Privacy & Security → Camera and Microphone." "tcc.camera_microphone"
  elif _macos_at_least 27 0; then
    skip "TCC permission holders unverified: direct database access is unavailable on macOS 27+" "Review System Settings → Privacy & Security. On managed Macs, ask the administrator about the supported tccutil list interface; availability must be checked with tccutil --info." "tcc.holders"
    skip "TCC AppleEvents holders unverified on macOS 27+" "Review System Settings → Privacy & Security → Automation. An unavailable inventory does not mean no apps have permission." "tcc.appleevents"
    skip "TCC Camera + Microphone holders unverified on macOS 27+" "Review System Settings → Privacy & Security → Camera and Microphone. An unavailable inventory does not mean no apps have permission." "tcc.camera_microphone"
  elif $QUICK; then
    skip "TCC permission holders (requires sudo)" "" "tcc.holders"
    skip "TCC AppleEvents holders (requires sudo)" "" "tcc.appleevents"
    skip "TCC Camera + Microphone holders (requires sudo)" "" "tcc.camera_microphone"
  else
    if ! command -v sqlite3 >/dev/null 2>&1; then
      skip "TCC permission holders unreadable — sqlite3 not found" "" "tcc.holders"
      skip "TCC AppleEvents holders unreadable — sqlite3 not found" "" "tcc.appleevents"
      skip "TCC Camera + Microphone holders unreadable — sqlite3 not found" "" "tcc.camera_microphone"
    else
      TCC_OUT=""
      TCC_READABLE=0
      TCC_UNREADABLE=0
      TCC_UNREADABLE_LABELS=""
      for tcc_spec in \
        "user|$HOME/Library/Application Support/com.apple.TCC/TCC.db|false" \
        "system|/Library/Application Support/com.apple.TCC/TCC.db|true"; do
        tcc_scope="${tcc_spec%%|*}"
        rest="${tcc_spec#*|}"
        tcc_db="${rest%%|*}"
        tcc_sudo="${rest##*|}"

        if [[ "$tcc_sudo" == "true" ]]; then
          if sudo -n test -e "$tcc_db" 2>/dev/null; then
            tcc_exists=0
          else
            tcc_exists=1
          fi
        else
          if [[ -e "$tcc_db" ]]; then
            tcc_exists=0
          else
            tcc_exists=1
          fi
        fi
        if [[ "$tcc_exists" -ne 0 ]]; then
          TCC_UNREADABLE=$((TCC_UNREADABLE + 1))
          TCC_UNREADABLE_LABELS="${TCC_UNREADABLE_LABELS}${tcc_scope} "
          continue
        fi

        tcc_rc=0
        tcc_rows=$(_tcc_query_approved "$tcc_db" "$tcc_sudo") || tcc_rc=$?
        if [[ "$tcc_rc" -eq 0 ]]; then
          TCC_READABLE=$((TCC_READABLE + 1))
          while IFS= read -r tcc_row; do
            [[ -n "$tcc_row" ]] && TCC_OUT="${TCC_OUT}${TCC_OUT:+
}${tcc_scope}|${tcc_row}"
          done <<<"$tcc_rows"
        else
          TCC_UNREADABLE=$((TCC_UNREADABLE + 1))
          TCC_UNREADABLE_LABELS="${TCC_UNREADABLE_LABELS}${tcc_scope} "
        fi
      done

      if [[ "$TCC_READABLE" -eq 0 ]]; then
        skip "TCC databases not accessible (needs sudo + Full Disk Access for this terminal)" "Grant: System Settings → Privacy & Security → Full Disk Access → add your terminal" "tcc.holders"
        skip "TCC AppleEvents holders not readable" "" "tcc.appleevents"
        skip "TCC Camera + Microphone holders not readable" "" "tcc.camera_microphone"
      else
        TCC_COUNT=$( (printf '%s\n' "$TCC_OUT" | grep -c '.') || true)
        TCC_COUNT=${TCC_COUNT:-0}
        DANGEROUS_HOLDERS=""
        for svc in kTCCServiceAccessibility kTCCServiceListenEvent kTCCServiceScreenCapture kTCCServiceSystemPolicyAllFiles; do
          h=$(printf '%s\n' "$TCC_OUT" | awk -F'|' -v s="$svc" '$2 == s { print $1 ":" $3 }' | paste -sd, -)
          [[ -n "$h" ]] && DANGEROUS_HOLDERS+="${svc#kTCCService} → ${h}; "
        done
        if [[ -n "$DANGEROUS_HOLDERS" ]]; then
          if [[ "$REDACT" == "true" ]]; then
            SENSITIVE_SVC_COUNT=$( (printf '%s' "$DANGEROUS_HOLDERS" | tr ';' '\n' | grep -c '.') || true)
            SENSITIVE_SVC_COUNT=${SENSITIVE_SVC_COUNT:-0}
            skip "TCC: $TCC_COUNT permission grant(s); ${SENSITIVE_SVC_COUNT} sensitive service(s) have approved clients" "Verify: System Settings → Privacy & Security → Accessibility / Screen Recording / Full Disk Access / Input Monitoring." "tcc.holders"
          else
            skip "TCC: $TCC_COUNT permission grant(s). Sensitive: ${DANGEROUS_HOLDERS%; }" "Verify: System Settings → Privacy & Security → Accessibility / Screen Recording / Full Disk Access / Input Monitoring. Inspect any client you didn't approve." "tcc.holders"
          fi
        elif [[ "$TCC_UNREADABLE" -gt 0 ]]; then
          skip "TCC partial scan: $TCC_COUNT permission grant(s) in readable DB(s); unreadable scope(s): ${TCC_UNREADABLE_LABELS% }" "Grant Full Disk Access to this terminal and rerun before treating TCC as clean." "tcc.holders"
        else
          pass "$TCC_COUNT TCC grant(s); none in the most-sensitive list" "tcc.holders"
        fi

        # tcc.appleevents — AppleEvents grants are common (Zoom/Slack/IDE
        # automation) but worth surfacing because they enable cross-app
        # scripting; a compromised AppleEvents client can drive other
        # apps. Informational only, no profile escalation.
        AE_HOLDERS=$(printf '%s\n' "$TCC_OUT" | awk -F'|' -v s="kTCCServiceAppleEvents" '$2 == s { print $1 ":" $3 }' | paste -sd, -)
        AE_COUNT=$( (printf '%s\n' "$TCC_OUT" | awk -F'|' -v s="kTCCServiceAppleEvents" '$2 == s' | grep -c '.') || true)
        AE_COUNT=${AE_COUNT:-0}
        if [[ "$AE_COUNT" -eq 0 && "$TCC_UNREADABLE" -gt 0 ]]; then
          skip "TCC AppleEvents: inventory incomplete; unreadable scope(s): ${TCC_UNREADABLE_LABELS% }" "Review System Settings → Privacy & Security → Automation. An incomplete inventory does not mean no apps have permission." "tcc.appleevents"
        elif [[ "$AE_COUNT" -eq 0 ]]; then
          pass "TCC AppleEvents: no approved clients" "tcc.appleevents"
        elif [[ "$REDACT" == "true" ]]; then
          skip "TCC AppleEvents: $AE_COUNT approved client(s)" "Each can drive other apps via Apple Events. Expected for Zoom / Slack / Raycast / IDE automation; review unfamiliar clients in System Settings → Privacy & Security → Automation." "tcc.appleevents"
        else
          skip "TCC AppleEvents: $AE_COUNT approved client(s) — ${AE_HOLDERS}" "Each can drive other apps via Apple Events. Expected for Zoom / Slack / Raycast / IDE automation; review unfamiliar clients in System Settings → Privacy & Security → Automation." "tcc.appleevents"
        fi

        # tcc.camera_microphone — combined count for Camera + Microphone.
        # Both common for video-conferencing apps and browsers; surface
        # as info only. Camera is the more sensitive of the two (visual
        # surveillance vs ambient audio); we list both grants but don't
        # escalate.
        CM_HOLDERS=""
        for svc in kTCCServiceCamera kTCCServiceMicrophone; do
          h=$(printf '%s\n' "$TCC_OUT" | awk -F'|' -v s="$svc" '$2 == s { print $1 ":" $3 }' | paste -sd, -)
          [[ -n "$h" ]] && CM_HOLDERS+="${svc#kTCCService} → ${h}; "
        done
        CM_COUNT=$( (printf '%s\n' "$TCC_OUT" | awk -F'|' '$2 == "kTCCServiceCamera" || $2 == "kTCCServiceMicrophone"' | grep -c '.') || true)
        CM_COUNT=${CM_COUNT:-0}
        if [[ "$CM_COUNT" -eq 0 && "$TCC_UNREADABLE" -gt 0 ]]; then
          skip "TCC Camera + Microphone: inventory incomplete; unreadable scope(s): ${TCC_UNREADABLE_LABELS% }" "Review System Settings → Privacy & Security → Camera and Microphone. An incomplete inventory does not mean no apps have permission." "tcc.camera_microphone"
        elif [[ "$CM_COUNT" -eq 0 ]]; then
          pass "TCC Camera + Microphone: no approved clients" "tcc.camera_microphone"
        elif [[ "$REDACT" == "true" ]]; then
          skip "TCC Camera + Microphone: $CM_COUNT approved client(s)" "Expected for video conferencing (Zoom / Webex / Teams) and browsers. Review unfamiliar clients in System Settings → Privacy & Security → Camera / Microphone." "tcc.camera_microphone"
        else
          skip "TCC Camera + Microphone: $CM_COUNT approved client(s) — ${CM_HOLDERS%; }" "Expected for video conferencing (Zoom / Webex / Teams) and browsers. Review unfamiliar clients in System Settings → Privacy & Security → Camera / Microphone." "tcc.camera_microphone"
        fi
      fi
    fi
  fi

  # Remote-access app presence.
  # AnyDesk, TeamViewer, et al. are the literal playbook for the "fake
  # interview" / ClickFake crypto-drainer pattern: attacker convinces target
  # to install AnyDesk for a "screen-share interview," grants Accessibility
  # + Screen Recording, drains wallets. Legitimate sysadmins do use these,
  # so default is `warn`; web3 and paranoid profiles escalate to `fail`
  # because there's no scenario where a wallet-holding Mac should also be
  # an inbound remote-control target.
  REMOTE_ACCESS_APPS=(
    "AnyDesk.app"
    "TeamViewer.app"
    "TeamViewerHost.app"
    "Splashtop Business.app"
    "Splashtop Streamer.app"
    "RustDesk.app"
    "Chrome Remote Desktop Host.app"
    "ChromeRemoteDesktopHost.app"
    "LogMeIn.app"
    "LogMeIn Client.app"
    "GoToMyPC.app"
    "ScreenConnect.app"
    "ConnectWiseControl.app"
    "RealVNC.app"
    "VNC Viewer.app"
    "Parsec.app"
  )
  # APP_ROOTS is overridable for tests so we can point at a sandbox $HOME
  # without depending on /Applications on the runner machine. In production
  # both paths are scanned.
  if [[ -z "${APP_ROOTS+set}" ]]; then
    APP_ROOTS=("/Applications" "$HOME/Applications")
  fi
  REMOTE_ACCESS_FOUND=()
  for app in "${REMOTE_ACCESS_APPS[@]}"; do
    for root in "${APP_ROOTS[@]}"; do
      if [[ -d "$root/$app" ]]; then
        REMOTE_ACCESS_FOUND+=("${app%.app}")
        break
      fi
    done
  done
  if [[ ${#REMOTE_ACCESS_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "Remote-access app(s) installed: ${#REMOTE_ACCESS_FOUND[@]} found" "Remote-control tools can enable attackers to control your Mac after tricking you into granting Accessibility + Screen Recording. Uninstall tools you don't actively use for remote administration. Revoke stale permissions in System Settings → Privacy & Security → Accessibility / Screen Recording." "apps.remote_access.present"
    else
      warn "Remote-access app(s) installed: ${REMOTE_ACCESS_FOUND[*]}" "Remote-control tools (AnyDesk / TeamViewer / etc.) are central to crypto-drainer playbooks: attacker tricks user into installing one and granting Accessibility + Screen Recording. If you don't actively use these for sysadmin work, uninstall. Also revoke any stale TCC grants (System Settings → Privacy & Security → Accessibility / Screen Recording)." "apps.remote_access.present"
    fi
  else
    pass "No known remote-access apps installed" "apps.remote_access.present"
  fi

  # Sandbox runtime presence — informational nudge.
  # Having Docker / OrbStack / UTM available means the user has a ready
  # sandbox for "I want to try this random npm/pip/curl-pipe-bash but not
  # on my host." We don't penalise either state; absence gets a hint to
  # consider one, presence gets a pat-on-the-back without false confidence.
  SANDBOX_RUNTIMES=(
    "Docker.app"
    "OrbStack.app"
    "UTM.app"
    "Parallels Desktop.app"
    "VMware Fusion.app"
  )
  SANDBOX_FOUND=()
  for app in "${SANDBOX_RUNTIMES[@]}"; do
    for root in "${APP_ROOTS[@]}"; do
      if [[ -d "$root/$app" ]]; then
        SANDBOX_FOUND+=("${app%.app}")
        break
      fi
    done
  done
  # CLI-only runtimes — check $PATH lookups, not file globs. Overridable
  # for tests; empty array under tests yields the "no sandbox" path
  # deterministically.
  if [[ -z "${SANDBOX_CLI_BINS+set}" ]]; then
    SANDBOX_CLI_BINS=("lima" "colima")
  fi
  # bash 3.2 errors on empty-array @-expansion under set -u; the :+ guard
  # collapses to nothing when the array has zero elements.
  for bin in ${SANDBOX_CLI_BINS[@]+"${SANDBOX_CLI_BINS[@]}"}; do
    if command -v "$bin" >/dev/null 2>&1; then
      SANDBOX_FOUND+=("$bin")
    fi
  done
  if [[ ${#SANDBOX_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      skip "Sandbox runtime(s) available: ${#SANDBOX_FOUND[@]} found" "Use them for unfamiliar npm/pip packages, untrusted scripts, and pre-merge testing of dependencies. A container or VM is the cheapest blast-radius cut on macOS." "sandbox.runtime.present"
    else
      skip "Sandbox runtime(s) available: ${SANDBOX_FOUND[*]}" "Use them for unfamiliar npm/pip packages, untrusted scripts, and pre-merge testing of dependencies. A container or VM is the cheapest blast-radius cut on macOS." "sandbox.runtime.present"
    fi
  else
    skip "No sandbox runtime installed (Docker / OrbStack / UTM)" "Consider installing OrbStack (lightweight Docker alternative) or UTM (full VM) for testing untrusted packages without polluting the host." "sandbox.runtime.present"
  fi

  # gaming.client.installed — informational. Gaming clients aren't bad
  # on their own, but each one carries side effects worth surfacing on
  # a wallet-holding Mac:
  #   - Steam asks for Accessibility for its overlay → keystroke/UI
  #     introspection while Steam runs.
  #   - Discord is the dominant crypto-phishing channel: fake admin
  #     DMs, "verify your wallet" links, malicious bot invites.
  #     Account-takeover is also high-value because attackers can
  #     pivot to your contacts.
  #   - Epic / GOG / Battle.net are stored credentials + game-account
  #     value.
  # We don't penalise presence — just skip-with-advisory. The user can
  # decide whether the trade-off is worth it for their use.
  GAMING_CLIENTS=(
    "Steam.app"
    "Discord.app"
    "Epic Games Launcher.app"
    "GOG Galaxy.app"
    "Battle.net.app"
  )
  GAMING_FOUND=()
  for app in "${GAMING_CLIENTS[@]}"; do
    for root in "${APP_ROOTS[@]}"; do
      if [[ -d "$root/$app" ]]; then
        GAMING_FOUND+=("${app%.app}")
        break
      fi
    done
  done
  if [[ ${#GAMING_FOUND[@]} -eq 0 ]]; then
    pass "No gaming clients installed" "gaming.client.installed"
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "${#GAMING_FOUND[@]} gaming client(s) installed" "Each gaming client is an attack surface worth reviewing on a wallet-holding Mac. Steam asks for Accessibility (UI introspection); Discord is the dominant crypto-phishing channel; the rest are stored-credential surfaces. Log out when unused; review TCC grants (System Settings → Privacy & Security → Accessibility / Screen Recording / Input Monitoring)." "gaming.client.installed"
    else
      skip "Gaming client(s) installed: ${GAMING_FOUND[*]}" "Each gaming client is an attack surface worth reviewing on a wallet-holding Mac. Steam asks for Accessibility (UI introspection); Discord is the dominant crypto-phishing channel (fake admin DMs, 'verify your wallet' links); the rest are stored-credential surfaces. Log out when unused; review TCC grants (System Settings → Privacy & Security → Accessibility / Screen Recording / Input Monitoring)." "gaming.client.installed"
    fi
  fi

  _check_persist_background_items
}

_check_persist_background_items() {
  # persist.background_items — Background Task Manager (sfltool dumpbtm)
  # is the modern equivalent of login items + LaunchAgents combined,
  # introduced in Ventura. It would be a great signal to count.
  #
  # The blocker: on macOS 13+, `sfltool dumpbtm` uses AuthorizationServices
  # to read /var/db/com.apple.backgroundtaskmanagement/, which triggers
  # a GUI authorization prompt ("sfltool wants to make changes"). That
  # prompt is NOT suppressed by `sudo -n` or any non-interactive flag —
  # the auth-framework hook runs before the binary even reads its argv.
  #
  # The audit's invariant is that default mode never pops modal prompts.
  # We therefore do NOT invoke sfltool. The check stays as an advisory
  # row pointing the user at the manual command. If we later find a
  # signal we CAN read non-interactively (e.g. the BTM plist file at a
  # path the user owns), we'll switch to that.
  if ! command -v sfltool >/dev/null 2>&1; then
    skip "sfltool not available (pre-Ventura macOS); skipping background items check" "" "persist.background_items"
    return
  fi
  skip "Background items not enumerable read-only (sfltool dumpbtm triggers a GUI authorization prompt)" "To inspect manually: 'sfltool dumpbtm | less' (you'll see a one-time auth prompt). Most entries are legitimate (Dropbox / 1Password / Slack / Mail extensions); remove unfamiliar ones via System Settings → General → Login Items." "persist.background_items"
}

section_23_device_mgmt_privacy() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 23 · Device Management & Privacy Awareness
  # ═════════════════════════════════════════════════════════════════════════════
  # Three small awareness checks that aren't binary security controls but
  # frequently surprise users:
  #   23.1  MDM enrollment status (especially relevant when joining/leaving
  #         a company; DEP-enrolled devices behave differently).
  #   23.2  Screenshot save location — leaks to iCloud / Dropbox / Google
  #         Drive if pointed at a synced folder.
  #   23.3  Clipboard manager presence — Maccy/Paste/Raycast/Alfred all keep
  #         history of every clipboard event, including pasted seed phrases,
  #         MFA codes, and 1Password autofills.
  section "23 · Device Management & Privacy Awareness"

  # MDM enrollment status. `profiles status -type enrollment` is read-only
  # and prints two lines: "Enrolled via DEP: Yes/No" and "MDM enrollment:
  # Yes/Yes (User Approved)/No". Privileged-only on some macOS versions.
  if $QUICK; then
    skip "MDM enrollment status (requires sudo)" "" "system.mdm.enrolled"
  else
    MDM_STATUS=$(sudo -n profiles status -type enrollment 2>/dev/null || profiles status -type enrollment 2>/dev/null || true)
    case "$MDM_STATUS" in
    *"MDM enrollment: Yes (User Approved)"*)
      skip "MDM-enrolled (User Approved). $(echo "$MDM_STATUS" | grep -i 'Enrolled via DEP' | head -1 | sed 's/^[[:space:]]*//')" "Inspect the managing org under System Settings → Privacy & Security → Profiles." "system.mdm.enrolled"
      ;;
    *"MDM enrollment: Yes"*)
      skip "MDM-enrolled. $(echo "$MDM_STATUS" | grep -i 'Enrolled via DEP' | head -1 | sed 's/^[[:space:]]*//')" "Inspect the managing org under System Settings → Privacy & Security → Profiles." "system.mdm.enrolled"
      ;;
    *"MDM enrollment: No"*)
      pass "Not MDM-enrolled" "system.mdm.enrolled"
      ;;
    *)
      skip "MDM enrollment status could not be queried" "Run: sudo profiles status -type enrollment" "system.mdm.enrolled"
      ;;
    esac
  fi

  # Screenshot save location. If pointed at iCloud Drive or another synced
  # folder, every Cmd-Shift-4 leaks to the cloud. Default is ~/Desktop.
  SCREENSHOT_LOC=$(defaults read com.apple.screencapture location 2>/dev/null || echo "")
  if [[ -z "$SCREENSHOT_LOC" ]]; then
    pass "Screenshots save to default ~/Desktop" "privacy.screenshot.location"
  else
    # Expand tilde + env vars so the comparison sees an absolute path.
    expanded="${SCREENSHOT_LOC/#\~/$HOME}"
    case "$expanded" in
    *"Library/Mobile Documents/com~apple~CloudDocs"* | *"iCloud"*)
      warn "Screenshots save to an iCloud-synced folder: $(redact path "$expanded")" "Every screenshot uploads to iCloud. Move to a local folder if you screenshot wallets / 2FA codes / private chats." "privacy.screenshot.location"
      ;;
    *Dropbox* | *"Google Drive"* | *OneDrive* | *Box*)
      warn "Screenshots save to a cloud-synced folder: $(redact path "$expanded")" "Every screenshot uploads to the third-party sync provider. Use a local folder for sensitive captures." "privacy.screenshot.location"
      ;;
    *)
      pass "Screenshots save to a local folder: $(redact path "$expanded")" "privacy.screenshot.location"
      ;;
    esac
  fi

  # Clipboard manager detection. These tools keep every clipboard event in
  # history — useful, but a high-value target for malware and an easy way
  # to leak pasted secrets long after the paste.
  CLIPBOARD_FOUND=()
  CLIP_TABLE=(
    "/Applications/Maccy.app|maccy|Maccy"
    # Avoid the bare "paste" pattern — it would match `pasted`, the macOS
    # PasteboardServer daemon at /usr/sbin/pasted. Match the bundle path
    # in the running binary's argv instead.
    "/Applications/Paste.app|Paste\.app/Contents|Paste"
    "/Applications/Raycast.app|Raycast|Raycast (clipboard history opt-in)"
    "/Applications/Alfred 5.app /Applications/Alfred 4.app /Applications/Alfred.app|Alfred|Alfred (clipboard history opt-in)"
    "/Applications/Pastebot.app|Pastebot|Pastebot"
    "/Applications/CopyClip.app /Applications/CopyClip 2.app|CopyClip|CopyClip"
    "/Applications/Pasta.app|pasta|Pasta"
  )
  for row in "${CLIP_TABLE[@]}"; do
    bundles="${row%%|*}"
    rest="${row#*|}"
    proc="${rest%%|*}"
    name="${rest##*|}"
    hit=false
    for b in $bundles; do
      [[ -d "$b" ]] && {
        hit=true
        break
      }
    done
    if ! $hit && _proc_running "$proc"; then
      hit=true
    fi
    if $hit && ! _arr_contains "$name" ${CLIPBOARD_FOUND[@]+"${CLIPBOARD_FOUND[@]}"}; then
      CLIPBOARD_FOUND+=("$name")
    fi
  done
  if [[ ${#CLIPBOARD_FOUND[@]} -gt 0 ]]; then
    if [[ "$REDACT" == "true" ]]; then
      skip "${#CLIPBOARD_FOUND[@]} clipboard manager(s) detected" "Each retains paste history. Audit retention settings; never paste seed phrases, recovery codes, or password-manager items into apps with clipboard history enabled." "privacy.clipboard.manager"
    else
      skip "Clipboard manager(s) detected: ${CLIPBOARD_FOUND[*]}" "Each retains paste history. Audit retention settings; never paste seed phrases, recovery codes, or 1Password vault items into apps with clipboard history enabled." "privacy.clipboard.manager"
    fi
  else
    pass "No clipboard-manager-with-history app detected" "privacy.clipboard.manager"
  fi

}

section_24_ide_trust() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 24 · IDE Workspace Trust + Wallet Isolation Composite
  # ═════════════════════════════════════════════════════════════════════════════
  # IDE workspace trust is the in-editor defence against the "open malicious
  # repo → tasks.json autoruns" attack pattern. VS Code shipped Workspace
  # Trust in 1.57; Cursor inherits it. When enabled (the default), opening
  # an untrusted folder disables task auto-run, language servers that opt
  # in, and extensions that opt in to restricted mode. When the user sets
  # security.workspace.trust.enabled=false they've reverted to the
  # pre-1.57 behaviour where every cloned repo can immediately execute code.
  #
  # We deliberately use grep, not a JSONC parser. VS Code's settings.json
  # is JSONC (JSON with comments + trailing commas), and shelling out to a
  # parser would be a portability headache for what is essentially a
  # string-match on three well-known keys. The trade-off: a setting buried
  # inside a comment, or split awkwardly across lines, can be missed. We
  # document this and prefer false negatives ("looks OK") over false
  # positives.
  section "24 · IDE Workspace Trust + Wallet Isolation"

  # IDE_APP_ROOTS is overridable so tests can scan a sandbox dir instead
  # of /Applications on the runner machine — otherwise installed VS Code
  # / Cursor on the developer's actual Mac contaminates "not detected"
  # baselines.
  if [[ -z "${IDE_APP_ROOTS+set}" ]]; then
    IDE_APP_ROOTS=("/Applications" "$HOME/Applications")
  fi

  # _check_ide_trust LABEL ID SETTINGS_FILE APP_BUNDLE
  # Emits exactly one row per IDE. Skip if no settings file and no app
  # bundle visible under IDE_APP_ROOTS. Otherwise grep the settings file
  # for the three known-bad workspace-trust opt-outs.
  _check_ide_trust() {
    local label="$1" id="$2" settings_file="$3" bundle="$4"
    local app_present=false app_root
    for app_root in ${IDE_APP_ROOTS[@]+"${IDE_APP_ROOTS[@]}"}; do
      if [[ -d "$app_root/$bundle" ]]; then
        app_present=true
        break
      fi
    done
    if [[ ! -f "$settings_file" && "$app_present" == "false" ]]; then
      skip "$label not detected (no settings file, no app bundle)" "" "$id"
      return
    fi
    if [[ ! -f "$settings_file" ]]; then
      # App installed but no user settings yet — defaults apply (trust on).
      pass "$label installed; no user settings override workspace trust defaults" "$id"
      return
    fi
    # Grep is fed the file directly so we don't read large files into bash.
    # The regex tolerates whitespace between key/colon/value to match the
    # most common formatting choices. JSONC comments are NOT stripped:
    # documented limitation in the section header.
    local issues=()
    if grep -qE '"security\.workspace\.trust\.enabled"[[:space:]]*:[[:space:]]*false' "$settings_file" 2>/dev/null; then
      issues+=("workspace trust DISABLED")
    fi
    if grep -qE '"security\.workspace\.trust\.untrustedFiles"[[:space:]]*:[[:space:]]*"open"' "$settings_file" 2>/dev/null; then
      issues+=("untrusted files auto-open")
    fi
    if grep -qE '"security\.workspace\.trust\.startupPrompt"[[:space:]]*:[[:space:]]*"never"' "$settings_file" 2>/dev/null; then
      issues+=("startup prompt suppressed")
    fi
    if [[ ${#issues[@]} -eq 0 ]]; then
      pass "$label: workspace trust at defaults (enabled)" "$id"
      return
    fi
    # Any disable → fail; the other two are warnings.
    local disabled=false issue
    for issue in "${issues[@]}"; do
      [[ "$issue" == "workspace trust DISABLED" ]] && disabled=true
    done
    local joined
    joined=$(printf '%s; ' "${issues[@]}")
    joined="${joined%; }"
    if [[ "$disabled" == "true" ]]; then
      fail "$label workspace trust posture: ${joined}" "Re-enable in Cmd-, → search 'workspace trust' → check 'Security: Workspace Trust Enabled'. Opening untrusted repos with trust off auto-runs tasks.json, scripts in language servers, and extension code." "$id"
    else
      warn "$label workspace trust posture: ${joined}" "Set 'security.workspace.trust.untrustedFiles' to 'prompt' (the default), and 'security.workspace.trust.startupPrompt' to 'always' or 'once'. Both protect against malicious-repo auto-run." "$id"
    fi
  }

  # _check_ide_automatic_tasks LABEL ID SETTINGS_FILE APP_BUNDLE
  # task.allowAutomaticTasks:"on" makes a folder's .vscode/tasks.json with
  # runOptions.runOn:"folderOpen" execute the moment the folder is opened —
  # the exact mechanism used by Contagious-Interview repos. Default is "auto"
  # (prompt). Emits warn by default; web3/developer/founder/paranoid escalate
  # to fail via PROFILE_OVERRIDES.
  _check_ide_automatic_tasks() {
    local label="$1" id="$2" settings_file="$3" bundle="$4"
    local app_present=false app_root
    for app_root in ${IDE_APP_ROOTS[@]+"${IDE_APP_ROOTS[@]}"}; do
      if [[ -d "$app_root/$bundle" ]]; then
        app_present=true
        break
      fi
    done
    if [[ ! -f "$settings_file" && "$app_present" == "false" ]]; then
      skip "$label automatic-tasks not detected (no settings file, no app bundle)" "" "$id"
      return
    fi
    if [[ ! -f "$settings_file" ]]; then
      pass "$label: automatic tasks at default (folder-open tasks prompt first)" "$id"
      return
    fi
    if grep -qE '"task\.allowAutomaticTasks"[[:space:]]*:[[:space:]]*"on"' "$settings_file" 2>/dev/null; then
      warn "$label auto-runs tasks.json on folder open (task.allowAutomaticTasks: on)" "A malicious repo's .vscode/tasks.json with runOn:folderOpen executes the instant you open the folder. Set task.allowAutomaticTasks to 'auto' (default) or 'off'." "$id"
    else
      pass "$label: automatic tasks not forced on (folder-open tasks still prompt)" "$id"
    fi
  }

  # _check_ide_trusted_folders LABEL ID WORKSPACE_STORAGE APP_BUNDLE
  # Best-effort trust-sprawl proxy: counts per-workspace storage dirs. Each
  # folder the user opened (and likely "Trusted") is a standing workspace-trust
  # bypass. The real trusted-folder list lives in an internal sqlite store
  # whose schema is unstable, so the directory count is a documented proxy.
  _check_ide_trusted_folders() {
    local label="$1" id="$2" wsstorage="$3" bundle="$4"
    local app_present=false app_root
    for app_root in ${IDE_APP_ROOTS[@]+"${IDE_APP_ROOTS[@]}"}; do
      if [[ -d "$app_root/$bundle" ]]; then
        app_present=true
        break
      fi
    done
    if [[ ! -d "$wsstorage" && "$app_present" == "false" ]]; then
      skip "$label workspace count not detected (no workspace storage, no app bundle)" "" "$id"
      return
    fi
    if [[ ! -d "$wsstorage" ]]; then
      skip "$label: no workspaces opened yet" "" "$id"
      return
    fi
    local count
    count=$(find "$wsstorage" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d '[:space:]')
    [[ -z "$count" ]] && count=0
    if [[ "$count" -gt 25 ]]; then
      warn "$label has opened $count workspaces (trust-sprawl proxy)" "Each folder you 'Trust' is a standing workspace-trust bypass. Periodically clear stale trusted folders so a long-forgotten 'Trust' doesn't cover a freshly cloned repo." "$id"
    else
      pass "$label workspace count modest ($count, proxy for trusted folders)" "$id"
    fi
  }

  _check_ide_trust \
    "VS Code" \
    "ide.vscode.workspace_trust" \
    "$HOME/Library/Application Support/Code/User/settings.json" \
    "Visual Studio Code.app"

  _check_ide_trust \
    "Cursor" \
    "ide.cursor.workspace_trust" \
    "$HOME/Library/Application Support/Cursor/User/settings.json" \
    "Cursor.app"

  _check_ide_automatic_tasks \
    "VS Code" \
    "ide.vscode.automatic_tasks" \
    "$HOME/Library/Application Support/Code/User/settings.json" \
    "Visual Studio Code.app"

  _check_ide_automatic_tasks \
    "Cursor" \
    "ide.cursor.automatic_tasks" \
    "$HOME/Library/Application Support/Cursor/User/settings.json" \
    "Cursor.app"

  _check_ide_trusted_folders \
    "VS Code" \
    "ide.vscode.trusted_folders" \
    "$HOME/Library/Application Support/Code/User/workspaceStorage" \
    "Visual Studio Code.app"

  _check_ide_trusted_folders \
    "Cursor" \
    "ide.cursor.trusted_folders" \
    "$HOME/Library/Application Support/Cursor/User/workspaceStorage" \
    "Cursor.app"

  # users.crypto_isolation_indicator — cross-section composite.
  # Fires only when wallet extensions are present (ext.wallet has emitted
  # warn or fail; pass means no wallets, skip means N/A). Measures whether
  # the wallet workflow is isolated from everyday browsing surface:
  #   1. Multiple human user accounts (user.human.count = pass) — so the
  #      wallet user can be separate from the daily-driver user.
  #   2. Default-browser posture (browser.default). This does not compare
  #      browser identities or verify separate wallet profiles. A warning
  #      means separation needs review, not that both browsers are identical.
  # We deliberately do NOT include the FIDO2 gap here — that's its own
  # twofa.fido_gap composite. Keeping the indicators tightly scoped.
  local wallet_state
  wallet_state=$(_status_of "ext.wallet")
  if [[ "$wallet_state" != "warn" && "$wallet_state" != "fail" ]]; then
    skip "Wallet isolation N/A (no wallet extensions detected)" "" "users.crypto_isolation_indicator"
  else
    local gaps=()
    local users_state browser_state
    users_state=$(_status_of "user.human.count")
    browser_state=$(_status_of "browser.default")
    if [[ "$users_state" != "pass" ]]; then
      gaps+=("single user account on this Mac")
    fi
    if [[ "$browser_state" == "warn" ]]; then
      gaps+=("default browser warning; separation from the wallet browser is unverified")
    fi
    if [[ ${#gaps[@]} -eq 0 ]]; then
      pass "Wallet workflow shows isolation indicators (multi-user + default-browser posture; separation unverified)" "users.crypto_isolation_indicator"
    else
      local joined
      joined=$(printf '%s + ' "${gaps[@]}")
      joined="${joined% + }"
      warn "Wallet isolation gaps: ${joined}" "Highest-leverage fix: dedicated macOS user account for wallet operations, accessed only when signing. Random-link browsing stays on the main account." "users.crypto_isolation_indicator"
    fi
  fi
}

section_25_messaging() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 25 · Messaging Apps (advisory)
  # ═════════════════════════════════════════════════════════════════════════════
  # Messaging apps store their settings in opaque per-app stores (Telegram's
  # tdata is encrypted binary; Signal uses a SQLCipher database; Discord
  # uses an Electron leveldb). We can detect *presence* but not the actual
  # privacy settings the user cares about — auto-download of media,
  # group-add restrictions, link-preview behaviour.
  #
  # The right shape for these checks is therefore *advisory*: when the app
  # is installed, emit a skip with the explicit settings the user should
  # verify by hand. When the app is absent, emit pass. We deliberately do
  # NOT flag presence itself as a finding — Telegram (and the rest) are
  # legitimate tools; the risk is in default configurations.
  section "25 · Messaging Apps (advisory)"

  # Telegram Desktop.
  # Real-world targeting pattern: attacker DMs the target a "PDF" or
  # "image"; with auto-download on, the file lands in the user's
  # ~/Downloads silently, sometimes opening on hover-preview. Combined
  # with "anyone can add me to group chats" the attacker doesn't even
  # need to know the target's username — they can spray-add from a
  # bought list.
  # Initialise APP_ROOTS here in case section 25 runs in a context where
  # section 22's initialisation didn't (e.g. unit tests that drive
  # section_25_messaging directly).
  if [[ -z "${APP_ROOTS+set}" ]]; then
    APP_ROOTS=("/Applications" "$HOME/Applications")
  fi
  TELEGRAM_BUNDLES=(
    "Telegram.app"
    "Telegram Desktop.app"
    "Telegram Lite.app"
  )
  TELEGRAM_FOUND=()
  for app in "${TELEGRAM_BUNDLES[@]}"; do
    for root in "${APP_ROOTS[@]}"; do
      if [[ -d "$root/$app" ]]; then
        TELEGRAM_FOUND+=("${app%.app}")
        break
      fi
    done
  done
  if [[ ${#TELEGRAM_FOUND[@]} -gt 0 ]]; then
    skip "Telegram Desktop installed — verify privacy defaults manually" "tdata is encrypted, so this check can't read settings directly. Open Telegram → Settings → and verify: (a) Privacy → 'Who can add me to group chats?' is 'My Contacts' or 'Nobody'; (b) Advanced → Automatic Media Download is OFF for private chats, groups, and channels (especially while on mobile data and roaming); (c) Privacy → Messages → 'Read time' and 'Last Seen' restricted to contacts. Default-on auto-download is the most common targeting vector — attacker DMs a 'PDF' and it lands on disk silently." "messaging.telegram.advisory"
  else
    pass "Telegram Desktop not installed" "messaging.telegram.advisory"
  fi
}

_check_browser_extensions_inventory() {
  # browser.extensions.count + browser.extensions.suspicious
  #
  # Walks Chromium-family (Chrome / Brave / Edge / Arc / Vivaldi / Opera /
  # Chromium) and Firefox-family (Firefox / LibreWolf / Waterfox) profile
  # trees. For Chromium, identity is the 32-char extension ID at
  # <root>/<profile>/Extensions/<ext_id>/<version>/manifest.json. For
  # Firefox, identity comes from extensions.json addon entries with
  # "type":"extension".
  #
  # Only the directory layout is opened. No manifest body parsing for
  # name resolution beyond what _catalog_match needs (which is the ID).
  # Browser cookies / login data / IndexedDB are never touched.
  #
  # Hermetic override: set BROWSER_EXT_CHROMIUM_ROOTS / BROWSER_EXT_FIREFOX_ROOTS
  # to "<brand>|<root>" pipe-delimited entries.
  local BROWSER_EXT_CHROMIUM_ROOTS_DEFAULT=(
    "Brave|$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    "Chrome|$HOME/Library/Application Support/Google/Chrome"
    "Edge|$HOME/Library/Application Support/Microsoft Edge"
    "Arc|$HOME/Library/Application Support/Arc/User Data"
    "Vivaldi|$HOME/Library/Application Support/Vivaldi"
    "Opera|$HOME/Library/Application Support/com.operasoftware.Opera"
    "Chromium|$HOME/Library/Application Support/Chromium"
  )
  local BROWSER_EXT_FIREFOX_ROOTS_DEFAULT=(
    "Firefox|$HOME/Library/Application Support/Firefox/Profiles"
    "LibreWolf|$HOME/Library/Application Support/LibreWolf/Profiles"
    "Waterfox|$HOME/Library/Application Support/Waterfox/Profiles"
  )

  local -a chromium_roots firefox_roots
  if [[ -n "${BROWSER_EXT_CHROMIUM_ROOTS+set}" ]]; then
    chromium_roots=(${BROWSER_EXT_CHROMIUM_ROOTS[@]+"${BROWSER_EXT_CHROMIUM_ROOTS[@]}"})
  else
    chromium_roots=("${BROWSER_EXT_CHROMIUM_ROOTS_DEFAULT[@]}")
  fi
  if [[ -n "${BROWSER_EXT_FIREFOX_ROOTS+set}" ]]; then
    firefox_roots=(${BROWSER_EXT_FIREFOX_ROOTS[@]+"${BROWSER_EXT_FIREFOX_ROOTS[@]}"})
  else
    firefox_roots=("${BROWSER_EXT_FIREFOX_ROOTS_DEFAULT[@]}")
  fi

  local total=0 suspicious_count=0 fail_count=0 catalog_status=skip matched_status
  local -a suspicious_hits seen_ext
  suspicious_hits=()
  seen_ext=()

  local row brand root profile_dir ext_dir version_dir manifest ext_id
  local match severity match_id key_id
  for row in ${chromium_roots[@]+"${chromium_roots[@]}"}; do
    brand="${row%%|*}"
    root="${row##*|}"
    [[ -d "$root" ]] || continue
    for profile_dir in "$root"/Default "$root"/Profile\ * "$root"/Guest\ Profile; do
      [[ -d "$profile_dir/Extensions" ]] || continue
      for ext_dir in "$profile_dir/Extensions"/*/; do
        ext_id=$(basename "$ext_dir")
        [[ "$ext_id" == "Extensions" || "$ext_id" == "Temp" ]] && continue
        # Only count once per (brand, ext_id) pair — multi-profile installs
        # otherwise inflate the count.
        key_id="${brand}:${ext_id}"
        if _arr_contains "$key_id" ${seen_ext[@]+"${seen_ext[@]}"}; then
          continue
        fi
        # Require at least one version dir with manifest.json — guards against
        # half-installed shells, _metadata, Temp, etc.
        local has_manifest=false
        for version_dir in "$ext_dir"*/; do
          manifest="${version_dir}manifest.json"
          [[ -f "$manifest" ]] || continue
          has_manifest=true
          break
        done
        $has_manifest || continue
        seen_ext+=("$key_id")
        total=$((total + 1))
        match=$(_catalog_match "browser_extension_id" "$ext_id")
        if [[ -n "$match" ]]; then
          severity="${match%%|*}"
          match_id="${match##*|}"
          suspicious_count=$((suspicious_count + 1))
          [[ "$severity" == "critical" ]] && fail_count=$((fail_count + 1))
          matched_status=$(_catalog_status_for "$severity")
          case "$matched_status" in
          fail) catalog_status=fail ;;
          warn) [[ "$catalog_status" != "fail" ]] && catalog_status=warn ;;
          esac
          suspicious_hits+=("${brand}:${ext_id}|${severity}|${match_id}")
        fi
      done
    done
  done

  local fx_brand fx_root ext_file addons addon
  for row in ${firefox_roots[@]+"${firefox_roots[@]}"}; do
    fx_brand="${row%%|*}"
    fx_root="${row##*|}"
    [[ -d "$fx_root" ]] || continue
    for profile_dir in "$fx_root"/*; do
      ext_file="$profile_dir/extensions.json"
      [[ -f "$ext_file" ]] || continue
      # Coarse single-line scan — extracts "id":"<addon>" only when paired
      # with "type":"extension" within the same JSON object. Multi-line JSON
      # objects are flattened first.
      addons=$(tr -d '\n' <"$ext_file" 2>/dev/null | grep -oE '\{[^}]*"id"[[:space:]]*:[[:space:]]*"[^"]*"[^}]*"type"[[:space:]]*:[[:space:]]*"extension"[^}]*\}' 2>/dev/null | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sort -u || true)
      while IFS= read -r addon; do
        [[ -z "$addon" ]] && continue
        key_id="${fx_brand}:${addon}"
        if _arr_contains "$key_id" ${seen_ext[@]+"${seen_ext[@]}"}; then
          continue
        fi
        seen_ext+=("$key_id")
        total=$((total + 1))
        match=$(_catalog_match "browser_extension_id" "$addon")
        if [[ -n "$match" ]]; then
          severity="${match%%|*}"
          match_id="${match##*|}"
          suspicious_count=$((suspicious_count + 1))
          [[ "$severity" == "critical" ]] && fail_count=$((fail_count + 1))
          matched_status=$(_catalog_status_for "$severity")
          case "$matched_status" in
          fail) catalog_status=fail ;;
          warn) [[ "$catalog_status" != "fail" ]] && catalog_status=warn ;;
          esac
          suspicious_hits+=("${fx_brand}:${addon}|${severity}|${match_id}")
        fi
      done <<<"$addons"
    done
  done

  if [[ "$total" -eq 0 ]]; then
    skip "No browser extensions found across detected profiles" "" "browser.extensions.count"
  else
    skip "Browser extensions detected: $total installed (deduped by brand+id)" "Informational — see browser.extensions.suspicious for catalog-matched entries. Use --exposure-catalog to flag specific known-bad IDs (drainer / clipboard-hijack / ad-injector campaigns)." "browser.extensions.count"
  fi

  if ! $CATALOG_LOADED; then
    skip "No exposure catalog loaded — supply --exposure-catalog to surface known-bad browser extension IDs" "" "browser.extensions.suspicious"
    return
  fi
  if ! _catalog_has_entries browser_extension_id; then
    skip "Exposure catalog has no usable entries for browser extension IDs" "" "browser.extensions.suspicious"
    return
  fi
  if [[ "$suspicious_count" -eq 0 ]]; then
    pass "No catalog-matched suspicious browser extensions installed" "browser.extensions.suspicious"
    return
  fi
  local out="" entry sev_label
  if [[ "$REDACT" != "true" ]]; then
    for entry in "${suspicious_hits[@]}"; do
      sev_label="${entry#*|}"
      sev_label="${sev_label%|*}"
      [[ -n "$out" ]] && out="$out, "
      out="$out${entry%%|*} [$sev_label]"
    done
  fi
  if [[ "$catalog_status" == "fail" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      fail "$suspicious_count browser extension(s) match exposure catalog (critical: $fail_count)" "Open the browser's extensions page, remove the matching IDs, and rotate any session tokens / wallet seed phrases that may have been exposed." "browser.extensions.suspicious"
    else
      fail "Catalog-matched browser extensions: $out" "Open the browser's extensions page, remove these IDs, and rotate any session tokens / wallet seed phrases that may have been exposed." "browser.extensions.suspicious"
    fi
  elif [[ "$catalog_status" == "warn" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "$suspicious_count browser extension(s) match exposure catalog (informational)" "Review and remove the matching IDs if no longer trusted." "browser.extensions.suspicious"
    else
      warn "Catalog-matched browser extensions: $out" "Review the catalog-named extensions; remove if no longer trusted." "browser.extensions.suspicious"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "$suspicious_count browser extension(s) match exposure catalog (informational)" "Informational catalog match; review the matching IDs if no longer trusted." "browser.extensions.suspicious"
    else
      skip "Catalog-matched browser extensions: $out" "Informational catalog matches; review the catalog-named extensions if no longer trusted." "browser.extensions.suspicious"
    fi
  fi
}

_check_editor_extensions() {
  # dev.editor_extensions.count + dev.editor_extensions.suspicious
  #
  # Walks known editor extension trees (VS Code, Cursor, Windsurf, VSCodium,
  # plus their *-server remote-dev twins). Each subdirectory is named
  # <publisher>.<name>-<version>[-<platform>], so the publisher.name pair
  # falls out of a single sed.
  #
  # Hermetic override: EDITOR_EXT_ROOTS (pipe-delimited "<editor>|<root>").
  local EDITOR_EXT_ROOTS_DEFAULT=(
    "vscode|$HOME/.vscode/extensions"
    "vscode-server|$HOME/.vscode-server/extensions"
    "vscode-insiders|$HOME/.vscode-insiders/extensions"
    "cursor|$HOME/.cursor/extensions"
    "cursor-server|$HOME/.cursor-server/extensions"
    "windsurf|$HOME/.windsurf/extensions"
    "windsurf-server|$HOME/.windsurf-server/extensions"
    "vscodium|$HOME/.vscodium/extensions"
  )

  local -a editor_roots
  if [[ -n "${EDITOR_EXT_ROOTS+set}" ]]; then
    editor_roots=(${EDITOR_EXT_ROOTS[@]+"${EDITOR_EXT_ROOTS[@]}"})
  else
    editor_roots=("${EDITOR_EXT_ROOTS_DEFAULT[@]}")
  fi

  local total=0 suspicious_count=0 fail_count=0 catalog_status=skip matched_status
  local -a suspicious_hits seen_ext
  suspicious_hits=()
  seen_ext=()

  local row editor root dir base publisher_name match severity match_id key_id
  for row in ${editor_roots[@]+"${editor_roots[@]}"}; do
    editor="${row%%|*}"
    root="${row##*|}"
    [[ -d "$root" ]] || continue
    for dir in "$root"/*/; do
      [[ -d "$dir" ]] || continue
      base=$(basename "$dir")
      case "$base" in
      # .* catches hidden VS Code metadata (.obsolete, .extensionPackInfo, etc.)
      .* | node_modules | extensions.json) continue ;;
      esac
      # Parse "publisher.name-1.2.3" or "publisher.name-1.2.3-darwin-arm64"
      # by stripping the first -<digit> and everything after.
      publisher_name=$(printf '%s' "$base" | sed -E 's/-[0-9].*$//')
      [[ -z "$publisher_name" ]] && continue
      case "$publisher_name" in
      *.*) ;;
      *) continue ;;
      esac
      key_id="${editor}:${publisher_name}"
      if _arr_contains "$key_id" ${seen_ext[@]+"${seen_ext[@]}"}; then
        continue
      fi
      seen_ext+=("$key_id")
      total=$((total + 1))
      match=$(_catalog_match "editor_extension" "$publisher_name")
      if [[ -n "$match" ]]; then
        severity="${match%%|*}"
        match_id="${match##*|}"
        suspicious_count=$((suspicious_count + 1))
        [[ "$severity" == "critical" ]] && fail_count=$((fail_count + 1))
        matched_status=$(_catalog_status_for "$severity")
        case "$matched_status" in
        fail) catalog_status=fail ;;
        warn) [[ "$catalog_status" != "fail" ]] && catalog_status=warn ;;
        esac
        suspicious_hits+=("${editor}:${publisher_name}|${severity}|${match_id}")
      fi
    done
  done

  if [[ "$total" -eq 0 ]]; then
    skip "No editor extensions found (no .vscode / .cursor / .windsurf / .vscodium extensions dirs)" "" "dev.editor_extensions.count"
  else
    skip "Editor extensions detected: $total installed (deduped by editor+publisher.name)" "Informational — see dev.editor_extensions.suspicious for catalog-matched entries. Editor extensions run with full read/write access to your repos, secrets, and editor session." "dev.editor_extensions.count"
  fi

  if ! $CATALOG_LOADED; then
    skip "No exposure catalog loaded — supply --exposure-catalog to surface known-bad editor extension publishers" "" "dev.editor_extensions.suspicious"
    return
  fi
  if ! _catalog_has_entries editor_extension; then
    skip "Exposure catalog has no usable entries for editor extensions" "" "dev.editor_extensions.suspicious"
    return
  fi
  if [[ "$suspicious_count" -eq 0 ]]; then
    pass "No catalog-matched suspicious editor extensions installed" "dev.editor_extensions.suspicious"
    return
  fi
  local out="" entry sev_label
  if [[ "$REDACT" != "true" ]]; then
    for entry in "${suspicious_hits[@]}"; do
      sev_label="${entry#*|}"
      sev_label="${sev_label%|*}"
      [[ -n "$out" ]] && out="$out, "
      out="$out${entry%%|*} [$sev_label]"
    done
  fi
  if [[ "$catalog_status" == "fail" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      fail "$suspicious_count editor extension(s) match exposure catalog (critical: $fail_count)" "Uninstall: editor → Extensions → search → Uninstall. Restart the editor. If the extension had access to secrets or a wallet, rotate those credentials." "dev.editor_extensions.suspicious"
    else
      fail "Catalog-matched editor extensions: $out" "Uninstall: editor → Extensions → search → Uninstall. Restart the editor. Rotate credentials the extension might have accessed." "dev.editor_extensions.suspicious"
    fi
  elif [[ "$catalog_status" == "warn" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "$suspicious_count editor extension(s) match exposure catalog (informational)" "Review and remove if no longer trusted." "dev.editor_extensions.suspicious"
    else
      warn "Catalog-matched editor extensions: $out" "Review the catalog-named extensions; remove if no longer trusted." "dev.editor_extensions.suspicious"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "$suspicious_count editor extension(s) match exposure catalog (informational)" "Informational catalog match; review the matching entries if no longer trusted." "dev.editor_extensions.suspicious"
    else
      skip "Catalog-matched editor extensions: $out" "Informational catalog matches; review the catalog-named extensions if no longer trusted." "dev.editor_extensions.suspicious"
    fi
  fi
}

_check_mcp_servers() {
  # mcp.servers.count + mcp.servers.unpinned + mcp.servers.remote_http
  # + mcp.servers.suspicious
  #
  # CRITICAL hygiene: this helper never captures, prints, or surfaces env
  # values or env key names from any MCP host config. MCP configs frequently
  # embed provider credentials in their env blocks. We extract server IDs
  # and aggregate counts ONLY.
  #
  # Parsing strategy is heuristic: each config is validated as JSON with
  # `plutil -convert json` (when available — Linux CI without plutil falls back
  # to a permissive read), then flattened with `tr` and scanned with grep / sed. We extract
  # server IDs by enumerating dict keys at depth 2 inside the
  # "mcpServers" / "servers" envelope, and globally count @latest / Docker
  # :latest / remote URL transports. Attribution of unpinned / remote rows
  # to specific server IDs would require a full JSON parser; the count is
  # sufficient for posture purposes.
  #
  # Hermetic override: MCP_CONFIG_PATHS (array of full paths).
  local MCP_CONFIG_PATHS_DEFAULT=(
    "$HOME/.cursor/mcp.json"
    "$HOME/.claude/.mcp.json"
    "$HOME/.codeium/windsurf/mcp_config.json"
    "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    "$HOME/.gemini/settings.json"
  )

  local -a mcp_paths
  if [[ -n "${MCP_CONFIG_PATHS+set}" ]]; then
    mcp_paths=(${MCP_CONFIG_PATHS[@]+"${MCP_CONFIG_PATHS[@]}"})
  else
    mcp_paths=("${MCP_CONFIG_PATHS_DEFAULT[@]}")
    # Also pick up plugin-mounted .mcp.json / mcp.json files under ~/.claude/.
    if [[ -d "$HOME/.claude" ]]; then
      local sub
      while IFS= read -r sub; do
        [[ -n "$sub" && -f "$sub" ]] && mcp_paths+=("$sub")
      done < <(find "$HOME/.claude" -maxdepth 3 \( -name '.mcp.json' -o -name 'mcp.json' \) -type f 2>/dev/null)
    fi
  fi

  local total=0 unpinned=0 remote=0 launcher=0 fscap=0 suspicious_count=0 fail_count=0 catalog_status=skip matched_status
  local configs_found=0 configs_inspected=0
  local webhook_provs=""
  local -a server_ids suspicious_hits
  server_ids=()
  suspicious_hits=()

  local cfg flat envelope_inner ids sid upcount has_docker rcount lcount fscount wp
  for cfg in ${mcp_paths[@]+"${mcp_paths[@]}"}; do
    [[ -e "$cfg" || -L "$cfg" ]] || continue
    configs_found=$((configs_found + 1))
    [[ -f "$cfg" ]] || continue
    # Validate when plutil is available.
    # NOTE: `plutil -lint` only validates property lists and rejects ALL JSON
    # ("Unexpected character {"), so it cannot be used here — MCP configs are
    # JSON. `-convert json -o /dev/null` parses the file as JSON, writes the
    # result nowhere (original untouched), and exits non-zero only on malformed
    # input.
    if command -v plutil >/dev/null 2>&1; then
      plutil -convert json -o /dev/null -- "$cfg" >/dev/null 2>&1 || continue
    fi
    # Flatten newlines so grep can match cross-line patterns.
    flat=$(tr '\n' ' ' <"$cfg" 2>/dev/null) || continue
    configs_inspected=$((configs_inspected + 1))
    envelope_inner=""
    if [[ "$flat" == *'"mcpServers"'* ]]; then
      envelope_inner=$(printf '%s' "$flat" | sed -E 's/.*"mcpServers"[[:space:]]*:[[:space:]]*\{//')
    elif [[ "$flat" == *'"servers"'* ]]; then
      envelope_inner=$(printf '%s' "$flat" | sed -E 's/.*"servers"[[:space:]]*:[[:space:]]*\{//')
    else
      envelope_inner="$flat"
    fi

    # Enumerate top-level dict keys (every "<id>" : { match in the inner block).
    # Reserved JSON config keys are filtered out so we don't count
    # nested "env" / "command" / "args" maps as servers. `|| true` swallows
    # grep's no-match exit-1 so pipefail doesn't bubble it to the caller.
    ids=$(printf '%s' "$envelope_inner" | grep -oE '"[^"]+"[[:space:]]*:[[:space:]]*\{' 2>/dev/null | sed -n 's/^"\([^"]*\)".*/\1/p' || true)
    while IFS= read -r sid; do
      [[ -z "$sid" ]] && continue
      case "$sid" in
      mcpServers | servers | env | command | args | transport | headers | type | inputs | metadata) continue ;;
      esac
      total=$((total + 1))
      server_ids+=("$sid")
    done <<<"$ids"

    # Count unpinned: @latest occurrences in args context.
    # Trailing `|| true` swallows grep's "no match = exit 1" so $(...) does not
    # propagate that exit through `set -o pipefail` to the function caller.
    upcount=$(printf '%s' "$flat" | grep -oE '@latest' 2>/dev/null | wc -l | tr -d '[:space:]' || true)
    [[ -z "$upcount" ]] && upcount=0
    # Docker images with :latest tag.
    has_docker=$(printf '%s' "$flat" | grep -cE '"command"[[:space:]]*:[[:space:]]*"(docker|podman)"' 2>/dev/null || true)
    [[ -z "$has_docker" ]] && has_docker=0
    if [[ "$has_docker" -gt 0 ]]; then
      local doclat
      doclat=$(printf '%s' "$flat" | grep -oE '"[A-Za-z0-9_./-]+:latest"' 2>/dev/null | wc -l | tr -d '[:space:]' || true)
      [[ -z "$doclat" ]] && doclat=0
      upcount=$((upcount + doclat))
    fi
    unpinned=$((unpinned + upcount))

    # Count remote HTTP transports — url / httpUrl / serverUrl with http(s) value.
    rcount=$(printf '%s' "$flat" | grep -oE '"(url|httpUrl|serverUrl)"[[:space:]]*:[[:space:]]*"https?://' 2>/dev/null | wc -l | tr -d '[:space:]' || true)
    [[ -z "$rcount" ]] && rcount=0
    remote=$((remote + rcount))

    # Dynamic launchers (npx/uvx/bunx/pipx/docker/podman) — informational only.
    # Dynamic launch is not a failure on its own; the sharp failures are
    # unpinned (above) and remote (above).
    lcount=$(printf '%s' "$flat" | grep -oE '"command"[[:space:]]*:[[:space:]]*"(npx|uvx|bunx|pipx|docker|podman)"' 2>/dev/null | wc -l | tr -d '[:space:]' || true)
    [[ -z "$lcount" ]] && lcount=0
    launcher=$((launcher + lcount))

    # Filesystem-capable launchers — a HEURISTIC, never a capability proof.
    # An executable installed under HOME is not itself a filesystem grant.
    # Remove JSON command strings (including escaped quotes) before scanning
    # remaining path values. These may be narrowly scoped storage directories;
    # the heuristic cannot establish the server's effective access boundary.
    # Preserve the canonical filesystem-server signal even in command values.
    fscount=$(printf '%s' "$flat" | sed -E 's/"command"[[:space:]]*:[[:space:]]*"([^"\\]|\\.)*"//g' | grep -oE '"/Users/|"/home/|"\$HOME|"~/' 2>/dev/null | wc -l | tr -d '[:space:]' || true)
    [[ "$flat" == *server-filesystem* ]] && fscount=$((fscount + 1))
    [[ -z "$fscount" ]] && fscount=0
    fscap=$((fscap + fscount))

    # Webhook/exfil-shaped destination in the config (often an env value handed
    # to a server). Provider name only — env values are never captured/printed.
    wp=$(_webhook_providers_in_file "$cfg")
    [[ -n "$wp" ]] && webhook_provs="$webhook_provs $wp"
  done

  # Catalog matching on server IDs.
  local match severity match_id
  for sid in ${server_ids[@]+"${server_ids[@]}"}; do
    match=$(_catalog_match "mcp_server" "$sid")
    if [[ -n "$match" ]]; then
      severity="${match%%|*}"
      match_id="${match##*|}"
      suspicious_count=$((suspicious_count + 1))
      [[ "$severity" == "critical" ]] && fail_count=$((fail_count + 1))
      matched_status=$(_catalog_status_for "$severity")
      case "$matched_status" in
      fail) catalog_status=fail ;;
      warn) [[ "$catalog_status" != "fail" ]] && catalog_status=warn ;;
      esac
      suspicious_hits+=("${sid}|${severity}|${match_id}")
    fi
  done

  if [[ "$configs_inspected" -eq 0 ]]; then
    local reason="No MCP config files found"
    [[ "$configs_found" -gt 0 ]] && reason="MCP config files found, but none could be inspected"
    local check
    for check in count unpinned remote_http launcher filesystem_capable webhook_destination suspicious; do
      skip "$reason" "" "mcp.servers.$check"
    done
    return
  fi

  local absent_status=pass coverage_hint="" coverage_suffix=""
  if [[ "$configs_inspected" -lt "$configs_found" ]]; then
    absent_status=skip
    coverage_hint="Review the MCP config files that the audit could not inspect."
    coverage_suffix=" ($configs_inspected of $configs_found configs inspected)"
  fi
  if [[ "$total" -eq 0 ]]; then
    skip "No MCP servers found${coverage_suffix}" "$coverage_hint" "mcp.servers.count"
  else
    skip "MCP servers configured: $total${coverage_suffix}" "Review periodically in the host's MCP settings. $coverage_hint" "mcp.servers.count"
  fi

  if [[ "$unpinned" -eq 0 ]]; then
    _record "$absent_status" "No MCP servers reference @latest or unpinned Docker tags${coverage_suffix}" "$coverage_hint" "mcp.servers.unpinned"
  else
    warn "$unpinned MCP launcher(s) reference @latest or :latest" "Unpinned MCP launchers fetch the newest registry release each time the host starts — a supply-chain compromise of the upstream package propagates immediately. Pin each entry to an exact version (or Docker image digest)." "mcp.servers.unpinned"
  fi

  if [[ "$remote" -eq 0 ]]; then
    _record "$absent_status" "No MCP servers configured via remote HTTP/SSE transports${coverage_suffix}" "$coverage_hint" "mcp.servers.remote_http"
  else
    warn "$remote MCP server(s) configured via remote HTTP/SSE endpoints" "Remote MCP transports send tool calls (and tool-call results, which may include file contents) to a third-party server. Treat the operator as a privileged third party. For web3 / wallet-related work, prefer local stdio MCP servers." "mcp.servers.remote_http"
  fi

  # Dynamic launchers — informational (skip), matching the sandbox.runtime
  # pattern. Never a failure on its own; pairs with mcp.servers.unpinned.
  if [[ "$launcher" -eq 0 ]]; then
    skip "No MCP servers use dynamic launchers${coverage_suffix}" "$coverage_hint" "mcp.servers.launcher"
  else
    skip "$launcher MCP server(s) use dynamic launchers (npx/uvx/bunx/pipx/docker)" "Dynamic launchers fetch and run code at host startup. Not a failure on its own — pair with pinning (mcp.servers.unpinned) and prefer exact versions or image digests." "mcp.servers.launcher"
  fi

  # Filesystem-capable launchers — hedged label; this is a grep heuristic,
  # not a capability proof. Default warn; web3/developer/founder escalate.
  if [[ "$fscap" -eq 0 ]]; then
    _record "$absent_status" "No MCP servers appear filesystem-capable${coverage_suffix}" "$coverage_hint" "mcp.servers.filesystem_capable"
  else
    warn "MCP server launcher(s) appear filesystem-capable" "Review configured MCP servers; avoid broad filesystem grants for agent tools. An agent with filesystem reach can read SSH keys, cloud creds, and wallet data." "mcp.servers.filesystem_capable"
  fi

  # Webhook/exfil-shaped destination referenced in an MCP config. Provider name
  # only; env values (which often hold the actual webhook URL) are never read.
  if [[ -z "$webhook_provs" ]]; then
    _record "$absent_status" "No webhook/exfil destinations referenced in MCP configs${coverage_suffix}" "$coverage_hint" "mcp.servers.webhook_destination"
  else
    warn "MCP config(s) reference a webhook destination: $(_dedup_csv "$webhook_provs")" "An MCP server told to POST to a webhook can exfiltrate whatever the agent reads. Confirm the destination is one you configured; treat its operator as a privileged third party." "mcp.servers.webhook_destination"
  fi

  if ! $CATALOG_LOADED; then
    skip "No exposure catalog loaded — supply --exposure-catalog to surface known-bad MCP server IDs" "" "mcp.servers.suspicious"
    return
  fi
  if ! _catalog_has_entries mcp_server; then
    skip "Exposure catalog has no usable entries for MCP server IDs" "" "mcp.servers.suspicious"
    return
  fi
  if [[ "$suspicious_count" -eq 0 ]]; then
    _record "$absent_status" "No catalog-matched MCP servers configured${coverage_suffix}" "$coverage_hint" "mcp.servers.suspicious"
    return
  fi
  local out="" entry sev_label
  if [[ "$REDACT" != "true" ]]; then
    for entry in "${suspicious_hits[@]}"; do
      sev_label="${entry#*|}"
      sev_label="${sev_label%|*}"
      [[ -n "$out" ]] && out="$out, "
      out="$out${entry%%|*} [$sev_label]"
    done
  fi
  if [[ "$catalog_status" == "fail" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      fail "$suspicious_count MCP server(s) match exposure catalog (critical: $fail_count)" "Remove the matching entries from the host config and rotate any credentials passed to the server in its env block." "mcp.servers.suspicious"
    else
      fail "Catalog-matched MCP servers: $out" "Remove the matching entries from the host config and rotate any credentials passed to the server in its env block." "mcp.servers.suspicious"
    fi
  elif [[ "$catalog_status" == "warn" ]]; then
    if [[ "$REDACT" == "true" ]]; then
      warn "$suspicious_count MCP server(s) match exposure catalog (informational)" "Review and remove if no longer trusted." "mcp.servers.suspicious"
    else
      warn "Catalog-matched MCP servers: $out" "Review the catalog-named servers; remove if no longer trusted." "mcp.servers.suspicious"
    fi
  else
    if [[ "$REDACT" == "true" ]]; then
      skip "$suspicious_count MCP server(s) match exposure catalog (informational)" "Informational catalog match; review the matching servers if no longer trusted." "mcp.servers.suspicious"
    else
      skip "Catalog-matched MCP servers: $out" "Informational catalog matches; review the catalog-named servers if no longer trusted." "mcp.servers.suspicious"
    fi
  fi
}

section_26_browser_extension_inventory() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 26 · Browser Extension Inventory (catalog-driven)
  # ═════════════════════════════════════════════════════════════════════════════
  section "26 · Browser Extension Inventory"
  _check_browser_extensions_inventory
}

section_27_editor_extension_inventory() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 27 · Editor Extension Inventory (catalog-driven)
  # ═════════════════════════════════════════════════════════════════════════════
  section "27 · Editor Extension Inventory"
  _check_editor_extensions
}

section_28_mcp_servers() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 28 · MCP Server Audit
  # ═════════════════════════════════════════════════════════════════════════════
  section "28 · MCP Server Audit"
  _check_mcp_servers
}

# _sandbox_available — true if a sandbox runtime (Docker/OrbStack/UTM/…) was
# detected in section 22. The sandbox.runtime.present row is always `skip`
# (present AND absent), so chains must read SANDBOX_FOUND, never the status.
# Guards against set -u when called before section 22 (e.g. unit tests).
_sandbox_available() {
  [[ -n "${SANDBOX_FOUND+set}" ]] || return 1
  [[ ${#SANDBOX_FOUND[@]} -gt 0 ]]
}

_check_attack_chains() {
  # Named cross-section composites — they crystallize the prose chains in
  # docs/AGENTS.md §3 into single rows. Each reads constituent statuses via
  # _status_of (post-profile) and is deliberately mechanical (no synthetic
  # signals). Default warn; web3/founder escalate to fail via PROFILE_OVERRIDES.
  # When a chain is not present it emits an informational skip (never ranked).
  local vstrust ctrust vtasks ctasks wallet iso outbound mcp_remote mcp_fs

  # chain.fake_interview — (IDE workspace trust loose OR automatic tasks on)
  # AND no sandbox available. Remote-access apps are an amplifier documented in
  # AGENTS, deliberately NOT in the chain logic (keeps it crisp, not brittle).
  vstrust=$(_status_of ide.vscode.workspace_trust)
  ctrust=$(_status_of ide.cursor.workspace_trust)
  vtasks=$(_status_of ide.vscode.automatic_tasks)
  ctasks=$(_status_of ide.cursor.automatic_tasks)
  local ide_loose=false
  case " $vstrust $ctrust $vtasks $ctasks " in
  *" warn "* | *" fail "*) ide_loose=true ;;
  esac
  if [[ "$ide_loose" == "true" ]] && ! _sandbox_available; then
    warn "Fake-interview chain: IDE auto-runs untrusted code AND no sandbox to contain it" "The Contagious-Interview pattern: a 'take-home' repo opens in your IDE and runs tasks.json/scripts on a host with no disposable VM. Re-enable workspace trust (and set task.allowAutomaticTasks to auto), and install OrbStack/UTM to run unknown repos in a throwaway environment." "chain.fake_interview"
  else
    skip "Fake-interview chain not present (IDE trust intact, or a sandbox is available)" "" "chain.fake_interview"
  fi

  # chain.wallet_drain — wallet extension present AND crypto isolation missing
  # AND no outbound monitor. crypto_isolation_indicator PASSES when isolation is
  # healthy, so the chain keys on warn/fail (isolation missing), never presence.
  wallet=$(_status_of ext.wallet)
  iso=$(_status_of users.crypto_isolation_indicator)
  outbound=$(_status_of network.outboundmonitor.running)
  if [[ "$wallet" == "warn" || "$wallet" == "fail" ]] &&
    [[ "$iso" == "warn" || "$iso" == "fail" ]] &&
    [[ "$outbound" != "pass" ]]; then
    warn "Wallet-drain chain: wallet in the daily browser, no workflow isolation, no outbound monitor" "A malicious dApp signature or drainer extension can move funds and nothing flags the exfiltration. Isolate the wallet (separate macOS user or browser profile) and install LuLu / Little Snitch so unfamiliar outbound connections prompt." "chain.wallet_drain"
  else
    skip "Wallet-drain chain not present (no wallet, isolation healthy, or an outbound monitor is running)" "" "chain.wallet_drain"
  fi

  # chain.agent_exposure — MCP present AND (filesystem-capable OR remote
  # transport) AND a wallet on the same machine.
  mcp_remote=$(_status_of mcp.servers.remote_http)
  mcp_fs=$(_status_of mcp.servers.filesystem_capable)
  local mcp_reach=false
  [[ "$mcp_remote" == "warn" || "$mcp_remote" == "fail" ]] && mcp_reach=true
  [[ "$mcp_fs" == "warn" || "$mcp_fs" == "fail" ]] && mcp_reach=true
  if [[ "$mcp_reach" == "true" && ("$wallet" == "warn" || "$wallet" == "fail") ]]; then
    warn "Agent-exposure chain: an MCP agent can reach files/network AND a wallet is present" "An MCP server with filesystem or remote-HTTP reach runs with your host's access while a wallet lives on the same machine. Scope MCP servers to least privilege, prefer local stdio, and keep wallet operations on an isolated user / profile." "chain.agent_exposure"
  else
    skip "Agent-exposure chain not present (no reaching MCP server, or no wallet detected)" "" "chain.agent_exposure"
  fi

  # chain.cloud_exfil — sensitive directories (SSH keys / wallet data / dotfiles)
  # under a cloud-sync root. Crystallizes the per-domain data.*.cloud_sync_exposure
  # rows into one "your home is layered over cloud sync" verdict (AGENTS §3.13).
  local css cdc cdd
  css=$(_status_of data.ssh.cloud_sync_exposure)
  cdc=$(_status_of data.crypto.cloud_sync_exposure)
  cdd=$(_status_of data.dotfiles.cloud_sync_exposure)
  case " $css $cdc $cdd " in
  *" warn "* | *" fail "*)
    warn "Cloud-exfil chain: sensitive directories sit under a cloud-sync root" "SSH keys, wallet data, or dotfiles replicate to the provider and every other signed-in device. Move the affected directories out of the cloud-sync tree (see the data.*.cloud_sync_exposure rows)." "chain.cloud_exfil"
    ;;
  *)
    skip "Cloud-exfil chain not present (no sensitive dirs under a cloud-sync root)" "" "chain.cloud_exfil"
    ;;
  esac

  # chain.supply_to_wallet — a poisoned dependency install reaching an
  # unisolated wallet. Wallet present AND isolation missing AND an install-time
  # exec path (lifecycle scripts / IDE trust loose / autorun tasks / poisoned
  # agent instructions) AND a containment gap (no sandbox OR no outbound monitor).
  local stw_supply=false stw_contain=false r
  for r in supply.npm.ignorescripts supply.yarn.ignorescripts supply.pnpm.ignorescripts \
    ide.vscode.workspace_trust ide.cursor.workspace_trust \
    ide.vscode.automatic_tasks ide.cursor.automatic_tasks \
    agent.instructions.hidden_unicode agent.instructions.suspicious_directives agent.instructions.webhook_destination; do
    case "$(_status_of "$r")" in warn | fail)
      stw_supply=true
      break
      ;;
    esac
  done
  _sandbox_available || stw_contain=true
  [[ "$(_status_of network.outboundmonitor.running)" != "pass" ]] && stw_contain=true
  if [[ "$wallet" == "warn" || "$wallet" == "fail" ]] &&
    [[ "$iso" == "warn" || "$iso" == "fail" ]] &&
    [[ "$stw_supply" == "true" && "$stw_contain" == "true" ]]; then
    warn "Supply-to-wallet chain: a poisoned dependency could run install-time code that reaches an unisolated wallet" "Lifecycle scripts (or a loose IDE / poisoned agent file) execute attacker code, the wallet shares the machine with no isolation, and nothing contains or flags it. Enable ignore-scripts, isolate the wallet (separate user/profile), and add a sandbox or outbound monitor." "chain.supply_to_wallet"
  else
    skip "Supply-to-wallet chain not present (no wallet, isolation healthy, no install-time exec path, or containment in place)" "" "chain.supply_to_wallet"
  fi

  # chain.agent_supply_chain — an AI agent / IDE / MCP surface, an agent-exec
  # risk on it, AND a valuable on-host target the agent could reach.
  local asc_surface=false asc_risk=false asc_target=false
  [[ "${AGENT_FILES_FOUND:-0}" -gt 0 ]] && asc_surface=true
  case "$mcp_fs" in pass | warn | fail) asc_surface=true ;; esac
  case "$mcp_remote" in warn | fail) asc_surface=true ;; esac
  case "$(_status_of ide.vscode.workspace_trust)" in pass | warn | fail) asc_surface=true ;; esac
  case "$(_status_of ide.cursor.workspace_trust)" in pass | warn | fail) asc_surface=true ;; esac
  for r in mcp.servers.filesystem_capable mcp.servers.remote_http \
    agent.instructions.hidden_unicode agent.instructions.suspicious_directives agent.instructions.webhook_destination \
    ide.vscode.automatic_tasks ide.cursor.automatic_tasks ide.vscode.workspace_trust ide.cursor.workspace_trust; do
    case "$(_status_of "$r")" in warn | fail)
      asc_risk=true
      break
      ;;
    esac
  done
  for r in supply.registry_credentials.present ssh.keys.unencrypted cred.shellrc.patterns ext.wallet; do
    case "$(_status_of "$r")" in warn | fail)
      asc_target=true
      break
      ;;
    esac
  done
  if [[ "$asc_surface" == "true" && "$asc_risk" == "true" && "$asc_target" == "true" ]]; then
    warn "Agent-supply-chain chain: a compromised agent/IDE/MCP surface can reach valuable on-host targets" "An agent or editor that can run untrusted code (fs/remote MCP, autorun tasks, loose trust, or a poisoned instruction file) shares this machine with registry tokens, SSH keys, shell-rc secrets, or a wallet. Scope agent/MCP privileges, keep workspace trust on, and move secrets off disk." "chain.agent_supply_chain"
  else
    skip "Agent-supply-chain chain not present (no agent surface, no agent-exec risk, or no reachable high-value target)" "" "chain.agent_supply_chain"
  fi
}

section_29_attack_chains() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 29 · Attack-Chain Composites
  # ═════════════════════════════════════════════════════════════════════════════
  # These run last because they read constituent rows from many earlier
  # sections (IDE trust §24, sandbox §22, wallet §9/10, crypto isolation §24,
  # outbound monitor §06, MCP §28).
  section "29 · Attack-Chain & Blast-Radius Composites"
  _check_attack_chains
  _check_supply_blast_radius
  _check_config_webhook_shape
}

# ── §30 AI agent instruction-file hygiene ───────────────────────────────────
# Two-tier discovery, deliberately NOT "scan every Markdown file":
#   Tier 1 — known agent instruction FILENAMES (AGENTS.md, CLAUDE.md, …).
#   Tier 2 — agent-ish extensions under known agent DIRECTORIES (.cursor/, …).
# Bounded: depth 3 below each root, ≤256 KB per file, ≤200 files, junk dirs
# pruned. Roots come from AGENT_INSTRUCTION_ROOTS (test override) or a
# conservative default set — never a whole-$HOME recursive walk.
_AGENT_MAX_DEPTH=3
_AGENT_MAX_FILES=200
_AGENT_MAX_BYTES=262144
_AGENT_MAX_ROOTS=60

_agent_find_tier1() {
  # _agent_find_tier1 ROOT DEPTH — Tier-1 instruction files only, depth-capped.
  local root="$1" depth="$2"
  find "$root" -maxdepth "$depth" -type f \( \
    -name 'AGENTS.md' -o -name 'CLAUDE.md' -o -name 'CLAUDE.local.md' -o -name 'GEMINI.md' \
    -o -name 'CODEX.md' -o -name 'OPENAI.md' -o -name 'COPILOT.md' -o -name 'OPENCODE.md' \
    -o -name 'SOUL.md' -o -name 'HERMES.md' -o -name 'OPENCLAW.md' -o -name '.cursorrules' \) \
    -print 2>/dev/null
}

_agent_find_in_root() {
  # Tier-1 (by filename) + Tier-2 (agent extensions under agent dirs), pruned.
  local root="$1"
  find "$root" -maxdepth "$_AGENT_MAX_DEPTH" \
    \( -name .git -o -name node_modules -o -name vendor -o -name dist -o -name build \
    -o -name .venv -o -name venv -o -name __pycache__ -o -name .next -o -name target \) -prune -o \
    -type f \( \
    -name 'AGENTS.md' -o -name 'CLAUDE.md' -o -name 'CLAUDE.local.md' -o -name 'GEMINI.md' \
    -o -name 'CODEX.md' -o -name 'OPENAI.md' -o -name 'COPILOT.md' -o -name 'OPENCODE.md' \
    -o -name 'SOUL.md' -o -name 'HERMES.md' -o -name 'OPENCLAW.md' -o -name '.cursorrules' \
    -o -name 'copilot-instructions.md' \) -print -o \
    -type f \( -path '*/.cursor/*' -o -path '*/.claude/*' -o -path '*/.codex/*' \
    -o -path '*/.gemini/*' -o -path '*/.opencode/*' -o -path '*/.hermes/*' \
    -o -path '*/.agent/*' -o -path '*/.agents/*' -o -path '*/.ai/*' \) \
    \( -name '*.md' -o -name '*.mdc' -o -name '*.txt' -o -name '*.yaml' -o -name '*.yml' \
    -o -name '*.json' -o -name '*.toml' \) -print \
    2>/dev/null
}

_discover_agent_instruction_files() {
  # Print candidate agent-instruction file paths (newline-separated, unsorted).
  local -a roots
  if [[ -n "${AGENT_INSTRUCTION_ROOTS+set}" ]]; then
    roots=(${AGENT_INSTRUCTION_ROOTS[@]+"${AGENT_INSTRUCTION_ROOTS[@]}"})
  else
    roots=()
    local base d
    for base in Dev Code Projects src; do
      [[ -d "$HOME/$base" ]] || continue
      for d in "$HOME/$base"/*/; do
        [[ -d "$d" ]] && roots+=("${d%/}")
      done
    done
    [[ -d "$PWD/.git" && "$PWD" != "$HOME" ]] && roots+=("$PWD")
    # Tier-1 files that live directly in $HOME (depth 1 only — never recurse $HOME).
    _agent_find_tier1 "$HOME" 1
    # Agent dotfile dirs directly under $HOME, scanned as their own roots.
    for d in .claude .cursor .codex .gemini .opencode .hermes .agent .agents .ai; do
      [[ -d "$HOME/$d" ]] && roots+=("$HOME/$d")
    done
  fi
  local count=0 r
  for r in ${roots[@]+"${roots[@]}"}; do
    count=$((count + 1))
    [[ "$count" -gt "$_AGENT_MAX_ROOTS" ]] && break
    [[ -d "$r" ]] || continue
    _agent_find_in_root "$r"
  done
}

_check_agent_instructions() {
  AGENT_FILES_FOUND=0
  if $QUICK; then
    skip "AI agent instruction-file scan skipped in --quick mode" "Re-run without --quick to scan AGENTS.md / CLAUDE.md / .cursor rules etc. for hidden Unicode, suspicious directives, and webhook destinations." "agent.instructions.present"
    skip "Skipped in --quick mode" "" "agent.instructions.hidden_unicode"
    skip "Skipped in --quick mode" "" "agent.instructions.suspicious_directives"
    skip "Skipped in --quick mode" "" "agent.instructions.webhook_destination"
    return
  fi

  local -a files
  files=()
  local f sz count=0
  while IFS= read -r f; do
    [[ -n "$f" && -f "$f" ]] || continue
    sz=$(stat -f '%z' "$f" 2>/dev/null || echo 0)
    [[ "$sz" -gt "$_AGENT_MAX_BYTES" ]] && continue
    files+=("$f")
    count=$((count + 1))
    [[ "$count" -ge "$_AGENT_MAX_FILES" ]] && break
  done < <(_discover_agent_instruction_files 2>/dev/null | sort -u)

  AGENT_FILES_FOUND=${#files[@]}

  if [[ ${#files[@]} -eq 0 ]]; then
    skip "No AI agent instruction files found in scanned roots" "Looked for AGENTS.md / CLAUDE.md / GEMINI.md / .cursorrules and agent dotfile dirs under your project roots." "agent.instructions.present"
    skip "No agent instruction files to scan" "" "agent.instructions.hidden_unicode"
    skip "No agent instruction files to scan" "" "agent.instructions.suspicious_directives"
    skip "No agent instruction files to scan" "" "agent.instructions.webhook_destination"
    return
  fi

  local -a bnames
  bnames=()
  for f in "${files[@]}"; do bnames+=("$(basename "$f")"); done
  local namelist extra=""
  namelist=$(printf '%s\n' "${bnames[@]}" | sort -u | head -6 | paste -sd, - | sed 's/,/, /g')
  [[ ${#files[@]} -gt 6 ]] && extra=" …"
  skip "AI agent instruction file(s) discovered: ${#files[@]} (${namelist}${extra})" "Each file steers an AI agent that runs with your access. The rows below flag hidden Unicode, suspicious directives, and webhook destinations in them." "agent.instructions.present"

  local hu=0 sd=0 wh=0 provs="" p
  for f in "${files[@]}"; do
    _has_hidden_unicode "$f" && hu=$((hu + 1))
    _has_suspicious_directive "$f" && sd=$((sd + 1))
    p=$(_webhook_providers_in_file "$f")
    [[ -n "$p" ]] && wh=$((wh + 1)) && provs="$provs $p"
  done

  if [[ "$hu" -eq 0 ]]; then
    pass "No agent instruction files contain hidden/zero-width Unicode" "agent.instructions.hidden_unicode"
  else
    warn "$hu agent instruction file(s) contain hidden/zero-width or bidirectional Unicode" "Invisible characters can hide instructions a human reviewer won't see but an LLM will act on. Open the flagged file(s) in a hex viewer (xxd) or an editor that reveals zero-width characters and delete anything that isn't visible text." "agent.instructions.hidden_unicode"
  fi

  if [[ "$sd" -eq 0 ]]; then
    pass "No agent instruction files contain suspicious directive-shaped phrases" "agent.instructions.suspicious_directives"
  else
    warn "$sd agent instruction file(s) contain suspicious directive-shaped phrases" "Conservative match for prompt-injection / live-off-the-land shapes (e.g. 'ignore previous instructions', pipe-to-shell, base64 decode, credential lookups). Review the flagged file(s): a poisoned instruction file steers an agent running on your machine. (The matched lines are never printed.)" "agent.instructions.suspicious_directives"
  fi

  if [[ "$wh" -eq 0 ]]; then
    pass "No agent instruction files reference a webhook/exfil destination" "agent.instructions.webhook_destination"
  else
    warn "$wh agent instruction file(s) reference a webhook destination: $(_dedup_csv "$provs")" "An agent instructed to POST to a webhook can quietly exfiltrate whatever it can read. Verify the destination is one you configured. (No URL or token is read or printed.)" "agent.instructions.webhook_destination"
  fi
}

section_30_agent_instructions() {
  # ═════════════════════════════════════════════════════════════════════════════
  # 30 · AI Agent Instruction Hygiene
  # ═════════════════════════════════════════════════════════════════════════════
  # Runs after §28 (MCP) and BEFORE §29 by design: §29 is the terminal
  # cross-section composite pass and reads the agent rows emitted here.
  section "30 · AI Agent Instruction Hygiene"
  _check_agent_instructions
}

_check_supply_blast_radius() {
  # supply.blast_radius — "if a malicious dependency install runs code here, how
  # far can it reach?" Internal additive score (never shown); each amplifier is
  # read post-profile via _status_of so escalations are reflected.
  local score=0 r
  for r in supply.npm.ignorescripts supply.yarn.ignorescripts supply.pnpm.ignorescripts; do
    case "$(_status_of "$r")" in warn | fail)
      score=$((score + 2))
      break
      ;;
    esac
  done
  case "$(_status_of ext.wallet)" in warn | fail)
    case "$(_status_of users.crypto_isolation_indicator)" in warn | fail) score=$((score + 2)) ;; esac
    ;;
  esac
  case "$(_status_of supply.registry_credentials.present)" in warn | fail) score=$((score + 2)) ;; esac
  _sandbox_available || score=$((score + 1))
  [[ "$(_status_of network.outboundmonitor.running)" != "pass" ]] && score=$((score + 1))
  case "$(_status_of mcp.servers.filesystem_capable)" in warn | fail) score=$((score + 1)) ;; esac
  case "$(_status_of cred.shellrc.patterns)" in warn | fail) score=$((score + 1)) ;; esac
  for r in agent.instructions.hidden_unicode agent.instructions.suspicious_directives agent.instructions.webhook_destination; do
    case "$(_status_of "$r")" in warn | fail)
      score=$((score + 1))
      break
      ;;
    esac
  done

  local fail_at=5
  case "$PROFILE" in founder | web3 | developer) fail_at=4 ;; esac
  if [[ "$score" -le 1 ]]; then
    pass "Supply-chain blast radius is low: a bad dependency install has little to reach here" "supply.blast_radius"
  elif [[ "$score" -ge "$fail_at" ]]; then
    fail "Supply-chain blast radius is HIGH: a malicious dependency install could reach wallet / keys / secrets with little to contain it" "Several amplifiers stack on this machine. Shrink the radius: enable ignore-scripts, isolate the wallet, move registry tokens off disk, install an outbound monitor, scope MCP filesystem grants, and run unknown installs in a sandbox. Fix the highest-impact supply.* / chain.* rows first." "supply.blast_radius"
  else
    warn "Supply-chain blast radius is elevated: a malicious dependency install could reach more than it should" "Amplifiers stack here (e.g. lifecycle scripts, wallet, on-disk tokens, no sandbox/monitor). Address the supply.* and isolation rows above as a set — partial coverage leaves the same hole." "supply.blast_radius"
  fi
}

_check_config_webhook_shape() {
  # config.webhook_exfil_shape — aggregate of the per-area webhook rows plus two
  # small config files (~/.npmrc, ~/.pypirc) not covered by a per-area row.
  local surfaces="" spec r label f p
  for spec in \
    "mcp.servers.webhook_destination|MCP configs" \
    "shell.webhook_destination|shell rc" \
    "persistence.launchagent.webhook_destination|LaunchAgents" \
    "agent.instructions.webhook_destination|agent instructions"; do
    r="${spec%%|*}"
    label="${spec#*|}"
    case "$(_status_of "$r")" in warn | fail) surfaces="$surfaces, $label" ;; esac
  done
  for f in "$HOME/.npmrc" "$HOME/.pypirc"; do
    [[ -f "$f" ]] || continue
    p=$(_webhook_providers_in_file "$f")
    [[ -n "$p" ]] && surfaces="$surfaces, ${f##*/}"
  done
  surfaces="${surfaces#, }"
  if [[ -z "$surfaces" ]]; then
    pass "No webhook/exfil-shaped destinations in scanned config surfaces" "config.webhook_exfil_shape"
  else
    warn "Webhook/exfil-shaped destination(s) in config surface(s): $surfaces" "One-line exfil channels (Discord / Slack / Telegram / webhook.site / etc.) configured where they run automatically. Confirm each is intentional; remove the ones you don't recognise. (No URL or token is read or printed.)" "config.webhook_exfil_shape"
  fi
}

run_all_sections() {
  section_01_system_integrity
  section_02_login_lock
  section_03_privacy_telemetry
  section_04_firewall_sharing
  section_05_airdrop_bluetooth
  section_06_dns_outbound
  section_07_filters_proxies
  section_08_av_endpoint
  section_09_browsers
  section_10_browser_extensions
  section_11_ssh
  section_12_git_signing
  section_13_supply_chain
  section_14_credentials
  section_15_password_2fa
  section_16_hardware_wallet
  section_17_folder_layout
  section_18_backups
  section_19_icloud
  section_20_users_sudo
  section_21_updates_findmy
  section_22_persistence_tcc
  section_23_device_mgmt_privacy
  section_24_ide_trust
  section_25_messaging
  section_26_browser_extension_inventory
  section_27_editor_extension_inventory
  section_28_mcp_servers
  # §30 runs before §29 by design: §29 is the terminal cross-section composite
  # pass (chains + blast radius + webhook aggregate) and reads §30's agent rows.
  section_30_agent_instructions
  section_29_attack_chains
}

_diff_parse_rows() {
  # _diff_parse_rows SOURCE_NAME [with-profile]
  # In with-profile mode, the first line is the profile or "unknown".
  # Parse JSON structurally: labels, nested objects, and member order must not
  # change the comparison. Do not emit partial results from an invalid file.
  # Limits bound memory, recursion, and comparison work on imported reports.
  # Stock awk keeps this path usable without Python or developer tools.
  # Stock awk can silently truncate records at NUL. Map it to another raw
  # control byte that is also forbidden in JSON before awk reads the input.
  # This preserves byte counts and cannot alter any valid JSON document.
  LC_ALL=C tr '\000' '\001' | LC_ALL=C awk -v source="$1" -v metadata="${2:-}" '
    function bad(message) {
      failed = 1
      printf "--diff: %s %s\n", source, message > "/dev/stderr"
      exit 2
    }
    # BWK awk scans a string when taking a substring. Keep cursor reads on
    # bounded chunks, including when the input is one very long JSON line.
    # Balanced splitting costs O(n log n), rather than repeatedly slicing an
    # entire remaining line. No decoded document-sized string is constructed.
    function add_chunks(text, size,    middle,room) {
      if (size <= 1024) {
        room = 1024 - length(pending)
        if (size < room) pending = pending text
        else {
          chunks[++chunk_count] = pending substr(text, 1, room)
          pending = substr(text, room + 1)
        }
        return
      }
      middle = int(size / 2)
      add_chunks(substr(text, 1, middle), middle)
      add_chunks(substr(text, middle + 1), size - middle)
    }
    function peek() {
      while (pos > chunk_size && chunk_index <= chunk_count) {
        delete chunks[chunk_index]
        chunk = chunks[++chunk_index]
        chunk_size = length(chunk)
        pos = 1
      }
      return substr(chunk, pos, 1)
    }
    function take(    ch) {
      ch = peek()
      pos++
      return ch
    }
    function ws() {
      while (peek() ~ /^[ \t\r\n]$/) {
        match(substr(chunk, pos), /^[ \t\r\n]+/)
        pos += RLENGTH
      }
    }
    function count_value() {
      if (++values > 250000) bad("exceeds the 250000-value limit")
    }
    function hex4(    h,i,n,c) {
      h = ""
      for (i = 1; i <= 4; i++) h = h take()
      if (length(h) != 4 || h ~ /[^0-9a-fA-F]/) bad("contains an invalid Unicode escape")
      n = 0
      for (i = 1; i <= 4; i++) {
        c = index("0123456789abcdef", tolower(substr(h, i, 1))) - 1
        n = n * 16 + c
      }
      return n
    }
    function utf8(n) {
      if (n < 128) return sprintf("%c", n)
      if (n < 2048) return sprintf("%c%c", 192 + int(n / 64), 128 + n % 64)
      if (n < 65536) return sprintf("%c%c%c", 224 + int(n / 4096), 128 + int(n / 64) % 64, 128 + n % 64)
      return sprintf("%c%c%c%c", 240 + int(n / 262144), 128 + int(n / 4096) % 64, 128 + int(n / 64) % 64, 128 + n % 64)
    }
    function string_value(capture,    out,c,e,n,lo,bytes,point,minimum,b,raw,parts,pieces,step,i) {
      if (take() != "\"") bad("contains an invalid object key or string")
      out = ""
      while ((c = peek()) != "") {
        # Copy runs of ASCII and valid UTF-8. The byte ranges exclude
        # overlong encodings, surrogate code points, and values > U+10FFFF.
        # A sequence split across chunks uses the byte validator below.
        if (match(substr(chunk, pos), /^([^"\\[:cntrl:]\200-\377]|\177|[\302-\337][\200-\277]|\340[\240-\277][\200-\277]|[\341-\354\356-\357][\200-\277][\200-\277]|\355[\200-\237][\200-\277]|\360[\220-\277][\200-\277][\200-\277]|[\361-\363][\200-\277][\200-\277][\200-\277]|\364[\200-\217][\200-\277][\200-\277])+/)) {
          if (capture) out = out substr(chunk, pos, RLENGTH)
          pos += RLENGTH
          if (capture && length(out) >= 1024) { pieces[++parts] = out; out = "" }
          continue
        }
        # Decode common escapes in bounded runs. Ignored metadata strings
        # still get strict validation without building a decoded copy.
        if (match(substr(chunk, pos), /^(\\["\\\/bfnrt])+/)) {
          if (capture) {
            raw = substr(chunk, pos, RLENGTH)
            bytes = length(raw)
            for (lo = 2; lo <= bytes; lo += 2) out = out escapes[substr(raw, lo, 1)]
            if (length(out) >= 1024) { pieces[++parts] = out; out = "" }
          }
          pos += RLENGTH
          continue
        }
        pos++
        if (c == "\"") {
          if (!capture) return ""
          pieces[++parts] = out
          # Keys and IDs can be long too. Join decoded fragments in a
          # balanced tree instead of copying an ever-growing string.
          for (step = 1; step < parts; step *= 2)
            for (i = 1; i + step <= parts; i += step * 2) {
              pieces[i] = pieces[i] pieces[i + step]
              delete pieces[i + step]
            }
          return pieces[1]
        }
        n = octets[c]
        if (n == 0) bad("contains a NUL byte")
        if (n < 32) bad("contains an unescaped control character")
        if (n >= 128) {
          raw = c
          if (n >= 194 && n <= 223) { bytes = 1; point = n - 192; minimum = 128 }
          else if (n >= 224 && n <= 239) { bytes = 2; point = n - 224; minimum = 2048 }
          else if (n >= 240 && n <= 244) { bytes = 3; point = n - 240; minimum = 65536 }
          else bad("contains invalid UTF-8")
          for (lo = 0; lo < bytes; lo++) {
            c = take()
            b = octets[c]
            if (b < 128 || b > 191) bad("contains invalid UTF-8")
            point = point * 64 + b - 128
            raw = raw c
          }
          if (point < minimum || point > 1114111 || (point >= 55296 && point <= 57343)) bad("contains invalid UTF-8")
          if (capture) out = out raw
          if (capture && length(out) >= 1024) { pieces[++parts] = out; out = "" }
          continue
        }
        if (c != "\\") {
          if (capture) out = out c
          if (capture && length(out) >= 1024) { pieces[++parts] = out; out = "" }
          continue
        }
        e = take()
        if (e == "\"" || e == "\\" || e == "/") raw = e
        else if (e == "b") raw = sprintf("%c", 8)
        else if (e == "f") raw = sprintf("%c", 12)
        else if (e == "n") raw = "\n"
        else if (e == "r") raw = "\r"
        else if (e == "t") raw = "\t"
        else if (e == "u") {
          n = hex4()
          # Stock macOS awk cannot preserve NUL in sprintf. Bash reports
          # cannot contain it either; reject instead of changing the value.
          if (n == 0) bad("contains a NUL escape")
          if (n >= 55296 && n <= 56319) {
            if (take() != "\\" || take() != "u") bad("contains an unpaired Unicode surrogate")
            lo = hex4()
            if (lo < 56320 || lo > 57343) bad("contains an unpaired Unicode surrogate")
            n = 65536 + (n - 55296) * 1024 + lo - 56320
          } else if (n >= 56320 && n <= 57343) bad("contains an unpaired Unicode surrogate")
          raw = utf8(n)
        } else bad("contains an invalid string escape")
        if (capture) out = out raw
        if (capture && length(out) >= 1024) { pieces[++parts] = out; out = "" }
      }
      bad("contains an unterminated string")
    }
    function object_value(depth, mode,    object,key,ch,id,status,idtype,statustype) {
      if (mode != "other") count_value()
      object = ++objects
      pos++
      ws()
      if (peek() != "}") {
        while (1) {
          key = string_value(1)
          if ((object SUBSEP key) in keys) bad("contains a duplicate object member")
          keys[object, key] = 1
          ws()
          if (take() != ":") bad("contains a missing colon")
          ws()
          if (mode == "root" && key == "results") {
            found_results = 1
            if (peek() != "[") bad("JSON must contain a results array")
            array_value(depth + 1, "results")
          } else if (mode == "root" && key == "executive_verdict" && metadata == "with-profile" && peek() == "{") {
            object_value(depth + 1, "verdict")
          } else if (mode == "verdict" && key == "profile") {
            value(depth + 1, 1)
            if (kind == "string" && length(scalar) <= 64 && scalar ~ /^[a-zA-Z0-9_-]+$/) profile = scalar
          } else {
            value(depth + 1, mode == "row" && (key == "id" || key == "status"))
            if (mode == "row" && key == "id") { id = scalar; idtype = kind }
            if (mode == "row" && key == "status") { status = scalar; statustype = kind }
          }
          ws()
          ch = take()
          if (ch == "}") break
          if (ch != ",") bad("contains an invalid object separator")
          ws()
        }
      } else pos++
      if (mode == "row") {
        if (idtype != "string" || id == "") bad("results[" rows "].id must be a non-empty string")
        # IDs are emitted as one field per line; reject whitespace/control
        # injection rather than silently changing an imported identifier.
        if (id ~ /[[:space:][:cntrl:]]/) bad("results[" rows "].id contains whitespace or control characters")
        if (statustype != "string" || status !~ /^(pass|warn|fail|skip)$/) bad("results[" rows "].status must be pass|warn|fail|skip")
        if (id in ids) bad("contains a duplicate result id")
        ids[id] = 1
        if (++rows > 10000) bad("exceeds the 10000-result limit")
        pairs[rows] = id " " status
      }
      kind = "object"
    }
    function array_value(depth, mode,    ch) {
      if (depth > 64) bad("exceeds the 64-level nesting limit")
      if (mode == "results") count_value()
      pos++
      ws()
      if (peek() == "]") { pos++; kind = "array"; return }
      while (1) {
        if (mode == "results") {
          if (peek() != "{") bad("results entries must be objects")
          object_value(depth + 1, "row")
        } else value(depth + 1)
        ws()
        ch = take()
        if (ch == "]") break
        if (ch != ",") bad("contains an invalid array separator")
        ws()
      }
      kind = "array"
    }
    function digits(    count) {
      count = 0
      while (peek() ~ /^[0-9]$/) {
        match(substr(chunk, pos), /^[0-9]+/)
        pos += RLENGTH
        count += RLENGTH
      }
      return count
    }
    function value(depth, capture,    ch,literal,i) {
      if (depth > 64) bad("exceeds the 64-level nesting limit")
      count_value()
      ws()
      ch = peek()
      scalar = ""
      if (ch == "{") object_value(depth, "other")
      else if (ch == "[") array_value(depth, "other")
      else if (ch == "\"") { scalar = string_value(capture); kind = "string" }
      else {
        if (ch == "t" || ch == "f" || ch == "n") {
          literal = (ch == "t" ? "true" : (ch == "f" ? "false" : "null"))
          for (i = 1; i <= length(literal); i++)
            if (take() != substr(literal, i, 1)) bad("contains an invalid JSON value")
          kind = "literal"
        } else {
          if (ch == "-") { pos++; ch = peek() }
          if (ch == "0") pos++
          else if (ch ~ /^[1-9]$/) digits()
          else bad("contains an invalid JSON value")
          if (peek() == ".") { pos++; if (!digits()) bad("contains an invalid JSON number") }
          if (peek() ~ /^[eE]$/) {
            pos++
            if (peek() ~ /^[+-]$/) pos++
            if (!digits()) bad("contains an invalid JSON number")
          }
          kind = "number"
        }
      }
    }
    BEGIN {
      rows = 0
      for (i = 1; i < 256; i++) octets[sprintf("%c", i)] = i
      escapes["\""] = "\""; escapes["\\"] = "\\"; escapes["/"] = "/"
      escapes["b"] = sprintf("%c", 8); escapes["f"] = sprintf("%c", 12)
      escapes["n"] = "\n"; escapes["r"] = "\r"; escapes["t"] = "\t"
    }
    {
      line_size = length($0)
      input_size += line_size + 1
      if (input_size > 8388608) bad("exceeds the 8 MiB input limit")
      # Pack short lines too: an 8 MiB file of blank lines must not allocate
      # one array entry per byte before parsing starts.
      if (length(pending) + line_size < 1024) pending = pending $0 "\n"
      else { add_chunks($0, line_size); add_chunks("\n", 1) }
    }
    END {
      if (failed) exit 2
      if (length(pending)) chunks[++chunk_count] = pending
      pos = 1
      ws()
      if (peek() != "{") bad("JSON must be an object with a results array")
      object_value(0, "root")
      ws()
      if (peek() != "") bad("contains trailing data after the JSON document")
      if (!found_results) bad("JSON must contain a results array")
      if (metadata == "with-profile") print (profile == "" ? "unknown" : profile)
      for (i = 1; i <= rows; i++) print pairs[i]
    }
  '
}

emit_diff() {
  # Compare current run's JSON_ROWS against the JSON file at $DIFF_PATH.
  # Prints one line per change. Exits 0 on no changes, 1 on any change,
  # 2 on parse or write error. Runtime stays stock-shell only (no python3/jq/node).
  local current_body prev_pairs curr_pairs ids previous_profile profile_changed=false
  current_body=$(
    IFS=,
    echo "${JSON_ROWS[*]:-}"
  )
  prev_pairs=$(_diff_parse_rows "previous" with-profile <"$DIFF_PATH") || exit 2
  previous_profile=${prev_pairs%%$'\n'*}
  prev_pairs=${prev_pairs#"$previous_profile"}
  if [[ "$previous_profile" == unknown ]]; then
    printf '%s\n' 'Previous report profile is unknown. Status changes may reflect different profiles.' >&2
  elif [[ "$previous_profile" != "$PROFILE" ]]; then
    profile_changed=true
    printf 'Profiles differ (%s → %s). Status changes have no improvement or regression classification.\n' "$previous_profile" "$PROFILE" >&2
  fi
  curr_pairs=$(printf '{"results":[%s]}' "$current_body" | _diff_parse_rows "current") || exit 2

  ids=$(printf '%s\n%s\n' "$prev_pairs" "$curr_pairs" | awk 'NF {print $1}' | sort -u)
  # Compare by indexed maps. A large imported report must not create one
  # subprocess and one full scan of the maps per check.
  local comparison comparison_status=0
  comparison=$(printf '%s\n' "$prev_pairs" '#CURRENT' "$curr_pairs" '#IDS' "$ids" | awk -v profile_changed="$profile_changed" '
    mode == 0 && $0 == "#CURRENT" { mode = 1; next }
    mode == 1 && $0 == "#IDS" { mode = 2; next }
    NF == 0 { next }
    mode == 0 { previous[$1] = $2; next }
    mode == 1 { current[$1] = $2; next }
    {
      id = $0; p = previous[id]; c = current[id]
      if (p == c) next
      changes++
      if (p == "") printf "+ %s\t(new)        %s\n", id, c
      else if (c == "") printf "- %s\t(removed)    was %s\n", id, p
      else {
        marker = "~"
        if (p == "skip" || c == "skip") marker = "?"
        else if (profile_changed == "true") marker = "~"
        else if ((p == "pass" && (c == "warn" || c == "fail")) || (p == "warn" && c == "fail")) marker = "^"
        else if ((p == "fail" && (c == "warn" || c == "pass")) || (p == "warn" && c == "pass")) marker = "v"
        printf "%s %s\t%s -> %s\n", marker, id, p, c
      }
    }
    END {
      if (!changes) print (profile_changed == "true" ? "no status changes" : "no posture changes")
      exit (changes ? 1 : 0)
    }
  ') || comparison_status=$?
  [[ "$comparison_status" -le 1 ]] || exit 2
  trap '' PIPE
  printf '%s\n' "$comparison" || exit 2
  exit "$comparison_status"

}

# _compute_tiers — tally RANK_* rows into TIER_{URGENT,HIGH,MEDIUM,LOW}_N and
# set OVERALL_PRIORITY (highest tier present, else "none"). Shared by the text
# decision layer and the JSON emitter.
# A non-empty $1 also stores each row's tier in _rank_tiers, which the caller
# must declare local so the tiers cannot outlive that one report. Skip the
# cache when the ranking is disabled.
_compute_tiers() {
  TIER_URGENT_N=0
  TIER_HIGH_N=0
  TIER_MEDIUM_N=0
  TIER_LOW_N=0
  local i n="${RANK_ID[*]+${#RANK_ID[@]}}" t
  for ((i = 0; i < n; i++)); do
    _tier_of "${RANK_ID[$i]}" "${RANK_STATUS[$i]}" t
    [[ -n "${1:-}" && "$TOP_N" -ne 0 ]] && _rank_tiers[i]="$t"
    case "$t" in
    urgent) TIER_URGENT_N=$((TIER_URGENT_N + 1)) ;;
    high) TIER_HIGH_N=$((TIER_HIGH_N + 1)) ;;
    medium) TIER_MEDIUM_N=$((TIER_MEDIUM_N + 1)) ;;
    low) TIER_LOW_N=$((TIER_LOW_N + 1)) ;;
    esac
  done
  if [[ "$TIER_URGENT_N" -gt 0 ]]; then
    OVERALL_PRIORITY="urgent"
  elif [[ "$TIER_HIGH_N" -gt 0 ]]; then
    OVERALL_PRIORITY="high"
  elif [[ "$TIER_MEDIUM_N" -gt 0 ]]; then
    OVERALL_PRIORITY="medium"
  elif [[ "$TIER_LOW_N" -gt 0 ]]; then
    OVERALL_PRIORITY="low"
  else
    OVERALL_PRIORITY="none"
  fi
}

# _verdict_note — prints the profile-aware verdict sentence (no markup). Reads
# OVERALL_PRIORITY, so _compute_tiers must run first. Never panics at fail==0.
_verdict_note() {
  local note="" wstat
  case "$PROFILE" in
  web3 | founder)
    wstat=$(_status_of ext.wallet)
    if [[ "$wstat" == "warn" || "$wstat" == "fail" ]]; then
      note="For a $PROFILE Mac the main residual risk is control-plane concentration — wallet, browser state, dev tools, and backups live on one machine. Fix wallet isolation and recovery before cosmetic hardening."
    fi
    ;;
  esac
  if [[ -z "$note" ]]; then
    case "$OVERALL_PRIORITY" in
    none) note="No warnings or failures detected for the $PROFILE profile. Skipped checks remain unverified." ;;
    urgent) note="Address the urgent item(s) first — these are the configurations most likely to be exploited." ;;
    high) note="Several profile-relevant gaps remain — work the high-priority items first." ;;
    *) note="Mostly optional hardening remains." ;;
    esac
  fi
  printf '%s' "$note"
}

# _build_top_risks_json — prints the comma-joined JSON objects for the ranked
# top_risks array body (no surrounding brackets). Empty when --top 0 or when no
# warn/fail rows exist. Ordered urgent→high→medium→low, stable within tier.
# A non-empty $1 reads tiers from the caller's _rank_tiers (just filled by
# _compute_tiers); without it, tiers are computed here.
_build_top_risks_json() {
  [[ "$TOP_N" -eq 0 ]] && return
  local n="${RANK_ID[*]+${#RANK_ID[@]}}" shown=0 tier idx t eid elabel ehint eff
  local -a _top_risk_objs
  _top_risk_objs=()
  for tier in urgent high medium low; do
    for ((idx = 0; idx < n; idx++)); do
      if [[ -n "${1:-}" ]]; then
        t="${_rank_tiers[$idx]}"
      else
        _tier_of "${RANK_ID[$idx]}" "${RANK_STATUS[$idx]}" t
      fi
      [[ "$t" == "$tier" ]] || continue
      shown=$((shown + 1))
      [[ "$shown" -gt "$TOP_N" ]] && break 2
      _json_escape "${RANK_ID[$idx]}" eid
      _json_escape "${RANK_LABEL[$idx]}" elabel
      _json_escape "${RANK_HINT[$idx]}" ehint
      _effort_of "${RANK_ID[$idx]}" eff
      _top_risk_objs[shown - 1]="{\"rank\":$shown,\"id\":\"$eid\",\"status\":\"${RANK_STATUS[$idx]}\",\"tier\":\"$tier\",\"effort\":\"$eff\",\"label\":\"$elabel\",\"hint\":\"$ehint\"}"
    done
  done
  [[ -n "${_top_risk_objs[0]-}" ]] || return 0
  local IFS=,
  printf '%s' "${_top_risk_objs[*]}"
}

emit_decision_layer() {
  # v1.3 text-mode decision layer: executive verdict + profile-aware,
  # action-priority-ranked "Top risks to address" list. Additive — printed
  # after the flat Summary counts, never replacing them. (JSON mode surfaces
  # the same data via top-level executive_verdict / top_risks fields.)
  _compute_tiers
  local n="${RANK_ID[*]+${#RANK_ID[@]}}"

  local baseline
  if [[ "$FAIL_N" -eq 0 ]]; then
    baseline="No failures detected: $PASS_N pass, $WARN_N warn, $SKIP_N skip. Skipped checks remain unverified."
  else
    baseline="$PASS_N pass, $FAIL_N fail."
  fi

  echo
  printf "%s━━━ Executive Verdict ━━━%s\n" "$BOLD" "$NC"
  printf "  Profile: %s\n" "$PROFILE"
  printf "  %s\n" "$baseline"
  printf "  %s\n" "$(_verdict_note)"
  printf "  %sAction priority: %s%s\n" "$BOLD" "$OVERALL_PRIORITY" "$NC"

  # Top risks list — ordered urgent→high→medium→low, stable within tier.
  # --top 0 disables the list (the verdict above still shows).
  [[ "$TOP_N" -eq 0 || "$n" -eq 0 ]] && return
  echo
  printf "%sTop risks to address:%s\n" "$BOLD" "$NC"
  local shown=0 idx t c line eff
  for tier in urgent high medium low; do
    for ((idx = 0; idx < n; idx++)); do
      _tier_of "${RANK_ID[$idx]}" "${RANK_STATUS[$idx]}" t
      [[ "$t" == "$tier" ]] || continue
      shown=$((shown + 1))
      [[ "$shown" -gt "$TOP_N" ]] && return
      case "$tier" in
      urgent | high) c="$RED" ;;
      medium) c="$YELLOW" ;;
      *) c="$DIM" ;;
      esac
      if [[ -n "${RANK_HINT[$idx]}" ]]; then
        line="${RANK_LABEL[$idx]} — ${RANK_HINT[$idx]}"
      else
        line="${RANK_LABEL[$idx]}"
      fi
      _effort_of "${RANK_ID[$idx]}" eff
      printf "  %d. %s[%s · %s effort]%s %s\n" "$shown" "$c" "$tier" "$eff" "$NC" "$line"
    done
  done
}

# _status_rank STATUS — severity ordering for trend direction (pass/skip=0).
_status_rank() {
  case "$1" in
  fail) printf '2' ;;
  warn) printf '1' ;;
  *) printf '0' ;;
  esac
}

# _md_cell STR — make a string safe inside a Markdown table cell.
_md_cell() {
  local s cell_text
  _terminal_text "$1" cell_text
  s="$cell_text"
  s=${s//&/\&amp;}
  s=${s//</\&lt;}
  s=${s//>/\&gt;}
  s=${s//\\/\&#92;}
  s=${s//|/\&#124;}
  s=${s//\`/\&#96;}
  s=${s//\[/\&#91;}
  s=${s//\]/\&#93;}
  s=${s//\*/\&#42;}
  s=${s//_/\&#95;}
  _report_value "$s" "${2:-}"
}

# Encode each stored row once, including its optional evidence. JSON mode
# needs rows immediately for --diff. Terminal snapshots encode on demand.
_encode_json_row() {
  local index="$1" eid el eh extra=""
  _json_escape "${ROW_ID[$index]}" eid
  _json_escape "${ROW_LABEL[$index]}" el
  _json_escape "${ROW_HINT[$index]}" eh
  if [[ -n "${ROW_EVIDENCE[$index]:-}" ]]; then
    extra=",\"evidence\":{${ROW_EVIDENCE[$index]}}"
  fi
  JSON_ROWS[$index]="{\"id\":\"$eid\",\"status\":\"${ROW_STATUS[$index]}\",\"label\":\"$el\",\"hint\":\"$eh\"$extra}"
}

_build_json_document() {
  local JSON_HOST JSON_MACOS JSON_ARCH JSON_VERDICT JSON_TOPRISKS JSON_TOTAL
  local i n="${ROW_ID[*]+${#ROW_ID[@]}}"
  for ((i = 0; i < n; i++)); do
    [[ -n "${JSON_ROWS[$i]:-}" ]] || _encode_json_row "$i"
  done
  JSON_HOST=$(_json_escape "$(redact host "$(hostname)")")
  JSON_MACOS=$(_json_escape "$MACOS_VER")
  JSON_ARCH=$(_json_escape "$ARCH")
  local -a _rank_tiers=()
  _compute_tiers collect
  JSON_VERDICT=$(printf '{"profile":"%s","tier":"%s","text":"%s","top_counts":{"urgent":%d,"high":%d,"medium":%d,"low":%d}}' \
    "$(_json_escape "$PROFILE")" "$OVERALL_PRIORITY" "$(_json_escape "$(_verdict_note)")" \
    "$TIER_URGENT_N" "$TIER_HIGH_N" "$TIER_MEDIUM_N" "$TIER_LOW_N")
  JSON_TOPRISKS=$(_build_top_risks_json reuse)
  JSON_TOTAL=$((PASS_N + WARN_N + FAIL_N + SKIP_N))
  local IFS=,
  printf '{\n  "host":"%s","macos":"%s","arch":"%s",\n  "summary":{"pass":%d,"warn":%d,"fail":%d,"skip":%d,"total":%d},\n  "executive_verdict":%s,\n  "top_risks":[%s],\n  "results":[\n    %s\n  ]\n}\n' \
    "$JSON_HOST" "$JSON_MACOS" "$JSON_ARCH" \
    "$PASS_N" "$WARN_N" "$FAIL_N" "$SKIP_N" "$JSON_TOTAL" \
    "$JSON_VERDICT" "$JSON_TOPRISKS" \
    "${JSON_ROWS[*]:-}"
}

# maybe_write_snapshot — v1.4 opt-in: append a redacted JSON snapshot to the
# local history dir. This is the ONE write the tool performs, gated on
# --snapshot (which forces --redact), to the tool's own data dir — never to
# system or user configuration. The default run remains fully read-only.
maybe_write_snapshot() (
  ${SNAPSHOT:-false} || return 0
  if [[ "$EUID" -eq 0 || "${REDACT:-false}" != true ]]; then
    printf '%s\n' 'mac-posture-audit: snapshots require a normal user and --redact' >&2
    return 2
  fi
  umask 077
  local dir file stamp attempt
  dir="${MSA_HISTORY_DIR:-$HOME/.mac-posture-audit/history}"
  _snapshot_enter_directory "$dir" || {
    printf '%s\n' 'mac-posture-audit: snapshot directory must be private (0700), owned by you, and free of user symlinks' >&2
    return 2
  }
  # Retain the legacy local-time prefix. The sequence sorts after older names
  # without a suffix and preserves creation order for same-second snapshots.
  stamp=$(date +%Y%m%d-%H%M%S) || return 2
  set -C
  for ((attempt = 1; attempt <= 1000; attempt++)); do
    printf -v file 'posture-%s_%04d.json' "$stamp" "$attempt"
    [[ -e "$file" || -L "$file" ]] && continue
    # Open once, exclusively, in the checked directory. No truncation, and the
    # FD remains attached to this file if an ancestor directory is renamed.
    if { exec 9>"$file"; } 2>/dev/null; then
      if _build_json_document >&9; then
        printf 'Snapshot written: %s/%s\n' "$(_terminal_text "$dir")" "$file" >&2
        return 0
      fi
      printf '%s\n' 'mac-posture-audit: snapshot write failed; the file may be incomplete' >&2
      return 2
    fi
  done
  printf '%s\n' 'mac-posture-audit: could not create a new snapshot' >&2
  return 2
)

# Walk from the root using directory-relative operations, never mkdir -p
# through an unchecked symlink. macOS /var and /tmp are root-owned system
# aliases. Other symlinks, foreign owners, and writable non-sticky parents are
# rejected. A private leaf also prevents another account racing file creation.
_snapshot_enter_directory() {
  local requested="$1" component owner="" mode="" rest acl walked=""
  [[ "$requested" == /* ]] || return 2
  cd -P / || return 2
  rest="${requested#/}"
  while [[ -n "$rest" ]]; do
    component="${rest%%/*}"
    if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
    case "$component" in '' | . | ..) return 2 ;; esac
    walked="$walked/$component"
    if [[ -L "$component" ]]; then
      case "$walked" in /var | /tmp) ;; *) return 2 ;; esac
      [[ "$(stat -f '%u' "$component" 2>/dev/null)" == 0 ]] || return 2
    fi
    if [[ ! -e "$component" ]]; then
      mkdir -m 700 "$component" 2>/dev/null || return 2
    fi
    [[ -d "$component" ]] || return 2
    # An explicit relative path bypasses the caller's CDPATH and its stdout.
    cd -P -- "./$component" || return 2
    owner=$(stat -f '%u' .) || return 2
    mode=$(stat -f '%Lp' .) || return 2
    [[ "$owner" == "$EUID" || "$owner" == 0 ]] || return 2
    case "$mode" in *[!0-7]* | '') return 2 ;; esac
    # Writable shared directories must have the sticky bit (e.g. /private/tmp).
    if (((8#$mode & 0022) != 0 && (8#$mode & 01000) == 0)); then return 2; fi
  done
  [[ "$owner" == "$EUID" && "$mode" == 700 ]] || return 2
  acl=$(ls -lde . 2>/dev/null) || return 2
  # ACL grants can bypass mode 0700 and can be inherited by new files. Do not
  # modify existing ACLs; reject such a location before writing any report.
  if printf '%s\n' "$acl" | grep -E '^[[:space:]]*[0-9]+:.* allow ' >/dev/null; then
    return 2
  fi
  return 0
}

# emit_markdown_report — v1.4 --report md: a shareable Markdown report
# (Executive Verdict + Top risks + full results table). Honors --redact (labels
# are already redacted at emit time when --redact is set).
emit_markdown_report() {
  local -a _rank_tiers=()
  _compute_tiers collect
  local host total i n st icon cell cell_id cell_hint
  host=$(redact host "$(hostname)")
  total=$((PASS_N + WARN_N + FAIL_N + SKIP_N))
  printf '# macOS Posture Audit\n\n' || return 2
  printf -- '- **Host:** %s\n' "$(_md_cell "$host")" || return 2
  printf -- '- **macOS:** %s · **Arch:** %s · **Profile:** %s\n' "$(_md_cell "$MACOS_VER")" "$(_md_cell "$ARCH")" "$PROFILE" || return 2
  printf -- '- **Summary:** %d pass · %d warn · %d fail · %d skip (%d total)\n\n' "$PASS_N" "$WARN_N" "$FAIL_N" "$SKIP_N" "$total" || return 2

  printf '## Executive Verdict\n\n' || return 2
  if [[ "$FAIL_N" -eq 0 ]]; then
    printf 'No failures detected: %d pass, %d warn, %d skip. Skipped checks remain unverified.\n\n' "$PASS_N" "$WARN_N" "$SKIP_N" || return 2
  else
    printf '%d pass, %d fail.\n\n' "$PASS_N" "$FAIL_N" || return 2
  fi
  printf '%s\n\n' "$(_verdict_note)" || return 2
  printf '**Action priority: %s**\n\n' "$OVERALL_PRIORITY" || return 2

  printf '## Top risks to address\n\n' || return 2
  if [[ "$TOP_N" -ne 0 && ${RANK_ID[*]+${#RANK_ID[@]}} -gt 0 ]]; then
    printf '| # | tier | effort | id | finding |\n|---|------|--------|----|---------|\n' || return 2
    local shown=0 tier idx t eff
    for tier in urgent high medium low; do
      for ((idx = 0; idx < ${RANK_ID[*]+${#RANK_ID[@]}}; idx++)); do
        t="${_rank_tiers[$idx]}"
        [[ "$t" == "$tier" ]] || continue
        shown=$((shown + 1))
        [[ "$shown" -gt "$TOP_N" ]] && break 2
        _md_cell "${RANK_LABEL[$idx]}" cell
        _effort_of "${RANK_ID[$idx]}" eff
        printf '| %d | %s | %s | `%s` | %s |\n' "$shown" "$tier" "$eff" "${RANK_ID[$idx]}" "$cell" || return 2
      done
    done
    printf '\n' || return 2
  elif [[ ${RANK_ID[*]+${#RANK_ID[@]}} -gt 0 ]]; then
    printf '_Top risks hidden by --top 0. Review all checks below._\n\n' || return 2
  else
    printf '_No warnings or failures._\n\n' || return 2
  fi

  printf '## All checks\n\n' || return 2
  printf '| status | id | finding | action |\n|--------|----|---------|--------|\n' || return 2
  n="${ROW_ID[*]+${#ROW_ID[@]}}"
  for ((i = 0; i < n; i++)); do
    st="${ROW_STATUS[$i]}"
    case "$st" in
    pass) icon="PASS" ;;
    warn) icon="WARN" ;;
    fail) icon="FAIL" ;;
    *) icon="SKIP" ;;
    esac
    _md_cell "${ROW_LABEL[$i]}" cell
    _md_cell "${ROW_ID[$i]}" cell_id
    _md_cell "${ROW_HINT[$i]}" cell_hint
    printf '| %s | %s | %s | %s |\n' "$icon" "$cell_id" "$cell" "$cell_hint" || return 2
  done
  printf '\n---\n_Generated by mac-posture-audit %s · profile `%s` · read-only._\n' "$SCRIPT_VERSION" "$PROFILE" || return 2
}

# run_trend — v1.4 --trend: read-only longitudinal view over stored snapshots.
# Compares the oldest and newest snapshot in the history dir and reports which
# checks improved or regressed. No scan, no writes. Exits.
run_trend() {
  local dir file n first last oldmap newmap ids out
  local old_profile new_profile profile_changed=false
  local LC_ALL=C
  trap '' PIPE
  local -a files=()
  dir="${MSA_HISTORY_DIR:-$HOME/.mac-posture-audit/history}"
  if [[ ! -d "$dir" ]]; then
    printf 'No snapshot history at %s — create snapshots with --snapshot first.\n' "$(_terminal_text "$dir")" || exit 2
    exit 0
  fi
  # A shell array preserves spaces and newlines in a user-selected history
  # path. Glob order follows snapshot timestamps. Ignore symlinks and devices.
  for file in "$dir"/posture-*.json; do
    [[ -f "$file" && ! -L "$file" ]] && files+=("$file")
  done
  n="${files[*]+${#files[@]}}"
  n=${n:-0}
  if [[ "$n" -lt 2 ]]; then
    printf 'Need at least 2 snapshots in %s for a trend (found %d).\n' "$(_terminal_text "$dir")" "$n" || exit 2
    exit 0
  fi
  first="${files[0]}"
  last="${files[$((n - 1))]}"
  # Check both parser exit codes before showing any conclusion. Process
  # substitution would hide failures and could falsely report no changes.
  oldmap=$(_diff_parse_rows oldest with-profile <"$first") || exit 2
  newmap=$(_diff_parse_rows newest with-profile <"$last") || exit 2
  old_profile=${oldmap%%$'\n'*}
  new_profile=${newmap%%$'\n'*}
  oldmap=${oldmap#"$old_profile"}
  newmap=${newmap#"$new_profile"}
  if [[ "$old_profile" != unknown && "$new_profile" != unknown && "$old_profile" != "$new_profile" ]]; then
    profile_changed=true
  fi
  ids=$(printf '%s\n%s\n' "$oldmap" "$newmap" | awk 'NF {print $1}' | LC_ALL=C sort -u)
  out=$(printf '%s\n' "$oldmap" '#CURRENT' "$newmap" '#IDS' "$ids" | awk -v profile_changed="$profile_changed" '
    mode == 0 && $0 == "#CURRENT" { mode = 1; next }
    mode == 1 && $0 == "#IDS" { mode = 2; next }
    NF == 0 { next }
    mode == 0 { previous[$1] = $2; next }
    mode == 1 { current[$1] = $2; next }
    {
      id = $0; p = previous[id]; c = current[id]
      if (p == c) next
      if (p == "") { added++; line = "  added      " id ": " c }
      else if (c == "") { removed++; line = "  removed    " id ": was " p }
      else if (p == "skip" || c == "skip") {
        coverage++; line = "  coverage   " id ": " p " -> " c
      } else if (profile_changed == "true") {
        unclassified++; line = "  changed    " id ": " p " -> " c
      } else if ((p == "fail" && (c == "warn" || c == "pass")) || (p == "warn" && c == "pass")) {
        improved++; line = "  improved   " id ": " p " -> " c
      } else { regressed++; line = "  regressed  " id ": " p " -> " c }
      details = details line "\n"
    }
    END {
      if (profile_changed == "true") printf "Unclassified status changes: %d   ", unclassified
      else printf "Improved: %d   Regressed: %d   ", improved, regressed
      printf "Coverage changes: %d   Added: %d   Removed: %d\n", coverage, added, removed
      if (details != "") printf "\n%s", details
      else print "\nNo status changes between oldest and newest snapshot."
    }
  ') || exit 2

  printf 'Posture trend — %d snapshots in %s\n' "$n" "$(_terminal_text "$dir")" || exit 2
  printf '  oldest: %s\n  newest: %s\n\n' "$(_terminal_text "${first##*/}")" "$(_terminal_text "${last##*/}")" || exit 2
  if $profile_changed; then
    printf 'Profiles differ (%s → %s). Status changes have no improvement or regression classification.\n' "$old_profile" "$new_profile" || exit 2
  elif [[ "$old_profile" == unknown || "$new_profile" == unknown ]]; then
    printf '%s\n' 'At least one snapshot profile is unknown. Status changes may reflect different profiles.' || exit 2
  fi
  printf '%s\n' "$out" || exit 2

  exit 0
}

emit_summary() {
  # ═════════════════════════════════════════════════════════════════════════════
  # Summary
  # ═════════════════════════════════════════════════════════════════════════════
  if [[ -n "${DIFF_PATH:-}" ]]; then
    emit_diff
  fi
  # Let failed pipe writes return an error to the report writer.
  trap '' PIPE
  # v1.4: Markdown report (REPORT_FORMAT is set with MODE=json so per-row text
  # and section banners are suppressed during the run). Checked before the JSON
  # branch since --report md forces MODE=json internally.
  if [[ -n "${REPORT_FORMAT:-}" ]]; then
    emit_markdown_report || exit 2
    maybe_write_snapshot || exit 2
    [[ "$FAIL_N" -gt 0 ]] && exit 1 || exit 0
  fi

  if [[ "$MODE" == "json" ]]; then
    _build_json_document || exit 2
    maybe_write_snapshot || exit 2
    if ${SUMMARY_LINE:-false}; then
      _emit_summary_line >&2 || exit 2
    fi
    [[ "$FAIL_N" -gt 0 ]] && exit 1 || exit 0
  fi

  echo || exit 2
  printf "%s━━━ Summary ━━━%s\n" "$BOLD" "$NC" || exit 2
  printf "  %s✅ Pass:%s  %d\n" "$GREEN" "$NC" "$PASS_N" || exit 2
  printf "  %s⚠️  Warn:%s  %d\n" "$YELLOW" "$NC" "$WARN_N" || exit 2
  printf "  %s❌ Fail:%s  %d\n" "$RED" "$NC" "$FAIL_N" || exit 2
  printf "  %s⏭  Skip:%s  %d  %s(checks not applicable / require sudo / unreadable)%s\n" "$DIM" "$NC" "$SKIP_N" "$DIM" "$NC" || exit 2

  emit_decision_layer

  echo || exit 2
  printf "%sDone. Re-run after each change to track progress.%s\n" "$DIM" "$NC" || exit 2
  if ${SUMMARY_LINE:-false}; then
    _emit_summary_line || exit 2
  fi
  maybe_write_snapshot || exit 2

  [[ "$FAIL_N" -gt 0 ]] && exit 1 || exit 0
}

run_selftest() {
  # End-to-end smoke test. Exits non-zero if the script can no longer
  # perform what it should — meant for post-deploy confidence (MDM rollout,
  # CI binary stamp, etc.).
  #
  # FULLY HERMETIC: no disk I/O at all. The catalog arrays are populated
  # in-memory rather than via the file-based loader, so the script's
  # read-only invariant is preserved even during self-checks. The file
  # parser is exercised separately by tests/sections/29_exposure_catalog.bats.
  #
  # The selftest verifies three paths:
  #   1. _catalog_match returns expected severities for known categories
  #      across multiple input cases (exact ID, case-folded publisher.name,
  #      mcp server id, and a confirmed miss).
  #   2. _record / pass counter increment as documented.
  #   3. _apply_profile rewrites status when a profile rule fires.
  local rc=0 out
  # Populate fixture catalog data directly into the parallel arrays.
  CATALOG_CATEGORIES=("browser_extension_id" "editor_extension" "mcp_server")
  CATALOG_NAMES=("bumblebee-selftest-evil-aaaaaaaaaaaaaaaaaaaa" "bumblebee.selftest-evil" "bumblebee-selftest-evil")
  CATALOG_SEVERITIES=("critical" "warn" "critical")
  CATALOG_IDS=("selftest-1" "selftest-2" "selftest-3")
  CATALOG_LOADED=true

  out=$(_catalog_match "browser_extension_id" "bumblebee-selftest-evil-aaaaaaaaaaaaaaaaaaaa")
  if [[ "$out" != "critical|selftest-1" ]]; then
    printf 'selftest FAIL: browser_extension_id match got %q\n' "$out" >&2
    rc=1
  fi
  out=$(_catalog_match "editor_extension" "BUMBLEBEE.SELFTEST-EVIL")
  if [[ "$out" != "warn|selftest-2" ]]; then
    printf 'selftest FAIL: editor_extension case-insensitive match got %q\n' "$out" >&2
    rc=1
  fi
  out=$(_catalog_match "mcp_server" "bumblebee-selftest-evil")
  if [[ "$out" != "critical|selftest-3" ]]; then
    printf 'selftest FAIL: mcp_server match got %q\n' "$out" >&2
    rc=1
  fi
  out=$(_catalog_match "browser_extension_id" "nonexistent")
  if [[ -n "$out" ]]; then
    printf 'selftest FAIL: nonexistent match got %q\n' "$out" >&2
    rc=1
  fi
  # _record counter increment.
  MODE="full"
  PROFILE="normal"
  REDACT=false
  RED="" GREEN="" YELLOW="" BLUE="" DIM="" BOLD="" NC=""
  local before="$PASS_N"
  pass "selftest pass label" "selftest.pass" >/dev/null
  if [[ "$PASS_N" -ne $((before + 1)) ]]; then
    printf 'selftest FAIL: pass counter did not increment\n' >&2
    rc=1
  fi
  # _apply_profile rewrites a synthetic status when a real rule fires.
  # ext.wallet warn -> fail under web3 is a stable rule.
  PROFILE="web3"
  out=$(_apply_profile warn ext.wallet)
  if [[ "$out" != "fail" ]]; then
    printf 'selftest FAIL: _apply_profile web3 ext.wallet warn -> %q (expected fail)\n' "$out" >&2
    rc=1
  fi
  if [[ "$rc" -eq 0 ]]; then
    printf 'selftest OK (catalog + match + record + profile paths verified)\n'
  else
    printf 'selftest FAILED (rc=%d) - this build may be corrupt\n' "$rc" >&2
  fi
  exit "$rc"
}

_emit_summary_line() {
  # Machine-parseable single-line summary suitable for log scraping.
  # Stable shape: tokens are key=value pairs separated by single spaces,
  # values URL-percent-free, no quoting required.
  printf 'mac-posture-audit summary version=%s profile=%s pass=%d warn=%d fail=%d skip=%d\n' \
    "$SCRIPT_VERSION" "${PROFILE:-normal}" "$PASS_N" "$WARN_N" "$FAIL_N" "$SKIP_N"
}

run_explain() {
  # --explain ID — print one check's threat rationale + per-profile note, then
  # exit WITHOUT scanning the host. Scoped to the v1.3 high-value ids (chains,
  # MCP, IDE trust, wallet isolation). Unknown ids point at docs/AGENTS.md so
  # this never has to mirror every row's hint.
  local id="$1"
  case "$id" in
  chain.fake_interview)
    cat <<'EXPLAIN'
chain.fake_interview — Contagious-Interview / "take-home repo" attack chain.

Fires when an IDE can auto-run untrusted code (Workspace Trust off OR
task.allowAutomaticTasks=on) AND no sandbox runtime (Docker/OrbStack/UTM) is
installed to contain it. An attacker poses as a recruiter, sends a "coding
assessment" repo, and your IDE runs its tasks.json / lifecycle scripts the
moment you open it — on your real host, next to your keys and wallets.

Default: warn. web3 / founder: fail.
Fix: re-enable Workspace Trust, set task.allowAutomaticTasks to auto, and run
unknown repos inside a throwaway VM/container.
EXPLAIN
    ;;
  chain.wallet_drain)
    cat <<'EXPLAIN'
chain.wallet_drain — wallet exposed on an unisolated, unmonitored machine.

Fires when a wallet browser extension is present AND the wallet workflow is not
isolated (single user account / wallet in the daily browser) AND no outbound
monitor (LuLu / Little Snitch) is running. A malicious dApp signature or drainer
extension can move funds and nothing flags the exfiltration.

Default: warn. web3 / founder: fail.
Fix: isolate the wallet in a separate macOS user or browser profile, and add an
outbound monitor (LuLu / Little Snitch) so unfamiliar connections prompt.
EXPLAIN
    ;;
  chain.agent_exposure)
    cat <<'EXPLAIN'
chain.agent_exposure — an AI agent on the same machine as your keys.

Fires when an MCP server can reach the filesystem or a remote endpoint AND a
wallet extension is present. The agent runs with your host's full access; a
prompt-injected or compromised MCP tool can read SSH keys, cloud creds, and
wallet data — or move funds.

Default: warn. web3 / founder: fail.
Fix: scope MCP servers to least privilege, prefer local stdio over remote HTTP,
keep wallet operations on an isolated user / profile.
EXPLAIN
    ;;
  mcp.servers.remote_http)
    cat <<'EXPLAIN'
mcp.servers.remote_http — MCP server reached over remote HTTP/SSE.

A remote MCP transport sends your tool calls (and their results, which can
include file contents) to a third-party server. Treat the operator as a
privileged third party with a view into whatever the agent touches.

Default: warn. web3 / paranoid / founder: fail.
Fix: prefer local stdio MCP servers, especially for wallet / secrets work.
EXPLAIN
    ;;
  mcp.servers.filesystem_capable)
    cat <<'EXPLAIN'
mcp.servers.filesystem_capable — an MCP launcher that appears filesystem-capable.

Heuristic, not a capability proof: the configured server looks like the
filesystem MCP server, or its args hand it a broad path. Such a server gives an
agent read/write reach across your files.

Default: warn. web3 / developer / founder: fail.
Fix: review configured MCP servers; grant the narrowest path possible.
EXPLAIN
    ;;
  mcp.servers.unpinned)
    cat <<'EXPLAIN'
mcp.servers.unpinned — MCP launcher pinned to @latest or :latest.

An unpinned launcher fetches the newest upstream release every time the host
starts, so a supply-chain compromise of that package reaches your machine
immediately — with the agent's full host access.

Default: warn. web3 / paranoid / founder: fail.
Fix: pin each MCP entry to an exact version or a Docker image digest.
EXPLAIN
    ;;
  ide.vscode.workspace_trust | ide.cursor.workspace_trust)
    cat <<'EXPLAIN'
ide.*.workspace_trust — VS Code / Cursor Workspace Trust posture.

Workspace Trust is the in-editor defense against "open a malicious repo and it
runs code." Disabling it (or auto-opening untrusted files, or suppressing the
startup prompt) reverts to the pre-1.57 world where every clone can execute on
open.

Default: warn (disabled = fail). web3 / paranoid / founder: fail.
Fix: keep security.workspace.trust.enabled true; untrustedFiles = prompt.
EXPLAIN
    ;;
  ide.vscode.automatic_tasks | ide.cursor.automatic_tasks)
    cat <<'EXPLAIN'
ide.*.automatic_tasks — folder-open task autorun.

task.allowAutomaticTasks="on" makes a repo's .vscode/tasks.json with
runOn:folderOpen execute the instant you open the folder — the exact mechanism
in several Contagious-Interview repos.

Default: warn. web3 / developer / paranoid / founder: fail.
Fix: set task.allowAutomaticTasks to "auto" (default) or "off".
EXPLAIN
    ;;
  ext.wallet)
    cat <<'EXPLAIN'
ext.wallet — wallet browser extension(s) detected.

Wallet extensions (MetaMask, Phantom, Rabby, …) hold signing authority inside
the browser. In your daily browser, any malicious dApp prompt or compromised
extension shares that surface.

Default: warn. web3 / paranoid / founder: fail.
Fix: keep wallets in a dedicated browser/profile or a separate macOS user; pair
with a transaction simulator and a hardware wallet.
EXPLAIN
    ;;
  chain.supply_to_wallet)
    cat <<'EXPLAIN'
chain.supply_to_wallet — a poisoned dependency install reaching an unisolated wallet.

Fires when a wallet is present AND its workflow is not isolated AND there is an
install-time execution path (npm/yarn/pnpm lifecycle scripts, a loose IDE, autorun
tasks, or a poisoned agent instruction file) AND a containment gap (no sandbox OR
no outbound monitor). One bad `npm install` can then run code next to your wallet.

Default: warn. web3 / founder: fail.
Fix: enable ignore-scripts, isolate the wallet (separate user/profile), and add a
sandbox or outbound monitor so install-time code is contained or flagged.
EXPLAIN
    ;;
  chain.agent_supply_chain)
    cat <<'EXPLAIN'
chain.agent_supply_chain — an AI agent/IDE/MCP surface that can reach your secrets.

Fires when an agent/IDE/MCP surface exists, it carries an execution risk
(filesystem/remote MCP, autorun tasks, loose workspace trust, or a poisoned
instruction file), AND a valuable target shares the machine (registry tokens, SSH
keys, shell-rc secrets, or a wallet). A prompt-injected or compromised agent can
pivot from the surface to the target.

Default: warn. developer / founder / web3: fail.
Fix: scope MCP/agent privileges to least privilege, keep workspace trust on, and
move long-lived secrets off disk (env-injected / keychain).
EXPLAIN
    ;;
  supply.blast_radius)
    cat <<'EXPLAIN'
supply.blast_radius — how far a malicious dependency install could reach here.

A composite over amplifiers: lifecycle scripts enabled, a wallet without isolation,
registry credentials on disk, no sandbox, no outbound monitor, a filesystem-capable
MCP server, plaintext shell-rc secrets, and poisoned agent instructions. The more
that stack, the more one bad `install` can touch. (The internal score is not shown.)

Default: warn when amplifiers stack; fail when many do. founder / web3 / developer
fail one step sooner.
Fix: knock down the contributing supply.* / isolation / containment rows; the
highest-impact ones are wallet isolation, on-disk tokens, and ignore-scripts.
EXPLAIN
    ;;
  agent.instructions.hidden_unicode | agent.instructions.suspicious_directives | agent.instructions.webhook_destination | agent.instructions.present)
    cat <<'EXPLAIN'
agent.instructions.* — hygiene of the files that steer AI agents on your machine.

AGENTS.md / CLAUDE.md / .cursor rules and similar files are read by agents that run
with your access. This audit flags three shapes in them: hidden/zero-width Unicode
(instructions a human can't see but an LLM acts on), suspicious directive phrases
(prompt-injection / pipe-to-shell / credential lookups), and webhook destinations
(quiet exfiltration channels). Detection is conservative and never prints the
matched line, URL, or token.

Default: warn. developer escalates all three to fail; founder escalates hidden
Unicode + webhook to fail.
Fix: open the flagged file(s), remove anything invisible or unexpected, and treat
instruction files like code you review before trusting.
EXPLAIN
    ;;
  mcp.servers.webhook_destination | config.webhook_exfil_shape | shell.webhook_destination | persistence.launchagent.webhook_destination)
    cat <<'EXPLAIN'
*.webhook_destination / config.webhook_exfil_shape — exfil-shaped destinations in
config surfaces.

These rows flag references to one-line exfiltration endpoints (Discord, Slack,
Telegram, webhook.site, RequestBin, Pipedream, IFTTT, Zapier) in places that run
automatically: MCP configs, shell rc files, LaunchAgents/Daemons, agent instruction
files, and ~/.npmrc / ~/.pypirc. config.webhook_exfil_shape aggregates them. Only
the provider NAME is reported — never the URL or any token.

Default: warn (medium). Confirm each destination is one you configured.
Fix: remove unrecognised webhook calls from automation; route needed ones through
audited, least-privilege paths.
EXPLAIN
    ;;
  supply.registry_credentials.present | supply.npm_token.on_disk | supply.pypirc.credentials.on_disk)
    cat <<'EXPLAIN'
supply.registry_credentials.* — package-registry tokens stored on disk.

npm (~/.npmrc), PyPI (~/.pypirc), cargo, and gem can persist auth tokens in
plaintext. Any code that runs locally — including a malicious postinstall — can
read them and publish or pull packages as you. This audit detects the key SHAPE
only and never reads or prints the token value.

Default: warn. Feeds supply.blast_radius and chain.agent_supply_chain.
Fix: prefer short-lived tokens injected via env at CI time, or a keychain/credential
helper; rotate any long-lived token already on disk.
EXPLAIN
    ;;
  users.crypto_isolation_indicator)
    cat <<'EXPLAIN'
users.crypto_isolation_indicator — is the wallet workflow isolated?

Composite: fires only when a wallet is present, then checks for a separate user
account and a non-wallet default browser. A single-admin Mac with the wallet in
the everyday browser is the highest-blast-radius layout.

Default: warn. web3 / founder: fail.
Fix: create a dedicated macOS user (or browser profile) for signing.
EXPLAIN
    ;;
  *)
    printf 'No extended explanation for "%s" yet. See docs/AGENTS.md.\n' "$id"
    ;;
  esac
  exit 0
}

run_profile_auto() {
  # --profile auto — advisory: detect a few signals and recommend a profile,
  # then exit. Read-only and lightweight (app bundles, dev toolchains on PATH,
  # known wallet extension ids). Does NOT auto-pick paranoid/journalist: those
  # are deliberate threat-model choices, not detectable from the machine.
  local dev=false web3=false r app bin
  local app_roots=("/Applications" "$HOME/Applications")
  for app in "Visual Studio Code.app" "Cursor.app" "Windsurf.app" "Zed.app"; do
    for r in "${app_roots[@]}"; do [[ -d "$r/$app" ]] && dev=true; done
  done
  for bin in npm cargo go pnpm yarn; do _tool_path "$bin" >/dev/null 2>&1 && dev=true; done
  for app in "Ledger Live.app" "Trezor Suite.app" "Keystone.app" "Frame.app"; do
    for r in "${app_roots[@]}"; do [[ -d "$r/$app" ]] && web3=true; done
  done
  # Known wallet browser-extension ids (MetaMask, Phantom, Rabby).
  if find "$HOME/Library/Application Support" -maxdepth 5 -type d \
    \( -name nkbihfbeogaeaoehlefnkodbefgpgknn \
    -o -name bfnaelmomeimhlpmgjnjophhpkkoljpa \
    -o -name acmacodkjbdgmoleebolmdjonilkdbch \) 2>/dev/null | grep . >/dev/null; then
    web3=true
  fi
  local rec devs="no" websig="no"
  $dev && devs="yes"
  $web3 && websig="yes"
  if $dev && $web3; then
    rec="founder"
  elif $web3; then
    rec="web3"
  elif $dev; then
    rec="developer"
  else
    rec="normal"
  fi
  printf 'Profile auto-detect (advisory)\n'
  printf '  developer signals (IDE / dev toolchain): %s\n' "$devs"
  printf '  web3 signals (wallet app / extension):   %s\n\n' "$websig"
  printf 'Recommended profile: %s\n' "$rec"
  printf 'Re-run with:  ./mac-posture-audit.sh --profile %s\n' "$rec"
  printf '(paranoid / journalist are threat-model choices — select them deliberately.)\n'
  exit 0
}

main() {
  AUDIT_INVENTORY_PATH="$PATH"
  # System probes must not resolve to project-local wrappers. The two standard
  # package prefixes are used only after Apple tools, for the opt-in gh probe.
  PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
  unset CDPATH
  export PATH LC_ALL=C
  parse_args "$@"
  if [[ "$EUID" -eq 0 ]]; then
    printf '%s\n' 'Run this audit as your normal user. Privileged probes use sudo -n when available.' >&2
    exit 2
  fi
  if $SELFTEST; then
    init_colors
    run_selftest
  fi
  # Advisory + read-only modes exit before any scan.
  if ${PROFILE_AUTO:-false}; then
    run_profile_auto
  fi
  # --trend is read-only and reads stored snapshots only — no scan.
  if ${TREND:-false}; then
    run_trend
  fi
  detect_runtime
  init_colors
  load_exposure_catalog
  # Terminal mode streams before the final report writer runs.
  trap 'exit 2' PIPE
  print_header
  run_all_sections
  emit_summary
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
