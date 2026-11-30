#!/usr/bin/env bats

load '../helpers'

setup() {
  mkdir -p "$BATS_TEST_TMPDIR/home" "$BATS_TEST_TMPDIR/apps"
  export HOME="$BATS_TEST_TMPDIR/home"
  APP_ROOTS=("$BATS_TEST_TMPDIR/apps")
}

@test "Time Machine reports missing destinations and missing latest backup" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/no_destinations.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded warn "No Time Machine destinations configured"
  assert_recorded skip "Time Machine: no recent backup found"
}

@test "Time Machine destination parser records configured destination" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded pass "Time Machine destination configured: BackupDisk"
}

@test "Time Machine encryption — passes for Encrypted:1" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination_encrypted.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded pass "Time Machine destination is encrypted"
}

@test "Time Machine encryption — warns for Encrypted:0" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination_unencrypted.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded warn "Time Machine destination is unencrypted"
}

@test "Time Machine encryption — skips when no destination configured" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/no_destinations.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded skip "Time Machine has no destination configured"
}

@test "Time Machine encryption — skips when Encrypted field absent (older tmutil)" {
  load_script
  # destination.txt (the original fixture) has no Encrypted line — simulates older macOS.
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded skip "Time Machine encryption status not exposed"
}

@test "Time Machine encryption — paranoid profile escalates warn to fail" {
  load_script
  PROFILE="paranoid"
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination_unencrypted.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded fail "Time Machine destination is unencrypted"
}

@test "Time Machine encryption — mixed destinations (one encrypted, one not) warns" {
  # Regression for the v1.0.0 bug where the encryption check was an
  # ordered grep: any 'Encrypted: 1' anywhere in the output would emit
  # PASS even if another destination was explicitly unencrypted. The
  # fix counts both states and lets 'any unencrypted' dominate.
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destinations_mixed.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded warn "Time Machine: mixed destinations"
  [[ "${RESULTS_WARN[*]}" == *"1 unencrypted"* ]]
  [[ "${RESULTS_WARN[*]}" == *"1 encrypted"* ]]
}

@test "Time Machine encryption — two encrypted destinations both detected" {
  load_script
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destinations_both_encrypted.txt" ;;
  latestbackup) cat "$FIXTURE_ROOT/tmutil/no_latest.txt" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'

  section_18_backups

  assert_recorded pass "All 2 Time Machine destinations are encrypted"
}

mock_latest_backup() {
  export LATEST_BACKUP="$1" LATEST_BACKUP_STATUS="${2:-0}"
  mock_cli_script tmutil '#!/usr/bin/env bash
case "$1" in
  destinationinfo) cat "$FIXTURE_ROOT/tmutil/destination.txt" ;;
  latestbackup) printf "%s\n" "$LATEST_BACKUP"; exit "$LATEST_BACKUP_STATUS" ;;
  *) exit 1 ;;
esac'
  mock_cli_script defaults '#!/usr/bin/env bash
exit 1'
}

@test "configured destination and installed app cannot verify recovery" {
  load_script
  mkdir -p "${APP_ROOTS[0]}/Backblaze.app"
  mock_latest_backup "No backups found." 1

  section_18_backups

  [[ "$(_status_of backup.tm.destination)" == pass ]]
  [[ "$(_status_of backup.tm.recency)" == skip ]]
  assert_recorded skip "Offsite backup unverified"
  assert_recorded warn "no completed backup verified"
  [[ "$(_build_json_document)" == *'"offsite":false,"offsite_app_detected":true'* ]]
}

@test "unrecognized Time Machine timestamp leaves recovery unverified" {
  load_script
  mock_latest_backup "/Volumes/Backups/Backups.backupdb/fixture/Latest"

  section_18_backups

  [[ "$(_status_of backup.tm.recency)" == skip ]]
  assert_recorded warn "no completed backup verified"
}

@test "failed Time Machine probe cannot confirm a backup from its output" {
  load_script
  mock_latest_backup "/Volumes/Backups/Backups.backupdb/fixture/$(date +%Y-%m-%d-%H%M%S)" 1

  section_18_backups

  [[ "$(_status_of backup.tm.recency)" == skip ]]
  assert_recorded warn "no completed backup verified"
}

@test "completed Time Machine backup with cloud sync still requires offsite verification" {
  load_script
  mkdir -p "$HOME/Library/Mobile Documents/com~apple~CloudDocs"
  mock_latest_backup "/Volumes/Backups/Backups.backupdb/fixture/$(date -v-1d +%Y-%m-%d-%H%M%S)"

  section_18_backups

  [[ "$(_status_of backup.tm.recency)" == pass ]]
  assert_recorded warn "completed Time Machine backup found. Offsite copy unverified."
  [[ "$(_build_json_document)" == *'"time_machine":true,"time_machine_recency":"recent"'* ]]
}

@test "stale Time Machine backup cannot establish current recovery" {
  load_script
  mock_latest_backup "/Volumes/Backups/Backups.backupdb/fixture/$(date -v-9d +%Y-%m-%d-%H%M%S)"

  section_18_backups

  [[ "$(_status_of backup.tm.recency)" == fail ]]
  assert_recorded warn "Time Machine backup is stale"
  [[ "$(_build_json_document)" == *'"time_machine":false,"time_machine_recency":"stale"'* ]]
}


@test "Time Machine accepts APFS backup names and mounted paths" {
  load_script
  local stamp
  stamp=$(date -v-1d +%Y-%m-%d-%H%M%S)
  mock_latest_backup "com.apple.TimeMachine.$stamp.backup"
  section_18_backups
  [[ "$(_status_of backup.tm.recency)" == pass ]]

  reset_state
  mock_latest_backup "/Volumes/.timemachine/fixture/$stamp.backup/$stamp.backup"
  section_18_backups
  [[ "$(_status_of backup.tm.recency)" == pass ]]
}
