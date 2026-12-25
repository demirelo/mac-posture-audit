#!/usr/bin/env bats

load '../helpers'

@test "credential pattern hits in shell rc files fail without leaking values" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  printf 'export GH_TOKEN=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' >"$HOME/.zshrc"

  section_14_credentials

  assert_recorded fail "Plaintext credential pattern(s) in shell rc files: 1"
  assert_recorded pass "No .env / credentials.json / private_key files at \$HOME root"
}

@test "clean home directory records credential hygiene passes" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"

  section_14_credentials

  assert_recorded pass "No high-confidence credential patterns in shell rc files"
  assert_recorded pass "No .env / credentials.json / private_key files at \$HOME root"
}

# Each line below should fire as a high-confidence credential hit. These are
# all FAKE values shaped to match the patterns; placing them in a fixture
# .zshrc proves the regex engine finds them. Section_14 prints only counts +
# pattern names (filenames-only via grep -l), never the matched values.
@test "new high-confidence patterns are detected in a planted .zshrc" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  cat >"$HOME/.zshrc" <<'EOF'
export TELEGRAM_BOT_TOKEN=1234567890:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
export DISCORD_BOT_TOKEN=NjkwMTIzNDU2Nzg5MDEyMzQ1.X1abcd.xxxxxxxxxxxxxxxxxxxxxxxxxxx
export DIGITALOCEAN_PAT=dop_v1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export HF_TOKEN=hf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export REPLICATE_API_TOKEN=r8_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export LINEAR_API_KEY=lin_api_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export NOTION_TOKEN=secret_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export MAILGUN_KEY=key-1234567890abcdef1234567890abcdef
export SENTRY_DSN=https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@o12345.ingest.sentry.io/123456
export GITLAB_TOKEN=glpat-AbCdEfGhIjKlMnOpQrSt
export ALCHEMY_RPC=https://eth-mainnet.g.alchemy.com/v2/AbCdEfGhIjKlMnOpQrSt12345
export INFURA_RPC=https://mainnet.infura.io/v3/aabbccddeeff00112233445566778899
EOF
  # Built at run time: GitHub push protection refuses a literal key shape.
  printf 'export POSTHOG_PERSONAL=phx_%040d\n' 0 >>"$HOME/.zshrc"

  section_14_credentials

  # The label format is "Plaintext credential pattern(s) in shell rc files: N"
  # where N is the count of (file, pattern_label) pairs. We expect 13 hits
  # from the 13 distinct patterns above.
  assert_recorded fail "Plaintext credential pattern(s) in shell rc files: 13"
}

@test "a token in a login or fish startup file fails" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME/.config/fish"
  printf 'export GH_TOKEN=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' >"$HOME/.zprofile"
  printf 'set -x GH_TOKEN ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' >"$HOME/.config/fish/config.fish"

  section_14_credentials

  assert_recorded fail "Plaintext credential pattern(s) in shell rc files: 2"
}

@test "public keys and ordinary words that contain sk- pass" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  cat >"$HOME/.zshrc" <<'EOF'
export STRIPE_PUBLISHABLE=pk_live_aaaaaaaaaaaaaaaaaaaaaaaa
export POSTHOG_PROJECT=phc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
alias report="open ~/work/risk-management-weekly-report"
EOF

  section_14_credentials

  assert_recorded pass "No high-confidence credential patterns in shell rc files"
}

@test "sk- key at the start of a value still fails" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  printf 'export OPENAI_API_KEY="sk-proj-aaaaaaaaaaaaaaaaaaaaaaaa"\n' >"$HOME/.zshrc"

  section_14_credentials

  assert_recorded fail "Plaintext credential pattern(s) in shell rc files: 1"
}

@test "one-line .netrc entry with a password is reported" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  printf 'machine api.example login me password hunter2\n' >"$HOME/.netrc"
  mock_cli_script stat '#!/usr/bin/env bash
printf "644\n"'

  section_14_credentials

  assert_recorded fail ".netrc has password entries with loose perms"
}

@test ".npmrc reference to an environment variable is not a stored token" {
  load_script
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  printf '//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n' >"$HOME/.npmrc"

  section_14_credentials

  [[ "$STATUS_BY_ID" != *"cred.npmrc.token"* ]]
}
