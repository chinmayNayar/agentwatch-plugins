#!/bin/sh
# shellcheck disable=SC2015  # pass/fail always return 0, so "A && pass || fail" is safe here
# Tests for deploy/mdm/agentwatch-mdm.sh with a fake agentwatch binary.
# Runs unprivileged (AW_MDM_ALLOW_USER=1) in a temp dir. Exit 0 = all passed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../../deploy/mdm/agentwatch-mdm.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

os=$(uname -s | tr '[:upper:]' '[:lower:]'); arch=$(uname -m)
case "$arch" in x86_64|amd64) arch=x64 ;; arm64|aarch64) arch=arm64 ;; esac
asset="agentwatch-0.2.0-$os-$arch"

# Fake binary: logs its arguments; "install cursor" fails when FAIL_CURSOR=1.
cat > "$work/fake" <<'EOF'
#!/bin/sh
echo "$*" >> "$AW_FAKE_LOG"
[ "${FAIL_CURSOR:-0}" = "1" ] && [ "$1 $2" = "install cursor" ] && exit 1
[ "$1" = "status" ] && { echo "Signed in:  no"; exit 0; }
exit 0
EOF
chmod 755 "$work/fake"
if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum "$work/fake" | cut -d' ' -f1); else sum=$(shasum -a 256 "$work/fake" | cut -d' ' -f1); fi

export AW_MDM_ALLOW_USER=1 AW_MDM_DEST="$work/bin/agentwatch" AW_FAKE_LOG="$work/log" AW_MDM_TEST_SUMS="$sum  $asset"

run() { sh "$script" "$@" > "$work/out" 2>&1; echo $?; }

# 1. fresh run: binary placed, managed hooks for every agent
code=$(run --binary "$work/fake")
[ "$code" = "0" ] && [ -x "$AW_MDM_DEST" ] && pass "places the binary" || fail "places the binary (exit $code)"
n=$(grep -c -- '--managed' "$work/log" 2>/dev/null || echo 0)
[ "$n" = "4" ] && pass "managed hooks for 4 agents" || fail "managed hooks for 4 agents (got $n)"

# 2. second run: idempotent
: > "$work/log"
run --binary "$work/fake" >/dev/null
grep -q "binary up to date" "$work/out" && pass "second run keeps the binary" || fail "second run keeps the binary"

# 3. tampered binary refused
rm -f "$AW_MDM_DEST"; printf 'evil' > "$work/evil"
code=$(run --binary "$work/evil")
[ "$code" = "3" ] && [ ! -e "$AW_MDM_DEST" ] && pass "refuses a binary with the wrong checksum" || fail "refuses a tampered binary (exit $code)"

# 4. one agent failing does not stop the others
: > "$work/log"
code=$(FAIL_CURSOR=1 run --binary "$work/fake")
n=$(grep -c -- '--managed' "$work/log")
[ "$code" = "1" ] && [ "$n" = "4" ] && pass "a failing agent does not stop the others" || fail "failing agent (exit $code, $n installs)"

# 5. enrolment reads the token from a file and never echoes it
printf 'awet_secret_value_for_test_0123456789' > "$work/token"
: > "$work/log"
run --binary "$work/fake" --token-file "$work/token" --api-url https://api.example.test >/dev/null
grep -q -- "enroll --token-file $work/token --api-url https://api.example.test" "$work/log" && pass "enrols with --token-file" || fail "enrols with --token-file"
if grep -q 'awet_secret' "$work/out" "$work/log"; then fail "token leaked"; else pass "token never printed or passed as an argument"; fi

# 6. usage errors
code=$(run --mode yolo)
[ "$code" = "2" ] && pass "rejects a bad --mode" || fail "bad --mode (exit $code)"

[ "$fails" = "0" ] && echo "all passed" || { echo "$fails failed"; exit 1; }
