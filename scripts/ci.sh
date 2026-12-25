#!/usr/bin/env bash
# The CI checks, runnable anywhere. GitHub Actions (.github/workflows/ci.yml)
# calls this script for each job, so running it locally checks exactly what
# CI checks — without spending CI minutes.
#
#   scripts/ci.sh                  every job (what `make ci` runs)
#   scripts/ci.sh go [--tidy]      gofmt, vet, (go mod tidy), race tests, cross-builds
#   scripts/ci.sh vulncheck        govulncheck
#   scripts/ci.sh dashboard        JavaScript syntax and the browser smoke test
#   scripts/ci.sh android          APK and library build, unit tests, lint
#   scripts/ci.sh upgrade          upgrade from older releases (scripts/upgrade-test.sh)
#
# Locally (scripts/ci.sh with no job), the Go job runs twice, like CI's
# matrix: with the Go version go.mod names (with --tidy) and with the newest
# Go release (from go.dev; CI_STABLE_GO=go1.x.y to choose one, or "skip").
# Toolchains are fetched with GOTOOLCHAIN, so only some Go needs installing.
# Jobs whose tools are missing (Node, Java, the Android SDK) are reported as
# skipped, not failed; set CI_STRICT=1 to make that a failure.
#
# Other settings:
#   ARMADA_PLAYWRIGHT   path of an installed Playwright module to use instead of
#                       installing one (e.g. "$(npm root -g)/playwright")
#   JAVA_HOME           the JDK for the Android job (CI uses 17)
set -uo pipefail

cd "$(dirname "$0")/.."
GOVULNCHECK_VERSION=v1.9.0

group() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::group::$*"; else printf '\n\033[1m=== %s\033[0m\n' "$*"; fi; }
endgroup() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::endgroup::"; fi; }
fail() { echo "FAILED: $*" >&2; return 1; }

# ---- jobs ----

job_go() {
	local tidy=no rc=0
	[ "${1:-}" = --tidy ] && tidy=yes
	go version || return 1

	group gofmt
	local unformatted
	unformatted=$(gofmt -l .)
	if [ -n "$unformatted" ]; then echo "Run gofmt on:"; echo "$unformatted"; rc=1; fi
	endgroup

	group "no compiled programs committed"
	local built
	built=$(git ls-files -z 2>/dev/null | while IFS= read -r -d '' f; do
		[ -f "$f" ] || continue
		case $(head -c 4 "$f" | od -An -tx1 | tr -d ' \n') in
		7f454c46 | cffaedfe | cefaedfe | 4d5a*) echo "$f" ;;
		esac
	done)
	if [ -n "$built" ]; then echo "Build output is tracked by git (git rm it):"; echo "$built"; rc=1; fi
	endgroup

	group "go vet"
	go vet ./... || rc=1
	endgroup

	if [ $tidy = yes ]; then
		# Like CI, this tidies go.mod/go.sum and fails if that changed them
		# (locally the tidied files are left for you to commit).
		group "go mod tidy"
		# Compare with the files as they were (not with the last commit), so
		# uncommitted dependency changes don't count as untidy.
		local before
		before=$(mktemp -d)
		cp go.mod go.sum "$before/"
		if go mod tidy; then
			if ! cmp -s go.mod "$before/go.mod" || ! cmp -s go.sum "$before/go.sum"; then
				diff -u "$before/go.mod" go.mod
				diff -u "$before/go.sum" go.sum | head -40
				fail "go.mod/go.sum were not tidy (go mod tidy has fixed them; commit the result)"
				rc=1
			fi
		else
			rc=1
		fi
		rm -rf "$before"
		endgroup
	fi

	group "Tests (race detector)"
	CGO_ENABLED=1 go test -race -count=1 -timeout 20m ./... || rc=1
	endgroup

	# Tests that start the agent as another user need root (as root, the
	# step above ran them).
	if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 0 ]; then
		group "Tests of an agent that isn't root (sudo)"
		if sudo -n true 2>/dev/null; then
			test_split || rc=1
		elif [ "${CI_STRICT:-}" = 1 ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
			fail "these tests need sudo without a password"; rc=1
		else
			echo "SKIPPED: they need root (or sudo without a password)"
		fi
		endgroup
	fi

	# The TPM code against a TPM implementation that isn't ours.
	if [ "$(uname -s)" = Linux ]; then
		group "Hardware keys in a software TPM (swtpm)"
		if command -v swtpm >/dev/null; then
			test_tpm || rc=1
		elif [ "${CI_STRICT:-}" = 1 ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
			fail "this test needs swtpm"; rc=1
		else
			echo "SKIPPED: it needs swtpm (apt install swtpm)"
		fi
		endgroup
	fi

	group "Cross-compile agents"
	make --no-print-directory agents GO=go || rc=1
	endgroup

	group "Build server and CLI for other platforms"
	local p
	for p in linux/arm64 darwin/arm64 windows/amd64 freebsd/amd64; do
		echo "building cmd/... for $p"
		GOOS=${p%/*} GOARCH=${p#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/... || { fail "build for $p"; rc=1; }
	done
	endgroup
	return $rc
}

# Everything is built here, so root leaves nothing in the build cache.
test_split() {
	local d v rc
	d=$(mktemp -d) && chmod 755 "$d" || return 1
	for v in 1.0.0 2.0.0; do
		CGO_ENABLED=0 go build -ldflags "-X github.com/nasi-lemak/armada/internal/agent.Version=$v" -o "$d/armada-agent-$v" ./cmd/armada-agent || return 1
	done
	CGO_ENABLED=1 go test -race -c -o "$d/agent.test" ./internal/agent || return 1
	(cd internal/agent && sudo -n env ARMADA_TEST_AGENTS="$d" "$d/agent.test" -test.v -test.count=1 -test.timeout 5m -test.run Split) >"$d/out" 2>&1
	rc=$?
	grep -E '^\s*--- |^(ok|FAIL|PASS|panic)' "$d/out"
	if [ $rc != 0 ]; then cat "$d/out"; fi
	if ! grep -q -- '--- PASS: TestSplitEndToEnd' "$d/out" || grep -q -- '--- SKIP' "$d/out"; then
		fail "tests of an agent that isn't root didn't all run"; rc=1
	fi
	rm -rf "$d"
	return $rc
}

# Two software TPMs: a key made in one must not work in the other.
test_tpm() {
	local d n rc pids=()
	d=$(mktemp -d) || return 1
	for n in 1 2; do
		mkdir "$d/state$n"
		swtpm socket --tpm2 --tpmstate dir="$d/state$n" --server type=unixio,path="$d/tpm$n" --flags not-need-init >"$d/log$n" 2>&1 &
		pids+=($!)
	done
	for n in $(seq 1 50); do
		[ -S "$d/tpm1" ] && [ -S "$d/tpm2" ] && break
		sleep 0.1
	done
	ARMADA_TEST_TPM=$d/tpm1 ARMADA_TEST_TPM2=$d/tpm2 go test -count=1 -v -run TestRealTPM ./internal/hwkey >"$d/out" 2>&1
	rc=$?
	cat "$d/out"
	if ! grep -q -- '--- PASS: TestRealTPM' "$d/out"; then
		cat "$d"/log*
		fail "the test with a software TPM didn't run"; rc=1
	fi
	kill "${pids[@]}" 2>/dev/null
	wait "${pids[@]}" 2>/dev/null
	rm -rf "$d"
	return $rc
}

job_vulncheck() {
	group "govulncheck $GOVULNCHECK_VERSION"
	go version && go run "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION" ./...
	local rc=$?
	endgroup
	return $rc
}

job_dashboard() {
	local rc=0 tmp pid
	group "JavaScript syntax"
	for f in web/static/*.js web/static/js/*.js; do node --check "$f" || rc=1; done
	endgroup

	group "Install Playwright"
	(cd web/e2e && npm ci --no-audit --no-fund) || return 1
	if [ -z "${ARMADA_PLAYWRIGHT:-}" ]; then
		if [ -n "${GITHUB_ACTIONS:-}" ]; then
			(cd web/e2e && npx playwright install --with-deps chromium) || return 1
		else
			(cd web/e2e && npx playwright install chromium) || return 1
		fi
	fi
	endgroup

	group "Start server"
	tmp=$(mktemp -d)
	go build -o "$tmp/armada-server" ./cmd/armada-server || return 1
	"$tmp/armada-server" -data-dir "$tmp/data" -admin-token ci-admin-token \
		-listen 127.0.0.1:8080 -public-url http://localhost:8080 -step-up-window 3s -tunnels >"$tmp/server.log" 2>&1 &
	pid=$!
	local up=no
	for _ in $(seq 1 30); do
		if curl -fs http://127.0.0.1:8080/healthz >/dev/null; then up=yes; break; fi
		sleep 1
	done
	endgroup
	if [ $up = no ]; then
		cat "$tmp/server.log"
		kill $pid 2>/dev/null
		fail "the server did not start (is port 8080 free?)"
		return 1
	fi

	group "Smoke test"
	(cd web/e2e && node smoke.cjs http://localhost:8080 ci-admin-token) || {
		rc=1
		echo "--- server log"
		tail -100 "$tmp/server.log"
	}
	endgroup
	kill $pid 2>/dev/null
	wait $pid 2>/dev/null
	rm -rf "$tmp"
	return $rc
}

job_upgrade() {
	group "Upgrade from older releases"
	scripts/upgrade-test.sh
	local rc=$?
	endgroup
	return $rc
}

job_android() {
	group "Build, unit tests and lint"
	java -version 2>&1 | grep -i version
	(cd android && ./gradlew --no-daemon assembleDebug testDebugUnitTest lintDebug)
	local rc=$?
	endgroup
	return $rc
}

# ---- running everything locally ----

have_android_sdk() {
	[ -n "${ANDROID_HOME:-}${ANDROID_SDK_ROOT:-}" ] || grep -qs '^sdk.dir=' android/local.properties
}

latest_go() {
	curl -fsS --max-time 10 'https://go.dev/dl/?mode=json' 2>/dev/null |
		grep -o '"version": *"go[0-9.]*"' | head -1 | grep -o 'go[0-9.]*'
}

run_all() {
	local results=() failed=0 missing=0 gomod stable
	record() { # name status
		results+=("$(printf '%-28s %s' "$1" "$2")")
		case $2 in FAILED*) failed=1 ;; SKIPPED*) missing=1 ;; esac
	}
	attempt() { # name command...
		local name=$1
		shift
		if "$@"; then record "$name" passed; else record "$name" FAILED; fi
	}

	gomod=go$(awk '/^go [0-9]/ {print $2; exit}' go.mod)
	attempt "Go ($gomod, go.mod)" env GOTOOLCHAIN="$gomod" "$0" go --tidy

	stable=${CI_STABLE_GO:-$(latest_go)}
	if [ -z "$stable" ] || [ "$stable" = skip ]; then
		if [ "$stable" = skip ]; then
			record "Go (stable)" "SKIPPED (CI_STABLE_GO=skip)"
		else
			record "Go (stable)" "SKIPPED (couldn't look up the newest Go; set CI_STABLE_GO=go1.x.y)"
		fi
		attempt "Vulnerability scan" "$0" vulncheck # with the Go at hand
	else
		attempt "Go ($stable, stable)" env GOTOOLCHAIN="$stable" "$0" go
		attempt "Vulnerability scan" env GOTOOLCHAIN="$stable" "$0" vulncheck
	fi

	if git rev-parse --verify --quiet 07b1162^{commit} >/dev/null; then
		attempt "Upgrade" env GOTOOLCHAIN="$gomod" "$0" upgrade
	else
		record "Upgrade" "SKIPPED (needs the git history; a shallow clone?)"
	fi

	if command -v node >/dev/null && command -v npm >/dev/null; then
		attempt "Dashboard" env GOTOOLCHAIN="$gomod" "$0" dashboard
	else
		record "Dashboard" "SKIPPED (needs Node.js and npm)"
	fi

	if ! command -v java >/dev/null; then
		record "Android" "SKIPPED (needs a JDK; CI uses 17)"
	elif ! have_android_sdk; then
		record "Android" "SKIPPED (needs the Android SDK: ANDROID_HOME or android/local.properties)"
	else
		attempt "Android" "$0" android
	fi

	printf '\n\033[1m=== Summary\033[0m\n'
	printf '%s\n' "${results[@]}"
	if [ $failed = 1 ]; then return 1; fi
	if [ $missing = 1 ] && [ -n "${CI_STRICT:-}" ]; then echo "Some jobs were skipped (CI_STRICT is set)."; return 1; fi
	return 0
}

case "${1:-all}" in
all) run_all ;;
go) shift; job_go "$@" ;;
vulncheck) job_vulncheck ;;
dashboard) job_dashboard ;;
android) job_android ;;
upgrade) job_upgrade ;;
*) echo "usage: $0 [all|go [--tidy]|vulncheck|dashboard|android|upgrade]" >&2; exit 2 ;;
esac
