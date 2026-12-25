#!/usr/bin/env bash
# Security updates for real: agents inside distribution images report their
# packages to a server holding the distributions' OSV data, and are told to
# install the fixes with armadactl. The distributions' own package managers
# and repositories do the work. It needs Docker and the internet, and changes
# nothing outside the containers it starts.
#
#   scripts/osupdate-live.sh OSV_DIR IMAGE...
#
# OSV_DIR holds the zips osv.dev publishes for the images' distributions.
# An image may be followed by a case to try: "debian:12.1 held", "... split"
# (the agent runs as nobody, its supervisor as root) or "... readonly".
set -uo pipefail
cd "$(dirname "$0")/.."
osv=$1
shift
work=$(mktemp -d)
chmod 755 "$work"
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
containers=()
pid=
cleanup() {
	[ ${#containers[@]} -gt 0 ] && docker rm -f "${containers[@]}" >/dev/null 2>&1
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/bin"
for c in armada-server armadactl armada-agent; do
	CGO_ENABLED=0 go build -o "$work/bin/$c" "./cmd/$c" || exit 1
done
export ARMADA_SERVER=http://127.0.0.1:18080 ARMADA_TOKEN=live-admin-token
"$work/bin/armada-server" -data-dir "$work/data" -admin-token $ARMADA_TOKEN -listen 127.0.0.1:18080 \
	-public-url $ARMADA_SERVER >"$work/server.log" 2>&1 &
pid=$!
curl -fsS --retry 30 --retry-connrefused --retry-delay 1 -o /dev/null $ARMADA_SERVER/healthz || { cat "$work/server.log"; exit 1; }
ctl() { "$work/bin/armadactl" "$@"; }
ctl vulns import "$osv"/*.zip || exit 1
token=$(ctl --json tokens create --max-uses 100 | jq -r .token)

# try IMAGE [CASE] runs one device through it; its output is its own.
try() {
	local img=$1 case=${2:-} name dev conf extra=() fixable left out rc
	name=$(echo "$img $case" | tr -c 'a-zA-Z0-9\n' '-' | sed 's/-*$//')
	conf="$work/$name"
	mkdir -p "$conf/state"
	jq -n --arg t "$token" --arg n "$name" --arg s "$ARMADA_SERVER" --arg c "$case" \
		'{server_url:$s, enrollment_token:$t, name:$n, state_dir:"/var/lib/armada", allow_os_updates:true}
		 + if $c == "split" then {run_as:"nobody"} else {} end' >"$conf/agent.json"
	[ "$case" = readonly ] && extra=(--read-only --tmpfs /var/lib/armada --tmpfs /var/lib/armada-helper --tmpfs /tmp)
	docker run -d --name "live-$name" --network host "${extra[@]}" -v "$work/bin/armada-agent:/usr/local/bin/armada-agent:ro" \
		-v "$conf/agent.json:/etc/armada/agent.json:ro" "$img" /usr/local/bin/armada-agent -config /etc/armada/agent.json >/dev/null || return 1
	# These see this call's variables; each device runs in its own subshell.
	in_c() { docker exec "live-$name" "$@"; }
	bad() { echo "FAIL $img $case: $1"; docker logs --tail 30 "live-$name" 2>&1; return 1; }

	findings() { ctl --json vulns --device "$dev"; }
	fixable_count() { findings | jq '[.findings[]? | select((.fixed // "") != "")] | length'; }
	for _ in $(seq 60); do
		dev=$(ctl --json devices list | jq -r --arg n "$name" '.[] | select(.name == $n and .info.os_updates) | .id')
		[ -n "$dev" ] && ctl vulns packages "$dev" >/dev/null 2>&1 && break
		sleep 1
	done
	[ -n "$dev" ] || { bad "it never reported"; return 1; }
	fixable=$(fixable_count)
	[ "$fixable" -gt 0 ] || { bad "nothing fixable to begin with"; return 1; }

	if [ "$case" = split ]; then
		in_c sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm)" = armada-agent ] && stat -c %U $p; done' | sort | uniq -c | tee "$conf/users"
		grep -q nobody "$conf/users" && grep -q root "$conf/users" || { bad "the agent isn't split"; return 1; }
	fi

	local held="" auto_before=""
	if in_c sh -c 'command -v apt-mark' >/dev/null; then
		auto_before=$(in_c apt-mark showauto | sort)
		if [ "$case" = held ]; then
			held=$(in_c dpkg-query -W -f '${Version}' libgnutls30)
			[ -n "$held" ] && in_c apt-mark hold libgnutls30 >/dev/null || { bad "no package to hold"; return 1; }
			in_c apt-mark auto libc6 >/dev/null
			auto_before=$(in_c apt-mark showauto | sort)
		fi
	fi
	out=$(ctl vulns fix "$dev" 2>&1)
	rc=$?
	echo "$out" | head -60
	if [ "$case" = readonly ]; then
		[ $rc -ne 0 ] && [[ $out == *"read-only for the agent"* ]] || { bad "a read-only system: exit $rc"; return 1; }
		echo "| $img $case | $fixable | $fixable | refused: the system is read-only |" >>"$conf/row"
		return 0
	fi
	[ $rc -eq 0 ] || { bad "exit $rc"; return 1; }
	[[ $out == *"Updated "*" package"* ]] || { bad "it doesn't say what was updated"; return 1; }
	if [ -n "$held" ]; then
		[[ $out == *"Held back on this device (apt-mark hold): libgnutls30"* ]] || { bad "the hold isn't reported"; return 1; }
		[ "$(in_c dpkg-query -W -f '${Version}' libgnutls30)" = "$held" ] || { bad "a held package changed"; return 1; }
	fi
	if [ -n "$auto_before" ]; then
		# A package only there for others still is.
		local lost
		lost=$(comm -23 <(echo "$auto_before") <(in_c apt-mark showauto | sort))
		[ -z "$lost" ] || { bad "no longer marked automatic: $lost"; return 1; }
		in_c dpkg --audit | grep . && { bad "dpkg isn't consistent"; return 1; }
	fi
	# The new package list arrives by itself, and the findings go.
	for _ in $(seq 60); do
		left=$(fixable_count)
		[ "$left" -lt "$fixable" ] && break
		sleep 1
	done
	[ "$left" -lt "$fixable" ] || { bad "still $left findings an update fixes"; return 1; }
	if [ -z "$held" ] && [ "$left" -gt 0 ]; then
		echo "still open though a fix is published:"
		findings | jq -r '.findings[] | select((.fixed // "") != "") | "  \(.id) \(.package) \(.installed) -> \(.fixed)"' | head -20
	fi
	echo "| $img $case | $fixable | $left | $(grep -o 'Updated [0-9]* package[s]*' <<<"$out") |" >"$conf/row"
	return 0
}

declare -A pids
declare -A logs
i=0
for spec in "$@"; do
	read -r img case <<<"$spec"
	name=$(echo "$img $case" | tr -c 'a-zA-Z0-9\n' '-' | sed 's/-*$//')
	containers+=("live-$name")
	docker pull -q "$img" >/dev/null || exit 1
	logs[$spec]="$work/log-$((i++))"
	try "$img" "$case" >"${logs[$spec]}" 2>&1 &
	pids[$spec]=$!
done
rc=0
for spec in "$@"; do
	wait "${pids[$spec]}" && res=ok || { res=FAILED; rc=1; }
	printf '\n\033[1m=== %s: %s\033[0m\n' "$spec" "$res"
	cat "${logs[$spec]}"
done
{
	echo "### Security updates installed"
	echo "| Image | Fixable before | After | |"
	echo "|---|---|---|---|"
	cat "$work"/*/row 2>/dev/null
} | tee -a "$summary"
exit $rc
