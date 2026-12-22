#!/usr/bin/env bash
# Runs the Android agent on an emulator against a real server
# (internal/platformtest, TestAndroid).
#
#   scripts/android-emulator.sh build          build the APKs into bin/android-test
#   scripts/android-emulator.sh start [API]    create and boot an emulator (default API 35)
#   scripts/android-emulator.sh test           run the test on the running emulator
#   scripts/android-emulator.sh log            save the device log to bin/android-test/logcat.txt
#
# Needs the Android SDK (ANDROID_HOME), a JDK and Go; "start" downloads the
# emulator and a system image. The test makes the agent the emulator's device
# owner and restarts it; it refuses to run on anything but an emulator.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$PWD/bin/android-test
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || { echo "set ANDROID_HOME to the Android SDK" >&2; exit 2; }
export PATH=$sdk/platform-tools:$sdk/emulator:$sdk/cmdline-tools/latest/bin:$PATH
# avdmanager and the emulator look in different places by default.
export ANDROID_AVD_HOME=$out/avd

build() {
	mkdir -p "$out"
	local v
	for v in 1 2 3 4 5; do
		(cd android && ./gradlew --console=plain -q :testapp:assembleDebug "-ParmadaVersionCode=$v" "-ParmadaVersionName=1.0.$v")
		cp android/testapp/build/outputs/apk/debug/testapp-debug.apk "$out/testapp-$v.apk"
	done
	for v in 1 2; do
		(cd android && ./gradlew --console=plain -q :agent:assembleEmulator "-ParmadaVersionCode=$v" "-ParmadaVersionName=1.0.$v")
		cp android/agent/build/outputs/apk/emulator/agent-emulator.apk "$out/agent-$v.apk"
	done
	# One version of the test app is signed with a key nobody registered.
	local tools
	tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)
	rm -f "$out/other.jks"
	keytool -genkeypair -keystore "$out/other.jks" -storepass password -alias other -keyalg EC \
		-dname "CN=Somebody else" -validity 30 >/dev/null 2>&1
	"$tools/apksigner" sign --ks "$out/other.jks" --ks-pass pass:password "$out/testapp-4.apk"
	"$tools/apksigner" verify --print-certs "$out/agent-1.apk" |
		sed -n 's/.*certificate SHA-256 digest: //p' | head -1 >"$out/signer.txt"
	grep -Eq '^[0-9a-f]{64}$' "$out/signer.txt"
	ls -l "$out"
}

start() {
	local api=${1:-35} image
	image="system-images;android-$api;default;x86_64"
	mkdir -p "$ANDROID_AVD_HOME"
	sdkmanager --install emulator platform-tools "$image" >/dev/null
	echo no | avdmanager create avd --force --name armada-test --package "$image" >/dev/null
	nohup emulator -avd armada-test -no-window -no-audio -no-boot-anim -no-snapshot \
		-gpu swiftshader_indirect -memory 3072 >"$out/emulator.log" 2>&1 &
	local pid=$! i
	for i in $(seq 1 120); do
		if ! kill -0 $pid 2>/dev/null; then
			echo "the emulator stopped:" >&2
			tail -30 "$out/emulator.log" >&2
			return 1
		fi
		if [ "$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; then
			echo "Android $api is up after about $((i * 5)) s"
			return 0
		fi
		sleep 5
	done
	echo "the emulator didn't start within 10 minutes:" >&2
	tail -30 "$out/emulator.log" >&2
	return 1
}

case ${1:-} in
build) build ;;
start) start "${2:-35}" ;;
test) ARMADA_ANDROID_TEST=$out go test -count=1 -v -timeout 30m -run 'TestAndroid$' ./internal/platformtest ;;
log) timeout 60 adb logcat -d -v time >"$out/logcat.txt" ;;
*) sed -n '2,14s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
