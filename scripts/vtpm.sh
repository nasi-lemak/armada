#!/usr/bin/env bash
# Gives a throwaway Linux machine (a CI runner) a TPM at /dev/tpmrm0, unless
# it has one: a software TPM (swtpm) behind the kernel's own TPM driver, so
# the agent opens it as it would a real one. It installs packages and loads a
# kernel module; it isn't for machines you keep.
set -euo pipefail
if [ -e /dev/tpmrm0 ]; then
	echo "this machine has a TPM: $(cat /sys/class/tpm/tpm0/device/description 2>/dev/null || echo unknown kind)"
	exit 0
fi
[ -n "${GITHUB_ACTIONS:-}" ] || { echo "only on a CI runner" >&2; exit 1; }
sudo apt-get update -qq
sudo apt-get install -y -qq swtpm
sudo modprobe tpm_vtpm_proxy || {
	sudo apt-get install -y -qq "linux-modules-extra-$(uname -r)"
	sudo modprobe tpm_vtpm_proxy
}
sudo mkdir -p /tmp/armada-vtpm
sudo swtpm chardev --tpm2 --vtpm-proxy --tpmstate dir=/tmp/armada-vtpm --log file=/tmp/armada-vtpm/log --daemon
for _ in $(seq 1 50); do
	[ -e /dev/tpmrm0 ] && break
	sleep 0.1
done
ls -l /dev/tpm*
[ -e /dev/tpmrm0 ]
