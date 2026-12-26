#!/usr/bin/env bash
# Supply two module directories, each containing the matching vmlinuz.
set -euo pipefail
umask 077
if [[ $# != 2 || ${1##*/} == "${2##*/}" ]]; then
    echo "usage: $0 MODULES_DIR OLD_MODULES_DIR" >&2
    exit 2
fi
for tree in "$@"; do
    test -r "$tree/vmlinuz" && test -r "$tree/modules.dep" || exit 2
done

WORKDIR=$(mktemp -d)
export TMPDIR="$WORKDIR"
SWTPM_PID=""
cleanup() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" || true
        wait "$SWTPM_PID" || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT
LUKS_UUID="cccccccc-dddd-4eee-8fff-000000000001"
INNER_UUID="dddddddd-eeee-4fff-8000-111111111111"
FALLBACK_PASS="rooster-fallback-pass"
source "$(dirname "$0")/fixtures/tpm-root.sh"
python3 "$(dirname "$0")/qemu-uki.py" "$WORKDIR" "$@"
