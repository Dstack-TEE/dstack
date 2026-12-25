#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0
#
# Run the data disk choice of dstack-prepare.sh on image files. A disk that
# cannot be read may hold a LUKS header, so it must not be partitioned.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
script=$root/os/common/rootfs/dstack-prepare.sh
header=$root/dstack/dstack-util/tests/fixtures/luks_header_good

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The functions under test, with a file in place of the block device.
# shellcheck disable=SC2016  # $disk is for the functions, not for sed
for name in has_luks_header choose_data_device; do
    sed -n "/^$name() {/,/^}/p" "$script"
done | sed 's|/dev/vdb|"$disk"|g; s|\[ ! -b |[ ! -e |' >"$tmp/functions.sh"
# shellcheck source=/dev/null
source "$tmp/functions.sh"
log() { :; }
find_data_partition() { return 1; }
has_partition_table() { return 1; }
create_data_partition() { echo partitioned; }

failures=0
check() {
    local name=$1 expected=$2 actual
    # shellcheck disable=SC2034  # read by the sourced functions
    disk=$3
    actual=$(choose_data_device "" 2>/dev/null) || actual=stopped
    if [ "$actual" = "$expected" ]; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s: want %s, got %s\n' "$name" "$expected" "$actual" >&2
        failures=$((failures + 1))
    fi
}

truncate -s 64M "$tmp/blank" "$tmp/luks" "$tmp/second"
dd if="$header" of="$tmp/luks" conv=notrunc status=none
dd if="$header" of="$tmp/second" bs=16K skip=1 seek=1 conv=notrunc status=none
check 'blank disk' partitioned "$tmp/blank"
check 'LUKS disk' "$tmp/luks" "$tmp/luks"
check 'LUKS disk, first header copy lost' "$tmp/second" "$tmp/second"
# Reading address 0 of a process fails with EIO, as reading a broken disk does.
check 'disk that cannot be read' stopped /proc/self/mem

[ "$failures" -eq 0 ]
