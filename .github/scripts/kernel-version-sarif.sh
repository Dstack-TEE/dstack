#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0
#
# Writes a SARIF report with one result when the guest kernel is behind the
# latest release of its stable series on kernel.org, and none otherwise, so
# the code scanning alert closes once the kernel is bumped. The kernel is
# built from source, so no package scanner can see it, and upstream backports
# every CVE fix to the stable series rather than describing them per release.
#
# Usage: kernel-version-sarif.sh <output>

set -euo pipefail

output=${1:?missing output path}
file=os/mkosi/versions.env

line=$(grep -n '^KERNEL_VERSION=' "$file")
current=${line#*=}
series=${current%.*}
latest=$(curl -fsS https://www.kernel.org/releases.json |
    jq -r --arg s "$series." \
        '[.releases[] | select(.version | startswith($s)) | .version][0] // empty')

if [ -z "$latest" ]; then
    message="$file pins kernel $current, but kernel.org no longer maintains the $series series"
elif [ "$latest" != "$current" ]; then
    message="$file pins kernel $current, but $latest is the latest $series stable release"
else
    message=
fi

jq -n --arg message "$message" --arg file "$file" --argjson line "${line%%:*}" '{
    version: "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
        tool: { driver: {
            name: "kernel-version-check",
            informationUri: "https://www.kernel.org/category/releases.html",
            rules: [{
                id: "outdated-kernel",
                shortDescription: { text: "Guest kernel is behind its stable series" },
                help: { text: "Bump KERNEL_VERSION and KERNEL_SHA256 to the latest release of the series." },
                properties: { "security-severity": "7.0" }
            }]
        } },
        results: (if $message == "" then [] else [{
            ruleId: "outdated-kernel",
            level: "warning",
            message: { text: $message },
            locations: [{ physicalLocation: {
                artifactLocation: { uri: $file },
                region: { startLine: $line }
            } }]
        }] end)
    }]
}' >"$output"
echo "${message:-kernel $current is the latest $series release}"
