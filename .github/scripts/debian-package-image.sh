#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0
#
# Builds a throwaway image whose dpkg database holds the Debian packages a
# target pins, so a scanner can check them without building the target:
# the exact package lists of the service images, or the guest OS package
# list resolved against its mkosi snapshot.
#
# Usage: debian-package-image.sh <kms|gateway|verifier|guest-os> <tag>

set -euo pipefail

target=${1:?missing target}
tag=${2:?missing tag}

case $target in
    kms | gateway) dir=dstack/$target/dstack-app/builder ;;
    verifier) dir=dstack/verifier/builder ;;
    guest-os) ;;
    *) echo "unknown target: $target" >&2; exit 1 ;;
esac

if [ "$target" = guest-os ]; then
    # shellcheck source=/dev/null
    . os/mkosi/versions.env
    base=$DEBIAN_BASE_IMAGE
    export SNAPSHOT_DATE=$DEBIAN_SNAPSHOT
    pins=/dev/null
    mapfile -t packages < <(awk '/^Packages=/ { p = 1; next } p && /^[^ ]/ { p = 0 }
        p { sub(/#.*/, ""); if (NF) print $1 }' os/mkosi/mkosi.conf)
else
    base=$(awk '$1 == "FROM" { ref = $2 } END { print ref }' "$dir/Dockerfile")
    pins=$dir/shared/pinned-packages.txt
    mapfile -t packages <"$pins"
fi

container=$(docker create -v "$PWD:/src:ro" -w /src -e SNAPSHOT_DATE \
    -e DEBIAN_FRONTEND=noninteractive "$base" bash -euc '
    /src/dstack/build/shared/pin-packages.sh "$1"
    shift
    apt-get update -o APT::Update::Error-Mode=any
    apt-get upgrade -y
    apt-get install -y --no-install-recommends "$@"' _ "$pins" "${packages[@]}")
trap 'docker rm -f "$container" >/dev/null' EXIT
docker start -a "$container"
docker commit "$container" "$tag" >/dev/null
