#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)
SELF="$ROOT/os/mkosi"
# shellcheck source=/dev/null
source "$SELF/versions.env"
B=$(realpath -m "${1:?build directory required}")
KERNEL_SRC=$(realpath "${2:?kernel source required}")
KERNEL_BUILD=$(realpath "${3:?kernel build directory required}")
ROOT_STAGE=$(realpath -m "${4:?rootfs staging tree required}")
KERNEL_STAGE=$(realpath -m "${5:?kernel staging tree required}")
src="$B/bcachefs-tools"
module="$B/module"
if [[ ! -d $src/.git ]]; then git init -q "$src"; git -C "$src" remote add origin https://github.com/koverstreet/bcachefs-tools.git; fi
git -C "$src" fetch -q --depth=1 origin "$BCACHEFS_REVISION"
git -C "$src" checkout -q --detach FETCH_HEAD
git -C "$src" reset -q --hard "$BCACHEFS_REVISION"
git -C "$src" clean -qfdx

# A shallow fetch carries no tags for `git describe`; pin the version instead.
export BCACHEFS_VERSION="v$BCACHEFS_VERSION" CARGO_INCREMENTAL=0
remap="--remap-path-prefix=$B=/usr/src/bcachefs --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/var/tmp/cargo-home"
# From the source tree: its .cargo/config.toml sets RUSTC_BOOTSTRAP for the
# bcachefs crates that use unstable features.
(cd "$src" && RUSTFLAGS="${RUSTFLAGS:-} $remap -C codegen-units=1 -C strip=debuginfo" \
  cargo build --locked --release --bin bcachefs)
install -Dm0755 "$src/target/release/bcachefs" "$ROOT_STAGE/usr/sbin/bcachefs"
for tool in mkfs fsck mount; do ln -sfn bcachefs "$ROOT_STAGE/usr/sbin/$tool.bcachefs"; done

# bcachefs left mainline in 6.18: build the out-of-tree module from the tree
# `make install_dkms` would hand DKMS.
rm -rf "$module"
# mkosi exports DESTDIR, which install_dkms would prefix to DKMSDIR.
make -C "$src" VERSION="$BCACHEFS_VERSION" DESTDIR= DKMSDIR="$module" install_dkms
module_map="-fdebug-prefix-map=$B=/usr/src/bcachefs -fmacro-prefix-map=$B=/usr/src/bcachefs -fdebug-prefix-map=$KERNEL_SRC=/usr/src/linux -fmacro-prefix-map=$KERNEL_SRC=/usr/src/linux -fdebug-prefix-map=$KERNEL_BUILD=/usr/src/linux-build -fmacro-prefix-map=$KERNEL_BUILD=/usr/src/linux-build"
# Module BTF is omitted for the same pahole reproducibility reason as ZFS.
make -C "$KERNEL_SRC" O="$KERNEL_BUILD" M="$module" KCFLAGS="$module_map" \
  KRUSTFLAGS="$remap" CONFIG_DEBUG_INFO_BTF_MODULES= -j"${JOBS:-$(nproc)}" modules
install -Dm0644 "$module/src/fs/bcachefs/bcachefs.ko" \
  "$KERNEL_STAGE/usr/lib/modules/$KERNEL_VERSION-dstack/extra/bcachefs.ko"
ln -sfn usr/lib "$KERNEL_STAGE/lib"
depmod -b "$KERNEL_STAGE" "$KERNEL_VERSION-dstack"
rm -f "$KERNEL_STAGE/lib"
find "$ROOT_STAGE" "$KERNEL_STAGE" -print0 | xargs -0r touch -h -d "@${SOURCE_DATE_EPOCH:?}"
