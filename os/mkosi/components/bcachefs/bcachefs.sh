# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash disable=SC2034
COMPONENT_NAME=bcachefs
COMPONENT_CACHE_PATHS=(component-stages/bcachefs-root component-stages/bcachefs-kernel)
COMPONENT_ROOTFS_TREES=(component-stages/bcachefs-root)
COMPONENT_KERNEL_TREES=(component-stages/bcachefs-kernel)

component_cache_key() {
    key_dependency kernel
    key_value "$BCACHEFS_VERSION" "$BCACHEFS_REVISION"
    key_file "$COMPONENT_PATH/bcachefs-build.sh"
    key_tools gcc make rustc cargo
    key_packages libclang-dev libblkid-dev liblz4-dev liburcu-dev libzstd-dev \
      zlib1g-dev libudev-dev
}

component_build() {
    "$COMPONENT_PATH/bcachefs-build.sh" "$WORK/bcachefs-build" \
      "$WORK/linux-$KERNEL_VERSION" "$WORK/kernel-build" \
      "$WORK/component-stages/bcachefs-root" "$WORK/component-stages/bcachefs-kernel"
}

component_prepare_outputs() {
    find "$WORK/component-stages/bcachefs-kernel/usr/lib/modules" -maxdepth 2 \
      -type f -name 'modules.*' -delete
}
