#!/bin/bash

# SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

set -e

log() {
	printf '%s\n' "$*" >&2
}

CMDLINE=$(cat /proc/cmdline)

get_cmdline_value() {
	local key="$1"
	for param in $CMDLINE; do
		case "$param" in
		"$key="*)
			echo "${param#*=}"
			return 0
			;;
		esac
	done
	return 1
}

read_uevent_property() {
	local file="$1"
	local key="$2"
	while IFS='=' read -r name value; do
		if [ "$name" = "$key" ]; then
			printf "%s" "$value"
			return 0
		fi
	done <"$file"
	return 1
}

find_block_by_property() {
	local key="$1"
	local value="$2"
	for entry in /sys/class/block/*; do
		[ -e "$entry/uevent" ] || continue
		local current
		current=$(read_uevent_property "$entry/uevent" "$key" || true)
		if [ "$current" = "$value" ]; then
			printf "/dev/%s" "$(basename "$entry")"
			return 0
		fi
	done
	return 1
}

# A verity volume's first partition is labelled dstack-volume. Volumes built
# before dstack-volume-data labelled their data partition dstack-data, the app
# data disk's label: never take a partition on such a disk for the data disk.
is_verity_volume_disk() {
	local disk="$1" part
	for part in /sys/class/block/"$disk"/"$disk"*; do
		[ -e "$part/uevent" ] || continue
		[ "$(read_uevent_property "$part/uevent" PARTNAME || true)" = dstack-volume ] && return 0
	done
	return 1
}

# Print the dstack-data partition. Returns 1 if there is none, 2 if there is
# more than one.
find_data_partition() {
	local entry found=""
	for entry in /sys/class/block/*; do
		[ -e "$entry/partition" ] || continue
		[ "$(read_uevent_property "$entry/uevent" PARTNAME || true)" = dstack-data ] || continue
		is_verity_volume_disk "$(basename "$(dirname "$(readlink -f "$entry")")")" && continue
		if [ -n "$found" ]; then
			log "Error: more than one dstack-data partition: $found /dev/$(basename "$entry")"
			return 2
		fi
		found="/dev/$(basename "$entry")"
	done
	[ -n "$found" ] || return 1
	printf "%s" "$found"
}

resolve_block_spec() {
	local spec="$1"
	local device=""
	case "$spec" in
	"")
		return 1
		;;
	PARTLABEL=*)
		device=$(find_block_by_property PARTNAME "${spec#PARTLABEL=}" || true)
		;;
	PARTUUID=*)
		device=$(find_block_by_property PARTUUID "${spec#PARTUUID=}" || true)
		;;
	/dev/*)
		device="$spec"
		;;
	esac
	if [ -n "$device" ] && [ -b "$device" ]; then
		printf "%s" "$device"
		return 0
	fi
	return 1
}

WORK_DIR="/var/volatile/dstack"
DATA_MNT="$WORK_DIR/persistent"

OVERLAY_TMP="/var/volatile/overlay"

# Prepare volatile dirs
mount_overlay() {
	local src="$1"
	local dst="$2/$1"
	local overlay_opts="lowerdir=$src,upperdir=$dst/upper,workdir=$dst/work"
	mkdir -p "$dst/upper" "$dst/work"
	mount -t overlay overlay -o "$overlay_opts" "$src"
}
mount_overlay /etc "$OVERLAY_TMP"
mount_overlay /usr "$OVERLAY_TMP"
mount_overlay /bin "$OVERLAY_TMP"
mount_overlay /home "$OVERLAY_TMP"

# Make sure the system time is synchronized
log "Syncing system time..."
# Let the chronyd correct the system time immediately; keep booting if chronyd is not ready yet.
chronyc makestep || log "Warning: chronyc makestep failed; continuing"

has_tsm_provider() {
	local prefix="$1"
	local provider value
	for provider in /sys/kernel/config/tsm/report/*/provider; do
		[[ -r "$provider" ]] || continue
		value=$(<"$provider")
		[[ "$value" == "$prefix"* ]] && return 0
	done
	return 1
}

if [[ -e /dev/sev-guest ]] || has_tsm_provider sev_guest; then
	log "SEV-SNP guest device/TSM provider detected"
elif [[ -e /dev/tdx_guest ]] || has_tsm_provider tdx_guest; then
	log "TDX guest device/TSM provider detected"
elif modprobe sev-guest 2>/dev/null; then
	log "Loaded sev-guest module"
elif modprobe tdx-guest 2>/dev/null; then
	log "Loaded tdx-guest module"
else
	log "Error: neither sev-guest nor tdx-guest module is available"
	exit 1
fi

# Setup configfs and TSM for TDX attestation
setup_tsm() {
	if ! grep -q configfs /proc/filesystems; then
		log "Warning: configfs not available in kernel, TSM may not work"
		return 1
	fi
	if ! mountpoint -q /sys/kernel/config 2>/dev/null; then
		log "Mounting configfs for TSM..."
		mount -t configfs none /sys/kernel/config || {
			log "Warning: failed to mount configfs, TSM may not work"
			return 1
		}
	fi
	if [[ -e /dev/tdx_guest ]] && [[ ! -d /sys/kernel/config/tsm/report/com.intel.dcap ]]; then
		log "Creating TSM report directory..."
		mkdir -p /sys/kernel/config/tsm/report/com.intel.dcap
	fi
}
setup_tsm || true

# Setup dstack system
log "Preparing dstack system..."

has_partition_table() {
	local disk="$1"
	local disk_name
	disk_name=$(basename "$disk")
	# Check sysfs for any child partitions
	for entry in "/sys/class/block/${disk_name}/${disk_name}"*; do
		[ -e "$entry/partition" ] || continue
		return 0
	done
	return 1
}

# Look for the magic of either LUKS2 header copy. Returns 1 if there is none, 2
# if the disk cannot be read; cryptsetup isLuks exits with 1 in both cases, but
# also finds a second copy that is not at 16 KiB.
has_luks_header() {
	local first second
	first=$(od -An -tx1 -N6 "$1") || return 2
	second=$(od -An -tx1 -j16384 -N6 "$1") || return 2
	[ "$first" = " 4c 55 4b 53 ba be" ] || [ "$second" = " 53 4b 55 4c ba be" ] ||
		cryptsetup isLuks "$1" 2>/dev/null || return 1
}

create_data_partition() {
	local disk="$1"
	log "Creating GPT partition table on ${disk}..."
	if ! command -v sgdisk >/dev/null 2>&1; then
		log "Error: sgdisk not available, cannot create partition table"
		return 1
	fi
	# Create GPT with single partition filling entire disk
	sgdisk -Z "$disk" >/dev/null || true # Zap any existing data
	sgdisk -n 1:1MiB:0 -c 1:dstack-data -t 1:8300 "$disk" >/dev/null || return 1
	# Trigger kernel to re-read partition table
	blockdev --rereadpt "$disk" >/dev/null || true
	udevadm settle >/dev/null || sleep 1
	part_device=$(
		lsblk -nr -o PATH "$disk" 2>/dev/null | sed -n '2p'
	)
	if [ -n "$part_device" ] && [ -b "$part_device" ]; then
		log "Created partition: $part_device"
		echo "$part_device"
		return 0
	fi
	log "Failed to create partition"
	return 1
}

choose_data_device() {
	local override="$1"
	local dev=""

	# 1. Check explicit override first
	if [ -n "$override" ]; then
		dev=$(resolve_block_spec "$override" || true)
		if [ -n "$dev" ]; then
			echo "$dev"
			return 0
		fi
		log "Warning: dstack data device override '$override' not found"
	fi

	# 2. Try to find partition with PARTLABEL=dstack-data
	local data_disk rc=0
	data_disk=$(find_data_partition) || rc=$?
	[ "$rc" -ne 2 ] || return 1
	if [ -n "$data_disk" ]; then
		echo "$data_disk"
		return 0
	fi

	# 3. Fallback to /dev/vdb for backward compatibility
	if [ ! -b /dev/vdb ]; then
		log "Error: No dstack-data partition found and /dev/vdb does not exist"
		return 1
	fi

	# 3.1. Check if /dev/vdb has LUKS header (0.5.x upgrade path)
	rc=0
	has_luks_header /dev/vdb || rc=$?
	if [ "$rc" -eq 2 ]; then
		log "Error: cannot read /dev/vdb, not creating a partition table"
		return 1
	fi
	if [ "$rc" -eq 0 ]; then
		log "Detected LUKS on /dev/vdb (dstack 0.5.x upgrade), using whole disk"
		echo /dev/vdb
		return 0
	fi

	# 3.2. Check if /dev/vdb has partition table
	if has_partition_table /dev/vdb; then
		log "Error: /dev/vdb has partition table but no 'dstack-data' partition found"
		log "Please check partition labels or specify dstack.data_device kernel parameter"
		return 1
	fi

	# 3.3. /dev/vdb is empty, create partition table
	log "Empty disk detected at /dev/vdb, creating dstack-data partition..."
	local new_partition
	new_partition=$(create_data_partition /dev/vdb)
	if [ -z "$new_partition" ]; then
		log "Error: Failed to create partition on /dev/vdb"
		return 1
	fi
	echo "$new_partition"
	return 0
}

DATA_DEVICE_OVERRIDE=$(get_cmdline_value "dstack.data_device" || true)
if [ -z "$DATA_DEVICE_OVERRIDE" ] && [ -n "$DSTACK_DATA_DEVICE" ]; then
	DATA_DEVICE_OVERRIDE="$DSTACK_DATA_DEVICE"
fi
DATA_DEVICE=$(choose_data_device "$DATA_DEVICE_OVERRIDE" || true)
if [ ! -b "$DATA_DEVICE" ]; then
	log "Persistent data disk $DATA_DEVICE not found"
	exit 1
fi
log "Using persistent data disk $DATA_DEVICE"

# Auto-grow partition if disk was expanded
device_name=$(basename "$DATA_DEVICE")
if [ -f "/sys/class/block/${device_name}/partition" ]; then
	log "Detected partition ${DATA_DEVICE}, checking if parent disk was expanded..."

	parent_disk=$(lsblk -no PKNAME "$DATA_DEVICE" 2>/dev/null | head -n1 || true)
	if [ -n "$parent_disk" ]; then
		parent_disk="/dev/${parent_disk}"
	fi

	if [ -n "$parent_disk" ] && [ -b "$parent_disk" ]; then
		log "Parent disk: ${parent_disk}"
		if command -v sgdisk >/dev/null 2>&1; then
			log "Refreshing GPT on ${parent_disk}..."
			sgdisk -e "$parent_disk" 2>/dev/null || true
		fi
		if command -v parted >/dev/null 2>&1; then
			part_num=$(cat "/sys/class/block/${device_name}/partition" 2>/dev/null || echo "")
			if [ -n "$part_num" ]; then
				log "Growing partition ${part_num} on ${parent_disk} via parted..."
				parted --script "$parent_disk" resizepart "$part_num" 100% 2>/dev/null || log "Partition already at maximum size"
			fi
		else
			log "Warning: parted not available; unable to auto-resize ${DATA_DEVICE}"
		fi
		# Trigger kernel to re-read partition table
		blockdev --rereadpt "$parent_disk" 2>/dev/null || true
	fi
fi

dstack-util setup --work-dir $WORK_DIR --device "$DATA_DEVICE" --mount-point $DATA_MNT

log "Mounting container runtime dirs to persistent storage"
mkdir -p $DATA_MNT/var/lib/docker
mkdir -p $DATA_MNT/var/lib/containerd
mkdir -p $DATA_MNT/var/lib/containerd-stargz-grpc
mkdir -p $DATA_MNT/var/lib/nerdctl
mkdir -p $DATA_MNT/var/lib/sysbox
mkdir -p /var/lib/docker
mkdir -p /var/lib/containerd
mkdir -p /var/lib/containerd-stargz-grpc
mkdir -p /var/lib/nerdctl
mkdir -p /var/lib/sysbox
mount --rbind $DATA_MNT/var/lib/docker /var/lib/docker
mount --rbind $DATA_MNT/var/lib/containerd /var/lib/containerd
mount --rbind $DATA_MNT/var/lib/containerd-stargz-grpc /var/lib/containerd-stargz-grpc
mount --rbind $DATA_MNT/var/lib/nerdctl /var/lib/nerdctl
mount --rbind $DATA_MNT/var/lib/sysbox /var/lib/sysbox
mount --rbind $WORK_DIR /dstack

echo "======== Disk usage ========"
df -h
echo "============================"

cd /dstack

# Verify and mount required read-only data volumes before the application starts.
/bin/dstack-volume mount-all app-compose.json

mapfile -t init_scripts < <(
	jq -r '
		.init_script?
		| if type == "array" then .[] elif type == "string" then . else empty end
		| @base64
	' app-compose.json
)
# Keep in sync with dstack_types::MAX_INIT_SCRIPTS.
if ((${#init_scripts[@]} > 5)); then
	log "Too many init scripts: maximum is 5"
	exit 1
fi
if ((${#init_scripts[@]} > 0)); then
	dstack-util notify-host -e "boot.progress" -d "init-script" || true
	trap '[ $? = 0 ] || dstack-util notify-host -e "boot.error" -d "init script [$i] failed" || true' EXIT
	for i in "${!init_scripts[@]}"; do
		log "Running init script [$i]"
		# shellcheck disable=SC1090
		source <(printf '%s' "${init_scripts[$i]}" | base64 -d)
	done
	trap - EXIT
fi

# Both daemons restart containers by restart policy as soon as they start, from
# the previous compose file and before pre_launch_script. The two functions
# below leave the app's containers stopped until app-compose.service starts them,
# which also puts them back under their restart policy.

# dockerd skips containers that were never started.
hold_docker_containers() {
	local config
	for config in /var/lib/docker/containers/*/config.v2.json; do
		jq -e '.Config.Labels["com.docker.compose.project.working_dir"] == "/dstack"' \
			"$config" >/dev/null 2>&1 || continue
		if (umask 077 && jq -c '.HasBeenStartedBefore = false' "$config" >"$config.tmp"); then
			mv "$config.tmp" "$config"
		else
			rm -f "$config.tmp"
			log "Warning: failed to hold container ${config%/config.v2.json}"
		fi
	done
}

# containerd's restart monitor skips containers without a restart status. Setting
# it to "stopped" instead would make the monitor kill the container if it looks
# before nerdctl has updated the label of a container it just started.
# The status is in containerd's database, so edit it through a
# private containerd with the restart monitor off (it has another ID in 2.x).
# No garbage collection either: the stargz snapshotter is not running yet.
hold_nerdctl_containers() (
	compgen -G '/var/lib/nerdctl/*/containers/dstack/*' >/dev/null || return 0
	dir=$(mktemp -d /run/hold-containers.XXXXXX)
	cat >"$dir/config.toml" <<-'EOT'
		version = 2
		disabled_plugins = ["io.containerd.internal.v1.restart", "io.containerd.monitor.container.v1.restart"]
		[plugins."io.containerd.gc.v1.scheduler"]
		  startup_delay = "0s"
	EOT
	containerd --config "$dir/config.toml" --state "$dir/state" \
		--address "$dir/containerd.sock" --log-level warn &
	pid=$!
	trap 'kill "$pid" 2>/dev/null; wait "$pid"; rm -rf "$dir"' EXIT

	ctr=(ctr --address "$dir/containerd.sock" --namespace dstack)
	for _ in $(seq 100); do
		"${ctr[@]}" version >/dev/null 2>&1 && break
		sleep 0.1
	done
	ids=$("${ctr[@]}" containers list --quiet 'labels."com.docker.compose.project"') || return 1
	for id in $ids; do
		"${ctr[@]}" containers label "$id" containerd.io/restart.status= >/dev/null || return 1
	done
)

hold_docker_containers
hold_nerdctl_containers || log "Warning: failed to hold nerdctl containers"

RUNNER=$(jq -r '.runner' app-compose.json)
case "$RUNNER" in
docker-compose|nerdctl-compose)
	if [[ ! -f docker-compose.yaml ]]; then
		jq -r '.docker_compose_file' app-compose.json >docker-compose.yaml
	fi
	;;
esac
