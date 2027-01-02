# Data disk filesystem benchmark: ZFS, bcachefs and ext4

Measured for the `storage_fs` choice, with a workload shaped like loading LLM
weights and inference images into a CVM.

## Conditions

- **Host:** Intel TDX, 32 cores, 251 GB RAM. The CVM data disk is the VMM
  default qcow2 (no preallocation, `cache=writeback`, `discard=unmap`) on a
  host NVMe SSD (MSI M482 2 TB). One CVM ran at a time.
- **Guest:** dstack-dev 0.6.8 (kernel 6.18.68-dstack, OpenZFS 2.4.0,
  bcachefs 1.40.2), TDX, KMS keys, LUKS2 data disk, `storage_discard=true`, no
  swap. 16 vCPUs, 32 GB RAM, 300 GB data disk.
- **Filesystems** as dstack creates them: ZFS `compression=on` (lz4),
  `recordsize=128K`, `checksum=blake3`, `atime=off`; bcachefs
  `bcachefs format` defaults; ext4 `mkfs.ext4` defaults. bcachefs and ext4
  are mounted with `discard`.
- **Workload:** a privileged `python:3.12-slim-trixie` container on a Docker
  volume on the data disk. All data is incompressible. The data set (96 GiB of
  shards plus a 64 GiB checkpoint) is five times guest RAM. Before every cold
  phase both the guest page cache and the host page cache of the qcow2 image
  are dropped.
- Repeated phases report the median of 3 runs (`docker load`: 2). Runs
  differed by less than 1%.

## Results

| Test | zfs | bcachefs | ext4 |
|---|---:|---:|---:|
| Seq write, 8 x 12 GiB shards, 1M (MB/s) | 360 | 364 | 362 |
| Cold read, 8 parallel streams, 1M (MB/s) | 1697 | 1687 | 1700 |
| Cold read p99 latency, 8 streams (ms) | 11 | 47 | 133 |
| Cold read, 1 stream over all shards (MB/s) | 465 | 397 | 534 |
| Cold mmap read, 8 parallel, 4M (MB/s) | 1555 | 1683 | 1701 |
| Cold mmap guest sys CPU (%) | 550 | 263 | 89 |
| 64 GiB safetensors write (s, CPU-bound) | 345 | 337 | 314 |
| 64 GiB safetensors cold load, 1 thread (s) | 155 | 150 | 73 |
| 64 GiB safetensors cold load, 8 threads (s) | 223 | 205 | 111 |
| 4k random read, QD32 x 4, O_DIRECT (IOPS) | 3,584 | 27,922 | 116,529 |
| 4k random write, QD32 x 4 (IOPS) | 15,739 | 27,419 | 175,305 |
| `docker pull vllm/vllm-openai:v0.11.0` (s, includes network) | 512 | 581 | 503 |
| `docker load` of the same image (s) | 594 | 790 | 540 |

The storage stack itself caps reads at about 1.7 GB/s: on the ext4 CVM,
O_DIRECT 1M reads of the checkpoint files give 260 MB/s at QD1 and 1691 MB/s
at QD16, with 8 or 16 files alike. The parallel sequential read rows hit that
TDX + dm-crypt + virtio-blk + qcow2 limit, not a filesystem one.

## Findings

- Parallel sequential reads of large files are the same on all three; the
  platform, not the filesystem, is the bottleneck.
- Loading safetensors checkpoints, the closest test to model loading, is about
  twice as fast on ext4 as on ZFS or bcachefs; bcachefs is slightly ahead of
  ZFS. ZFS spends the most guest CPU on mmap reads.
- bcachefs handles small random I/O far better than ZFS, but `docker load` of
  a large inference image is about a third slower.
- ext4 is fastest throughout, at the cost of not checksumming file data.

## Test definitions

- `seqwrite`: fio, 8 jobs x 12 GiB, psync, 1M, `end_fsync=1`.
- Cold read, 8 streams: fio, 8 jobs, psync, 1M, buffered.
- Cold read, 1 stream: `cat` of all 8 shards into `wc -c`.
- Cold mmap read: fio `ioengine=mmap`, 8 jobs, 4M.
- safetensors: 16 shards of 64 tensors x 64 MiB, written with
  `safetensors.numpy.save_file` from a NumPy RNG (so the write is CPU-bound),
  loaded with `safe_open(framework="numpy").get_tensor` for every tensor from
  a thread pool of 1 or 8.
- 4k random: fio libaio, QD32 x 4 jobs, 60 s; reads use O_DIRECT on a 12 GiB
  shard, writes go to an 8 GiB file with `end_fsync=1`.
- `docker load`: load of a `docker save` tar of the image, after dropping
  caches.
