# dstack guest OS

The `os/` tree separates the guest-OS contract from the implementation used to
produce it.

```text
os/
├── build.sh                  # backend selector
├── common/                   # backend-independent guest payload, patches and checks
├── image/                    # backend-independent release assembler
├── spec/                     # versioned backend artifact contract
└── mkosi/                    # Debian/mkosi backend
```

See [`common/README.md`](common/README.md) for what lives in `common/`.

A backend can be added at `os/<backend>/` without moving shared payload or
duplicating release packaging. Every backend implements the artifact-manifest and
common release-assembly contract; see
[`mkosi/README.md`](mkosi/README.md) for the mkosi backend's scope and
acceptance criteria.

## Build

For a first production build from a fresh checkout, use the repository-level
target:

```bash
make os-image
```

It runs a complete mkosi build inside the pinned builder container; no
submodules are needed. See [Build the dstack guest OS](../docs/building-guest-os.md)
for prerequisites, output verification, flavor selection, reproducibility
checking, incremental development, and troubleshooting.

The lower-level native backend interface remains available:

```bash
./os/build.sh --build-dir "$PWD/os/mkosi/build"
```

`--flavors "prod dev"` selects image flavors. Native builds require the pinned
mkosi version and its host dependencies; see [`mkosi/README.md`](mkosi/README.md).

## Backend contract

Each backend has two boundaries:

1. `os/<backend>/build.sh image [build-dir]` builds native artifacts.
2. The backend exports `os/spec/artifact-manifest.schema.json` version 1 and
   calls `os/image/assemble.sh --manifest <path>`.

Artifact paths in a manifest are relative to the manifest. The common assembler
owns partitioned disk creation, release metadata, TDX/SNP/GCP measurement
material, checksums, and tarballs. Backends own how the kernel, initramfs,
firmware, dm-verity rootfs, and optional UKI are built.

The mkosi backend exports its manifest from `mkosi.postoutput` and hands it to
`../image/assemble.sh` for backend-independent packaging.

## Source boundaries

The mkosi backend does not depend on any submodule. It mounts the repository
as an ephemeral mkosi build source, so build scripts cannot mutate the
checkout; its component descriptors declare which paths feed each component's
cache key.

## Licensing

The dstack-owned core, SDK, documentation, tools, guest payload, OS backends,
and image-assembly code are Apache-2.0. Individual vendored recipes, patches,
and embedded components may carry their own notices; moving them into this
repository does not relicense them.
