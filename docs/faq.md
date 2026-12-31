# FAQ

## CVM status turns to `exited` immediately

First, check the stderr output of the CVM.

> [!TIP]
> To view the CVM's stderr, append `ch=stderr` to the end of the log URL.
> If the log URL is `/logs?id=<uuid>&follow=true&ansi=false&lines=20`
> The stderr URL would be `/logs?id=<uuid>&follow=true&ansi=false&lines=20&ch=stderr`.

If you see an error message in CVM's stderr output:

```
Could not access KVM kernel module: Permission denied
gemu-system-x86_64: -accel kvm: failed to initialize kvm: Permission denied
```

This means your supervisor is not running with an account that belongs to the `libvirt` and `kvm` groups. You need to ensure your account is added to these two groups. You can check this by running the following command:

```shell
id
```

If you are not in these groups, you likely won't have the necessary privileges to run QEMU.

Once you have the required privileges, make sure the supervisor process is shut down:

```shell
ps aux | grep supervisor | grep $(whoami) | grep -v grep
```

Log out of all your sessions and log back in. Check your groups with the `id` command, and this should resolve the issue.

## Docker-in-Docker under Sysbox exits with `timeout waiting for containerd to start`

A `docker:dind` container started with `runtime: sysbox-runc` stops about 15
seconds after it starts, and its log ends with:

```
failed to start containerd: timeout waiting for containerd to start
```

The CVM data disk is ZFS by default, so the inner `/var/lib/docker` is on ZFS
too. The inner containerd then probes it with `zfs list`, which waits up to 10
seconds for a `/dev/zfs` that the container does not have, and dockerd gives
up before containerd is ready.

Use one of these fixes:

- Set `ZFS_MODULE_TIMEOUT=0` on the DinD container, so the probe fails at once:

  ```yaml
  services:
    dind:
      image: docker:27-dind
      runtime: sysbox-runc
      environment:
        ZFS_MODULE_TIMEOUT: "0"
  ```

- Set `storage_fs` to `ext4` in the app compose file. ext4 does not checksum
  file data, so read the trade-off in
  [CVM boundaries](security/cvm-boundaries.md) first.
