# lab/ — one command, real kernel, no hardware

Builds a vulnerable 5.17.15 with KASAN, boots it in QEMU with a 2.4 MB initramfs,
drops to uid 1000 and grades the run.

    ./lab/kernel.sh          # fetch, verify sha256, configure, build (KASAN on)
    ./lab/rootfs.sh          # initramfs: busybox, poc, exploit, dropuid, verdict script
    MODE=poc ./lab/run.sh    # expect a KASAN slab-out-of-bounds — 4 s

    # the LPE needs a non-KASAN kernel: redzones break the msg_msg feng shui
    ./lab/kernel.sh          # then, in a second output dir:
    make -C ~/kernels/linux-5.17.15 O=~/kernels/build-plain olddefconfig
    MODE=exploit KERNEL=~/kernels/build-plain/arch/x86/boot/bzImage ./lab/run.sh

`run.sh` exits 0 only on a passing verdict and keeps the console log in `last-run.log`.
With no `KERNEL=` it uses the in-tree image, or `~/kernels/bzImage-kasan` if an `O=`
build has since run `mrproper` and wiped the in-tree one; it prints which kernel it
booted so a run can never be mistaken for the wrong one.

## Why 5.17.15 plus a revert

5.17.15 is stable and already carries `cefa91b2332d7`; the fix was backported within
weeks. Building stock 5.17.15 gives `Flow action size exceeds max 32768` and no splat.
`kernel.sh` reverts that one hunk so the bug is present again — see
`docs/root-cause.md`.

## Config that the exploit needs

`CONFIG_OPENVSWITCH=y`, `CONFIG_USER_NS=y` (the exploit unshares a user+mount ns),
`CONFIG_CHECKPOINT_RESTORE=y` (it reads messages back with `MSG_COPY`),
`CONFIG_DEVTMPFS`, `CONFIG_BLK_DEV_INITRD`. `CHECKPOINT_RESTORE` is the one that is
easy to miss: without it the search loop spins forever with
`can't found corrupted msg_msg`.

## Toolchain notes for a 2022 tree on a 2026 distro

- gcc 16 is C23 by default: `bool`/`false` are keywords, so `include/linux/types.h`
  and `include/linux/stddef.h` carry `#if __STDC_VERSION__ < 202311L` guards and
  `REALMODE_CFLAGS` gets `-std=gnu11`.
- openssl 4 dropped `ENGINE_*`; `certs/Makefile` needs `-DOPENSSL_ENGINE_STUBS`.
- `CONFIG_WERROR` is off — an old tree on a new compiler emits warnings.

## Guest details

Initramfs files are created by uid 1000 and `cpio --owner` needs root, so `init`
chowns `/usr/bin/mount` to 0:0 and sets 4755 itself; without that the setuid bit
lands on `ziggy` and the shell comes back uid 1000 even though the exploit "succeeded".
`bin/dropuid` (24 lines) exists because busybox 1.35 `setpriv` has no `--reuid`.
