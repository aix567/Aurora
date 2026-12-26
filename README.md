# CVE-2022-2639 — Open vSwitch stack out-of-bounds write

Local privilege escalation through the Open vSwitch kernel datapath
(`net/openvswitch/flow_netlink.c`). Writes out of bounds on a `sw_flow_actions`
slab allocation, corrupts an adjacent `msg_msg`, and reaches a root shell through
veritas501's pipe primitive — so no KASLR leak and no SMAP/SMEP/KPTI bypass is
needed.

Status: **reproduced end to end in this repo.** `lab/` builds a vulnerable kernel,
boots it in QEMU and grades the run: `MODE=poc` produces the KASAN report below,
`MODE=exploit` returns a root shell from uid 1000. Both have logs in `docs/`.

<img width="1138" height="1068" alt="success" src="https://github.com/user-attachments/assets/b7d153cf-dc0e-4bd5-aa8e-6c5ee5e65ecb" />

## Bug

- introduced: `e64457191a25` (v3.13)
- the `Fixes:` tag on the upstream patch points at `f28cd2af22a0`
- fixed: `cefa91b2332d7` (v5.18), one line in `reserve_sfa_size()`

`reserve_sfa_size()` guarded the action buffer with

    if ((MAX_ACTIONS_BUFSIZE - next_offset) < req_size)

which compares a signed `int` against an unsigned `req_size`. Once `next_offset`
passes `MAX_ACTIONS_BUFSIZE` the difference goes negative, is promoted to a huge
unsigned, the `<` is false and the `-EMSGSIZE` bail-out is skipped. The function
then allocates a flat `MAX_ACTIONS_BUFSIZE` bytes and sets
`actions_len = next_offset + req_size`, past the allocation. The next `memcpy` in
the action loop writes out of bounds.

Upstream fix:

    if ((next_offset + req_size) > MAX_ACTIONS_BUFSIZE)

Full analysis: `docs/root-cause.md`. Captured KASAN report: `docs/kasan-trace.txt`.
Successful LPE run: `docs/exploit-run.txt`.

## Lab (no hardware, ~25 min first build, 4 s per run afterwards)

    ./lab/kernel.sh                  # 5.17.15 + KASAN, fix reverted
    ./lab/rootfs.sh                  # 2.4 MB initramfs
    MODE=poc ./lab/run.sh            # PASS = KASAN slab-out-of-bounds in reserve_sfa_size

The LPE wants a non-KASAN kernel (redzones break the feng shui); see `lab/README.md`
for that path and for the four config options the exploit needs.

## Build

    sudo dnf install -y gcc glibc-static      # glibc-static is required: the build is -static
    make poc                                  # or: make exploit

Both binaries are built `-static -no-pie -s`, which is what the pipe primitive
needs.

## Run

Needs kernel `>= 3.13, < 5.18` with `CONFIG_OPENVSWITCH` (module is fine) and root.
The exploit overwrites `/usr/bin/mount` with a setuid shell and runs it — **back it
up first**, restore it after.

    ./exploit

## Verified on

| kernel | KASAN | LPE | evidence |
|---|---|---|---|
| 5.17.15, fix reverted | PASS | PASS (uid 1000 -> euid 0) | `docs/kasan-trace.txt`, `docs/exploit-run.txt` |
| 5.13 | manual | manual | — |
| 5.4 | manual | manual | — |
| 4.18 | manual | manual | — |

5.17.15 is stable and already contains the fix; the lab reverts that one hunk. Stock
5.17.15 prints `Flow action size exceeds max 32768` and no splat, which is why the
version ranges in the CVE text are only half the story.

## How it works

1. Creates an OVS datapath and a flow over generic netlink.
2. Pads the action list until `next_offset` crosses `MAX_ACTIONS_BUFSIZE`.
3. Sends one more action, so the check above passes and the copy overruns.
4. Heap feng shui: `msg_msg` spray for the victim, freed skb/`skb_shared_info`
   slabs for the holes, pipe buffers for the write target.
5. Corrupts a `msg_msg` size field for an arbitrary read, then a pipe
   `skb_shared_info` destructor for control of a function pointer.
6. Overwrites `/usr/bin/mount` with a setuid-root shell and executes it.

## Attribution

- pipe primitive: [veritas501/pipe-primitive](https://github.com/veritas501/pipe-primitive)
- bug and fix: Paolo Valerio, `cefa91b2332d7`, `Acked-by: Eelco Chaudron`
- this repository is a **port and adaptation** of the public PoC to the pipe
  primitive variant, plus the lab; it is not an original exploit.

## Style

`checkpatch.pl --strict` reports ~400 errors on `exploit.c`, because PoC C is not
kernel C (tabs, 80 columns, macro parens). It is left in its original shape on
purpose instead of being churned for cosmetics; files added later follow kernel
style.

## License

GPL-2.0-only. Educational/research use.
