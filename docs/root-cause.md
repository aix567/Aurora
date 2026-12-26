# Root cause — CVE-2022-2639

Splats referenced here are in `kasan-trace.txt`, captured from this lab. Everything
below is quoted from the tree the lab builds, not from a write-up.

## The vulnerable function

`net/openvswitch/flow_netlink.c`, in `reserve_sfa_size()`:

    size_t req_size = NLA_ALIGN(attr_len);
    int next_offset = offsetof(struct sw_flow_actions, actions) +
                                    (*sfa)->actions_len;

    if (req_size <= (ksize(*sfa) - next_offset))
            goto out;

    new_acts_size = max(next_offset + req_size, ksize(*sfa) * 2);

    if (new_acts_size > MAX_ACTIONS_BUFSIZE) {
            if ((MAX_ACTIONS_BUFSIZE - next_offset) < req_size) {   /* BUG */
                    OVS_NLERR(log, "Flow action size exceeds max %u",
                              MAX_ACTIONS_BUFSIZE);
                    return ERR_PTR(-EMSGSIZE);
            }
            new_acts_size = MAX_ACTIONS_BUFSIZE;
    }

    acts = nla_alloc_flow_actions(new_acts_size);
    ...
    memcpy(acts->actions, (*sfa)->actions, (*sfa)->actions_len);

`MAX_ACTIONS_BUFSIZE` is `(32 * 1024)` in 5.17.

## Why the guard fails

Two types meet here:

- `MAX_ACTIONS_BUFSIZE - next_offset` is `int`. `next_offset`
  (`offsetof(...) + actions_len`) grows with every copied action and once it passes
  `MAX_ACTIONS_BUFSIZE` the subtraction goes **negative**.
- `req_size` is `size_t`, unsigned 64-bit. In `negative_int < size_t` the left side is
  converted to `size_t`, so a small negative becomes ~1.8e19.

The comparison is then `huge < small` → **false**, and the `-EMSGSIZE` return is
skipped. The function clamps `new_acts_size` to `MAX_ACTIONS_BUFSIZE`, allocates that
much, and the caller resumes copying. `actions_len` is already past the buffer, so the
`memcpy` at the top of the next call writes past the end of the allocation.

The splat is exactly that memcpy:

    BUG: KASAN: slab-out-of-bounds in reserve_sfa_size+0x105/0x190
    Write of size 64480 at addr ffff888006b2001c by task poc/77
    ...
    memcpy+0x38/0x60
    reserve_sfa_size+0x105/0x190
    __ovs_nla_copy_actions+0x64f/0x1470
    ovs_nla_copy_actions+0xef/0x180
    ovs_flow_cmd_new+0x343/0x760
    genl_family_rcv_msg_doit ...
    genl_rcv_msg

Reaching this from userspace needs only `CAP_NET_ADMIN`-equivalent access to generic
netlink family `ovs_flow`: create a datapath (`OVS_DP_CMD_NEW`), then add a flow with
enough actions that `next_offset` crosses the limit, then one more action. `poc.c`
does exactly that and nothing else.

## The fix

`cefa91b2332d7`, Paolo Valerio, `Acked-by: Eelco Chaudron`, v5.18:

     if ((next_offset + req_size) > MAX_ACTIONS_BUFSIZE)

Same condition, but evaluated entirely in `size_t`: no signed intermediate, no
overflow into a negative, no promotion surprise. `next_offset + req_size` is computed
in `int` and then converted — and the sum cannot wrap at these magnitudes (32 KiB
scale against 2 GiB int range).

## Why this lab reverts the fix

`linux-5.17.15` **already carries the fix**: it is stable, and the fix was backported
to 5.17.y, 5.15.y, 5.10.y and 5.4.y within weeks of disclosure. The first build here
therefore printed

    openvswitch: netlink: Flow action size exceeds max 32768

and no splat — correct behaviour on a patched kernel, useless as a lab.

The practical rules that follow:

- version ranges in CVE text are safe only up to the day of the backport; treat "5.18"
  as "fixed in mainline 5.18 **and in every stable that picked it up**".
- a vulnerable target is `v5.17` (the `.0`), or any stable cut before the backport, or
  a current tree with this one hunk reverted.
- the lab does the last of those, so the walkthrough keeps applying to a tree you can
  `git diff` against today's source instead of a 2022 snapshot.

Revert applied by `lab/kernel.sh` (and shown by `git -C <tree> diff`):

     if ((MAX_ACTIONS_BUFSIZE - next_offset) < req_size) { /* CVE-2022-2639: reverted for the lab */

## What KASAN does and does not catch here

It catches the first write past the object: the report names the function, the size
and the call path, and shows the `fe` redzone. It does **not** model the damage the
overwrite does to neighbouring slabs — that part only matters for exploitation, where
the same write lands on an attacker-arranged `msg_msg` instead of a redzone.

A KASAN kernel also grows every object, so the spray/feng-shui phases of
`exploit.c` are noisier there. Hence two builds: KASAN for the trace, KASAN off for
the LPE (`KERNEL=` in `lab/run.sh`).

## Build notes (not the bug, but they block a 2022 tree on a 2026 toolchain)

- gcc 16 defaults to C23, where `bool`/`false` are keywords: `include/linux/types.h`
  and `include/linux/stddef.h` need `#if __STDC_VERSION__ < 202311L` guards, and
  `REALMODE_CFLAGS` needs an explicit `-std=gnu11`.
- openssl 4 removed the `ENGINE_*` symbols that 5.17's `certs/extract-cert.c` uses;
  `-DOPENSSL_ENGINE_STUBS` restores the declarations as stubs.
- `CONFIG_USER_NS` is required by `exploit.c` (`unshare(CLONE_NEWUSER|CLONE_NEWNS)`),
  and is not in `defconfig`.
