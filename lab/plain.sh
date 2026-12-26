#!/usr/bin/env bash
# lab/plain.sh — build the same vulnerable kernel without KASAN, for the LPE run.
# KASAN redzones grow every allocation and break the msg_msg feng shui, so the
# exploit is graded on this build instead of the KASAN one.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
TREE=${TREE:-$HOME/kernels/linux-${VER:-5.17.15}}
OUT=${OUT:-$HOME/kernels/build-plain}
IMG=$HOME/kernels/bzImage-plain

[ -f "$TREE/net/openvswitch/flow_netlink.c" ] || { echo "no tree at $TREE: run lab/kernel.sh" >&2; exit 1; }
grep -q 'reverted for the lab' "$TREE/net/openvswitch/flow_netlink.c" || {
	echo "tree has no reverted hunk: run lab/kernel.sh first" >&2; exit 1; }

# an O= build refuses a dirty tree, and the config has to survive mrproper
cp "$TREE/.config" "$HOME/kernels/config-plain"
make -s -C "$TREE" mrproper
mkdir -p "$OUT"
cp "$HOME/kernels/config-plain" "$OUT/.config"
"$TREE"/scripts/config --file "$OUT/.config" -d KASAN -d KASAN_GENERIC
make -s -C "$TREE" O="$OUT" olddefconfig
grep -q '^CONFIG_KASAN=' "$OUT/.config" && { echo "KASAN still on" >&2; exit 1; }

make -C "$TREE" O="$OUT" -j"${JOBS:-$(nproc)}" bzImage
cp "$OUT/arch/x86/boot/bzImage" "$IMG"
echo "plain kernel: $IMG"
