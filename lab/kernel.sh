#!/usr/bin/env bash
# lab/kernel.sh — fetch, verify, configure and build the vulnerable kernel.
# Idempotent: skips the fetch if the tree and .config already exist.
set -euo pipefail

VER=${VER:-5.17.15}
BASE=${BASE:-$HOME/kernels}
TREE=$BASE/linux-$VER
HERE=$(cd "$(dirname "$0")" && pwd)

mkdir -p "$BASE"
cd "$BASE"

if [ ! -d "$TREE" ]; then
	curl -sSLO "https://cdn.kernel.org/pub/linux/kernel/v5.x/linux-$VER.tar.xz"
	curl -sSL "https://cdn.kernel.org/pub/linux/kernel/v5.x/sha256sums.asc" -o "sums-$VER.txt"
	grep "linux-$VER.tar.xz" "sums-$VER.txt" | head -1 > "want-$VER.txt"
	sha256sum -c "want-$VER.txt"
	tar -xJf "linux-$VER.tar.xz"
fi

cd "$TREE"

if [ ! -f .config ]; then
	make -s defconfig
	./scripts/config -e OPENVSWITCH -e KASAN -e KASAN_GENERIC \
		-e DEBUG_INFO -e DEBUG_INFO_DWARF4 -d DEBUG_INFO_BTF \
		-e DEVTMPFS -e DEVTMPFS_MOUNT -e BLK_DEV_INITRD -e RD_GZIP \
		-e TMPFS -e PROC_FS -e SYSFS -e SERIAL_8250 -e SERIAL_8250_CONSOLE \
		-e MAGIC_SYSRQ -e PANIC_ON_OOPS -e KALLSYMS -e KALLSYMS_ALL \
		-e NET -e INET -e UNIX -d MODULES
	make -s olddefconfig
fi

grep -q '^CONFIG_KASAN=y' .config || { echo "KASAN missing from .config" >&2; exit 1; }
grep -q '^CONFIG_OPENVSWITCH=y' .config || { echo "openvswitch missing from .config" >&2; exit 1; }

if [ ! -f arch/x86/boot/bzImage ]; then
	make -j"${JOBS:-$(nproc)}" bzImage
fi

echo "kernel ready: $TREE/arch/x86/boot/bzImage"
