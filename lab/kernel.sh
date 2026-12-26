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

# A 2022 tree on a 2026 toolchain: gcc defaults to C23 (bool/false are keywords)
# and openssl 4 removed ENGINE_*. Idempotent, both are warnings->errors otherwise.
if ! grep -q __STDC_VERSION__ include/linux/types.h; then
	perl -0pi -e 's|enum \{\n\tfalse\t= 0,\n\ttrue\t= 1\n\};|#if __STDC_VERSION__ < 202311L\nenum {\n\tfalse\t= 0,\n\ttrue\t= 1\n};\n#endif|' include/linux/stddef.h
	perl -0pi -e 's|typedef _Bool\t\t\tbool;|#if __STDC_VERSION__ < 202311L\ntypedef _Bool\t\t\tbool;\n#endif|' include/linux/types.h
	sed -i 's|^export REALMODE_CFLAGS|REALMODE_CFLAGS += -std=gnu11\nexport REALMODE_CFLAGS|' arch/x86/Makefile
	sed -i 's|^HOSTCFLAGS_extract-cert.o = |HOSTCFLAGS_extract-cert.o = -DOPENSSL_ENGINE_STUBS |' certs/Makefile
fi

# the lab target: 5.17.15 carries cefa91b, put the bug back
sed -i 's|if ((next_offset + req_size) > MAX_ACTIONS_BUFSIZE) {|if ((MAX_ACTIONS_BUFSIZE - next_offset) < req_size) { /* CVE-2022-2639: reverted for the lab */|' net/openvswitch/flow_netlink.c

if [ ! -f .config ]; then
	make -s defconfig
	./scripts/config -e OPENVSWITCH -e KASAN -e KASAN_GENERIC \
		-e DEBUG_INFO -e DEBUG_INFO_DWARF4 -d DEBUG_INFO_BTF \
		-e DEVTMPFS -e DEVTMPFS_MOUNT -e BLK_DEV_INITRD -e RD_GZIP \
		-e TMPFS -e PROC_FS -e SYSFS -e SERIAL_8250 -e SERIAL_8250_CONSOLE \
		-e MAGIC_SYSRQ -e PANIC_ON_OOPS -e KALLSYMS -e KALLSYMS_ALL \
		-e NET -e INET -e UNIX -e USER_NS -e CHECKPOINT_RESTORE -d MODULES \
		-d WERROR
	make -s olddefconfig
fi

grep -q '^CONFIG_KASAN=y' .config || { echo "KASAN missing from .config" >&2; exit 1; }
grep -q '^CONFIG_OPENVSWITCH=y' .config || { echo "openvswitch missing from .config" >&2; exit 1; }

if [ ! -f arch/x86/boot/bzImage ]; then
	make -j"${JOBS:-$(nproc)}" bzImage
fi

echo "kernel ready: $TREE/arch/x86/boot/bzImage"
