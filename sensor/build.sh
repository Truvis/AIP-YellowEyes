#!/usr/bin/env bash
# build.sh: compile the kernel programs, embed them in ye-kern, build yelloweyed.
# Needs: clang (BPF target), llvm-strip, libbpf-dev (headers + static libbpf), libelf-dev,
# zlib1g-dev, gcc, python3, Go 1.22+ (standard library only; no modules are downloaded).
#   Debian/Ubuntu: apt install clang llvm libbpf-dev libelf-dev zlib1g-dev libzstd-dev gcc golang
#   RHEL/Fedora:   dnf install clang llvm libbpf-devel libbpf-static elfutils-libelf-devel zlib-devel gcc golang
set -euo pipefail
# HERE is this directory. OUT is where the results go: bin/ here, unless OUT is set.
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HERE/bin}
# The architecture selects the register layout the BPF helper macros use (__TARGET_ARCH_x86
# or __TARGET_ARCH_arm64). Others are refused: the syscall programs read the registers by
# their x86-64 names.
ARCH=$(uname -m)
case $ARCH in
  x86_64) BPF_ARCH=x86 ;;
  aarch64) BPF_ARCH=arm64 ;;
  *) echo "build: unsupported architecture $ARCH (the syscall-exit program reads x86-64 registers)" >&2; exit 1 ;;
esac
[[ $ARCH == x86_64 ]] || echo "build: WARNING: only x86_64 has been tested; ye_sys_exit needs an arm64 register flavor first" >&2
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# Compile from this directory with relative source paths and the directory mapped away, so the
# result does not depend on where the kit was unpacked (the BPF line info records file names).
cd "$HERE"
MAP="-ffile-prefix-map=$HERE=."
# Step 1: the kernel programs. "-target bpf" makes BPF bytecode. -g is needed although the
# debug information is stripped again in the next line: only with it does the compiler write
# the type information (BTF) and the CO-RE relocation records. -O2 is needed in practice:
# unoptimized BPF code does not pass the kernel's verifier. The -I path is where the kernel's
# user-space headers for this architecture are (asm/types.h and others).
clang -O2 -g -target bpf "-D__TARGET_ARCH_$BPF_ARCH" "-I/usr/include/$ARCH-linux-gnu" -Ibpf "$MAP" \
  -Wall -Wno-address-of-packed-member -c bpf/yelloweye.bpf.c -o "$OUT/yelloweye.bpf.o"
llvm-strip -g "$OUT/yelloweye.bpf.o" 2>/dev/null || true        # drop DWARF, keep BTF (CO-RE needs it)
# Step 2: the object becomes a C array in kern/yelloweye_bpf.h. ye-kern is then one file with
# the kernel programs inside, and nothing has to be found at run time. "python3 -I" keeps the
# environment and the current directory out of the interpreter's module search.
python3 -I "$HERE/tools/embed.py" "$OUT/yelloweye.bpf.o" "$HERE/kern/yelloweye_bpf.h"
# Step 3: ye-kern. Static (one file to deploy, no library search path at run time) and
# hardened: stack protector, checked C library calls, relocations resolved at start and then
# read-only, no executable stack, and with -static-pie a randomized load address.
# Falls back to plain static, then to dynamic, when the toolchain lacks a piece: the loop
# tries the three in this order and keeps the first that links. The dynamic attempt is made
# twice, the second time without libzstd, which libelf needs only where it was built with it.
# shellcheck disable=SC2054  # the commas belong to the linker options
HARDEN=(-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
LINKED=""
for mode in "-static-pie" "-static" ""; do
  # shellcheck disable=SC2086
  if gcc -O2 -Wall -Wextra $mode "$MAP" "${HARDEN[@]}" -o "$OUT/ye-kern" kern/ye-kern.c -lbpf -lelf -lz -lzstd 2>"$OUT/.link.err" ||
     { [[ -z $mode ]] && gcc -O2 -Wall -Wextra "$MAP" "${HARDEN[@]}" -o "$OUT/ye-kern" kern/ye-kern.c -lbpf -lelf -lz 2>"$OUT/.link.err"; }; then
    LINKED=${mode:-dynamic}; break
  fi
  echo "build: ye-kern ${mode:-dynamic} link failed ($(grep -m1 -E 'error|cannot find|undefined' "$OUT/.link.err" || head -n1 "$OUT/.link.err"))" >&2
done
rm -f "$OUT/.link.err"
[[ -n $LINKED ]] || { echo "build: could not link ye-kern" >&2; exit 1; }
echo "build: ye-kern linked ${LINKED#-}"
# Step 4: the Go constants of the wire format, from the same header the C side includes.
python3 -I "$HERE/tools/gen_abi.py" "$HERE/bpf/ye_abi.h" > "$HERE/daemon/abi_gen.go.tmp"
mv "$HERE/daemon/abi_gen.go.tmp" "$HERE/daemon/abi_gen.go"     # only replaced when the generator succeeded
command -v gofmt >/dev/null && gofmt -w "$HERE/daemon/abi_gen.go"
# Step 5: the daemon. The redaction rules are exported from the Python module that owns them
# (sentinel/tools/redaction.py), so the daemon and the DCR transform work from one list.
# CGO_ENABLED=0 gives a static binary without the C runtime, which the daemon needs in order
# to drop its privileges on every thread (daemon/host.go). -trimpath and -s -w keep build
# paths and symbol tables out of the binary. GOFLAGS=-mod=mod and GOTOOLCHAIN=local keep the
# go command from looking for a vendor directory and from downloading another toolchain:
# nothing is fetched during a build.
if [[ -f $HERE/daemon/main.go ]]; then
  python3 -I "$HERE/../sentinel/tools/redaction.py" --export-json > "$HERE/daemon/redact_rules.json"
  (cd "$HERE/daemon" && GOFLAGS=-mod=mod GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$OUT/yelloweyed" .)
fi
ls -l "$OUT"
