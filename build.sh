#!/usr/bin/env bash
# Full clean build for Sony Xperia XZ2 Compact (Apollo DCM).
set -euo pipefail
cd -- "$(dirname -- "$0")"
unset BASH_ENV ENV OUT KCONFIG_CONFIG

jobs=${JOBS:-$(nproc)}
[[ $jobs =~ ^[1-9][0-9]*$ ]] || { echo 'Invalid JOBS' >&2; exit 1; }
llvm=${LLVM_ROOT:-$PWD/out/llvm23/usr}
if [[ -x $llvm/lib/llvm-23/bin/clang ]]; then
    llvm=$(realpath "$llvm")
    export PATH="$llvm/lib/llvm-23/bin:$PATH"
    lib="$llvm/lib/x86_64-linux-gnu"
    export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else
    export PATH="/usr/lib/llvm-23/bin:$PATH"
fi
clang --version
ld.lld --version
if [[ $(clang -dumpversion) != 23.* || $(ld.lld --version) != *'LLD 23.'* ]]; then
    echo 'Expected LLVM 23. Set LLVM_ROOT to the unpacked usr directory.' >&2
    exit 1
fi

# Only replace a directory created by this script. Keep the toolchain and
# other builds under out/ intact, even in an Android build environment.
out=out/apollo-dcm
mkdir -p out
exec 9>out/.apollo-dcm.lock
flock -n 9 || { echo 'An Apollo build is already running.' >&2; exit 1; }
if [[ -L $out || ( -e $out && ! -f $out/.apollo-build ) ]]; then
    echo "Refusing to clean an unmanaged directory: $out" >&2
    exit 1
fi
rm -rf -- "$out"
mkdir "$out"
touch "$out/.apollo-build"

build=(make "O=$out" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
       LLVM=1 LLVM_IAS=1 -j"$jobs")
"${build[@]}" tama_apollo_dcm_defconfig
"${build[@]}" prepare scripts dtbs headers_install
"${build[@]}" Image.gz-dtb dtbs modules

cd "$out/arch/arm64/boot"
test -s Image.gz-dtb
gzip -t Image.gz
sha256sum Image.gz-dtb | tee Image.gz-dtb.sha256
echo "Kernel: $PWD/Image.gz-dtb"
