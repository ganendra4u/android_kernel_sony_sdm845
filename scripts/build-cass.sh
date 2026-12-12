#!/bin/bash
# Reproduce the ARM64 CASS build with the Clang 18 compatibility flags.
set -euo pipefail

kernel_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_out=${OUT_DIR:-out}
if [[ $build_out != /* ]]; then
	build_out="$kernel_dir/$build_out"
fi
build_jobs=${JOBS:-$(nproc)}
if [[ -z ${JOBS:-} && $build_jobs -gt 32 ]]; then
	build_jobs=32
fi

# These flags are also required by the existing vendor code with Clang 18.
compat_flags="-Wno-initializer-overrides -Wno-unused-value -Wno-format"
compat_flags+=" -Wno-sign-compare -Wno-format-zero-length -Wno-uninitialized"
compat_flags+=" -Wno-pointer-to-enum-cast -Wno-error -Wno-strict-prototypes"
compat_flags+=" -Wno-implicit-function-declaration -Wno-int-conversion"
compat_flags+=" -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types"
compat_flags+=" -Wno-implicit-int -Wno-deprecated-non-prototype"

build_make=(make -C "$kernel_dir" O="$build_out" ARCH=arm64
	CC="${CC:-clang}" HOSTCC="${HOSTCC:-clang}" LD="${LD:-ld.lld}"
	CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"
	CLANG_TRIPLE="${CLANG_TRIPLE:-aarch64-linux-gnu-}" LLVM_IAS=1
	"KCFLAGS=$compat_flags ${KCFLAGS:-}")

if [[ ! -f $build_out/.config ]]; then
	"${build_make[@]}" "${DEFCONFIG:-tama_apollo_dcm_defconfig}"
fi
"$kernel_dir/scripts/config" --file "$build_out/.config" --enable SCHED_CASS
"${build_make[@]}" olddefconfig

if [[ $# -eq 0 ]]; then
	set -- Image.gz-dtb
fi
"${build_make[@]}" -j"$build_jobs" "$@"
