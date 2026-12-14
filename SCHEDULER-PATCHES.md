# Scheduler patches for jhKernel 4.9.227

## Apollo DCM with PELT and Simple LMK

`tama_apollo_dcm_defconfig` uses 16 ms PELT for load tracking, CASS for CPU
selection and BORE for CFS burst accounting. It enables Simple LMK, MGLRU,
SchedTune and KernelSU. Run the following command from the kernel root with
Clang, ld.lld and aarch64-linux-gnu binutils in `PATH`.

```sh
bash scripts/build-cass.sh
```

The default output is `out/arch/arm64/boot/Image.gz-dtb`. The script reuses
an existing `.config`. For a fresh build from the updated defconfig when
`out` contains an older WALT configuration, use an empty output directory
with `OUT_DIR=out-apollo-pelt bash scripts/build-cass.sh`.

The Qualcomm Wi-Fi build tag uses the checkout commit's parent. A fresh
`--depth=1` clone can produce `fatal: ambiguous argument` while generating
the tag. For a new shallow clone, use `--depth=2` or greater. For an
existing single-commit checkout of `13-jhteam`, run
`git fetch --deepen=1 --no-tags origin 13-jhteam` before building.

### Source and adaptations

The backport uses the [Sony Tama stargate source](https://github.com/aoitsme/stargate_kernel_sony_tama/tree/2c9403639022e6b8c4b34e8152e6f0db0bdd5b56)
at `2c9403639` (Linux 4.9.337). Its Apollo DCM configuration also enables
CASS and BORE. The branch tips inspected on 2026-12-14 were as follows.

| Source branches | Relevant code |
| --- | --- |
| `stargate`, `backup1`, `bore-7.0`, `rebase`, `staging` | Configurable PELT in `kernel/sched/pelt.c` and Simple LMK in `mm/simple_lmk.c` |
| `stardust` | Earlier `drivers/android/simple_lmk.c` with WALT |
| `bpf`, `lineage-20`, `non-bpf`, `retrofit` | Neither of the standalone implementations above |

- PELT comes from the series `6b094745f^..e91bea2b7`, configuration
  `f578c9110` and asymmetric CPU fix `819c0dd27`. The SMP half-life options
  are 8, 16 and 32 ms. The default for other configurations is 32 ms.
  PELT tracks CFS, RT, deadline and IRQ utilization. CASS uses the wakeup
  estimate and schedutil accounts for SchedTune and active DL bandwidth.
  See [sched-cass.txt](Documentation/scheduler/sched-cass.txt).
- Apollo DCM disables WALT and core rotation. The vendor `core_ctl` API is
  built, but cluster management requires WALT's periodic updates and skips
  initialization on this configuration. Other Tama defconfigs can use WALT.
- Simple LMK comes from `04ec1bad2^..dd26e6741`. This configuration disables
  MEMCG, PSI and the legacy Android LMK/TNG. The local port ignores empty
  MGLRU scans until critical reclaim priority and uses the kernel's OOM
  victim accounting. The generic OOM killer remains available before LMK
  initialization and when a scan finds no eligible victim.

### Simple LMK on Android

Android's `lmkd` starts the kernel workers with the first successful write
to `/sys/module/lowmemorykiller/parameters/minfree`. The values written to
this compatibility parameter do not set the reclaim target. Check for
`simple_lmk: Initialized` in the kernel log. Runtime controls are under
`/proc/sys/vm/`.

| Control | Default | Range |
| --- | --- | --- |
| `slmk_minfree` | 128 MiB | 8–512 MiB |
| `slmk_timeout_ms` | 100 ms | 50–1000 ms |
| `slmk_delay_ms` | 40 ms | 0–1000 ms |
| `slmk_pressure_level` | 98 | 1–100 |

### Validation

On 2026-12-14 a clean `JOBS=48 bash scripts/build-cass.sh` build with
Clang and LLD 18.1.3 completed with exit status 0. The build log at
`out/pelt-lmk-build.log` contains 52 warning lines, all outside the files
changed for this port. `vmlinux` has no undefined symbols. `System.map`
contains the Simple LMK workers, PELT accounting functions, CASS and BORE.

The ARM64 image passed the gzip integrity check and its embedded config
matched `out/.config` byte for byte. All ten appended device trees decoded
and matched the compiled DTBs, including the three Apollo DCM variants.
The verified `Image.gz-dtb` is 17,916,332 bytes. Its SHA-256 for this build
is `c63077628da85a4de9d801459f90c40075ce6d033d75e02732661a48288f50bb`.

The Apollo DCM and Akari scheduler and memory-management objects compiled
with errors enabled for implicit function declarations, incompatible
pointers and integer conversions. The Akari check used WALT, MEMCG and
the legacy LMK/TNG. Regenerating the PELT tables with
`Documentation/scheduler/sched-pelt.c` reproduced `kernel/sched/sched-pelt.h`
byte for byte.

Host tests with AddressSanitizer and UndefinedBehaviorSanitizer checked
PELT rise and decay at 8, 16 and 32 ms. At 16 ms the steady load of 1024
decayed to 512 in one half-life. VM pressure tests covered empty MGLRU
scans, critical reclaim priority and direct reclaim. With simulated task
and memory references, Simple LMK skipped protected and shared address
spaces, handled a failed signal and released the references after a scan
of 1,500 candidates. The scan limit is 1,024 victims per pass.

Hardware checks still include boot, LMK startup and reclaim under memory
pressure, suspend/resume, latency and battery behavior.

## Earlier CASS build with WALT

The CASS `Image.gz-dtb` build completed on 2026-12-11 with Clang 18.1.3.
The image's embedded configuration enables CASS, BORE, WALT and SchedTune;
gzip integrity and scheduler configuration/policy checks passed. The local
verification record is in `out/cass-validation.txt`. Hardware testing is
still required.

## Earlier BORE-only build

The original BORE 3.1.8 validation used the following settings in
`tama_apollo_dcm_defconfig` and `out/.config`.

```text
CONFIG_SCHED_BORE=y
CONFIG_SCHED_WALT=y
```

Patch for a copy of this tree before the BORE changes:

[0001-linux4.9.227-bore3.1.8.patch](0001-linux4.9.227-bore3.1.8.patch)

The patch includes the scheduler changes and the defconfig setting. This
working directory already contains the patch's changes. For another copy:

```sh
git apply --check 0001-linux4.9.227-bore3.1.8.patch
git apply 0001-linux4.9.227-bore3.1.8.patch
```

The patch targets this vendor kernel, based on commit
`6f5742e88620497108f7b957636f0426ffee53f1`. Other Linux 4.9 trees may require
context and API adjustments. This repository ignores `*.patch` files, so these
local artifacts need `git add -f` if they are to be versioned.

Validation completed:

- Scheduler source restored to the BORE state from before the EEVDF/PELT
  backport; WALT utilization defaults are restored to 1.
- Scheduler, fork and sysctl object builds with BORE enabled.
- BORE patch application check and comparison of the applied result against
  source.
- Full `Image.gz-dtb` build after the revert completed successfully on
  2026-12-09 using Clang 18.1.3 and the compatibility flags in the build script.
- `gzip -t` passed for the rebuilt `Image.gz`. The generated configuration
  enables BORE/WALT without `CONFIG_SCHED_EEVDF` or `CONFIG_SCHED_PELT_DEFAULT`,
  and `System.map` contains BORE symbols with no EEVDF symbols.

The BORE-only image was `out/arch/arm64/boot/Image.gz-dtb` (17,997,315 bytes)
with the following SHA-256 digest.

```text
39bf51abffea1907bd169d0a350b0182e6aae1dd963140ed34ba8e3644b5b234
```

The verification build command is saved in `.scheduler-backport/build-image.sh`
and its log is in `.scheduler-backport/bore-revert-build.log`. The exit status
in `.scheduler-backport/bore-revert-build.exit` is `0`.

The earlier combined EEVDF/PELT backport was reverted following instability
reported on the target device. That build restored WALT as the default.
The current Apollo DCM port uses the Sony Tama PELT series with CFS and BORE.
