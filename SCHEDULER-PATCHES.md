# Scheduler patches for jhKernel 4.9.227

CASS is integrated as an optional CPU placement policy and enabled by
`tama_apollo_dcm_defconfig` alongside BORE and WALT. References, adaptation
details and build instructions are in
[sched-cass.txt](Documentation/scheduler/sched-cass.txt). To build:

```sh
bash scripts/build-cass.sh
```

The CASS `Image.gz-dtb` build completed on 2026-12-11 with Clang 18.1.3.
The image's embedded configuration enables CASS, BORE, WALT and SchedTune;
gzip integrity and scheduler configuration/policy checks passed. The local
verification record is in `out/cass-validation.txt`. Hardware testing is
still required.

The BORE validation records below describe the earlier BORE-only build.

BORE 3.1.8 is applied to the source in this directory. The
`tama_apollo_dcm_defconfig` and `out/.config` enable BORE and WALT:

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

The rebuilt image is `out/arch/arm64/boot/Image.gz-dtb` (17,997,315 bytes).
Its SHA-256 is:

```text
39bf51abffea1907bd169d0a350b0182e6aae1dd963140ed34ba8e3644b5b234
```

The verification build command is saved in `.scheduler-backport/build-image.sh`
and its log is in `.scheduler-backport/bore-revert-build.log`. The exit status
in `.scheduler-backport/bore-revert-build.exit` is `0`.

The EEVDF/PELT backport was reverted following instability reported on the
target device. The kernel's original PELT accounting remains available, with
WALT utilization restored as the default. Boot, suspend, workload stability
and battery behavior for the BORE-only kernel still need testing on the target
device.
