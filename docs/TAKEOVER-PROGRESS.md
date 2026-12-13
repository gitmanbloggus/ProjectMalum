# Install-chain takeover progress (2026-12-13)

Status of the work following `docs/INSTALL-TRACE.md`, verified on a real
macOS 27.2.1 (`26B131`) `vma2` kernelcache/DeviceTree downloaded by range
request. Host verification only: no boot image was produced, no SD card was
touched, and no physical Pi was involved.

## Environment

- Host: x86_64 Arch Linux. Host `sudo` is interactive-only, so no host packages
  were installed.
- All tooling runs in Distrobox `malum-check` (Debian 13 trixie,
  `docker.io/library/debian:latest`): `clang` 19.1.7, `lld`/`llvm` 19,
  `gcc-aarch64-linux-gnu` 14.2.0, `git` 2.47.3, `python3` 3.13.5, plus
  `lzfse` 1.0 (see below). Passwordless `sudo` works *inside* the box.
- Repo remotes: `origin` = upstream `Cam396/ProjectMalum`,
  `fork` = `gitmanbloggus/ProjectMalum`.
- `./scripts/check.sh` PASSED at `a927bb6` and at `15ace7e`
  (18 Python tests, audit, EL2 builds, synthetic-KPI kext compile;
  `ruff` and `malum-air2v3d` stages SKIP locally as before).

## Apple inputs obtained

`malum-xlate/probe_macos27_ipsw.py` range-fetches selected members of
`UniversalMac_27.2.1_26B131_Restore.ipsw` from Apple's CDN (not the full
24 GiB file) into `build/downloads/macos27-27.2.1-26B131/` (gitignored):

- `SystemVersion.plist`: `ProductUserVisibleVersion 27.2.1`, build `26B131` — confirmed.
- `DeviceTree.vma2macosap.im4p`: 6,587 B; `kernelcache.release.vma2`: 23,221,549 B.
- `BuildIdentities`: `vma2macosap -> kernelcache.release.vma2`, `SPTM=None`, `TXM=None`.

## IM4P unwrap + LZFSE decode (answers TRACE Q2/Q3)

The extracted members are DER `SEQUENCE` IMG4 containers:
`IM4P`, type (`krnl`/`dtre`), description string, `OCTET STRING` payload
(starts `bvx2`, LZFSE), then a compression-info `SEQUENCE` of INTEGERs whose
second value is the uncompressed size, plus an optional IM4M element.

- Kernelcache: payload 23,221,293 B, header uncompressed size **81,674,240**.
- vma2 DeviceTree: payload 6,525 B, header uncompressed size **61,212**.
- `lzfse -decode` (Debian `lzfse` package in the Distrobox) reproduced both
  sizes exactly: `kernelcache.release.vma2.macho` (81,674,240 B) and
  `DeviceTree.vma2macosap.bin` (61,212 B).

Note: the DER payload extraction used for this investigation is not yet a
repo script; it needs to be added as a documented step.

## Section 3 solved: `vma2_raw.img` is the `.macho` file

Mach-O segment table of the decompressed kernelcache vs
`malum-xlate/malum_xlate.py` constants:

- `__TEXT` vmaddr `0xfffffe0007004000` == `VMA2_VIRT_BASE`
- `__TEXT_EXEC` fileoff `0xf94000`, filesize `0x28d0000` ==
  `TEXT_EXEC_OFF` / `TEXT_EXEC_SIZE` exactly

So the missing producer is: range-extract IM4P -> DER payload ->
`lzfse -decode` -> copy `.macho` to `build/work/vma2_raw.img`.

## Chain steps verified on the real kernelcache

- **Section 4A translate (works):** `malum_xlate.py` on the real image:
  538,707 instructions rewritten in 2.76 s (RET=83,768, BR=38,127,
  BLR=171,395, NOP=245,360, PACGA=17, SB/TLBI/SYS=40, FIPS=3, FairPlay=1),
  output `build/work/vma2_arm64.img`.
- **Section 4C EL1 shim inject (works):** `inject_el1_shim.py` succeeds on
  the translated image (shim 5,311 B at `0xfffffe0008d80000`), output
  `build/work/vma2_arm64_e.img`.
- **Section 4B KPI generation (FIXED, see below).**
- **Section 4D real kext build (works):** built and injected into a copy of
  the shimmed image; hook `0xfffffe000a474e8c -> 0xfffffe0008da08f0`.

## Section 4B break and fix: chained-fixup vtable entries

`malum-kext/gen_vma2_kpi.py` fails on the real kernelcache:

```
RuntimeError: Could not find vtable slot matching '12getMetaClassEv'
```

Root cause: `vtable_slots()` reads raw `uint64` file entries as plain VAs,
but in this kernelcache the `__DATA_CONST` vtable pointers are dyld
chained-fixup encodings (e.g. `0x80113771036ef98c`), not VAs.
`LC_DYLD_CHAINED_FIXUPS` reports `pointer_format=8` for the `__DATA_CONST`
and `__DATA` segments. Empirically, for `__ZTV9IOService` slots,
`VIRT_BASE + (raw & 0xFFFFFFFF)` lands exactly on an `llvm-nm` symbol for
199/200 slots (the 36-bit mask does not work; bits 32+ are chain metadata).

Fixed in `malum-kext/gen_vma2_kpi.py`: parse `LC_DYLD_CHAINED_FIXUPS`
starts per segment and decode in `vtable_slots()` — format 8
(`DYLD_CHAINED_PTR_64_KERNEL_CACHE`, layout `target:30, cacheLevel:2,
diversity:16, addrDiv:1, key:2, next:12, isAuth:1` per dyld's
`mach-o/fixup-chains.h`) as `VIRT_BASE + target` with `cacheLevel != 0`
rejected explicitly; formats 1/2/6 handled per the same header, bind
pointers and unknown formats raise `RuntimeError` instead of guessing.
The synthetic-KPI path is unchanged. Two regression tests in
`tests/test_kpi_gen.py` build a minimal chained Mach-O (they failed before
the fix). Validation on the real kernelcache: generation succeeds —
`[KPI-GEN] Resolved 140 KPIs & 68 vtable slots` — and the section 4D real
build compiles and injects cleanly (see above). Python tests: 20 pass;
`./scripts/check.sh` PASSED.

## Section 2: `appledt` format validated, implementation pending

`malum_pack.py` / `boot_vma2_qemu.py` / `boot_vma2_pcie.py` still cannot
import `appledt`/`nvram` from a bare clone (`ModuleNotFoundError`).
The decompressed vma2 DeviceTree blob was parsed successfully with the
format: node = `u32le n_properties, u32le n_children`; property =
`name[32] NUL-padded, u32le length|flags, value padded to 4 bytes`;
children follow recursively. A throwaway probe consumed exactly
61,212/61,212 bytes, found 139 nodes and every path the callers use
(`/device-tree/cpus`, `/chosen`, `/chosen/memory-map`, `/arm-io/uart0`,
`/arm-io/gic`, `/memory`, `/defaults`, `/port-virtual-1`).
Every node already has a sequential `AAPL,phandle` (1..139). Flag
`0x80000000` on a property marks a directive value (`syscfg/...`,
`macaddr/...`) resolved by the bootloader at runtime.

Still unknown before writing `appledt.py`: exact `set` vs `put` semantics,
what `resolve_placeholders()` must do, and the `nvram.empty_bank()` CHRP-v2
layout. Acceptance criterion for the implementation: byte-identical
`serialize(parse(DeviceTree.vma2macosap.bin))` round-trip, plus unit tests.

## Still open

- Section 5 pack (needs section 2 plus TrustCache/ramdisk inputs from the
  rootfs fetch groups), section 6 blank-SD installer (does not exist; card
  stays untouched).
- TRACE questions Q1 (upstream `MALUM_PROBES_DIR`), Q4 (TrustCache set),
  Q5 (256 GB SD layout), Q6 (UART capture) remain open. Q2/Q3 are answered
  above.

All downloaded/built artifacts live under gitignored `build/`; the working
tree is otherwise clean.
