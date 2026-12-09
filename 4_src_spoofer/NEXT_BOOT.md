# DELTA-3 F1/F2/F3 VERIFIED - full apply READY, C10 pending (09.12 08:05)

F1 and F2 are verified on target; the F3 gates were exercised by the full run.

- F1 (09.12 07:58, `_job_f1.bat`): `boot: SPOOFED (Boot0000 GUID, hits=1)`,
  probe `nt(stage=0xA0 ...)` and `ex(stage=0xA0 ...)`, `restore_exit=0`,
  journals back to zero.  Runtime SSDT/SSN resolution and the node+0x18
  read-back are live.
- F2 (09.12 07:55, `_job.bat`): `nv esc: hooked=1 calls=277 patches=4 ok=4
  type0=267 stage=0xC6 rva=0x4412B0`; NVML and `nvidia-smi` both returned
  `GPU-d0b8bacc-...`; after `disarm`, `nvidia-smi` returned the real
  `GPU-f37a7da9-...`.
- F3 (09.12 08:01-08:05): `apply --new-id --no-park` recorded the persistent
  gate (`volume/hostname still pending (2)`); `preflight` refused with
  `NOT READY (4 problem(s))` naming the gate and the mapped
  `~b3480c1f.sys`; after Restart 08:04:30 `cycle --no-park --allow-resident`
  cleared it: `preflight: READY`, `consistency: 0 mismatch(es)`,
  `diskcheck: 2 drive(s), 0 failure(s)`, `gameids RESIDUAL=0`.

Current armed identity (journal-backed, 08:05 stage 2):

    firmware  BIOS 4.J1 / 11/08/2023, system MS-6C19 TRDA..., board B470M PRO-VDH
    disk0     TOSHIBA-TR776 / 97AQ7370T2QB
    disk1     XPG GAMMIX S04 BLADE / 34F7_8E48_..._D26D.
    volume C  8E9E345F (on-disk = mounted, PENDING=0)
    hostname  WS-672115 (active = configured)
    gpu-uuid  GPU-35186249-35c9-4aa6-88f9-c74a5d716e20 (nvidia-smi agrees)
    boot      Boot0000 GUID BF3A73305F2B402F... hits=1
    acpi      4/4 tables rewritten, API copy matches

`~a5308faf.sys` is mapped (resident mode, accepted for C10).  Plain `preflight`
will refuse it; `preflight --allow-resident` is the READY diagnostic gate.
Do **not** run `_play.bat` now: its `restore` + `apply --new-id` would rotate
the hostname/volume again and set a new reboot gate.

C10: launch ROB RUN from Steam (appid 4262460) on the fresh account, play
>30 min, watch for E-0503.  After the session: elevated
`RRSpoof.exe restore --force`, then **Restart** (not Shutdown) to clear the
hidden image.

# READ FIRST - 19:25 park run failed the disk gate; use resident mode

`apply --new-id --park` on the 19:24 boot applied every vector and unloaded the
image (`PsLoadedModuleList is clean`), but the parked state still returned the
real disk serials:

```
WARN park: \\.\PhysicalDrive0 still returns serial "98TB7533K4FP" (journal wants "54LH1637G2QT")
WARN park: \\.\PhysicalDrive1 still returns serial "0000_0000_0000_0000_707C_18B1_FEF5_25A5." (journal wants "A7F5_1C08_9771_E5A6_CC39_177D_50C8_CF39.")
ERR  apply: park left a real disk descriptor exposed - do not launch the game
```

The post-Discover sweep patched `4 run(s), 512 range(s), 16151512 bytes` and
left `136 cached run(s) left untouched (read-only page or unverified pool
owner)`.  The live port-driver inquiry buffer was not in the patched set, so
the descriptor reverted to hardware as soon as the IOCTL hook unloaded.  The
18:44 green run proved the hook masks the identity; it did not prove the pool
patch survives a park.  Until `sp_disk_park_report()` returns 0, `--park` is
not a launch path.

Resident fallback (`apply --no-park`, image armed) is the working mode: the
hook keeps `IOCTL_STORAGE_QUERY_PROPERTY`, WMI and SetupAPI on the fake
identity, but `~XXXXXXXX.sys` stays in `PsLoadedModuleList`.  Our own
`preflight` flags that module; `--allow-resident` is the deliberate override
for a diagnostic launch.  Accept the mapped-module risk or fix the park sweep
separately.

Recovery from the 19:25 failed park in the same boot: `restore --force` (it
loads a non-park image because the ACPI journal is live, which also settles the
table patch), then `apply --new-id --no-park`.  `_recover_resident.bat` runs
both and writes `recover_resident.txt`.  Do not run a bare `apply` while
`park.dat` exists: the marker makes it park again.

Hostname caveat: the failed park's journal recorded the active name
`LAPTOP-499295` (the 18:44 fake), not `ADMIN`, so a later restore returns the
old fake.  The real name must be set manually (`Rename-Computer -NewName
ADMIN`) and activated by the next reboot.  `apply --no-hostname` avoids adding
another stale journal if a clean preflight matters more than a fresh registry
name.

## 19:34 resident recovery: green

`_recover_resident.bat` finished `restore_exit=0`, `apply_exit=0`,
`consistency: 0 mismatch(es)`, `diskcheck: 2 drive(s), 0 failure(s)`.  Both
disks are fake in `Get-PhysicalDisk`, `Get-Disk` and `Win32_DiskDrive`
(`TOSHIBA-TR515` / `52VE8481H0EM`, `XPG GAMMIX S30 BLADE` /
`EE64_8CA7_31C1_9B4C_2020_C9F3_E3CE_BA2F.`), the disk hook is armed and the
spaceport hook patched 17 identity runs.

`preflight --allow-resident` reports 3 problems, none of them a live real
hardware id:

- volume: mounted `07B8F0E3` (the 18:44 fake) vs on-disk `0CC4A39B` (this
  run's fake).  The real `4E3F55EC` is not mounted; the VCB only changes at
  the next mount/reboot, so resident mode always shows the previous fake.  The
  volume journal's "old" is now the previous fake, not the real serial.
- hostname: active `LAPTOP-499295` (the 18:44 fake) vs configured
  `LAPTOP-989370` (this run's fake).  Real `ADMIN` is not active; the journal
  "old" is also the previous fake.
- traces: one HKCU PlayerPrefs key remains; game cache, not a hardware id.

The agreed launch gate is `apply_exit=0` + `consistency: 0`; both are green.
Resident mode cannot make preflight fully green: the volume and hostname
active values are always one generation behind, and the staged module is the
accepted risk.  Cleanup after the session: restore, then write the real
hostname `ADMIN` and the real volume serial `4E3F55EC` back manually before
the next reboot (the journals no longer hold them).

# READ FIRST - 0x154 fix: completion frame gate + pool write allow-list

The 08.12 crashes (`0x44` at 14:22, `0x154` at 15:57, both dump-less) happen in
the disk RAM sweep that `_play.bat` runs after arming the IOCTL hook
(`play.txt` ends right before `disk: cached identity patched in kernel RAM`;
the same image's restore sweep had just walked 19,751 ranges, and the forward
apply sweep crashed before printing its own result).  Two defects were found
in `driver/spoof_drv.c` and are fixed in the 17:47 image:

- **Completion lifetime (`0x44`).**  `disk_done` is planted in stack frame F,
  but a filter that copies the whole `IO_STACK_LOCATION` instead of using
  `IoCopyCurrentIrpStackLocationToNext` propagates the routine into F-1.  The
  I/O manager therefore can invoke it twice for one IRP; the first invocation
  freed the DCTX and left the real frame's completion unserviced, which is the
  double free in CLASSPNP.  The routine now acts only when the current stack
  location is exactly `F + 0x48` and the IRP still matches the context; the
  propagated call returns `STATUS_SUCCESS`, does not chain and does not free.
  `dctx_free` also clears `frame`.
- **Big-pool writes (`0x154`).**  The sweep trusted every entry in the
  `SystemBigPoolInformation` snapshot, so a freed inquiry buffer that pool had
  handed to the memory manager (store tags `MmSW`/`MmSw`/`MmTp`) could be
  overwritten through a read-only alias.  A big-pool store now requires all of:
  an owner tag from the pass allow-list (classpnp `Sc*`/`CPnp`, partmgr `Pm*`,
  storport `Ra*`/`Pl*`/`Dict`/`StEl`/`StTc`, stornvme `Nvme`, volmgr
  `Vm*`/`VM*` except verifier `VMdl`, volsnap `VoS*`, spaceport `Sp*`), the
  live bytes to still equal the snapshot token, and a fresh pool query that
  lists the same base, size and tag.  Everything else is counted in `ro_skip`
  and left alone.

The ACPI cached-table sweep shares `OP_DISK_RAM`; its rule now carries flag bit
30 and the driver scans only `Acp?` allocations, so the storage allow-list
cannot silently disable ACPI patching.  The GPU pass keeps bit 31 and is
restricted to `NVRM`/`NvL*`.  The host log labels the skip counter as
"read-only page or unverified pool owner".

Build (`BUILD_OK`): `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 89,600
bytes (17:47:16, SHA-256 `CA60BBA8...37DCC`).

## 08.12 full apply: crash fixed, DEVICEMAP rescan race found

The 17:47 driver survived the full `_play.bat`: the sweep finished
(`disk: cached identity patched in kernel RAM (6 run(s), 610 range(s),
20671120 bytes)`, `play.txt` lines 34-35) and the machine stayed up.  The
`0x154`/`0x44` path is closed.

The apply still failed its own consistency gate, for a different reason:
`HARDWARE\DEVICEMAP\Scsi` disk 0 was back to `TOSHIBA-TR200` /
`98TB7533K4FP` at the check, although the disk pass had just changed the same
three values.  Disk 1 (NVMe) kept its replacement, so the registry patch
itself is fine - the SATA port driver rewrote its LUN.

Root cause: `sp_storage_discover()` calls `MSFT_StorageProvider.Discover`
with DiscoveryLevel 2, which performs a bus rescan.  The port driver
re-registers the LUN asynchronously after `ExecMethod` returns and writes the
real hardware inquiry back into DEVICEMAP, after the disk pass patched it.
`space_test.txt` shows the same drift (`Identifier`/`InquiryData` "changed
outside the spoofer") after its Discover step.

Fix (host only, driver unchanged): the pool sweep moved from before Discover
to after it.  `sp_storage_discover()` triggers a bus rescan; the port driver
then re-reads the real inquiry and replaces the cached pool buffers the sweep
had just patched, which is why the old order left a real identity at park (the
hook merely masked it while loaded).  The disk pass now waits for DEVICEMAP to
stay clean for four consecutive 250 ms ticks, then sweeps the fresh buffers.
`sp_disk_devicemap_repair()` re-applies the journal's old -> new pairs without
adding records, so restore still writes the original bytes; the engine calls
it again just before the consistency check.

Build (`BUILD_OK`): `RRSpoof.exe` = 550,912 bytes, SHA-256
`00BCDD65...E7B4`; `driver\spoof_drv.sys` unchanged.

## 08.12 18:44 full run: apply green, resident image remains

`_play.bat` elevated reused the resident 17:47 image and completed the full
apply: `apply_exit=0`, `consistency: 0 mismatch(es)`, both disks show the
replacement model/serial in `Get-PhysicalDisk`, `Get-Disk` and
`Win32_DiskDrive`, `diskcheck: 2 drive(s), 0 failure(s)`.  The sweep ran after
`disk: storage cache refreshed` (`3 run(s), 610 range(s), 20207928 bytes`) and
DEVICEMAP stayed patched through the gate, so the crash and the rescan race are
closed.

This is a **diagnostic** state, not a launch state.  `apply` ran without
`--park`, so `~dfabc9c8.sys` is still in `PsLoadedModuleList`; the driver keeps
the list intact to avoid the PatchGuard 0x109.  `preflight` rejects it
(`staged kernel module ~dfabc9c8.sys is still mapped`).  The image was loaded
without `--park`, so its service key is gone and `park` cannot unload it - only
Restart clears it.

## Launch sequence (resident mode; park failed 19:25)

1. Elevated, in the current boot: `RRSpoof.exe restore --force`.  It loads a
   non-park image to settle the live ACPI journal, then reverts every registry
   vector.  Require `restore_exit=0` and `status` journals all zero.
2. Elevated: `RRSpoof.exe apply --new-id --no-park`.  The image loaded by the
   restore step is reused and the hooks are armed.  Require `apply_exit=0` and
   `consistency: 0 mismatch(es)`.
3. Confirm `stat` shows `armed=1`, `diskcheck` reports 0 failures, and
   `Get-PhysicalDisk` / `Get-Disk` / `Win32_DiskDrive` show the new fake
   identity.
4. Launch with the image resident.  `preflight` will name the staged module;
   `preflight --allow-resident` is the diagnostic override, and the hostname
   vector may still report `reboot required`.
5. Do not use `--park` again until `sp_disk_park_report()` returns 0.  Resident
   mode also keeps the Boot0000 detour (G5) armed, which park would unload.

If a bugcheck recurs, preserve `C:\Windows\MEMORY.DMP` and
`C:\Windows\Minidump` for Event 1001.  If no dump appears again, disable
AutoReboot or set a dedicated dump file so the write can finish.

# Historical test plan for the 17:47 build (both isolated runs passed)

1. `_pooltest.bat` elevated - pool sweep only (`apply --new-id --no-hook`),
   45 s hold, then restore.  Expect `disk: cached identity patched in kernel
   RAM (...)` and a live system.  `diskcheck` is informational here: with the
   hook disarmed a fresh inquiry can still reach the hardware.  The
   `left untouched (read-only page or unverified pool owner)` line reports the
   new filter, not a failure.
2. `_hooktest.bat` elevated - hook only (`apply --new-id --no-ram`) with the
   volume-forwarded property probe that used to hang.
3. If both survive, run `_play.bat` (full apply with hook and sweep).

# READ FIRST - G5/G6/G7 GREEN on the 14:15 boot (build 14:13)

The one-shot harness ran at logon on the 14:15:06 boot (`admin: yes`,
`test_exit=0`, `c17_new.txt` 5703 bytes) and all three vectors are green:

- **G5** C19 `boot: Boot0000 GPT GUID 8C723E8BF6C54166... (detour armed,
  hooks=2, hits=0, read user=1 kernel=1)`, C20 `boot: SPOOFED`, C21 the new
  value, C23 `boot: detour removed`.
- **G7** C19 `acpi: 4 table header(s) rewritten, checksums valid`,
  `acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=1 stage 0xB0)`,
  `acpi: API detour verified in-kernel (NtQuerySystemInformation already
  returns the new ids)`, C20 `acpi: SPOOFED=4 ORIGINAL/CHANGED=0
  ABSENT=2`, C22 all four tables `MSI_NB/MS-70032`, C23
  `acpi: 4 table header(s) restored`.
- **G6** C19 `gpu-uuid: GPU-f37a7da9-d1c4-7265-64fe-0109f382968a ->
  GPU-036ede32-85d0-4a9d-972c-73dd85728867 (pool copies=4)` then
  `gpu-uuid: NVML now reports GPU-036ede32-85d0-4a9d-972c-73dd85728867`,
  C20 `gpu-uuid: SPOOFED`, C23 `gpu-uuid: 1 cached UUID copy set(s)
  restored`.
- C24 all journals zero (`boot=0 acpi=0 gpu-uuid=0`), `test_exit=0`.

Build 14:13: `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 88,576 bytes
(14:13:49), `RRSpoof.exe` = 549,888 bytes (14:05:59).  The GPU failure mode
was the pool budget/scan, not discovery: the fresh-boot UUID was found and
the NVML query path confirmed the replacement, which is the check the old
`hits>0` test could not make.

## Next: production session

The test load leaves `~3787635b.sys` mapped and `status` says to restart before
launching.  `park` cannot unload a hidden image, so: **Restart Windows**, then
run `_play.bat` elevated (`RRSpoof.exe apply --new-id` with all vectors), then
the C10 in-game session on the fresh Steam account.  The ONLOGON test task was
deleted by the harness and will not run again.

The sections below are the history of the G7 provider fix and the G6 sweep
changes that produced this result.

## G7: root cause found - the provider signature was byte-swapped

`GetSystemFirmwareTable` builds a `SYSTEM_FIRMWARE_TABLE_INFORMATION` block and
writes its first two arguments **verbatim** (verified by disassembling
`KernelBase!GetSystemFirmwareTable`, RVA `0xBC380`):

```
mov [rax],    r12d   ; ProviderSignature = the caller's 'ACPI' literal = 0x41435049
mov [rax+4],  1      ; Action = SystemFirmwareTable_Get
mov [rax+8],  r15d   ; TableID = the caller's second argument
mov [rax+0xC],esi    ; BufferSize
```

`acpi.sys` registers its provider under the **literal** `'ACPI'` value
(`0x41435049`).  The driver was sending the byte-packed form (`0x49504341`,
the bytes "IPCA" little-endian), so the kernel's provider lookup returned
`STATUS_NOT_IMPLEMENTED` before it ever reached the table list.  That is exactly
the 13:16 `acpi_qst=0xC0000002` from both the Nt path and the direct export.

The ACPI **table id**, by contrast, is the raw value `EnumSystemFirmwareTables`
reports: a probe proved `memcpy("DSDT") = 0x54445344` works while the C literal
`'DSDT' = 0x44534454` fails.  The driver's `dsdt` constant was already right.

13:16 C22 was green because the physical header patch is what the API copy
reflects on this machine; the selfcheck failed only because its own blocked
probe used the wrong provider value.  With the provider fixed, the selfcheck
takes the real class-0x4C route and `done` bit 2 is set.

## G6: what changed in this build

- The pool sweep now has a GPU mode selected by rule flag bit 31 (disk rules
  use bits 0-3 for `SP_DIF_*`, so bit 31 is free).  GPU mode: 100,000 range
  cap, 16 MB per allocation, 2 GB byte budget, 12 s deadline, and it skips the
  storage/spaceport walkers.  Host waits 20 s.  The old sweep stopped after
  512 allocations / 16 MB, which is why it never reached the UUID in the big
  pool.
- `gpu_scan_driver` now walks the whole nvlddmkm device extension (0x40000)
  and follows pointers two levels down (768 targets, visited list), scanning
  0x8000 around each; a failed `MmCopyMemory` no longer aborts the walk.
- The image/extension scan still covers the 16 raw bytes, both GUID struct
  orders and the `GPU-...` text in ASCII/UTF-16.
- After a successful sweep the host queries NVML again and logs
  `gpu-uuid: NVML now reports <new>` or `... still reports <old>` - the hit
  count alone no longer stands in for the query-path check.
- The failure line now prints the per-channel detail:
  `gpu-uuid: sweep detail img(ch=.. stage=0x.. hits=.. bytes=..) pool(ch=..
  stage=0x.. hits=.. bytes=.. ranges=.. ro_skip=.. ro_write=..)`.
- `va_scan_patch` no longer dereferences the live range while matching.  Each
  page is copied with `MmCopyMemory` into the private snapshot first (with a
  look-ahead copy for matches that straddle a page), so a pool buffer that is
  freed during the pointer walk cannot fault the matcher.  The physical-alias
  write is still verified for pool pages; loaded-image pages take the alias as
  final because their VA mapping is read-only by design.
- `do_gpu_uuid` clears the write trust table before walking, so a full table
  left by an earlier request cannot turn every pool hit into a skip.
- The big-pool sweep no longer records every allocation in that 8192-entry
  table.  The allocation being scanned is passed to the matcher as implicitly
  trusted.  The old code would have saturated the table after 8192 blocks and
  then silently skipped the real UUID if it sat later in the table - the
  larger GPU sweep makes that all but certain, so this had to change with it.

## Result on the 14:15 boot

- `boot: kernel read returned through no detour (jump not taken)` first, then
  the self-test; the final read is through the detour (`hits=0` on the live
  read is the hook doing the rewrite in place, not a miss).
- `acpi: 4 table header(s) rewritten, checksums valid`
- `acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=1 stage 0xB0)`
- `acpi: cached table copies patched (hits=11, allocs=14175)`
- `acpi: API detour verified in-kernel (NtQuerySystemInformation already
  returns the new ids)`
- `gpu-uuid: <old> -> <new> (pool copies=4)` and
  `gpu-uuid: NVML now reports <new>`
- C20 `boot: SPOOFED`, `acpi: SPOOFED=4 ORIGINAL/CHANGED=0 ABSENT=2`,
  `gpu-uuid: SPOOFED`; C22 four tables `MSI_NB`/`MS-70032`; C24 all journals 0.

Nothing failed: the earlier 0x73/0xC0000002 modes are gone.

## Run order for the production session

1. Restart Windows (the test image is still mapped; `park` cannot unload a
   hidden image, and Fast Startup means Shutdown does not clear the kernel).
2. Once the desktop is up, run `_play.bat` elevated.  It issues
   `restore --force`, then `apply --new-id` with every vector enabled,
   then `stat`/`diskcheck` and the WMI view; the output is `play.txt`.
3. Launch the game/Steam session and run the C10 in-game check.

The one-shot test task was deleted by the harness; it will not run again.

---

# Previous state at 13:15 on 2026-12-08 (reboot + auto-run armed)

Build 13:14 is on disk and `BUILD_OK`:

- `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 84,992 bytes (13:13:13)
- `RRSpoof.exe` = 548,864 bytes (13:14:17)

Two code changes since the 12:42 build:

1. **G7 class-0x4C detour no longer uses the SSDT.**  `acpi_nt_install()`
   resolves `NtQuerySystemInformation` with `ntos_export(L"NtQuerySystemInformation")`
   (RVA `0xA57160` on 26100, exported by name) and only falls back to
   `ssdt_lookup(0x36,0,0)` if the export is gone.  The runtime lookup returned
   0 on the 12:49 boot (`ntcls4c(armed=0 stage 0x00)`), which left the exact
   user-mode path unpatched; the export is the class dispatcher itself and is
   the SSDT target, so this removes the dependency.
2. **G5 arm+verify is a retry loop in one place** (`spoof_efi.c`): each attempt
   settles the channel, arms (enable=1), probes the owning image (enable=2),
   runs the rewrite self-test (enable=7) and reads Boot0000 through both the
   user-mode syscall and the driver (enable=6).  If the read still shows the
   old GUID, it disarms and arms again, up to four times, instead of failing on
   the first arm.  This covers the arm being answered by an outgoing image or
   the variable being served from a path cached before the jump landed.

`_g57_auto.bat` is registered as the one-shot ONLOGON task `RRSpoofG57Test`
(/RL HIGHEST).  It waits 20 s, runs `_g57_test.bat` into **`c17_new.txt`**,
appends `status`, and deletes the task.  `_register_g57_task.ps1` also issued
`shutdown /r /t 8`.

## After the restart

The task runs itself; when the desktop is up read:

```
type c17_new.txt
```

(If the task did not run, an elevated `_g57_test.bat > c17_new.txt 2>&1` does
the same; do not use the old `c17.txt`, it is the 11:31 run from an earlier
boot.)

Green means:

- C19 `boot: Boot0000 GPT GUID <new>... (detour armed, hooks=1|2, hits=..,
  read user=., kernel=1)` - the kernel read must confirm it even if the
  user-mode read does not;
- C19 `acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=1 stage 0xB0)`
  and `acpi: API detour verified in-kernel (...)`; no "API copy ... original";
- C20 `boot: SPOOFED`, `acpi: SPOOFED=4 ORIGINAL/CHANGED=0`, `gpu-uuid: SPOOFED`;
- C21 differs from C18; C22 every table `MSI_NB` / `MS-7*`; C24 all journals 0.

### If G5 still fails

The retry loop logs `boot: detour armed (hooks=..) but the read still returns
the old GUID; re-arming (attempt N)` for each failed attempt and ends with the
full diagnostic block (`rewrite seen/named/rsn`, `query args`, `kernel read
diag`).  There are only three shapes left:

- `armed=0` in the self-test/kernel diag: the arm is being undone between
  requests.  That can only be the worker takeover (`gen > g_gen`) or an
  explicit disarm; check `driver: channel already answers` / staged module
  lines in the same file for a second image.
- `named=0` with a valid `query args` dump: the name match in the hook, not
  the arm.
- `rsn=5` with the `buf=` dump holding the device path: the old GUID the host
  captured is not the one in the returned buffer (capture path mismatch).

### If G7 still fails

`acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=0 stage 0x0?)` means
`acpi_detour` refused the export target: `0xB3` no hook, `0xB4` write failed,
or "no prologue" logic inside `acpi_detour`.  If it says `ntcls4c(armed=1 ...)`
but the copy is still original, the `acpi: scrub ...` line names the stage
(`used`, `tl`, `flags`, `off`), and the hook is on the wrong dispatch branch.

---

# State before this reboot (12:45, for history)

The 12:42 driver and the 12:19 host are on disk and `BUILD_OK`.  The running
kernel still holds `~870efe29.sys` (81,408 bytes) loaded at 11:22, i.e. an
older image than the 11:22/11:30/12:42 builds.  It was loaded without
`--park`, its service key is deleted, and `park`/`unload` cannot reach it:

```
park: ~870efe29.sys is resident but no parked service key matches - it was
      loaded without --park and cannot be unloaded
```

**Restart Windows** (not Shutdown - Fast Startup preserves the kernel across a
shutdown).  Nothing that follows was executed by the current kernel.

After the restart, run this from the project directory:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\_postboot.ps1
```

`_postboot.ps1` first compares `LastBootUpTime` with the mtime of
`driver\spoof_drv.sys` (12:42) and refuses with "NOT REBOOTED" if the kernel is
older, so a Shutdown+Fast-Startup cycle cannot be mistaken for a restart.  It
then runs the C17-C24 harness elevated (`_g57_test.bat` -> `c17.txt`) through a
UAC prompt and prints only the decisive `boot:` / `acpi:` / `gpu-uuid:` /
`journals:` lines.

## Why this boot could not answer G5/G7

C17 on the old image (`c17.txt`, 11:31) ended with the EFI NT target still
carrying `E9 AB 39 3E A8 90 90 90` **after** the host reported "detour
removed again".  The disarm compared the live bytes with the bytes the *old*
image had written; they differed (a previous instance's jump was still there),
so the stale jump stayed.  A jump into a freed/reused pool trampoline is
exactly the kind of state that makes a single system call behave differently
from one caller to another, which is what the direct class-0x4C probes showed
(`NtQuerySystemInformation(0x4C)` returning `0xC0000002` from the test process
while kernelbase's `GetSystemFirmwareTable` succeeded in the same process).

The new build adds `stale_unhook_all()` in `DriverEntry`: it scans the
executable, non-discardable sections of ntoskrnl for an `E9 rel32` whose
destination is a kernel-pool trampoline that still carries one of our exact
prologues followed by `FF 25 00 00 00 00` and the matching return address, and
only then restores the original bytes.  A stale jump from a killed run is
therefore healed before the new hooks are installed.

## Corrected function map (verified with dumpbin/capstone on this build)

The earlier offline export parser paired names with addresses in file order;
the PE name table is sorted, so those RVAs were wrong.  The real map is:

- `NtQuerySystemInformation`     RVA `0xA57160`, prologue
  `40 53 48 83 EC 30` (push rbx; sub rsp,30h), 4 arguments
  (class, buffer, length, return-length).  `ZwQuerySystemInformation` is
  `0x6B7B70` and its stub carries SSN `0x36`, so SSDT entry `0x36` is the
  target of the class-0x4C detour.
- `NtQuerySystemEnvironmentValueEx` RVA `0x9E4120`, prologue
  `40 53 56 57 41 54 41 55` (5 pushes), 5 arguments
  (name, GUID, value, length pointer, attributes pointer).
  `ZwQuerySystemEnvironmentValueEx` is `0x6BA270`, SSN `0x16E`.
- `ExGetSystemFirmwareTable` is `0x7CE9D0` and `ExGetFirmwareEnvironmentVariable`
  is `0x9E4020`, both reached through `MmGetSystemRoutineAddress`.

Consequences for the 12:42 build: the class-0x4C hook forwards exactly the
four arguments the entry takes (the earlier "hidden stack arguments" theory was
based on the wrong function and is removed), the EFI worker hook forwards five,
and `ssdt_lookup` keeps its relaxed validation (entry `0x36` only has to match
*one* accepted prologue, which the 24H2 `40 53 48 83 EC 30` shape does).

## Green on the next C17-C24

- C19 `apply`: `acpi: 4 table header(s) rewritten, checksums valid`,
  `acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=1 stage 0xB0)`,
  `acpi: API detour verified in-kernel`, and
  `boot: Boot0000 GPT GUID <new> ... (detour armed, hooks=2, ...)`.
- C20: `boot: SPOOFED`, `acpi: SPOOFED=4 ORIGINAL/CHANGED=0`, GPU-UUID
  `SPOOFED`.
- C21 differs from C18; C22 lists `MSI_NB` / `MS-7*` for DSDT, APIC, HPET and
  IVRS; C24 shows `boot=0 acpi=0 gpu-uuid=0`.

If C22 still shows originals while `ntcls4c(armed=1 ...)` is reported, the
`acpi: scrub ... used=.. tl=.. flags=0x..` line names the stage: bit 1 a known
signature was seen, bit 2 its length fit the block, bit 3 the old ids matched
and were written.  `used=0 flags=0x200` again would mean the Nt call itself
failed; that is the case a clean boot plus `stale_unhook_all()` is expected to
eliminate.

---

# State after the 18:37 boot (2026-12-07)

## 18:2x build - Spaceport hook (verified in the 18:37 boot)

`res\spoof_drv.sys` and `RRSpoof.exe` rebuilt.  Additions:

- `\Driver\Spaceport` `IRP_MJ_DEVICE_CONTROL` is hooked with the same
  completion-context scheme as `\Driver\disk`.  The Storage Spaces provider
  (smphost) reads `MSFT_PhysicalDisk` identity from spaceport's cached
  `SP_DEVICE`, not from the disk FDO; spaceport itself cannot be stopped or
  restarted at runtime (1052/50/3010), and Discover 0-3 does not refresh it.
  This hook rewrites the replies the provider consumes.  `disk_target_ok` is
  not used for it: the hook is installed on the spaceport driver object, so
  every IRP that reaches its dispatch is a spaceport device by construction.
- `patch_buf()` now also scans UTF-16LE.  Serial/model/firmware and the
  NAA/NGUID text forms are UNICODE_STRING in the provider/SP_DEVICE path;
  every rule run is tried narrow and wide (wide only for all-printable runs).
- `space` counters in `stat` (via a fixed slot at offset 3008 of the dump
  blob): `hooked`, `calls`, `sysbuf`, `nosysbuf`, `patches`, `ok`, `err`,
  `planted`, `pending`, `completions`, plus up to 8 distinct IOCTL codes with
  `calls/outlen/patched`.  The code list tells whether the provider talks to
  spaceport at all and whether the identity bytes are in those replies.
- The RAM sweep now also opens `\Device\Spaceport` and walks its extension and
  attachment chain (`ram_spaceport()`), so `ram` can reach the spaceport cache
  if it is small pool reachable via that pointer graph.  Writes still require a
  trusted range, so a stale pointer is only read.

Post-reboot acceptance: run `_space_test.bat` elevated (also registered as a
one-shot `RRSpoofSpaceTest` ONLOGON task with highest privileges; the script
deletes the task and waits 20 s first).  It does restore -> apply (disk+space,
`--no-ram`) -> `Get-PhysicalDisk`/`MSFT_PhysicalDisk`/`Get-Disk` -> `diskcheck`
-> `Discover(2)` -> restore.  Green means: `Get-PhysicalDisk.UniqueId` is the
fake NAA/NGUID text for both disks, `space hooked=1 calls>0 patches>0`, and
`diskcheck` reports 0 failures.  If UniqueId stays real, read the
`space code 0x...` lines: no codes means smphost never asks spaceport (the
value is then kernel/provider-local); codes with `patched=0` means the identity
is encoded differently in that reply or lives in another source.

### Result: green (07.12.2026 18:38, `space_test.txt`)

- `Get-PhysicalDisk`: disk0 `UniqueId 53CC72ECE6854500` (FCPH Name), disk1
  `eui.F6277E9F2C634DB35D69A050346CF0EB` (SCSI Name String).  `MSFT_PhysicalDisk`
  and `Get-Disk` agree; both real serials are gone from every view.
- `space: hooked=1 calls=45 sysbuf=45 patches=39 ok=45 err=0`; the patched
  reply is `space code 0x00e70408` (outlen 7216) - the provider's cached
  `SP_DEVICE` query.  The other codes (0x00e71804/0x00e71004/0x00e70008/
  0x00e70404/0x00e7041c/0x00e70004) carry no identity bytes (`patched=0`).
- `diskcheck: 2 drive(s), 0 failure(s)`.
- Step 10 `restore` put the real identity back (`58CE38CE00EE673C` /
  `eui.0000000000000000707C18B1FEF525A5`), so the journal round-trip is clean.
- Re-verified by `postboot_test.bat` in the same boot (`postboot.txt`):
  C1/C2 real, C3 apply disk-only `--no-park --no-ram` -> C4
  `diskcheck 0 failure(s)`, C5 six-path probe fake (NAA `545D9F1B0A38967B`,
  NGUID `873E1CC66A3B5CB89EA98C74940C37AF`, EUI64 `58F9FFFACA53ED40`),
  C6 `space hooked=1 calls=59 patches=50`, C8 `SPOOFED=9 ORIGINAL=0 CHANGED=0`,
  and `Get-PhysicalDisk` / `Get-Disk` show the same fake `UniqueId`.
  C9 preflight only complains about the resident test image and the vectors
  that this disk-only test deliberately skips - both expected for `--no-park`.
- No bugcheck in this boot (System log has only the 17:14 manual-restart
  Kernel-Power 41; newest minidump is 16:22, before this build).

The production flow is still `_play.bat` (disk-only, `--no-park --no-ram`,
resident hook).  With the image parked (`--park`) the spaceport hook is gone
and `UniqueId` would rely on the pool sweep (`ram_spaceport`, D3) - that path
has **not** been verified and must not be assumed.


## What the current build does

- Hooks `\Driver\disk` **and** `\Driver\Spaceport` (`IRP_MJ_DEVICE_CONTROL`).
  For `disk` the gate compares the **dispatch target**
  (`dev->DriverObject == \Driver\disk`), so a volume handle (`\\.\C:`) is
  patched at the disk FDO frame and no foreign device can match. For Spaceport
  the hook is on the driver object itself, so every IRP that reaches its
  dispatch is a spaceport device by construction; the identity runs are
  replaced only when they match the journaled old bytes exactly (length is
  unchanged, so no private-IOCTL schema is needed).
  `\Driver\partmgr` is deliberately not hooked: planting a completion routine
  in the partition/volume frames is the known 0x44 path.
- `IRP_MJ_DEVICE_CONTROL` replies are rewritten for the descriptor, the
  `StorageDeviceIdProperty` (binary NAA / `eui.<hex>`), the ATA IDENTIFY
  window, NVMe Identify Controller/Namespace frames and VPD 0x80/0x83.
- `apply` and `restore` now refresh the Storage Management provider cache
  themselves: `MSFT_StorageProvider.Discover` with `DiscoveryLevel = 2`
  (`sp_storage_discover()` in `spoof_core.c`).  This is what makes
  `Get-PhysicalDisk` show the hook's identity; a new/restarted `WmiPrvSE`, a
  `StorSvc`/`smphost` restart and `Update-HostStorageCache` do **not** refresh
  it.  `Discover` is skipped with `--no-hook` (nothing to read yet).
- Disk-only mode uses `--no-ram`: with the hook armed the pool sweep is
  redundant and the single run that combined hook + sweep was followed by a
  system-wide stall.  Keep the sweep for `ram`-only experiments (`_stage4.bat`).

## Verified in the 17:05 boot

`_stage3.bat` (disk-only `apply --no-ram`) ended green:

- no bugcheck; the box stayed up through `Get-PhysicalDisk` / `Win32_DiskDrive`;
- `stat`: `armed=1`, `planted=69`, `completions=69`, `patches=57`, `pdo=2`;
- `diskcheck: 2 drive(s), 0 failure(s)`;
- all six query paths returned the journal identity:
  `\\.\PhysicalDriveN`, `\\.\GLOBALROOT\Device\HarddiskN\DRn`, `\\.\C:`, `\\.\D:`;
- `Get-PhysicalDisk` / `MSFT_PhysicalDisk`: FriendlyName and SerialNumber
  spoofed; `Win32_DiskDrive`: Model and SerialNumber spoofed;
- `Get-Disk` (`MSFT_Disk`, live partmgr path): FriendlyName, SerialNumber **and
  UniqueId** spoofed (e.g. `UniqueId 56D474159D83065E`).

`_stage4.bat` (pool sweep only, hook disarmed): sweep applied and reverted
(5 runs, 512 ranges), no crash, real identity restored.  Its `--no-hook`
consistency warnings are expected for that mode.

## Known limitations (measured, not guesses)

- **`MSFT_PhysicalDisk.UniqueId` was real; now fixed.**  The Storage Spaces
  provider caches it when the storage services start at boot and never
  re-queries the disk FDO, so the old disk-only hook could not reach it.
  The `\Driver\Spaceport` hook rewrites the provider's cached `SP_DEVICE`
  replies (`space code 0x00e70408`) and the value is fake in
  `Get-PhysicalDisk`, `MSFT_PhysicalDisk` and `Get-Disk`.  Depends on the
  image being resident: `--park` unloads the hook, so `UniqueId` would then
  rely on the unverified `ram_spaceport` pool patch.
- `AdapterSerialNumber` in `Get-PhysicalDisk` is the NVMe controller serial and
  stays real (out of scope for the disk-only deliverable).
- `Get-Disk.Path` / `Win32_DiskDrive.PNPDeviceID` still contain the real model
  (`PROD_TOSHIBA-TR200`, `PROD_XPG_GAMMIX_S70_B`).  The PnP device instance is
  built from the INQUIRY product string when the device is enumerated at boot,
  before the hook is armed; renaming it would require re-enumerating the boot
  disk, which is not safe.
- USB media keep their real serial (default skip, `--usb` to include).

## Run order

1. Elevated: `_stage3.bat` - hook only, `--no-ram`.  Green when the six-path
   probe is fake, `diskcheck` reports `0 failure(s)`, `stat` shows
   `planted`/`completions` > 0 and `pdo` = 2, and no bugcheck occurs.
2. If that is clean, `_stage4.bat` in the same boot (RAM sweep only).
3. `postboot_test.bat` for C1-C9 (C3 uses `--no-ram`).  C6 must show
   `space hooked=1 calls>0 patches>0`; C8/C9 must show the fake `UniqueId`.
4. Before a game session: `_play.bat` (disk-only, `--no-park --no-ram`, rotates
   the seed), then launch.  `Get-PhysicalDisk.UniqueId` must be the fake text
   on both drives before the account goes in.
5. Revert with `RRSpoof.exe restore --force`; it disarms the hook, restores the
   journal and refreshes the storage cache, so `Get-PhysicalDisk` is real again.

## Cleanup notes

- A device enumerated while the hook was armed can leave a non-present PnP
  ghost named after the then-current fake model (`Disk&Ven_&Prod_<fake>`).
  Remove it, elevated, with:
  `pnputil /remove-device "SCSI\DISK&VEN_&PROD_<FAKE>\<same instance suffix>"`
  (`reg delete` fails on the Enum ACL; `pnputil` works on the non-present node).
- A resident image (`~<hash>.sys`) cannot be unloaded; only a restart clears
  it.  Fast Startup preserves the kernel across Shutdown, so use Restart.
- `restore --force` may report `drift` on FriendlyName values that Windows
  rewrote itself; it still writes the real values back into the journal keys.

## Session log

- 17:05 boot: `_stage3.bat` green (details above).
- 17:11 `_stage4.bat`: clean.
- 17:12 `postboot_test.bat`: C1-C3 passed, then the run was interrupted by a
  manual restart at 17:14 because the desktop stalled.  No bugcheck and no
  minidump were logged (Kernel-Power 41 only), so the stall was not a crash.
  C4-C9 were not executed in that boot.
- 17:16 `restore --force`: journal cleared, real identity back everywhere.
- 17:18 the non-present `TOSHIBA-TR246` ghost was removed with `pnputil`.
- 18:2x rebuilt `spoof_drv.sys` + `RRSpoof.exe` with the Spaceport hook and
  wide-string `patch_buf`; restored with the old image, then restarted.
- 18:37 boot: `_space_test.bat` ran from the one-shot `RRSpoofSpaceTest` task
  and ended green (`space_test.txt`): fake `UniqueId` on both disks,
  `space hooked=1 calls=45 patches=39`, `diskcheck 0 failures`, clean restore.
  The task deleted itself; `_space_test.bat` and `_register_space_task.bat`
  stay in the folder as the re-runnable harness.
- 18:40 `postboot_test.bat` ran green through C1-C9 (`postboot.txt`): fake
  `UniqueId` in `Get-PhysicalDisk`/`MSFT_PhysicalDisk`/`Get-Disk`, C4
  `diskcheck 0 failures`, C8 `SPOOFED=9 ORIGINAL=0 CHANGED=0`.  C9's only
  errors are the resident test image and the skipped vectors - expected for a
  disk-only `--no-park` run.  The box stayed up; no bugcheck.
- 18:47 `_play.bat` was made idempotent (it now runs `restore --force` before
  `apply --new-id`; `apply` refuses while a journal is active) and ran green
  (`play.txt`): disk0 `TOSHIBA-TR941` / `94MJ3540K7FF` / `UniqueId
  5998929E0CF6D953`, disk1 `XPG GAMMIX S39 BLADE` / `CD78...53ED` /
  `eui.CD783154EDC464DCE812B0C4855053ED`, `diskcheck 0 failures`,
  `space hooked=1 calls=98 patches=96`.  The box is left in this state and is
  ready for the C10 session.

# State after the G1-G7 work (2026-12-08, build 2.2-kernel)

`E-0503` returned on a fresh account with every earlier vector spoofed, so the
EFI/ACPI/GPU collection surfaces were added (G1-G7).  Wire protocol is
`0x0001000B`; `status` reports `boot=` and `acpi=` journals in addition to the
older ones.

## What was added

- **G1** `spoof_traces.c`: one-way deletion of the EOS keys
  (`HKLM\Software\Wow6432Node\EasyAntiCheat_EOS`,
  `HKLM\Software\EasyAntiCheat_EOS`,
  `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS` with its
  `Attestation\AttestationKey`, `QuoteKeyStatus*`, `ErrRpt_*` values) and
  `C:\Program Files (x86)\EasyAntiCheat_EOS\`, then verified by re-reading.
- **G2** `spoof_tpm.c`: with no TPM, `EacQuoteKey`
  (`HKLM\SYSTEM\CCS\Services\Tpm\PlatformQuoteKeys`) and any `AttestationKey`
  are deleted on every apply; `PlatformQuoteKeys` goes too when it ends empty.
- **G3** `--tpm-clear`: `TPM2_EvictControl(TPM_RH_OWNER, handle)` over TBS for
  handles in `0x81000000-0x8100000F` / `0x81800000-0x8180000F` only, never
  `0x81000001`/`0x81000002`.
- **G4** `spoof_efi.c`: `OfflineUniqueIDRandomSeed` (GUID
  `{eaec226f-c9a3-477a-a826-ddc716cdc0e3}`, 32 bytes) rewritten through
  `NtSetSystemEnvironmentValueEx`, original journaled, read back and logged as
  hex.  Absent on this machine (EAC has never provisioned it) -> skipped.
- **G5** Boot0000 GPT partition GUID: `spoof_efi.c` derives a replacement GUID
  from the `sp_id` tag `efi-boot0000`; the kernel detour rewrites the GUID at
  `+0x48` inside the returned device path.  The query detour is resolved
  through `NtQuerySystemEnvironmentValueEx`'s SSN (decoded from the exported
  `Zw*` stub) and the runtime SSDT, reached through the exported
  `KeAddSystemServiceTable`; when that entry *is* the exported
  `ExGetFirmwareEnvironmentVariable`, only one hook is installed and the
  second is reported as `ST_EFI_COVERED/0xA9`.  The rewrite only uses
  `(name, vendor GUID, buffer)`; the fourth/fifth arguments are forwarded as
  opaque 64-bit values, which is correct for the pointer form both functions
  use (the old signature scan matched `ExSetFirmwareEnvironmentVariable` and
  hooked the wrong function).
- **G6** `spoof_gpu.c`: NVIDIA 16-byte UUID, image-content scan of
  `\Driver\nvlddmkm` plus a pool sweep.  Verified in the 12-08 run
  (`gpu-uuid: SPOOFED`, journal restored to 0).
- **G7** `spoof_acpi.c`: OEM ID `0x0A` (6) / OEM Table ID `0x10` (8) of
  `DSDT/APIC/WAET/HPET/DMAR/IVRS` replaced with `MSI_NB` / `MS-7<hex>` and the
  table-wide 8-bit checksum rebuilt.  Applied twice: the physical table through
  `MmMapIoSpace`, and the per-call copy returned by
  `ExGetSystemFirmwareTable` (the exported function
  `NtQuerySystemInformation(SystemFirmwareTableInformation)` calls, confirmed
  by disassembly), because Windows serves `GetSystemFirmwareTable` from a
  boot-time pool copy that the physical write never reaches.

## Current test state (12-08, before reboot)

`c17.txt` from the last run (old resident image, pre-fix build):

- C17/C18 read fine: `boot 85F3BD4FEB86C346`, `acpi DSDT ALASKA/A M I`,
  `gpu-uuid GPU-f37a7da9-...`.
- C19: `boot: detour not installed (stage 0xA1 target 0)` and
  `acpi: API detour is not armed (stage 0x00 target 0)` - both are the *old*
  image answering, not the new build: the loader short-circuits on
  `sp_driver_ready()` and a resident `~\*.sys` cannot be unloaded.  G6 patched
  through the same old image (`pool copies=3`).
- C23/C24 restored cleanly: `journals: ... boot=0 acpi=0 gpu-uuid=0`.

Both builds are green (`BUILD_OK > RRSpoof.exe`, `BUILD_OK > spoof_drv.sys`).

## Required before the next test

**Restart Windows (Restart, not Shutdown - Fast Startup preserves the kernel).**
The stale `~\932c37e4.sys` is mapped and its channel is closed, so no new image
can be loaded over it.  After the restart:

1. Elevated `_g57_test.bat` (or `_elev.ps1` with `_elev_target.bat`, output in
   `c17.txt`).  Expected: C19 `boot: ... (detour armed, hits=...)`,
   `acpi: 4 table header(s) rewritten` with **no** "detour is not armed" line,
   `gpu-uuid: ... -> ...`; C20/C21 `boot: SPOOFED`, C22 every table `MSI_NB` /
   `MS-7`, `acpi: SPOOFED=4 ORIGINAL/CHANGED=0 ABSENT=2`; C24 all journals 0.
2. If C21/C22 still show the real values, the failing stage is now printed:
   `stage 0xA4` = export not resolvable, `0xA5` = prologue shape unmatched,
   `0xA6`/`0xA7` = pool/rel32, `0xA2`/`0xA3` = physical alias.  For ACPI the
   same codes appear in `acpi: ... (stage 0x.. target ...)`.
3. Then `_play.bat` (disk-only production run) and the C10 check on a fresh
   account: >30 min, no `E-0503`.

## Notes for the next session

- The G5 detour is volatile: `restore` removes it, and rebooting removes it.
  `apply` journals only when the read-back confirms the new GUID.
- The G7 API detour is armed by `apply` and disarmed by `restore`; the physical
  header patch persists until reboot but is invisible to cached reads.
- `--no-boot`, `--no-acpi`, `--no-gpu-uuid` disable the three new vectors
  individually; the GUI exposes the same three toggles.
- Kernel-side diagnostics added this round: `ST_EFI_NOEXP/0xA4`,
  `NOPRO/0xA5`, `NOPOOL/0xA6`, `FAR/0xA7`, `ST_ACPI_NOHOOK/0xB3`.

# Second pass: why G5/G7 were inert, and the fixes (12-08, after the restart)

The 10:0x run answered with the **new** image, so the stage codes are real:

- G5: `boot: query Boot0000 -> 0xC0000061` - the verification read, not the
  detour, failed.  `apply ... --no-efi` never touches the seed vector, so nobody
  enabled `SeSystemEnvironmentPrivilege` in that process; C17/C21 read fine only
  because the full `scan` runs the seed vector first and that enables it.
  The "hooks=0 nt stage 0x00" in the error line was a logging bug: the code
  printed the reply **after** zeroing it for the disarm, so it always said 0.
- G7: `acpi: 4 table header(s) rewritten` with no "not armed" line means the
  `ExGetSystemFirmwareTable` detour *was* installed, yet C20/C22 still read
  `ALASKA`.  Both hooks write through an `MmMapIoSpace` alias, which is
  **uncached** while the image page is cached; on this platform a store through
  a differently typed alias of the same page never reaches the executing
  mapping (the same reason `ram_force_write` never uses CR0.WP here).  The jump
  was installed and silently ignored.

## Changes in this build

- `text_write()` in `spoof_drv.c`: locks the text page and maps it again
  through an MDL with `MmCached` (`MmBuildMdlForNonPagedPool`, then
  `MmProbeAndLockPages` as a second attempt), verifies the alias still holds
  the original bytes, stores the jump, and **reads the live VA back** - which
  is what the instruction fetcher sees.  The physical alias stays as a last
  resort.  Both G5 hooks and the G7 hook now go through it; new stages
  `ST_EFI_NOWRITE/0xA8` and `ST_ACPI_NOWRITE/0xB4` report a store that did not
  stick.
- `spoof_efi.c`: `efi_boot_read()` enables `SeSystemEnvironmentPrivilege`
  itself, and the failure log no longer prints the zeroed reply.
- Driver-side read: `enable=6` calls the **hooked system-call worker** (or the
  Ex export when the worker is not hooked) on the System token and returns the
  16 GUID bytes; `sp_efi_boot_scan/apply/verify` use it when the user-mode read
  is unavailable.  Fixed the second half of the GUID (`+0x50`, not `+0x58`).
- ACPI self-check in `do_acpi`: after arming, the driver calls
  `ZwQuerySystemInformation(SystemFirmwareTableInformation, ACPI/DSDT)` itself -
  the exact path `GetSystemFirmwareTable` takes - and checks the returned copy.
  `rep.done` bit 1 = the Nt path returns the new ids, bit 2 = only a direct
  export call does.  The host prints which one, so the next run names the exact
  interception point.
- The EOS residual keys still show in C20 (`traces RESIDUAL=5`): G1 runs only in
  the production `apply`, and the C19 test masks `--no-traces`.  `_play.bat`
  covers it.

## Next run (one restart, then one command)

Build 10:23 is on disk (`driver\spoof_drv.sys` = `res\spoof_drv.sys` =
77,824 bytes; `RRSpoof.exe` = 542,208 bytes, both `BUILD_OK`), and it adds
the kernel-side `ZwQuerySystemInformation` self-check plus the hooked-worker
read (`enable=6`).  The 10:20 image is resident, so **Restart Windows** again and run elevated
`_elev.ps1` (`_g57_test.bat` -> `c17.txt`).  Green now means:

- C19: `boot: Boot0000 GPT GUID <hex>... (detour armed, hooks=1|2, hits=..., read user=... kernel=1)`
  and `acpi: 4 table header(s) rewritten, checksums valid` followed by
  `acpi: API detour verified in-kernel (NtQuerySystemInformation already
  returns the new ids)`.
- C20/C21: `boot: SPOOFED`; C22 every table `MSI_NB` / `MS-7*`,
  `SPOOFED=4 ORIGINAL/CHANGED=0 ABSENT=2`; C24 all journals 0.

If `acpi: the export detour works, but NtQuerySystemInformation still returns
the originals` appears, the detour target is right but the Nt handler calls an
internal copy - the next step is to hook the call site found by `_ntprobe21.py`
instead of the export.  If `stage 0xA8`/`0xB4` appears, the store did not stick
even through the MDL alias and the page needs a different write path.

# Third pass: the 10:23 run, offline ntoskrnl analysis, and the 10:42 build

The 10:23 image did answer (C19 stage 0xA0 for both EFI hooks, 0xB0 for the ACPI
hook) but nothing was intercepted.  Two separate causes were found.

## G5: the signature matched the wrong function

Disassembling `C:\Windows\System32\ntoskrnl.exe` (same build that is running:
`ExGetSystemFirmwareTable` resolved at base + 0x7CE9D0) showed that the 36-byte
pattern the driver scanned for is the prologue of
**ExSetFirmwareEnvironmentVariable** (RVA 0x7D5F20), not
`NtQuerySystemEnvironmentValueEx`.  It differs from the query by `41 8B F1`
(the fourth argument taken as a 32-bit size) instead of `49 8B D9` (a pointer).
So the old "Nt" detour was installed on the setter; the query syscall never
reached it.  Worse, the driver-side `enable=6` call passed `0x200` where the
function expects a `PULONG`, which is why `kernel=-1`.

The query path itself: `ExGetFirmwareEnvironmentVariable` (0x9E4020) is the only
caller of the internal query worker (0x9E447C), and
`NtQuerySystemEnvironmentValueEx` is not in ntoskrnl's export table.
`KeServiceDescriptorTable` and its `KiServiceTable` are zero on disk and
populated at boot, so an offline byte scan cannot find the syscall entry; the
runtime SSDT must be read.

This build therefore:

- decodes the SSN from the exported `ZwQuerySystemEnvironmentValueEx` stub
  (`nt_efi_ssn`, SSN 0x16E);
- reads the runtime descriptor by disassembling the exported
  `KeAddSystemServiceTable` at runtime and following its
  `lea reg,[rip+KeServiceDescriptorTable]`; a candidate is accepted only when
  entry 0x36 decodes to `NtQuerySystemInformation`'s known prologue
  (`40 53 48 83 EC 30`);
- installs the second detour only when SSDT[0x16E] differs from the exported
  query.  If they are the same function, the Ex hook already covers the
  syscall and the NT hook reports `ST_EFI_COVERED/0xA9` (no second jump at the
  same address);
- calls the query with a real `PULONG` length in `enable=6` (`&need`), so the
  driver-side read no longer writes through 0x200.

## G5/G7: cross-core instruction visibility

`text_write()` proved the store with a read-back through the live VA, from the
same core.  On this AMD platform the decoded-op cache of the *other* cores is
not invalidated by a data-side store plus `__faststorefence`; those cores keep
replaying the old uops and the jump is never executed.  `text_write()` now ends
with `text_flush()`: `KeIpiGenericCall` runs a CPUID on every processor, which
is the architecturally defined serialization point for cross-modifying code.
This applies to both EFI detours and the `ExGetSystemFirmwareTable` detour, so
the 0xA0/0xB0 installs should now actually intercept.

## G6

The UUID is not present in the nvlddmkm image or pool on a cold boot until a
client query materialises it.  `sp_gpu_uuid_apply` now retries once after
250 ms and a second NVML query; if it is still absent the vector logs a warning
and leaves the rest of the run alone instead of returning a hard failure.  The
reported stage now comes from the pool channel when that channel answered, so
the next log distinguishes "sweep ran, value absent" from "sweep failed".

## Build

`driver\spoof_drv.sys` = `res\spoof_drv.sys` = 78,336 bytes, `RRSpoof.exe` =
543,232 bytes, both `BUILD_OK` at 10:42.  The 10:23 image is resident.

## Next run (one Restart, then one elevated command)

**Restart Windows (Restart, not Shutdown - Fast Startup keeps the kernel).**
Then run elevated `_elev.ps1` (`_g57_test.bat` -> `c17.txt`).

Green means:

- C19: `boot: Boot0000 GPT GUID <hex>... (detour armed, hooks=1|2, hits=...,
  read user=1 kernel=1)`; with the new probe line either
  `nt(stage=0xA9 ... nt_rva=009E4020)` (one hook, syscall covered) or
  `nt(stage=0xA0 ... nt_rva=<other>)` (two hooks at different functions);
- `acpi: 4 table header(s) rewritten, checksums valid` and
  `acpi: API detour verified in-kernel (NtQuerySystemInformation already
  returns the new ids)`;
- C20/C21 `boot: SPOOFED`; C22 every table `MSI_NB` / `MS-7*`,
  `acpi: SPOOFED=4 ORIGINAL/CHANGED=0 ABSENT=2`; C24 all journals 0.

If the values are still original and the probe shows `calls=0` on both hooks,
the jump is not being fetched even after the IPI; the next move is to hook the
`NtQuerySystemInformation` class-0x4C branch through the same SSDT mechanism
(and patch the cached DSDT copy in nonpaged pool).  If it shows `calls>0,
patches=0`, the hook executes but the buffer shape guard in `efi_rewrite` or
the ACPI header scan does not match, and the next log line names it.

# Fourth pass: the 10:47 run and the 10:53 build

The 10:47 run proved the cross-core flush works: the ACPI detour reported
`hook ran=1` with `entry=48320BE9` still in place, so the jump is fetched and
the hook body executes.  The remaining failures were both *matchers*, not
hooks:

- `boot: ... hooks=1 ... still reads the old GUID (user=1 kernel=1)`:
  `efi_rewrite` guarded on the classic layout (`value[0x30] == 04 01 2A`).
  The Ex hook entered (no "no detour" debug line), so the buffer shape on this
  firmware did not match that offset.
- `acpi: hook ran=1 rewrote=0`: `acpi_scrub` only edited a table whose
  whole-table 8-bit checksum was zero.  The cached DSDT copy the API returns
  does not have to carry a valid checksum, so every table was skipped.
- `nt stage 0xA5`: SSDT[0x16E] is a *different* function from
  `ExGetFirmwareEnvironmentVariable`, with a prologue that is not in the
  accepted list.  The Ex hook is installed and runs; whether the Nt syscall
  routes through it is now visible in the apply line (`user=` vs `kernel=`).

## What changed in the 10:53 build

- **G5 matches by value, not by layout.**  The host reads Boot0000 before
  arming and sends the 16 current GUID bytes in `SP_EFI_HDR.old`.  The hook
  searches the returned buffer for exactly those bytes and replaces them (up
  to four hits), so the LOAD_OPTION header size and the description length no
  longer matter.  If the old value is unavailable it falls back to scanning
  for a Media `HD()` node (04 01 2A) at any offset in the first 0x100 bytes
  and writes `node+0x18`.
- **G5 reads and writes the node, not offset 0x48.**  Both the user-mode
  reader (`efi_boot_current`) and the driver's own read now locate the Media
  `HD()` node by its signature and take the GUID at `node+0x18`.  This closes
  the case where the boot entry's description is not the default 20-character
  label: the old fixed `0x48` reader and the fixed `0x30` writer would then
  disagree even though the rewrite itself was correct.
- **G5 diagnostics.**  `efi_rewrite` records `rsn` (1 not armed, 2 name,
  3 GUID, 4 address, 5 not found), the length it was given, the match offset,
  the hit count and the first 0x60 raw bytes.  The apply failure line prints
  `rewrite rsn=.. len=.. off=.. n=.. node=........ buf=.. nt=..`.
- **G7 matches by identity.**  `ACPI_WANT` now carries the old 36-byte header
  too, and `acpi_scrub` patches a table when it still shows the old OEM id /
  table id instead of demanding a zero checksum.  The checksum is recomputed
  after the edit.  `used` is clamped to the caller's buffer length.
- **G7 diagnostics.**  The scrub records the matched signature, table length,
  checksum sum, flags (sig/len/ids/written) and offset; the failure line adds
  `scrub sig=.. used=.. tl=.. sum=.. flags=.. off=..`.
- `SP_OFF_DIAG` (0x88) carries the block; `sp_diag_copy()` reads it.  The
  block also carries the SSDT target's image offset and first 8 bytes
  (`nt=XXXXXXXX:....`), so a prologue that is still not in the accepted list
  is captured without another blind cycle.

Build: `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 80,384 bytes and
`RRSpoof.exe` = 544,768 bytes, both `BUILD_OK` at 10:56.

## Expected in the next C19

- `boot:` line with `read user=1|0 kernel=1`.  `kernel=1` means the detour
  rewrote the buffer the driver itself read, so G5 works.  `user=1` means the
  Nt syscall also routes through the hooked export; `user=0` is acceptable for
  a kernel-side reader but means a user-mode reader would see the original.
- `acpi: ... rewritten, checksums valid` and `API detour verified in-kernel`.
  If it still says "neither the Nt path nor a direct export call returns the
  new ids", the new `scrub ...` line names why (e.g. `sig=DSDT used=.. tl=..`
  with `flags=0x2` means the ids did not match the host's old header).
- `gpu-uuid: <old> -> <new> (pool copies=N)`.

## Reading the new diagnostic lines

`boot: rewrite rsn=R len=L off=O n=N node=XXXXXXXX buf=<64 bytes> nt=XXXX:..`

| field | meaning |
| --- | --- |
| `rsn=0` | hook body ran and the variable passed the name/GUID/address tests |
| `rsn=1..4` | not armed / wrong name / not the global GUID / bad buffer address |
| `rsn=5` | hook ran, buffer readable, but neither the old-GUID search nor the `04 01 2A` node scan found anything |
| `len` | the length value the caller passed (`0` means the hook never got a length) |
| `off`, `n` | offset of the first match and number of 16-byte replacements |
| `node` | the 4 bytes at `buf+0x30` (`04012A00` = classic layout is present) |
| `nt=XXXX:........` | SSDT target image offset and its first 8 bytes (prologue capture) |

`acpi: scrub sig=S used=U tl=T sum=0xSS flags=F off=O`

- `flags` bits: `1` signature matched a wanted table, `2` table length sane,
  `4` the reply still carried the host's old OEM ids, `8` rewritten.
- `flags=0x3` (sig + len but no `4`) means the copy the API returns does not
  carry the ids the host read from the physical table; `flags=0x7/0xF` is a
  rewrite.  `used=0` or a 4-byte `tl` means the hook got a wrong length.

Known open item: **G6 does not change what NVML reports.**  The pool sweep
patched 3 copies, but the C20 verify (a fresh NVML query) still returned the
real UUID.  nvlddmkm appears to answer the query from a source the sweep does
not cover (likely a driver IOCTL path, not the cached pool bytes).  This is a
C10 risk independent of G5/G7; closing it needs a hook on nvlddmkm's query
handler, not another pool sweep.

# Fifth pass: the 11:05 build after the first on-target run

The run that produced the C17-C24 block in the transcript settled three
questions at once:

- **G5's hook was never on the read path.**  `efi_boot_kread` used the Ex export
  because the SSDT target (`0x9E4120`, the real `NtQuerySystemEnvironmentValueEx`)
  had failed to install with stage `0xA5`: its prologue is
  `40 53 56 57 41 54 41 55` (push rbx/rsi/rdi/r12/r13), which was not in the
  accepted list.  Every Boot0000 read therefore went through the unhooked
  system-call worker, and `rsn=2` in the diagnostic came from *unrelated*
  firmware-variable queries that hit the Ex hook and overwrote the record.
- **G7's export detour is not the copy source.**  The physical rewrite was
  reported and verified, yet `GetSystemFirmwareTable` still returned the
  original ids.  The API serves a cached copy made at boot, not the RSDP pages.
  `used=0` in the scrub line was a stale record: the diagnostic block is
  republished by the next reply, so the apply's copy was overwritten by the
  verify call.  The hook itself only ever saw one call, with a NULL buffer (a
  size probe), which is why nothing was scrubbed.
- The `rewrite ... buf=0000..` dump was all zeros for the same reason: `rsn=2`
  returns before the buffer is copied.

## What the 11:05 build changes

- **G5: the system-call worker is now hookable.**  The 8-byte prologue above is
  in `g_prologues`, so both hooks install (`hooks=2`) and `efi_driver_read`
  takes the NT path.  The NT hook also dereferences its fourth argument as a
  length pointer, so the rewrite gets the real buffer length instead of the
  bounded fallback.
- **G5: the diagnostic is filtered and counted.**  `efi_rewrite` returns
  without touching the record unless the name is `Boot0000`; it counts
  `seen` (hook entries) and `named` (Boot0000 hits) and dumps the raw
  `UNICODE_STRING` header plus the first eight characters when the name does
  not match.  `efi_n` accumulates across a chained double call.
- **G7: cached copies are swept in pool.**  After the physical rewrite,
  `sp_acpi_apply` sends the four old-header -> new-header pairs through the
  resident RAM sweep (`OP_DISK_RAM`), which already does exact multi-byte
  replacement under a write allow-list.  Each replacement carries the checksum
  the host computed from the very table it read, so the copy stays valid.  The
  apply then re-reads DSDT through `GetSystemFirmwareTable` and logs
  `acpi: GetSystemFirmwareTable now returns the new ids` when it took.
- **G7: per-call state is recorded** (`acpi_st`, `call_len`, `flags` bits
  `0x100`/`0x200`), so a future failure names the call that was refused.

## Expected in the next C19

- `boot: ... (detour armed, hooks=2, hits=..., read user=1|0 kernel=1)` and
  `boot: Boot0000 GPT GUID <new>...`; C21 must differ from C18.
- If it still fails, the debug line now says exactly which stage:
  `seen=0` - the hook is not reached at all; `seen>0 named=0` - the query
  arguments do not match (the `query args` hex line shows why);
  `named>0 rsn=5` - the buffer arrived but neither the old GUID nor the HD node
  is in it (the `buf=` dump shows what did arrive).
- `acpi: cached table copies patched (hits=N, allocs=M)` and
  `acpi: GetSystemFirmwareTable now returns the new ids`; C22 every table
  `MSI_NB` / `MS-7*`.
- `gpu-uuid: <old> -> <new> (pool copies=3)` (unchanged; NVML still reports the
  real value).

Build: `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 81,408 bytes and
`RRSpoof.exe` = 545,792 bytes, both `BUILD_OK` at 11:05.

# Sixth pass: the 11:15 build after the C17-C24 run

The 11:05 image proved the hooks exist but both fixes missed their target for
a reason visible only in the new counters:

- **G5:** `seen=2 named=0` with a `query args` dump that plainly contained
  `Length=0x10`, `Buffer -> "Boot0000"`.  The name comparison was not the
  problem - `efi_name_boot` opened with `MmIsAddressValid(n)`, and on this
  build that test answered FALSE for the caller's own `UNICODE_STRING`
  (kernel stack / user frame seen from the worker).  So the check rejected
  the very call the dump recorded.  `MmIsAddressValid` is removed from the
  name test and from the GUID test; the rewrite is now keyed on the EAC
  firmware GUID plus the exact old 16-byte value, so a Boot0000 read is
  rewritten even if the name shape differs.  The value search no longer
  depends on any page-table query.  `name_len` and `flags` (bit 0 name
  matched, bit 1 `MmIsAddressValid(name)`, bit 2 the same for the buffer)
  are published on the first entry, so a future failure still names itself.
- **G7:** `GetSystemFirmwareTable` never enters the exported
  `ExGetSystemFirmwareTable`.  It issues
  `NtQuerySystemInformation(SystemFirmwareTableInformation = 0x4C)` with a
  `SYSTEM_FIRMWARE_TABLE_INFORMATION` block whose trailing flexible array
  holds the table (at `buf+0x10`, size in `buf+0x0C`).  The export detour only
  ever saw the driver's own probe, so the table the game parsed was never
  touched.  The pool sweep reached only big-pool allocations: DSDT (29 KB)
  lives there, APIC/HPET/IVRS (56-350 bytes) do not - hence `hits=5` and only
  DSDT turning green.  The in-kernel self-check had the same wrong idea (it
  put the table id into the Action slot and the table at `+0x0C`), which is
  why `ok` was always 0.

## What the 11:15 build changes

- **G7: the class-0x4C path is detoured.**  `NtQuerySystemInformation` is
  resolved through the SSDT (SSN 0x36, prologue `40 53 48 83 EC 30`, both
  validated by the existing `ssdt_lookup`) and patched with the same E9
  trampoline.  After the original returns, a class-0x4C call with provider
  `'ACPI'` and `Action = Get` has its table (`buf+0x10`, `TableBufferLength`
  bytes) rescanned and rewritten with the host's headers, checksum recomputed
  over the table.  This is the block kernel32 copies from, so the game's
  `GetSystemFirmwareTable` returns the new ids.  The export detour stays armed
  for kernel callers.
- **G7: diagnostics.**  `done` bit 5 = class-0x4C armed, bit 6 = its body
  ran, bit 7 = it rewrote something.  A `detours export(armed=..) ntcls4c(..)`
  debug line is printed on every apply.  The physical rewrite is unchanged.
- **G5: length pointer read directly.**  The hook reads `*len` without the
  page-table test (the routine has just written it), so the search window is
  the real returned size instead of the 0x100 fallback.

## Correction in the 11:22 build

The 11:16 hook still parsed the class-0x4C block as if the table started at
`+0x0C` and the size sat at `+0x08` (the layout the first draft of the
self-check used).  The block is really
`ProviderSignature(0), Action(4), TableID(8), TableBufferLength(0xC),`
`TableBuffer(0x10)`.  Both the hook and the in-kernel self-check now use that
layout.  The hook also gained a fallback: when the structured read is not
plausible (`TableBufferLength` zero, or larger than the returned block, or a
build that reports the total length) it scans the caller's whole block from
offset 0 - `acpi_scrub_impl` walks in 4-byte steps and only rewrites a
signature whose OEM ids still match the originals, so the table is found
wherever the kernel placed it.

## Expected in the next C19

- `acpi: 4 table header(s) rewritten, checksums valid`
- `acpi: detours export(armed=1 stage 0xB0) ntcls4c(armed=1 stage 0xB0)`
- `acpi: GetSystemFirmwareTable now returns the new ids ...`
- `acpi: API detour verified in-kernel (NtQuerySystemInformation already
  returns the new ids)`
- C22: every present table `MSI_NB` / `MS-7*`, `SPOOFED=4 ORIGINAL/CHANGED=0`.
- `boot: Boot0000 GPT GUID <new>...` and C21 != C18.

If G5 still fails, the line now decodes as:
`seen=0` - detour not reached; `named=0 flags=3` - header valid by
`MmIsAddressValid` yet the text did not match (look at `query args`);
`named=1 rsn=3` - the GUID argument is not the EAC firmware GUID;
`named=1 rsn=5` - the buffer arrived and is ours but contains neither the old
GUID nor the HD node (look at `buf=`).

Build: `driver\spoof_drv.sys` = `res\spoof_drv.sys` = 81,920 bytes and
`RRSpoof.exe` = 546,304 bytes, both `BUILD_OK` at 11:22.

If the class-0x4C branch still misses, the `acpi: scrub ... flags=0x..` line
names the stage: `flags` bit 1 = a known signature was seen at all, bit 2 =
its length fit the block, bit 3 = the OEM ids matched and the header was
rewritten.  `used`/`tl`/`off` give the block the hook received, so
`flags=0x3 off=0x10` means the table was found but still carried ids other
than the ones the host collected (re-run collection after a reboot).





