/* spoof_cli.c - scriptable command line. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void usage(void) {
    printf(
"RRSpoof " SPOOF_VERSION " - hardware identity spoofer\n"
"\n"
"usage: RRSpoof.exe <action> [options]\n"
"\n"
"actions:\n"
"  scan        read and show the current identity\n"
"  apply       replace the selected vectors\n"
"  verify      compare the live machine against the journal (exit 1 if any\n"
"              selected vector is missing or drifted)\n"
"  preflight   verify plus driver/admin state; use before launching the game\n"
"  audit       read-only list of every game-visible identifier and where it\n"
"              lives (Unity/Sentry/Kefir/EOS); run before and after apply\n"
"  residual    read-only report of identifiers that remain hardware-derived\n"
"  drivers     read-only scan for running known-conflict kernel drivers and\n"
"              services staged from a user-writable path\n"
"  consistency read-only report of registry-vs-hardware mismatches (exit 1 if\n"
"              any; these are what an anti-cheat flags as tampering)\n"
"  heal        rebuild the SMBIOS cache, BIOS mirror, SystemInformation, CPU\n"
"              name and disk PnP model from raw hardware (no journal needed)\n"
"  cycle       restore --force then apply then preflight (post-reboot pass)\n"
"  rotate      delete the seed and prior-id files; next apply is a new machine\n"
"              (refuses while any journal is active)\n"
"  park        unload the park-mode image and delete its service key/file\n"
"  disarm      stop the resident worker and remove every kernel hook; the\n"
"              hidden image itself stays resident until reboot\n"
"  repair      rebuild the display name from the adapter's real string; for a\n"
"              journal whose \"original\" is itself a spoof\n"
"  restore     put every journaled value back\n"
"  disable     alias for restore\n"
"  status      admin, driver and journal state\n"
"  driver      load the kernel image through the byovd stage and hide it\n"
"  stat        kernel-hook counters (disk/TPM/NV) when the image is loaded\n"
"  dump        last disk query reply captured by the kernel hook\n"
"  nvdump      NV control-hook IOCTL codes and captured replies (GPU UUID)\n"
"  gpuuid      isolated NVIDIA control-hook test: arm the UUID pair, query\n"
"              NVML, then restore the pair (requires a resident image)\n"
"  diskprobe   read-only: print every ring-0 identity reply per physical drive\n"
"              (descriptor, StorageDeviceId, NVMe Identify, ATA IDENTIFY, VPD)\n"
"  diskplan    read-only: print the replacement identity and the exact byte\n"
"              vectors apply will send to the kernel\n"
"  diskcheck   pass/fail: compare every ring-0 disk path against the disk\n"
"              journal (run elevated after apply, with the image resident)\n"
"  rearm       re-arm a resident image from the existing disk journal (no\n"
"              registry or hardware read); use after `driver --no-park`\n"
"  install-autostart   run 'cycle' elevated at every logon\n"
"  remove-autostart    delete that logon task\n"
"  selftest    offline parser and journal tests\n"
"\n"
"vectors (on by default; machine SID and gpu are opt-in):\n"
"  --no-disk           skip the disk PnP model strings\n"
"  --no-firmware       skip the SMBIOS strings in the mssmbios registry cache\n"
"  --no-bios-registry  skip HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS\n"
"  --no-nic            skip the network adapter MAC\n"
"  --gpu               enable the GPU identity strings (off: the name cannot\n"
"                      agree with the real PCI device id EAC reads)\n"
"  --no-gpu            skip the GPU identity (default)\n"
"  --no-monitor        skip monitor EDID\n"
"  --no-winid          skip MachineGuid/ProductId/SQM/install date\n"
"  --no-volume         skip the NTFS volume serial (default: system volume;\n"
"                      visible to the mounted volume after the next boot)\n"
"  --no-tpm            skip the TPM firmware version and endorsement key\n"
"  --tpm-quote-key     also invalidate EAC's TPM platform quote key\n"
"  --tpm-clear         apply: evict EAC's persistent TPM objects through TBS\n"
"                      (one time per ban cycle; Windows SRK/Hello keys kept).\n"
"                      With no live TPM use the firmware TPM Clear instead\n"
"  --no-extra          skip HwProfileGuid/BuildGUID/SusClientId/InstallationID\n"
"  --no-traces         skip the game analytics/crash/device-id cleanup\n"
"  --no-gameids        skip the cached Sentry/Unity/EOS/Kefir id reset\n"
"  --no-hostname       skip the Windows computer name rotation\n"
"  --pnp               also rewrite the storage bus-reported description\n"
"                      (opt-in; implies --disk; needs elevation)\n"
"  --gpt               also replace the GPT DiskGUID on non-system disks\n"
"                      (opt-in; raw write, reversible from the journal)\n"
"  --no-efi            skip EAC's OfflineUniqueIDRandomSeed UEFI variable\n"
"  --no-boot           skip the Boot0000 HD() partition GUID detour (G5)\n"
"  --boot              only the Boot0000 detour (isolation test; implies\n"
"                      --no-park and no other vector)\n"
"  --no-acpi           skip the ACPI OEM ID / OEM table ID rewrite (G7)\n"
"  --no-gpu-uuid       skip the NVIDIA 16-byte GPU UUID patch (G6)\n"
"  --gpu-irp           GPU UUID: NVAPI control-dispatch replies only\n"
"  --gpu-esc           GPU UUID: D3DKMTEscape responses only (nvidia-smi)\n"
"  --gpu-both          GPU UUID: both reply vectors (default)\n"
"  --winid             only the Windows identity vector\n"
"  --stealth           skip the ProcessorNameString mirror so the registry\n"
"                      CPU name agrees with CPUID (on by default)\n"
"  --machine-sid       request machine SID rotation (not applied by this build)\n"
"  --volume D:         select one volume for the volume vector\n"
"\n"
"options:\n"
"  --dry-run           show what would change, write nothing\n"
"  --force             restore even when the live value drifted\n"
"  --verbose           per-value debug output\n"
"  --quiet             only warnings, errors and the final verdict\n"
"  --kernel            load driver\\spoof_drv.sys via the byovd stage and drive\n"
"                      the disk/TPM/SMBIOS hooks (default; needs elevation; the\n"
"                      image is hidden and stays resident until reboot)\n"
"  --no-driver         registry-only fallback: the disk IOCTL, physical SMBIOS\n"
"                      table and TPM stay real (mismatch vectors)\n"
"  --driver            alias for --kernel\n"
"  --park              load the image, apply the vectors, then unload it so no\n"
"                      staged module is visible to EAC at launch (the cached\n"
"                      disk descriptor keeps the new identity via the pool\n"
"                      patch; TPM replies become real; registry stays spoofed).\n"
"                      Persisted: cycle/preflight use the same mode\n"
"  --no-park           leave the image resident (default); clears the marker\n"
"  --no-ram            apply: skip the cached-identity pool sweep (the hook alone\n"
"                      keeps the descriptor fake; park mode then reverts to the\n"
"                      real serial after unload). Use it to isolate the sweep\n"
"                      when debugging a storage-stack crash\n"
"  --no-hook           apply: leave the disk IOCTL hook disarmed (the registry\n"
"                      and PnP cache are still patched). Use it to exercise\n"
"                      `ram` on its own when debugging a storage-stack crash\n"
"  --usb               disk: also rewrite removable USB media (default: USB\n"
"                      drives are skipped and keep their real serial)\n"
"  --allow-resident    preflight: do not fail on a still-mapped staged module\n"
"  --new-id            apply: rotate the persistent seed first (fresh identity;\n"
"                      same as running `rotate` before apply)\n"
"  --keep-progress     traces: keep player_prefs/settings progress files\n"
"  --deep-traces       traces: also purge the local Steam userdata copy\n"
"  --gui               open the GUI\n"
"  -h, --help          this text\n");
}

static int wants_help(int argc, char** argv) {
    int i;
    for (i = 1; i < argc; ++i)
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) return 1;
    return 0;
}

int sp_cli_main(int argc, char** argv) {
    SP_CTX c;
    const char* action = NULL;
    int i;
    int want_park = -1;         /* -1: keep the persisted mode */

    if (wants_help(argc, argv)) { usage(); return 0; }
    sp_engine_defaults(&c);
    for (i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (!strcmp(a, "--no-disk")) c.vectors &= ~VEC_DISK;
        else if (!strcmp(a, "--no-firmware")) c.vectors &= ~VEC_FIRMWARE;
        else if (!strcmp(a, "--no-bios-registry")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-biosreg")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-nic")) c.vectors &= ~VEC_NIC;
        else if (!strcmp(a, "--no-gpu")) c.vectors &= ~VEC_GPU;
        else if (!strcmp(a, "--gpu")) c.vectors |= VEC_GPU;
        else if (!strcmp(a, "--no-monitor")) c.vectors &= ~VEC_MONITOR;
        else if (!strcmp(a, "--no-winid")) c.vectors &= ~VEC_WINID;
        else if (!strcmp(a, "--no-volume")) c.vectors &= ~VEC_VOLUME;
        else if (!strcmp(a, "--no-tpm")) c.vectors &= ~VEC_TPM;
        else if (!strcmp(a, "--tpm-quote-key")) c.tpm_quote_key = 1;
        else if (!strcmp(a, "--tpm-clear")) c.tpm_clear = 1;
        else if (!strcmp(a, "--no-extra")) c.vectors &= ~VEC_EXTRA;
        else if (!strcmp(a, "--no-traces")) c.vectors &= ~VEC_TRACES;
        else if (!strcmp(a, "--no-gameids")) c.vectors &= ~VEC_GAMEIDS;
        else if (!strcmp(a, "--no-hostname")) c.vectors &= ~VEC_HOSTNAME;
        else if (!strcmp(a, "--pnp")) {
            c.vectors |= VEC_PNP | VEC_DISK;
            c.kernel = 1;
            c.no_driver = 0;
        }
        else if (!strcmp(a, "--no-pnp")) c.vectors &= ~VEC_PNP;
        else if (!strcmp(a, "--gpt")) c.vectors |= VEC_GPT;
        else if (!strcmp(a, "--no-gpt")) c.vectors &= ~VEC_GPT;
        else if (!strcmp(a, "--no-efi")) c.vectors &= ~VEC_EFI;
        else if (!strcmp(a, "--no-boot")) c.no_boot = 1;
else if (!strcmp(a, "--boot")) {
    c.vectors = VEC_BOOT;
    c.no_boot = 0;
    c.park = 0;
    want_park = 0;
}
        else if (!strcmp(a, "--no-acpi")) c.no_acpi = 1;
        else if (!strcmp(a, "--no-gpu-uuid")) c.no_gpu_uuid = 1;
        else if (!strcmp(a, "--gpu-irp")) sp_gpu_mode = 1;
        else if (!strcmp(a, "--gpu-esc")) sp_gpu_mode = 2;
        else if (!strcmp(a, "--gpu-both")) sp_gpu_mode = 3;
        else if (!strcmp(a, "--winid")) c.vectors = VEC_WINID;
        else if (!strcmp(a, "--stealth")) c.stealth = 1;
        else if (!strcmp(a, "--machine-sid")) { c.machine_sid = 1; c.vectors |= VEC_MACHINE_SID; }
        else if (!strcmp(a, "--volume")) {
            if (i + 1 < argc) {
                strncpy_s(c.volume, sizeof c.volume, argv[++i], _TRUNCATE);
                c.vectors |= VEC_VOLUME;
            }
        }
        else if (!strcmp(a, "--dry-run")) c.dry_run = 1;
        else if (!strcmp(a, "--force")) c.force = 1;
        else if (!strcmp(a, "--verbose") || !strcmp(a, "-v")) c.verbose = 2;
        else if (!strcmp(a, "--quiet") || !strcmp(a, "-q")) sp_log_quiet(1);
        else if (!strcmp(a, "--kernel") || !strcmp(a, "--driver")) {
            c.kernel = 1;
            c.no_driver = 0;
        }
        else if (!strcmp(a, "--no-driver")) {
            c.kernel = 0;
            c.no_driver = 1;
        }
        else if (!strcmp(a, "--park")) { c.park = 1; want_park = 1; }
        else if (!strcmp(a, "--no-park")) { c.park = 0; want_park = 0; }
        else if (!strcmp(a, "--no-ram")) c.no_ram = 1;
        else if (!strcmp(a, "--no-hook")) c.no_hook = 1;
        else if (!strcmp(a, "--usb")) c.disk_usb = 1;
        else if (!strcmp(a, "--allow-resident")) c.allow_resident = 1;
        else if (!strcmp(a, "--new-id")) c.new_id = 1;
        else if (!strcmp(a, "--keep-progress")) c.keep_progress = 1;
        else if (!strcmp(a, "--deep-traces")) c.deep_traces = 1;
        else if (!strcmp(a, "--gui")) return sp_gui_run();
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (a[0] != '-') {
            if (!action) action = a;
        } else {
            fprintf(stderr, "unknown option: %s\n", a);
            return 2;
        }
    }
    if (!action) { usage(); return 2; }

    /* Every diagnostic action is read-only.  A real apply/cycle/heal/restore
     * may persist the id seed; a dry run must not. */
    sp_id_readonly(c.dry_run ||
        !strcmp(action, "audit") || !strcmp(action, "scan") ||
        !strcmp(action, "verify") || !strcmp(action, "preflight") ||
        !strcmp(action, "residual") || !strcmp(action, "consistency") ||
        !strcmp(action, "status") || !strcmp(action, "stat") ||
        !strcmp(action, "drivers") ||
        !strcmp(action, "dump") || !strcmp(action, "nvdump") ||
        !strcmp(action, "gpuuid") || !strcmp(action, "selftest") ||
        !strcmp(action, "disarm") ||
        !strcmp(action, "diskprobe") || !strcmp(action, "diskcheck") ||
        !strcmp(action, "diskplan"));

    /* An explicit --park/--no-park changes the persisted mode, so the logon
     * `cycle` and a later bare `preflight` agree with the apply that set it. */
    if (want_park >= 0 && !c.dry_run) {
        c.park = want_park;
        if (!sp_park_mode_set(want_park))
            sp_log(SP_LOG_WARN,
                   "park: cannot %s the mode marker; this process uses the flag "
                   "but cycle/preflight will not", want_park ? "set" : "clear");
    }

    if (!strcmp(action, "selftest")) return sp_engine_selftest() ? 0 : 1;
    if (!strcmp(action, "status")) {
        int ready = sp_driver_ready();
        sp_log(SP_LOG_INFO, "admin: %s", sp_is_admin() ? "yes" : "no");
        if (ready) {
            SP_REP rep;
            memset(&rep, 0, sizeof rep);
            sp_log(SP_LOG_OK,
                   "driver: kernel image loaded and hidden (protocol 0x%08x)",
                   SP_PROTO);
            if (sp_chan_stat(&rep, 2000) && rep.status >= 0)
                sp_log(SP_LOG_INFO,
                       "driver: disk armed=%u tpm armed=%u calls=%u "
                       "queries=%llu patches=%llu",
                       rep.reserved & 1u, (rep.reserved >> 1) & 1u,
                       rep.length,
                       (unsigned long long)rep.physical,
                       (unsigned long long)rep.blocks);
        } else {
            sp_log(SP_LOG_INFO,
                   "driver: not loaded (run an elevated `apply` or `driver`; "
                   "kernel is the default mode)");
        }
        {
            char rv[64];
            if (sp_resident_vehicle(rv, sizeof rv))
                sp_log(SP_LOG_WARN,
                       "vehicle: %s is still resident - the game will ask to "
                       "unload it; reboot before launching", rv);
            if (sp_resident_self(rv, sizeof rv))
                sp_log(SP_LOG_WARN,
                       "module: staged %s is still mapped; run `park` or %s "
                       "before launching", rv,
                       sp_fast_startup()
                           ? "Restart (Fast Startup preserves the kernel across "
                             "Shutdown, so a power cycle will not clear it)"
                           : "reboot");
        }
        (void)sp_driver_conflict_report();
        sp_log(SP_LOG_INFO,
               "journals: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d "
               "monitor=%d winid=%d volume=%d tpm=%d extra=%d hostname=%d "
               "gpt=%d pnp=%d efi=%d boot=%d acpi=%d gpu-uuid=%d",
               sp_journal_exists(JV_DISK), sp_journal_exists(JV_SMBIOS),
               sp_journal_exists(JV_BIOSREG), sp_journal_exists(JV_NIC),
               sp_journal_exists(JV_GPU), sp_journal_exists(JV_MONITOR),
               sp_journal_exists(JV_WINID), sp_journal_exists(JV_VOLUME),
               sp_journal_exists(JV_TPM), sp_journal_exists(JV_EXTRA),
               sp_journal_exists(JV_HOSTNAME), sp_journal_exists(JV_GPT),
               sp_journal_exists(JV_PNP), sp_journal_exists(JV_EFI),
               sp_journal_exists(JV_BOOT), sp_journal_exists(JV_ACPI),
               sp_journal_exists(JV_GPUUUID));
        return 0;
    }
    if (!strcmp(action, "driver")) {
        char dir[MAX_PATH];
        sp_exe_dir(dir, sizeof dir);
        return sp_driver_load(dir, 1, c.park) ? 0 : 1;
    }
    if (!strcmp(action, "disarm")) {
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_WARN, "disarm: no kernel image is answering");
            return 1;
        }
        sp_driver_unload_hint();
        return 0;
    }
    if (!strcmp(action, "park")) {
        int parked = sp_driver_park();
        int bad = sp_disk_park_report();
        if (!parked) return 1;
        /* The image is gone either way; a reverted descriptor is a distinct,
         * non-fatal condition so a caller never reports it as "still mapped". */
        return bad > 0 ? 2 : 0;
    }
    if (!strcmp(action, "rotate")) return sp_engine_rotate(&c) ? 0 : 1;
    if (!strcmp(action, "stat") || !strcmp(action, "dump") ||
        !strcmp(action, "nvdump")) {
        SP_REP rep;
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_WARN,
                   "%s: no kernel image loaded - nothing to show", action);
            return 1;
        }
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_stat(&rep, 2000) || rep.status < 0) {
            sp_log(SP_LOG_ERR, "%s: channel did not answer", action);
            return 1;
        }
        if (!strcmp(action, "stat")) {
            sp_log(SP_LOG_INFO,
                   "disk: armed=%u calls=%u queries=%llu planted=%u patches=%llu "
                   "ok=%u pending=%u errors=%u completions=%u pdo=%u",
                   rep.reserved & 1u, rep.length,
                   (unsigned long long)rep.physical,
                   (unsigned)((rep.reserved >> 16) & 0xFFFFu),
                   (unsigned long long)rep.blocks,
                   (unsigned)(rep.hits & 0xFFFFFFFFu),
                   (unsigned)(rep.hits >> 32),
                   (unsigned)((rep.reserved >> 8) & 0xFF), rep.done,
                   (unsigned)((rep.reserved >> 2) & 0x3Fu));
            sp_log(SP_LOG_INFO, "tpm: armed=%u",
                   (rep.reserved >> 1) & 1u);
            /* The spaceport counters are carried in a fixed slot of the dump
             * blob (see GDUMP_SPACE_OFF in the driver); the REP fields above
             * belong to the disk hook. */
            {
                unsigned char db[4096];
                unsigned dn = sp_chan_dump(db, sizeof db);
                if (dn >= 3048u) {
                    const unsigned* s =
                        (const unsigned*)(const void*)(db + 3008);
                    sp_log(SP_LOG_INFO,
                           "space: hooked=%u calls=%u sysbuf=%u nosysbuf=%u "
                           "patches=%u ok=%u err=%u planted=%u pending=%u "
                           "completions=%u",
                           s[0], s[1], s[2], s[3], s[4], s[5], s[6],
                           s[7], s[8], s[9]);
                }
                if (dn >= 3176u) {
                    const unsigned* s =
                        (const unsigned*)(const void*)(db + 3048);
                    unsigned k;
                    for (k = 0; k < 8u; ++k) {
                        if (!s[k * 4]) continue;
                        sp_log(SP_LOG_INFO,
                               "space code 0x%08x: calls=%u outlen=%u "
                               "patched=%u",
                               s[k * 4], s[k * 4 + 1], s[k * 4 + 2],
                               s[k * 4 + 3]);
                    }
                }
            }
            /* NV control-hook block.  Same DATA slot that `nvdump` reads. */
            {
                unsigned char nb[16384];
                unsigned nn = sp_chan_nvstat(nb, sizeof nb);
                if (nn >= 112u && *(const unsigned*)(const void*)nb ==
                    0x5453564Eu) {
                    const unsigned* s = (const unsigned*)(const void*)nb;
                    sp_log(SP_LOG_INFO,
                           "nv: hooked=%u armed=%u calls=%u patches=%llu "
                           "ok=%u pending=%u errors=%u planted=%u user=%u "
                           "codes=%u samples=%u",
                           s[1], s[2], s[3],
                           (unsigned long long)s[6], s[7], s[10], s[8],
                           s[9], s[12], s[13], s[14]);
                    sp_log(SP_LOG_INFO,
                           "nv esc: hooked=%u calls=%u patches=%u ok=%u "
                           "type0=%u skip=%u stage=0x%02X rva=0x%X "
                           "base=%llX size=0x%X last=0x%X",
                           s[16], s[17], s[18], s[19], s[20], s[21],
                           s[22], s[23],
                           *(const unsigned long long*)(const void*)(nb + 96),
                           s[26], s[27]);
                    {
                        const unsigned* c =
                            (const unsigned*)(const void*)(nb + 160);
                        unsigned k;
                        for (k = 0; k < s[13] && k < 24u; ++k) {
                            if (!c[k * 4]) continue;
                            sp_log(SP_LOG_INFO,
                                   "nv code 0x%08x: calls=%u outlen=%u "
                                   "patched=%u",
                                   c[k * 4], c[k * 4 + 1], c[k * 4 + 2],
                                   c[k * 4 + 3]);
                        }
                    }
                }
            }
        } else if (!strcmp(action, "dump")) {
            unsigned char buf[4096];
            unsigned n = sp_chan_dump(buf, sizeof buf);
            unsigned i;
            if (!n) {
                sp_log(SP_LOG_WARN,
                       "dump: the hook has not captured a disk reply yet");
                return 1;
            }
            sp_log(SP_LOG_INFO, "dump: %u byte(s) from the last query", n);
            for (i = 0; i < n; i += 16) {
                char line[80];
                unsigned k, p = 0;
                p += sprintf_s(line + p, sizeof line - p, "%04x ", i);
                for (k = 0; k < 16 && i + k < n; ++k)
                    p += sprintf_s(line + p, sizeof line - p, "%02x ",
                                   buf[i + k]);
                sp_log(SP_LOG_INFO, "%s", line);
            }
        } else {
            unsigned char nb[16384];
            unsigned n = sp_chan_nvstat(nb, sizeof nb);
            const unsigned* s = (const unsigned*)(const void*)nb;
            char name[64];
            unsigned i, k, off, codes, samples, nlen;
            if (n < 112u || s[0] != 0x5453564Eu) {
                sp_log(SP_LOG_WARN,
                       "nvdump: no NV control diagnostics (hook never armed?)");
                return 1;
            }
            nlen = s[15];
            if (nlen > 48u) nlen = 48u;
            memset(name, 0, sizeof name);
            for (i = 0; i + 1 < nlen && i / 2 < sizeof name - 1; i += 2)
                name[i / 2] = (char)((const unsigned short*)
                    (const void*)(nb + 112))[i / 2];
            sp_log(SP_LOG_INFO,
                   "nv: name=%s hooked=%u armed=%u calls=%u patches=%llu "
                   "ok=%u pending=%u errors=%u planted=%u user=%u "
                   "codes=%u samples=%u",
                   name[0] ? name : "?", s[1], s[2], s[3],
                   (unsigned long long)s[6], s[7], s[10], s[8], s[9], s[12],
                   s[13], s[14]);
            sp_log(SP_LOG_INFO,
                   "nv esc: hooked=%u calls=%u patches=%u ok=%u type0=%u "
                   "skip=%u stage=0x%02X rva=0x%X base=%llX size=0x%X "
                   "last=0x%X",
                   s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23],
                   *(const unsigned long long*)(const void*)(nb + 96),
                   s[26], s[27]);
            codes = s[13];
            if (codes > 24u) codes = 24u;
            for (k = 0; k < codes; ++k) {
                const unsigned* c =
                    (const unsigned*)(const void*)(nb + 160 + k * 16u);
                sp_log(SP_LOG_INFO,
                       "nv code 0x%08x: calls=%u outlen=%u patched=%u",
                       c[0], c[1], c[2], c[3]);
            }
            samples = s[14];
            if (samples > 24u) samples = 24u;
            off = 112u + 48u + 24u * 16u;
            for (i = 0; i < samples && off + 272u <= n; ++i, off += 272u) {
                unsigned code = *(const unsigned*)(const void*)(nb + off);
                unsigned len = *(const unsigned*)(const void*)(nb + off + 4);
                unsigned show = len < 128u ? len : 128u;
                if (len > 256u) len = 256u;
                sp_log(SP_LOG_INFO, "nv sample 0x%08x: len=%u", code, len);
                for (k = 0; k < show; k += 16) {
                    char line[80];
                    unsigned p = 0, j;
                    p += sprintf_s(line + p, sizeof line - p, "%04x ", k);
                    for (j = 0; j < 16 && k + j < show; ++j)
                        p += sprintf_s(line + p, sizeof line - p, "%02x ",
                                       nb[off + 16 + k + j]);
                    sp_log(SP_LOG_INFO, "%s", line);
                }
            }
        }
        return 0;
    }
    if (!strcmp(action, "diskprobe")) return sp_disk_probe_report() ? 0 : 1;
    if (!strcmp(action, "gpuuid")) return sp_gpu_uuid_probe() ? 0 : 1;
    if (!strcmp(action, "ram")) return sp_disk_ram_refresh(&c) ? 0 : 1;
    if (!strcmp(action, "diskplan")) return sp_disk_plan_report() ? 0 : 1;
    if (!strcmp(action, "diskcheck"))
        return sp_disk_vector_check() ? 1 : 0;
    if (!strcmp(action, "rearm")) return sp_disk_rearm() ? 0 : 1;
    if (!strcmp(action, "audit")) {
        sp_engine_audit_ids();
        sp_unity_id_audit();
        sp_gameids_audit();
        return 0;
    }
    if (!strcmp(action, "scan")) return sp_engine_scan(&c) ? 0 : 1;
    if (!strcmp(action, "verify")) return sp_engine_verify(&c) ? 0 : 1;
    if (!strcmp(action, "preflight")) return sp_engine_preflight(&c) ? 0 : 1;
    if (!strcmp(action, "residual")) {
        sp_engine_residual_report(&c);
        return 0;
    }
    if (!strcmp(action, "drivers")) {
        int n = sp_driver_conflict_report();
        sp_log(n ? SP_LOG_WARN : SP_LOG_OK,
               "drivers: scan complete - %d active conflict(s)", n);
        return 0;
    }
    if (!strcmp(action, "consistency"))
        return sp_engine_consistency_report(&c) ? 1 : 0;
    if (!strcmp(action, "heal")) return sp_engine_heal(&c) ? 0 : 1;
    if (!strcmp(action, "repair")) return sp_engine_repair(&c) ? 0 : 1;
    if (!strcmp(action, "cycle")) return sp_engine_cycle(&c) ? 0 : 1;
    if (!strcmp(action, "install-autostart") || !strcmp(action, "remove-autostart")) {
        char exe[MAX_PATH] = "";
        GetModuleFileNameA(NULL, exe, sizeof exe);
        return sp_autostart_set(!strcmp(action, "remove-autostart"), exe) ? 0 : 1;
    }
    if (!strcmp(action, "restore") || !strcmp(action, "disable"))
        return sp_engine_restore(&c) ? 0 : 1;
    if (!strcmp(action, "apply"))
        return sp_engine_apply(&c) ? 0 : 1;
    fprintf(stderr, "unknown action: %s\n", action);
    usage();
    return 2;
}
