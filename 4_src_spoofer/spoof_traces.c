/* spoof_traces.c - wipe persistent identity files that link accounts.
 *
 * The game reads its cached device id from disk before it computes any
 * hardware hash.  DevToDev keeps both the current and the previous device
 * identifier in its SQLite database; Sentry keeps an installation GUID in
 * .installation; the EOS SDK and Unity PlayerPrefs keep their own copies.
 * Leaving those in place makes a perfect registry spoof useless because the
 * old id is sent first.
 *
 * The EAC install itself is part of the trace: its HKLM registration (both
 * registry views), the service key that caches the attestation blob and the
 * quote-key status, and the Program Files directory the service runs from all
 * outlive a game reinstall and are not touched by any identity vector.  They
 * are removed here as well.
 *
 * Deletions are intentionally not journaled: there is no original file or
 * registry tree to put back.  apply removes them, restore reports that they
 * cannot be restored.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <winsvc.h>

static int remove_recursive(const char* path) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    DWORD attr = GetFileAttributesA(path);

    if (attr == INVALID_FILE_ATTRIBUTES) return 1;      /* already gone */
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", path);
        h = FindFirstFileA(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char child[MAX_PATH * 2];
                if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                    continue;
                _snprintf_s(child, sizeof child, _TRUNCATE, "%s\\%s",
                            path, fd.cFileName);
                (void)remove_recursive(child);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
        if (RemoveDirectoryA(path)) return 1;
        return !sp_exists(path);
    }

    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileA(path)) return 1;
    return !sp_exists(path);
}

static int get_locallow(char* out, size_t cap) {
    char profile[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("USERPROFILE", profile, sizeof profile);
    if (n) {
        _snprintf_s(out, cap, _TRUNCATE, "%s\\AppData\\LocalLow", profile);
        return 1;
    }
    {
        char local[MAX_PATH];
        char* slash;
        if (!GetEnvironmentVariableA("LOCALAPPDATA", local, sizeof local))
            return 0;
        slash = strrchr(local, '\\');
        if (slash) *slash = 0;
        _snprintf_s(out, cap, _TRUNCATE, "%s\\LocalLow", local);
        return 1;
    }
}

static int get_localappdata(char* out, size_t cap) {
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", out, (DWORD)cap);
    return n > 0;
}

static int get_appdata(char* out, size_t cap) {
    DWORD n = GetEnvironmentVariableA("APPDATA", out, (DWORD)cap);
    return n > 0;
}

/* Steam keeps a second copy of the app's PlayerPrefs in its userdata tree and
 * restores it on the next launch when the local file is newer.  Deleting the
 * local steam_autocloud.vdf stops the immediate re-sync; --deep-traces also
 * removes the local remote copy so Steam has nothing to push back. */
#define ROBRUN_APPID "4262460"
static int get_steam_userdata(char* out, size_t cap) {
    HKEY k;
    char path[MAX_PATH];
    DWORD n = sizeof path, type = 0;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Valve\\Steam", 0,
                      KEY_QUERY_VALUE, &k) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExA(k, "SteamPath", NULL, &type, (BYTE*)path, &n) !=
            ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        RegCloseKey(k);
        return 0;
    }
    RegCloseKey(k);
    path[sizeof path - 1] = 0;
    _snprintf_s(out, cap, _TRUNCATE, "%s\\userdata", path);
    return 1;
}

static int pattern_match(const char* name, const char* pat) {
    size_t plen = strlen(pat), nlen = strlen(name);
    if (!plen) return 0;
    if (pat[0] == '*')
        return nlen >= plen - 1 &&
               _stricmp(name + nlen - (plen - 1), pat + 1) == 0;
    if (pat[plen - 1] == '*')
        return nlen >= plen - 1 &&
               _strnicmp(name, pat, plen - 1) == 0;
    return _stricmp(name, pat) == 0;
}

/* Remove matching files and directories directly inside one directory. */
static int clean_dir_patterns(const char* dir, const char** patterns,
                              unsigned npat, int verbose) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    int cleaned = 0;

    if (!sp_exists(dir)) return 0;
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    do {
        unsigned i;
        int match = 0;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        for (i = 0; i < npat; ++i) {
            if (pattern_match(fd.cFileName, patterns[i])) { match = 1; break; }
        }
        if (match) {
            char full[MAX_PATH * 2];
            _snprintf_s(full, sizeof full, _TRUNCATE, "%s\\%s",
                        dir, fd.cFileName);
            if (remove_recursive(full)) {
                if (verbose)
                    sp_log(SP_LOG_DEBUG, "traces: removed %s", full);
                ++cleaned;
            } else {
                sp_log(SP_LOG_WARN, "traces: failed to remove %s (%lu)",
                       full, GetLastError());
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return cleaned;
}

static int count_dir_patterns(const char* dir, const char** patterns,
                              unsigned npat) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    int residual = 0;

    if (!sp_exists(dir)) return 0;
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        unsigned i;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        for (i = 0; i < npat; ++i) {
            if (pattern_match(fd.cFileName, patterns[i])) {
                sp_log(SP_LOG_WARN, "traces: residual %s\\%s", dir, fd.cFileName);
                ++residual;
                break;
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return residual;
}

static int delete_hkcu_tree(const char* sub) {
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    RegCloseKey(k);
    return RegDeleteTreeA(HKEY_CURRENT_USER, sub) == ERROR_SUCCESS;
}

static int hkcu_tree_exists(const char* sub) {
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    RegCloseKey(k);
    return 1;
}

/* ---- G1: EAC install and attestation state ------------------------------
 *
 * EAC keeps a machine record of its own outside the game tree:
 *
 *   HKLM\Software\EasyAntiCheat_EOS                     (64-bit view)
 *   HKLM\Software\Wow6432Node\EasyAntiCheat_EOS         (32-bit view)
 *   HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS
 *        \Attestation\AttestationKey, QuoteKeyStatus*, ErrRpt_*
 *   C:\Program Files (x86)\EasyAntiCheat_EOS\
 *
 * The service key carries the cached attestation key and the quote-key status
 * for the machine, and the Program Files directory holds the launcher and the
 * service binaries that were registered against the old fingerprint.  A game
 * reinstall recreates all of it from the server, but nothing in the spoofer
 * used to touch it, so a fresh account still met the first-recorded machine.
 *
 * Removal is one-way: there is no original tree to journal. */

static const char* g_eac_keys[] = {
    "Software\\EasyAntiCheat_EOS",
    "Software\\Wow6432Node\\EasyAntiCheat_EOS",
    "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS"
};

/* HKEY_LOCAL_MACHINE is always the 64-bit view here: the process is x64 and
 * Wow6432Node is addressed literally as a subkey, so both stores are reached
 * with the same call. */
static int reg_key_present(HKEY root, const char* sub) {
    HKEY k;
    LONG r = RegOpenKeyExA(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k);
    if (r == ERROR_ACCESS_DENIED)
        r = RegOpenKeyExA(root, sub, 0, KEY_READ, &k);
    if (r != ERROR_SUCCESS) return 0;
    RegCloseKey(k);
    return 1;
}

static int reg_tree_delete(HKEY root, const char* sub) {
    LONG r;
    if (!reg_key_present(root, sub)) return 1;
    r = RegDeleteTreeA(root, sub);
    if (r != ERROR_SUCCESS)
        sp_log(SP_LOG_DEBUG, "traces: RegDeleteTree(%s) -> %ld", sub, r);
    return !reg_key_present(root, sub);
}

/* Stop and delete the EAC service before its key and directory are removed.
 * An image still loaded by the SCM keeps a handle on the directory, so the
 * file delete would half-succeed and leave the tree behind.  1 = gone (or was
 * never installed), 0 = still registered. */
static int eac_service_remove(const char* name) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS st;
    DWORD err;

    if (!scm) return 0;
    svc = OpenServiceA(scm, name,
                       SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        err = GetLastError();
        CloseServiceHandle(scm);
        return err == ERROR_SERVICE_DOES_NOT_EXIST;
    }
    memset(&st, 0, sizeof st);
    (void)ControlService(svc, SERVICE_CONTROL_STOP, &st);
    if (!DeleteService(svc)) {
        err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        /* Marked-for-delete is the normal answer when the service was already
         * stopped and its key is now pending cleanup. */
        return err == ERROR_SERVICE_MARKED_FOR_DELETE;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 1;
}

static int eac_install_dir(char* out, size_t cap) {
    char base[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("ProgramFiles(x86)", base, sizeof base);
    if (!n || n >= sizeof base) {
        n = GetEnvironmentVariableA("ProgramFiles", base, sizeof base);
        if (!n || n >= sizeof base) return 0;
    }
    _snprintf_s(out, cap, _TRUNCATE, "%s\\EasyAntiCheat_EOS", base);
    return 1;
}

/* Returns the number of items that were present (dry run) or removed. */
static int eac_purge(int dry, int verbose) {
    char dir[MAX_PATH * 2];
    unsigned i;
    int hit = 0;

    if (reg_key_present(HKEY_LOCAL_MACHINE,
                        "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS")) {
        if (dry)
            sp_log(SP_LOG_INFO,
                   "traces: would stop and delete service EasyAntiCheat_EOS");
        else if (!eac_service_remove("EasyAntiCheat_EOS"))
            sp_log(SP_LOG_WARN,
                   "traces: EasyAntiCheat_EOS service could not be "
                   "stopped/deleted (%lu); reboot then repeat", GetLastError());
    }

    for (i = 0; i < sizeof g_eac_keys / sizeof g_eac_keys[0]; ++i) {
        if (!reg_key_present(HKEY_LOCAL_MACHINE, g_eac_keys[i])) continue;
        if (dry) {
            sp_log(SP_LOG_INFO, "traces: would delete HKLM\\%s", g_eac_keys[i]);
            ++hit;
        } else if (reg_tree_delete(HKEY_LOCAL_MACHINE, g_eac_keys[i])) {
            sp_log(SP_LOG_OK, "traces: HKLM\\%s removed", g_eac_keys[i]);
            ++hit;
        } else {
            sp_log(SP_LOG_WARN,
                   "traces: HKLM\\%s could not be removed (access denied; take "
                   "ownership or rerun as SYSTEM)", g_eac_keys[i]);
        }
    }

    if (eac_install_dir(dir, sizeof dir) && sp_exists(dir)) {
        if (dry) {
            sp_log(SP_LOG_INFO, "traces: would delete %s", dir);
            ++hit;
        } else if (remove_recursive(dir)) {
            sp_log(SP_LOG_OK, "traces: %s removed", dir);
            ++hit;
        } else {
            sp_log(SP_LOG_WARN,
                   "traces: %s could not be fully removed (%lu; close the game "
                   "and EAC, then repeat)", dir, GetLastError());
        }
    }
    if (verbose && !hit)
        sp_log(SP_LOG_DEBUG, "traces: no EAC install state present");
    return hit;
}

static const char* g_trace_patterns[] = {
    "*.db", "*.sqlite", "*.sqlite3",
    ".installation", "*.installation",
    "sentry*", ".sentry-native",
    "devtodev*", "dtd*", "analytics*",
    "deviceid*", "device_id*",
    "*.log", "Player.log", "Player-prev.log", "output_log.txt"
};

static const char* g_residual_patterns[] = {
    "*.db", "*.sqlite", "*.sqlite3",
    ".installation", "*.installation",
    "devtodev*", "dtd*",
    "deviceid*", "device_id*"
};

static int clean_game_root(const char* root, int verbose) {
    static const char* products[] = { "Rob Run", "RobRun" };
    unsigned i;
    int total = 0;

    for (i = 0; i < sizeof products / sizeof products[0]; ++i) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\%s", root, products[i]);
        if (!sp_exists(dir)) continue;
        {
            int n = clean_dir_patterns(dir, g_trace_patterns,
                                       sizeof g_trace_patterns /
                                       sizeof g_trace_patterns[0], verbose);
            if (n) sp_log(SP_LOG_OK, "traces: %d item(s) removed from %s", n, dir);
            total += n;
        }
    }
    return total;
}

/* Unity's LocalLow folder holds analytics and crash caches, not player
 * progress (that lives in the Kefir settings/player_prefs .dat files, which
 * are deliberately left alone).  Only trace-pattern files are removed. */
static int clean_unity_root(const char* root, int verbose) {
    static const char* dirs[] = {
        "Unity\\Kefir_ROB RUN", "Unity\\Kefir_RobRun"
    };
    unsigned i;
    int total = 0;

    for (i = 0; i < sizeof dirs / sizeof dirs[0]; ++i) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\%s", root, dirs[i]);
        if (!sp_exists(dir)) continue;
        {
            int n = clean_dir_patterns(dir, g_trace_patterns,
                                       sizeof g_trace_patterns /
                                       sizeof g_trace_patterns[0], verbose);
            if (n) sp_log(SP_LOG_OK, "traces: %d item(s) removed from %s", n, dir);
            total += n;
        }
    }
    return total;
}

int sp_traces_apply(SP_CTX* c, int restore) {
    char locallow[MAX_PATH], localapp[MAX_PATH];
    int total = 0;

    if (restore) {
        sp_log(SP_LOG_INFO,
               "traces: deleted files cannot be restored (by design)");
        return 1;
    }
    if (!get_locallow(locallow, sizeof locallow) ||
        !get_localappdata(localapp, sizeof localapp)) {
        sp_log(SP_LOG_ERR, "traces: cannot resolve the AppData paths");
        return 0;
    }

    if (c->dry_run) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\Rob Run", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s", dir);
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\RobRun", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s", dir);
        _snprintf_s(dir, sizeof dir, _TRUNCATE,
                    "%s\\Unity\\Kefir_ROB RUN", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s (analytics only)", dir);
        if (c->vectors & VEC_GAMEIDS)
            sp_log(SP_LOG_INFO,
                   "traces: would clean EOS/Sentry/Unity caches and DevToDev "
                   "files; HKCU identity values are rotated, not deleted");
        else
            sp_log(SP_LOG_INFO,
                   "traces: would clean EOS/Sentry/Unity caches, DevToDev files "
                   "and HKCU PlayerPrefs");
        (void)eac_purge(1, c->verbose);
        return 1;
    }

    if (sp_game_running()) {
        sp_log(SP_LOG_ERR,
               "traces: ROB RUN or its EAC launcher is running; close it "
               "before cleaning caches");
        return 0;
    }

    /* 1. Game analytics, crash caches, device id files and logs.  The
     * settings/*.dat and player_prefs/*.dat progress files are handled
     * separately below so --keep-progress can retain them. */
    total += clean_game_root(locallow, c->verbose);
    total += clean_game_root(localapp, c->verbose);
    total += clean_unity_root(locallow, c->verbose);

    /* 2. EOS SDK local storage and the Epic launcher cache. */
    {
        static const char* eos_dirs[] = {
            "EpicOnlineServices", "Epic Online Services", "EpicGamesLauncher"
        };
        unsigned i;
        for (i = 0; i < sizeof eos_dirs / sizeof eos_dirs[0]; ++i) {
            char path[MAX_PATH * 2];
            _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s",
                        localapp, eos_dirs[i]);
            if (sp_exists(path) && remove_recursive(path)) {
                sp_log(SP_LOG_OK, "traces: %s removed", eos_dirs[i]);
                ++total;
            }
        }
    }

    /* 3. Sentry global cache. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Sentry", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Sentry global cache removed");
            ++total;
        }
    }

    /* 4. Unity analytics cache. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Unity\\Analytics", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Unity Analytics cache removed");
            ++total;
        }
    }

    /* 5. Kefir temp data. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Temp\\Kefir", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Kefir temp data removed");
            ++total;
        }
    }

    /* 6. EAC's per-install launcher cache: a GUID directory with
     * anticheatlauncher.log and the downloaded easyanticheat_x64.eac module.
     * The log records the machine and launch session; EAC recreates the tree
     * on the next start. */
    {
        char appdata[MAX_PATH];
        if (get_appdata(appdata, sizeof appdata)) {
            char path[MAX_PATH * 2];
            _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\EasyAntiCheat",
                        appdata);
            if (sp_exists(path) && remove_recursive(path)) {
                sp_log(SP_LOG_OK, "traces: EAC AppData cache removed");
                ++total;
            }
        }
    }

    /* 7. The EAC install itself: both HKLM registrations, the service key with
     * the cached attestation key/quote status, and the Program Files directory.
     * The game running check above already refused a live launcher. */
    total += eac_purge(0, c->verbose);

    /* 8. PlayerPrefs carry the steamid64 in the file name, which links the new
     * account to the old one even after every hardware value changed.  The
     * defaults drop those files and the Steam auto-cloud marker, but keep the
     * settings copy; --keep-progress keeps both and --deep-traces drops both
     * plus the local Steam userdata remote copy. */
    {
        static const char* products[] = { "Rob Run", "RobRun" };
        static const char* roots[2];
        unsigned ri, pi;
        roots[0] = locallow;
        roots[1] = localapp;
        for (ri = 0; ri < 2; ++ri) {
            for (pi = 0; pi < sizeof products / sizeof products[0]; ++pi) {
                char dir[MAX_PATH * 2];
                if (!c->keep_progress) {
                    static const char* pref_pat[] = {
                        "player_prefs_steam_*.dat", "steam_autocloud.vdf"
                    };
                    int n;
                    _snprintf_s(dir, sizeof dir, _TRUNCATE,
                                "%s\\Kefir\\%s\\player_prefs", roots[ri],
                                products[pi]);
                    n = clean_dir_patterns(dir, pref_pat,
                                           sizeof pref_pat / sizeof pref_pat[0],
                                           c->verbose);
                    if (n)
                        sp_log(SP_LOG_OK,
                               "traces: %d player_prefs item(s) removed from %s",
                               n, dir);
                    total += n;
                }
                if (c->deep_traces) {
                    int n = 0;
                    _snprintf_s(dir, sizeof dir, _TRUNCATE,
                                "%s\\Kefir\\%s\\player_prefs", roots[ri],
                                products[pi]);
                    if (sp_exists(dir) && remove_recursive(dir)) ++n;
                    _snprintf_s(dir, sizeof dir, _TRUNCATE,
                                "%s\\Kefir\\%s\\settings", roots[ri],
                                products[pi]);
                    if (sp_exists(dir) && remove_recursive(dir)) ++n;
                    if (n) {
                        sp_log(SP_LOG_OK,
                               "traces: deep clean removed %d progress tree(s)",
                               n);
                        total += n;
                    }
                }
            }
        }
    }

    /* 9. Steam Cloud's local copy.  --deep-traces only: deleting it while
     * Steam is running makes Steam re-download the old files; close Steam
     * first, and remember that the remote copy cannot be purged from here. */
    if (c->deep_traces) {
        char ud[MAX_PATH];
        if (get_steam_userdata(ud, sizeof ud) && sp_exists(ud)) {
            char search[MAX_PATH * 2];
            WIN32_FIND_DATAA fd;
            HANDLE h;
            int n = 0;
            _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", ud);
            h = FindFirstFileA(search, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    char remote[MAX_PATH * 2];
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                        continue;
                    if (!strcmp(fd.cFileName, ".") ||
                        !strcmp(fd.cFileName, ".."))
                        continue;
                    _snprintf_s(remote, sizeof remote, _TRUNCATE,
                                "%s\\%s\\" ROBRUN_APPID "\\remote", ud,
                                fd.cFileName);
                    if (sp_exists(remote) && remove_recursive(remote)) ++n;
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
            if (n)
                sp_log(SP_LOG_OK,
                       "traces: %d Steam userdata remote tree(s) removed", n);
            total += n;
        }
    }

    /* 10. Unity PlayerPrefs and graphics quality under HKCU.  When the gameids
     * vector is selected it rotates the identity values in the Kefir key and
     * keeps the player's settings, so deleting the tree here would undo that
     * and reset every graphics/input preference as a side effect.  Use
     * --no-gameids when the whole key really is wanted gone. */
    if (!(c->vectors & VEC_GAMEIDS)) {
        static const char* keys[] = {
            "Software\\Kefir\\Rob Run", "Software\\Kefir\\RobRun",
            "Software\\Unity\\UnityGraphicsQuality"
        };
        unsigned i;
        for (i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
            if (delete_hkcu_tree(keys[i])) {
                sp_log(SP_LOG_OK, "traces: HKCU %s removed", keys[i]);
                ++total;
            }
        }
    }

    c->traces_cleaned = total;
    sp_log(SP_LOG_OK, "traces: %d item(s) cleaned total", total);
    if (total == 0)
        sp_log(SP_LOG_INFO,
               "traces: nothing found (clean machine or the game was never run)");
    return 1;
}

int sp_traces_verify(SP_CTX* c) {
    char locallow[MAX_PATH], localapp[MAX_PATH];
    int residual = 0;

    if (!get_locallow(locallow, sizeof locallow) ||
        !get_localappdata(localapp, sizeof localapp)) {
        sp_log(SP_LOG_WARN, "traces: cannot resolve the AppData paths");
        return 0;
    }

    {
        static const char* roots[2];
        unsigned ri;
        roots[0] = locallow;
        roots[1] = localapp;
        for (ri = 0; ri < 2; ++ri) {
            static const char* products[] = { "Rob Run", "RobRun" };
            unsigned pi;
            for (pi = 0; pi < sizeof products / sizeof products[0]; ++pi) {
                char dir[MAX_PATH * 2];
                _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\%s",
                            roots[ri], products[pi]);
                residual += count_dir_patterns(dir, g_residual_patterns,
                                               sizeof g_residual_patterns /
                                               sizeof g_residual_patterns[0]);
            }
        }
    }
    {
        static const char* unity_dirs[] = {
            "Unity\\Kefir_ROB RUN", "Unity\\Kefir_RobRun"
        };
        unsigned i;
        for (i = 0; i < sizeof unity_dirs / sizeof unity_dirs[0]; ++i) {
            char dir[MAX_PATH * 2];
            _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\%s",
                        locallow, unity_dirs[i]);
            residual += count_dir_patterns(dir, g_residual_patterns,
                                           sizeof g_residual_patterns /
                                           sizeof g_residual_patterns[0]);
        }
    }
    if (hkcu_tree_exists("Software\\Kefir\\Rob Run") ||
        hkcu_tree_exists("Software\\Kefir\\RobRun") ||
        hkcu_tree_exists("Software\\Unity\\UnityGraphicsQuality")) {
        if (c->vectors & VEC_GAMEIDS) {
            /* gameids rotates unity_connect.installation_id and the session
             * values in place, keeping graphics/input settings; the tree is
             * then expected to exist.  sp_gameids_verify owns the old-id
             * check, so tree presence alone is not a residual here. */
            sp_log(SP_LOG_INFO,
                   "traces: HKCU PlayerPrefs kept; gameids rotated the identity "
                   "values in place");
        } else {
            sp_log(SP_LOG_WARN, "traces: HKCU PlayerPrefs still present");
            ++residual;
        }
    }

    {
        static const char* global_dirs[] = {
            "EpicOnlineServices", "Epic Online Services", "EpicGamesLauncher",
            "Sentry", "Unity\\Analytics", "Temp\\Kefir"
        };
        unsigned i;
        for (i = 0; i < sizeof global_dirs / sizeof global_dirs[0]; ++i) {
            char path[MAX_PATH * 2];
            _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s",
                        localapp, global_dirs[i]);
            if (sp_exists(path)) {
                sp_log(SP_LOG_WARN, "traces: residual %s", path);
                ++residual;
            }
        }
    }

    /* G1: the EAC install state must be gone.  A service key that is still
     * present after the stop/delete attempt is usually delete-pending and
     * clears on the next boot; report it either way so the preflight does not
     * pass silently. */
    {
        char dir[MAX_PATH * 2];
        unsigned i;
        for (i = 0; i < sizeof g_eac_keys / sizeof g_eac_keys[0]; ++i) {
            if (reg_key_present(HKEY_LOCAL_MACHINE, g_eac_keys[i])) {
                sp_log(SP_LOG_WARN, "traces: residual HKLM\\%s", g_eac_keys[i]);
                ++residual;
            }
        }
        if (eac_install_dir(dir, sizeof dir) && sp_exists(dir)) {
            sp_log(SP_LOG_WARN, "traces: residual %s", dir);
            ++residual;
        }
    }

    sp_log(residual ? SP_LOG_WARN : SP_LOG_OK,
           "traces: RESIDUAL=%d", residual);
    return residual;
}
