/* probe_vol.c - compare storage identity replies through a volume handle and
 * through the raw disk handle.  Read-only.  Every query is overlapped and
 * bounded by a timeout, so a reply that never completes is reported instead of
 * wedging the probe (a hung synchronous IOCTL leaves the process unkillable). */
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

static void hexdump(const unsigned char* p, unsigned n) {
    unsigned i;
    for (i = 0; i < n; ++i) printf("%02x", p[i]);
    printf("\n");
}

#define Q_TIMEOUT_MS 4000

static void query(const char* path, DWORD prop) {
    HANDLE h = CreateFileA(path, 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    unsigned char in[16], out[4096];
    STORAGE_PROPERTY_QUERY* q = (STORAGE_PROPERTY_QUERY*)in;
    OVERLAPPED ov;
    HANDLE ev;
    DWORD got = 0, err, w;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) {
        printf("%-22s prop=%-2lu OPEN FAILED err=%lu\n", path, prop,
               GetLastError());
        return;
    }
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    memset(in, 0, sizeof in);
    memset(out, 0, sizeof out);
    q->PropertyId = (STORAGE_PROPERTY_ID)prop;
    q->QueryType = PropertyStandardQuery;
    ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, in, sizeof in,
                         out, sizeof out, &got, &ov);
    err = GetLastError();
    if (!ok && err == ERROR_IO_PENDING) {
        w = WaitForSingleObject(ev, Q_TIMEOUT_MS);
        if (w != WAIT_OBJECT_0) {
            printf("%-22s prop=%-2lu TIMEOUT after %u ms (reply never "
                   "completed)\n", path, prop, (unsigned)Q_TIMEOUT_MS);
            CancelIoEx(h, &ov);
            CloseHandle(ev);
            CloseHandle(h);
            return;
        }
        ok = GetOverlappedResult(h, &ov, &got, FALSE);
        err = GetLastError();
    }
    if (!ok) {
        printf("%-22s prop=%-2lu IOCTL FAILED err=%lu\n", path, prop, err);
        CloseHandle(ev);
        CloseHandle(h);
        return;
    }
    printf("%-22s prop=%-2lu got=%lu\n", path, prop, got);
    if (prop == 0 && got >= 36) {
        STORAGE_DEVICE_DESCRIPTOR* d = (STORAGE_DEVICE_DESCRIPTOR*)out;
        printf("   bus=%lu vendor=\"%s\" product=\"%s\" rev=\"%s\" serial=\"%s\"\n",
               d->BusType,
               d->VendorIdOffset ? (char*)out + d->VendorIdOffset : "",
               d->ProductIdOffset ? (char*)out + d->ProductIdOffset : "",
               d->ProductRevisionOffset ? (char*)out + d->ProductRevisionOffset : "",
               d->SerialNumberOffset ? (char*)out + d->SerialNumberOffset : "");
    } else if (prop == 2 && got > 12) {
        printf("   devid: ");
        hexdump(out, got < 64 ? got : 64);
    } else if (prop == 27 && got > 8) {
        /* STORAGE_ADAPTER_SERIAL_NUMBER: ULONG Version, ULONG Size, WCHAR[] */
        unsigned ver = *(unsigned*)out;
        unsigned size = *(unsigned*)(out + 4);
        const wchar_t* w2 = (const wchar_t*)(out + 8);
        printf("   adaptersn ver=%u size=%u wide=\"%ls\"\n", ver, size, w2);
    } else {
        printf("   raw: ");
        hexdump(out, got < 64 ? got : 64);
    }
    CloseHandle(ev);
    CloseHandle(h);
}

int main(int argc, char** argv) {
    static const DWORD all_props[] = { 0, 2, 3, 20, 27, 28 };
    DWORD props[8];
    unsigned nprops = 0;
    const char* paths[] = { "\\\\.\\C:", "\\\\.\\PhysicalDrive0",
                            "\\\\.\\PhysicalDrive1" };
    unsigned i, k;
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Optional second argument: a comma-separated property list, so a single
     * property can be probed in isolation (a query that never completes is
     * left pending instead of cancelled). */
    if (argc > 2) {
        const char* s = argv[2];
        while (*s && nprops < 8) {
            props[nprops++] = (DWORD)atoi(s);
            while (*s && *s != ',') ++s;
            if (*s == ',') ++s;
        }
    } else {
        for (k = 0; k < sizeof all_props / sizeof all_props[0]; ++k)
            props[nprops++] = all_props[k];
    }
    if (argc > 1) {
        for (i = 1; i < (unsigned)argc && i < 2; ++i) {
            printf("==== %s\n", argv[i]);
            for (k = 0; k < nprops; ++k)
                query(argv[i], props[k]);
        }
        return 0;
    }
    for (i = 0; i < sizeof paths / sizeof paths[0]; ++i) {
        printf("==== %s\n", paths[i]);
        for (k = 0; k < nprops; ++k)
            query(paths[i], props[k]);
    }
    return 0;
}
