#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    DWORD size, id1, id2;
    char sig[5] = "DSDT";
    memcpy(&id1, sig, 4);
    id2 = 'DSDT';
    printf("memcpy id=0x%08lX literal id=0x%08lX ACPI literal=0x%08lX memcpy ACPI=0x%08lX\n",
        (unsigned long)id1, (unsigned long)id2, (unsigned long)'ACPI', (unsigned long)*(DWORD*)"ACPI");
    SetLastError(0);
    size = GetSystemFirmwareTable('ACPI', id1, NULL, 0);
    printf("memcpy-id size=%lu err=%lu\n", (unsigned long)size, (unsigned long)GetLastError());
    SetLastError(0);
    size = GetSystemFirmwareTable('ACPI', id2, NULL, 0);
    printf("literal-id size=%lu err=%lu\n", (unsigned long)size, (unsigned long)GetLastError());
    return 0;
}
