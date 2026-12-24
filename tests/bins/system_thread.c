// A driver that starts a system thread, on x86. The thread must not continue after PsTerminateSystemThread. The export
// Fault reads an invalid address after the thread ended.
//
// Built without a WDK; build_programs.sh in this directory builds it.

__declspec(dllimport) long __stdcall PsCreateSystemThread(void **, unsigned long, void *, void *, void *,
                                                          void(__stdcall *)(void *), void *);
__declspec(dllimport) long __stdcall PsTerminateSystemThread(long);
__declspec(dllimport) unsigned char __stdcall KeGetCurrentIrql(void);

static void __stdcall run_thread(void *context) {
    PsTerminateSystemThread(5);
    KeGetCurrentIrql();
}

__declspec(dllexport) int __stdcall Fault(void) {
    KeGetCurrentIrql();
    return *(volatile int *)0x10;
}

long __stdcall DriverEntry(void *driver, void *path) {
    void *thread;
    return PsCreateSystemThread(&thread, 0, 0, 0, 0, run_thread, 0);
}
