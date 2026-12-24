// The process and the thread of the runs of a driver, on x86. DriverEntry attaches to another process and does not
// detach. It returns the result of PsTerminateSystemThread, which fails because its thread is not a system thread. Its
// system thread returns 1 if it runs in the System process.
//
// Built without a WDK; build_programs.sh in this directory builds it.

__declspec(dllimport) long __stdcall PsCreateSystemThread(void **, unsigned long, void *, void *, void *,
                                                          int(__stdcall *)(void *), void *);
__declspec(dllimport) long __stdcall PsTerminateSystemThread(long);
__declspec(dllimport) void *__stdcall IoGetCurrentProcess(void);
__declspec(dllimport) long __stdcall PsLookupProcessByProcessId(void *, void **);
__declspec(dllimport) void __stdcall KeStackAttachProcess(void *, void *);

static void *system_process;

static int __stdcall is_system_process(void *context) {
    return IoGetCurrentProcess() == system_process;
}

long __stdcall DriverEntry(void *driver, void *path) {
    void *thread, *process = 0, *state[8];
    unsigned int id;
    system_process = IoGetCurrentProcess();
    for (id = 8; PsLookupProcessByProcessId((void *)id, &process) != 0; id += 4) {
    }
    KeStackAttachProcess(process, state);
    if (IoGetCurrentProcess() != process)
        return 1;
    PsCreateSystemThread(&thread, 0, 0, 0, 0, is_system_process, 0);
    return PsTerminateSystemThread(5);
}
