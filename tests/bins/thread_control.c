// Suspended and terminated threads for speakeasy, on x86 and x64. Each thread returns a value that tells what ran:
//
// - The start address and the parameter in the context of a suspended thread change to get_parameter and 0x99.
// - The instruction pointer of a suspended thread changes to return_33.
// - A suspended thread does not run after TerminateThread. A thread that started before runs. Both have the exit code.
// - The APC of a suspended thread runs after the resume, before the thread. The APC of a thread that nobody resumes does
//   not run.
// - A thread that terminates itself does not continue. The last thread returns its exit code.
//
// main returns a bitmask of the two exit codes (3: both).
//
// Built without a CRT or SDK; build_programs.sh in this directory builds it.

typedef void *HANDLE;
typedef unsigned long DWORD;
typedef DWORD(__stdcall *thread_function)(void *);

__declspec(dllimport) HANDLE __stdcall CreateThread(void *, unsigned long, thread_function, void *, DWORD, DWORD *);
__declspec(dllimport) DWORD __stdcall ResumeThread(HANDLE);
__declspec(dllimport) int __stdcall TerminateThread(HANDLE, DWORD);
__declspec(dllimport) int __stdcall GetExitCodeThread(HANDLE, DWORD *);
__declspec(dllimport) int __stdcall GetThreadContext(HANDLE, void *);
__declspec(dllimport) int __stdcall SetThreadContext(HANDLE, const void *);
__declspec(dllimport) DWORD __stdcall QueueUserAPC(void(__stdcall *)(void *), HANDLE, void *);

#define CREATE_SUSPENDED 4
#define CURRENT_THREAD ((HANDLE)-2)

// ContextFlags of the control and integer registers, and the offsets of the fields of CONTEXT
#ifdef _WIN64
enum { FLAGS = 0x100003, FLAGS_OFFSET = 0x30, START = 0x80, PARAMETER = 0x88, IP = 0xF8 };
#else
enum { FLAGS = 0x10003, FLAGS_OFFSET = 0, START = 0xB0, PARAMETER = 0xA4, IP = 0xB8 };
#endif

static __declspec(align(16)) unsigned char context[0x4D0];
static HANDLE self_terminated;

#define FIELD(offset) (*(void **)(context + (offset)))

static DWORD __stdcall get_parameter(void *parameter) {
    return (DWORD)(unsigned __int64)parameter;
}

static DWORD __stdcall return_33(void *parameter) {
    return 0x33;
}

static DWORD __stdcall terminate_self(void *parameter) {
    TerminateThread(CURRENT_THREAD, 5);
    self_terminated = 0;
    return 6;
}

static DWORD __stdcall get_exit_code(void *parameter) {
    DWORD code = 0;
    GetExitCodeThread(self_terminated, &code);
    return code;
}

static void __stdcall apc(void *parameter) {
}

static HANDLE start(thread_function function, unsigned int parameter, DWORD flags) {
    return CreateThread(0, 0, function, (void *)(unsigned __int64)parameter, flags, 0);
}

static void read_context(HANDLE thread) {
    *(DWORD *)(context + FLAGS_OFFSET) = FLAGS;
    GetThreadContext(thread, context);
}

static int terminate(DWORD flags) {
    HANDLE thread = start(get_parameter, 0xBAD, flags);
    DWORD code = 0;
    TerminateThread(thread, 9);
    ResumeThread(thread);
    GetExitCodeThread(thread, &code);
    return code == 9;
}

int main(void) {
    HANDLE thread = start(return_33, 1, CREATE_SUSPENDED);
    int result;
    read_context(thread);
    FIELD(START) = get_parameter;
    FIELD(PARAMETER) = (void *)0x99;
    SetThreadContext(thread, context);
    ResumeThread(thread);

    thread = start(get_parameter, 2, CREATE_SUSPENDED);
    read_context(thread);
    FIELD(IP) = return_33;
    SetThreadContext(thread, context);
    ResumeThread(thread);

    result = terminate(CREATE_SUSPENDED) | terminate(0) << 1;

    thread = start(get_parameter, 3, CREATE_SUSPENDED);
    QueueUserAPC(apc, thread, (void *)4);
    start(get_parameter, 5, 0);
    ResumeThread(thread);
    thread = start(get_parameter, 0xBAD, CREATE_SUSPENDED);
    QueueUserAPC(apc, thread, (void *)0xBAD);

    self_terminated = start(terminate_self, 6, 0);
    start(get_exit_code, 7, 0);
    return result;
}
