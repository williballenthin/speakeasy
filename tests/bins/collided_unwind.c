// A fault in a __finally block during an unwind, on x64. Windows continues the unwind after the scope of the block, so
// the block runs one time and the __except block around it runs. main returns 0x100 for each pass through the __finally
// block, and 5 for the __except block.
//
// Built without a CRT or SDK; build_programs.sh in this directory builds it.

__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const void *);

static volatile int result;

int main(void) {
    __try {
        __try {
            RaiseException(0xE0000001, 0, 0, 0);
        } __finally {
            result += 0x100;
            *(volatile int *)0x30 = 1;
        }
    } __except (1) {
        result += 5;
    }
    return result;
}
