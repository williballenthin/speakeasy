// SendMessage to a window of the program, on x86. The window procedure runs before SendMessage returns, also when it
// sends a message itself. main returns 0x321.
//
// Built without a CRT or SDK; build_programs.sh in this directory builds it.

#define WM_USER 0x400

typedef struct {
    unsigned int size, style;
    long(__stdcall *procedure)(void *, unsigned int, unsigned int, long);
    int class_extra, window_extra;
    void *instance, *icon, *cursor, *background;
    const char *menu, *name;
    void *small_icon;
} WNDCLASSEXA;

__declspec(dllimport) unsigned short __stdcall RegisterClassExA(const WNDCLASSEXA *);
__declspec(dllimport) void *__stdcall CreateWindowExA(unsigned long, const char *, const char *, unsigned long, int, int,
                                                      int, int, void *, void *, void *, void *);
__declspec(dllimport) long __stdcall DefWindowProcA(void *, unsigned int, unsigned int, long);
__declspec(dllimport) long __stdcall SendMessageA(void *, unsigned int, unsigned int, long);

static long __stdcall handle_message(void *window, unsigned int message, unsigned int wparam, long lparam) {
    if (message != WM_USER)
        return DefWindowProcA(window, message, wparam, lparam);
    if (wparam == 0)
        return lparam;
    return SendMessageA(window, WM_USER, wparam - 1, lparam << 4) | wparam;
}

int main(void) {
    static WNDCLASSEXA window_class = {sizeof(window_class), 0, handle_message, .name = "message"};
    void *window;
    RegisterClassExA(&window_class);
    window = CreateWindowExA(0, "message", "", 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return SendMessageA(window, WM_USER, 1, 0x32);
}
