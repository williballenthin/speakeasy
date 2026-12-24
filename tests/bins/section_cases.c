// Views of one section, on x86. main maps a section two times, writes through the first view, and starts a thread that
// returns what the second view shows. A FILE_MAP_COPY view keeps its write for itself. main then unmaps the first view
// and returns the write that the second view shows.
//
// Built without a CRT or SDK; build_programs.sh in this directory builds it.

__declspec(dllimport) void *__stdcall CreateFileMappingA(void *, void *, unsigned long, unsigned long, unsigned long,
                                                         const char *);
__declspec(dllimport) void *__stdcall MapViewOfFile(void *, unsigned long, unsigned long, unsigned long, unsigned long);
__declspec(dllimport) int __stdcall UnmapViewOfFile(void *);
__declspec(dllimport) void *__stdcall CreateThread(void *, unsigned long, unsigned long(__stdcall *)(void *), void *,
                                                   unsigned long, unsigned long *);

enum { PAGE_READWRITE = 4, FILE_MAP_COPY = 1, FILE_MAP_WRITE = 2, FILE_MAP_READ = 4 };

static unsigned long __stdcall read_view(void *view) {
    volatile unsigned long *values = view;
    return values[0] + values[1];
}

int main(void) {
    void *section = CreateFileMappingA((void *)-1, 0, PAGE_READWRITE, 0, 0x2000, 0);
    volatile unsigned long *first = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    volatile unsigned long *second = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    volatile unsigned long *copy = MapViewOfFile(section, FILE_MAP_COPY, 0, 0, 0);
    first[0] = 0x1234;
    copy[1] = 0x550000;
    CreateThread(0, 0, read_view, (void *)second, 0, 0);
    first[2] = 0x5678;
    UnmapViewOfFile((void *)first);
    return second[2];
}
