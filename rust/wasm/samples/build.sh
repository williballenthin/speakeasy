#!/bin/sh
# Build tour_x86.exe and tour_x64.exe into the directory $1. Needs clang-cl, lld-link and llvm-dlltool.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# implib ARCH DLL EXPORT...: write DLL_ARCH.lib. An export has the size of its stdcall arguments on x86.
implib() {
    arch=$1 dll=$2
    shift 2
    printf 'LIBRARY %s.dll\nEXPORTS\n' "$dll" > "$dll.def"
    if [ "$arch" = x64 ]; then
        printf '%s\n' "$@" | sed 's/@.*//' >> "$dll.def"
        llvm-dlltool -m i386:x86-64 -d "$dll.def" -l "${dll}_x64.lib"
    else
        printf '%s\n' "$@" >> "$dll.def"
        llvm-dlltool -m i386 -k -d "$dll.def" -l "${dll}_x86.lib"
    fi
}

for arch in x86 x64; do
    implib $arch kernel32 GetComputerNameA@8 IsDebuggerPresent@0 CreateMutexA@12 GetLastError@0 GetTempPathA@8 \
        CreateFileA@28 WriteFile@20 CloseHandle@4 LoadLibraryA@4 GetProcAddress@8 VirtualAlloc@16 \
        VirtualProtect@16 CreateThread@24 WaitForSingleObject@8 ExitProcess@4
    implib $arch advapi32 GetUserNameA@8 RegCreateKeyExA@36 RegSetValueExA@24 RegCloseKey@4
    implib $arch user32 wsprintfA
    if [ $arch = x64 ]; then target=x86_64-pc-windows-msvc; else target=i686-pc-windows-msvc; fi
    clang-cl --target=$target /O1 /GS- /Gs999999 /Oi- /c /Fotour.obj -- "$here/tour.c"
    lld-link /brepro /nodefaultlib /entry:start /subsystem:console "/out:$out/tour_$arch.exe" tour.obj \
        kernel32_$arch.lib advapi32_$arch.lib user32_$arch.lib
done
