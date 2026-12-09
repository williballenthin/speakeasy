<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
Speakeasy names the kernel32 loader entry `C:\Windows\system32\kernel32.dll` (BaseDllName `kernel32.dll`), in lowercase. On current Windows versions the kernel32 entry in `PEB->Ldr` is `KERNEL32.DLL` in uppercase (inferred from common knowledge and from the sample below, which hashes exactly that string; not checked on a Windows host in this run). Shellcode and loaders that resolve kernel32 by a case-sensitive hash of BaseDllName find nothing under speakeasy. In this sample all 26 kernel32 function pointers stay NULL and `main` exits with code 3 before it decrypts and injects its payload.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `sbx-inject` stratum (the VT sandbox saw "Injected PE Image: 64-bit executable" in svchost.exe). The run ended without an error after 25 API events: GetModuleHandleA("libgcc_s_dw2-1.dll"), `_crt_atexit`, then ExitProcess(3) at `0x140002275`. mandiant/speakeasy `b266d38` gives the same result.

Sample:
- `5ab8b191ec3261a05f3f6ff1a8fcee9a0f95d8573d97d32d4d7b36484f8fda33`: MinGW loader with an encrypted PE in its overlay, x64 exe. https://www.virustotal.com/gui/file/5ab8b191ec3261a05f3f6ff1a8fcee9a0f95d8573d97d32d4d7b36484f8fda33

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
The default module list gives the path in lowercase (`speakeasy/config.py:220`):
```python
{"name": "kernel32", "base_addr": 0x77000000, "path": "C:\\Windows\\system32\\kernel32.dll"},
```
`Process.add_module_to_peb` copies `module.emu_path` into FullDllName and its basename into BaseDllName as they are (`speakeasy/windows/objman.py:569-596`).

The guest resolver walks `InMemoryOrderModuleList`, takes the name after the last `\` and compares a case-sensitive djb2 hash (seed 0x1505, `h*33+c`) with the hash of its own wide strings `ntdll.dll` and `KERNEL32.DLL`:
```
0x140002480  mov rax, gs:[0x60]            ; PEB
0x140002489  mov r11, [rax+0x18]           ; Ldr
0x14000248d  mov r10, [r11+0x20]           ; InMemoryOrderModuleList
0x1400024ac  mov rax, [r10+0x40]           ; FullDllName.Buffer
0x1400024e4  cmp r8w, 0x5c / cmove rdx,rax ; basename after the last '\'
0x140002520  h = h*33 + (byte)c            ; case-sensitive djb2
0x14000253f  cmp ecx, eax / jne next
0x140002547  mov rax, [r10+0x20]           ; DllBase
...
0x1400025e5  lea rdx, L"KERNEL32.DLL" ; call 0x140002480 -> rbx = NULL
0x1400026c3  test rbx, rbx / je 0x140002900   ; all kernel32 imports skipped
0x140002270  mov ecx, 3 / call [ExitProcess]
```

## Impact
With the monkeypatch below, the main run goes from 25 to 80 API events. The sample:
- reads its 0x9e000-byte overlay and decrypts a PE (starts with MZ) into a 647,168-byte VirtualAlloc buffer, the same size as the payload that VT extracted from the sandbox run;
- runs IsDebuggerPresent, NtQueryInformationProcess(ProcessDebugPort), GetSystemInfo and GlobalMemoryStatusEx;
- hollows svchost: CreateProcessW(`C:\Windows\System32\svchost.exe`, CREATE_SUSPENDED), NtUnmapViewOfSection, VirtualAllocEx, WriteProcessMemory, VirtualProtectEx per section, Get/SetThreadContext and ResumeThread.

The child run then fails because VirtualAllocEx at the preferred base 0x140000000 returns another address (open upstream as mandiant/speakeasy#620); that link is not confirmed.

Hash-based kernel32 lookups through the PEB are common in shellcode and custom loaders. Many hash the name case-insensitively, but every resolver that hashes the exact bytes fails today.

## Suggested fix
Give the decoy modules the loader names that Windows uses. At least `KERNEL32.DLL` for kernel32 (and, if confirmed on a reference host, `KERNELBASE.dll`); `ntdll.dll` stays lowercase. The simplest place is the `path` values in `_DEFAULT_USER_MODULES`, or a separate "loader name" field so that file-system paths stay unchanged. The tested monkeypatch only renames the entry in the PEB:
```python
orig = objman.Process.add_module_to_peb
def add_module_to_peb(self, module):
    p = module.emu_path
    if ntpath.basename(p).lower() == "kernel32.dll":
        module.emu_path = ntpath.join(ntpath.dirname(p), "KERNEL32.DLL")
        try:
            return orig(self, module)
        finally:
            module.emu_path = p
    return orig(self, module)
objman.Process.add_module_to_peb = add_module_to_peb
```
A maintainer should check the exact names on a reference Windows 10/11 host before changing them, because hashes of the other modules depend on the same detail.

## Test case
- Sample-based: run the sample; assert that `kernel32.CreateProcessW` with `svchost.exe` and `kernel32.WriteProcessMemory` appear in the report.
- Synthetic: a test that reads the BaseDllName of the kernel32 entry from `PEB->Ldr->InMemoryOrderModuleList` after load and checks it is `KERNEL32.DLL`.

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
