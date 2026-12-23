<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
`NtQueryInformationThread` (`ZwQueryInformationThread`) has no handler. It runs from its signature, which returns STATUS_SUCCESS and leaves the output buffer unwritten. VMProtect calls `NtSetInformationThread(ThreadHideFromDebugger)` and then reads the flag back with `NtQueryInformationThread(ThreadHideFromDebugger)`. On Windows the read-back gives TRUE after the set; a FALSE result means that a hook faked the set. In speakeasy the byte stays 0, so VMProtect shows "A debugger has been found running in your system" through `NtRaiseHardError` and calls `ExitProcess(0xdeadc0de)` after 7 API calls.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample came from the `protector` stratum (Detect It Easy: `Protector:VMProtect`; sandbox tags `detect-debug-environment`, `long-sleeps`). The run ended normally after 7 API events, with exit code 0xdeadc0de and no payload. mandiant/speakeasy master `7006c559` gives the same 7 API events.

Sample:
- `0b0b1d35eabacd05850481698079c865ee0449093bdb7a5fa829d6a3d2c4d7eb`: VMProtect-protected GUI program with a WinHTTP C2 client, x64 exe. https://www.virustotal.com/gui/file/0b0b1d35eabacd05850481698079c865ee0449093bdb7a5fa829d6a3d2c4d7eb

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t 0b0b1d35...exe --limits-per-run-time 30 -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
The set handler validates the call but keeps no state, and there is no query handler in either checkout. `speakeasy/winenv/api/kernelmode/ntoskrnl.py:2663-2681` (upstream `7006c559`: line 2906):
```python
@apihook("NtSetInformationThread", argc=4)
def NtSetInformationThread(self, emu, argv, ctx=api.NO_CONTEXT):
    ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength = argv
    if ThreadInformationClass == ddk.THREADINFOCLASS.ThreadHideFromDebugger:
        if ThreadInformationLength:
            return ddk.STATUS_INFO_LENGTH_MISMATCH
        if not emu.get_handle_table().get(ThreadHandle, objman.Thread):
            return ddk.STATUS_INVALID_HANDLE
    return ddk.STATUS_SUCCESS
```
The query goes to `_handle_api_from_signature` (`speakeasy/windows/winemu.py:3299`).

The check runs inside the VMProtect virtual machine, so there is no useful disassembly. The complete API trace (fork):
```
kernel32.HeapAlloc hHeap=0x0 | dwFlags=HEAP_NONE | dwBytes=0x1a8 -> 0x14520
ntdll.ZwQueryInformationProcess ProcessHandle=-1 | ProcessInformationClass=ProcessDebugPort | ... -> 0x0
ntdll.ZwQueryInformationProcess ProcessHandle=-1 | ProcessInformationClass=0x1e | ... -> 0xc0000353
ntdll.ZwSetInformationThread ThreadHandle=-2 | ThreadInformationClass=0x11 | ThreadInformation=0x0 | ThreadInformationLength=0x0 -> 0x0
ntdll.ZwQueryInformationThread ThreadHandle=-2 | ThreadInformationClass=0x11 | ThreadInformation=0x12ffd68 | ThreadInformationLength=0x1 -> 0x0   ; [0x12ffd68] stays 0
ntdll.ZwRaiseHardError ErrorStatus=0x50000018 | NumberOfParameters=0x4 | ... -> 0x0      ; "A debugger has been found ..."
kernel32.ExitProcess uExitCode=0xdeadc0de
```

## Impact
A monkeypatch records the threads that `NtSetInformationThread(ThreadHideFromDebugger)` hid, and adds a query handler that, for class 0x11, requires a length of 1 and writes 1 for a hidden thread.

| | API events | distinct APIs | end |
|---|---|---|---|
| before | 7 | 6 | ExitProcess(0xdeadc0de) |
| after | 723 | 121 | payload runs |

After the fix the packer remaps its own file (`ZwOpenFile`, `ZwMapViewOfSection`, `ZwProtectVirtualMemory`) and unpacks. The payload creates a window and a worker thread and sends a WinHTTP request to `hxxp://ae.ts.zxuv[.]cn/api/version_info/latest` with User-Agent `SteamClient` and an `X-API-Key` header.

The query with class 0 (ThreadBasicInformation) also runs from the signature and returns zeros. A second patch that models THREAD_BASIC_INFORMATION gives the same result for this sample. The read-back check is a standard VMProtect 3.x anti-debug step, so every VMProtect build with "debugger detection" on is affected. It belongs to the class of #50 and #72 (success with an unwritten out-parameter), but neither lists this API.

## Suggested fix
Add `NtQueryInformationThread` with the same Nt/Zw folding as the other system services:
- ThreadHideFromDebugger (0x11): require a length of 1 (else STATUS_INFO_LENGTH_MISMATCH) and return the flag that `NtSetInformationThread` stored on the `Thread` object.
- ThreadBasicInformation (0): ExitStatus STATUS_PENDING, the TEB address, ClientId, affinity and priority.
- Other classes: STATUS_INVALID_INFO_CLASS, until they are modelled.

## Test case
- Sample-based: run the sample with `--limits-per-run-time 30`; assert that there is no `ExitProcess(0xdeadc0de)` and that the report has `winhttp.WinHttpSendRequest`.
- Synthetic: an x64 program calls `NtSetInformationThread(-2, 0x11, NULL, 0)`, then `NtQueryInformationThread(-2, 0x11, &b, 1, NULL)`, and exits with `b`; expect 1. Without the set, expect 0.

---
_Generated by [Claude Code](https://claude.ai/code)_

</details>
