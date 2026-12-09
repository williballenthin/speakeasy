<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
`kernel32!HeapWalk` has no handler, so it runs from its signature. The signature fallback returns TRUE for every call and does not fill the `PROCESS_HEAP_ENTRY`, so `lpData` stays 0 and the walk never ends with FALSE and `ERROR_NO_MORE_ITEMS`. On Windows, HeapWalk returns each block of the heap once and then fails with `ERROR_NO_MORE_ITEMS` (259). A loader that looks for a marked block in its process heap spins in the walk until `api_loop_limit`, so the code after the walk (resource unpacking, the dropper) never runs. `HeapLock` and `HeapUnlock` have no handler either.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `config-exe-x86` stratum (Backscatter config family `trik`; VT label `trojan.phorpiex/gandcrab`). The run ended with `api_loop_limit` at pc `0x440f1f` after 747 API events: CreateMutexW, GetProcessHeap, HeapLock, then HeapWalk 5002 times. `harness.json` lists `kernel32.HeapLock: 1` and `kernel32.HeapWalk: 5002` as signature-fallback calls. mandiant/speakeasy `b266d38` stops in the same way.

Sample:
- `9d22847c3e5969a1639d380d5a5c6fa1f9a5b77d0b99c377bcf26f5d58bd1e87`: Trik/Phorpiex loader (MSVC, cabinet overlay), x86 exe. https://www.virustotal.com/gui/file/9d22847c3e5969a1639d380d5a5c6fa1f9a5b77d0b99c377bcf26f5d58bd1e87

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
The fallback picks a success value from the return type only (`speakeasy/windows/winemu.py:3284`):
```python
def _default_return_for_signature(self, sig: sigdb.FuncSig) -> int | None:
    kind = sig.ret_kind
    if kind == "v":
        return None
    if kind in sigdb.BOOL_KINDS:
        return 1
```
`lpEntry` is an in/out parameter, so `_zero_fill_out_params` does not touch it, and `lpData` stays at its initial 0.

The guest code walks the process heap and looks for a block that starts with a 16-byte marker:
```
0x440ec2  call [HeapLock]
0x440edc  call edi                 ; HeapWalk(heap, &entry)
0x440ee0  je   0x440f2e            ; FALSE -> leave the loop
0x440ee7  mov  al, [esp+0x22]      ; entry.wFlags
0x440eef  test al, 4 / je next     ; PROCESS_HEAP_ENTRY_BUSY
0x440ef3  cmp  [esp+0x1c], 0x10    ; cbData >= 16
0x440efd  cmp  [eax], 0x20120919   ; marker dword 0
0x440f05  cmp  [eax+4], 0x58781234 ; marker dword 1
0x440f1f  call edi                 ; next: HeapWalk(heap, &entry)
0x440f21  test eax, eax / jne 0x440ee7   ; loops while TRUE
0x440f37  call [HeapUnlock]
```

API trace (end of the run):
```
kernel32.CreateMutexW lpName=1830B7BD-F7A3-4c4d-989B-C004DE465EDE 1240 -> 0xa4
kernel32.GetProcessHeap -> 0x13b10
kernel32.HeapLock hHeap=0x13b10 -> 0x1
kernel32.HeapWalk hHeap=0x13b10 | lpEntry={lpData: 0x0, ...} -> 0x1
kernel32.HeapWalk hHeap=0x13b10 | lpEntry={lpData: 0x0, ...} -> 0x1   (x5002)
```

## Impact
With the monkeypatch below, the walk ends after 58 calls, and the run goes on to HeapUnlock, ReleaseMutex, CoInitialize, CommandLineToArgvW and FindResourceW/LoadResource/LockResource (747 → 7,242 API events, 67 distinct APIs). The default run then stops at `api_loop_limit` in a finite locale-string loop (the accepted #644 trade-off upstream). With `limits.api_loop_calls = 0` it reaches EnumSystemLocalesA, CreateThread, InternetGetConnectedState, writes a file to the temp directory and calls `setupapi!SetupIterateCabinetW`; the rest depends on a third-party DLL from the cabinet. No payload string appeared, so this fix unblocks the loader but does not by itself show the payload.

The class is general: an enumeration API that runs from its signature returns success forever (same class as #86 RegEnumValue and #78 GetWindow).

## Suggested fix
Add handlers for HeapWalk, HeapLock and HeapUnlock in `kernel32.py`. HeapWalk walks the live blocks of the heap in address order: when `lpEntry->lpData` is NULL it returns the first block, otherwise the next block after `lpData`. For each block it writes `lpData`, `cbData`, `cbOverhead = 0`, `iRegionIndex = 0` and `wFlags = PROCESS_HEAP_ENTRY_BUSY`, and returns TRUE. After the last block it sets `ERROR_NO_MORE_ITEMS` and returns FALSE. HeapLock and HeapUnlock return TRUE.

The tested monkeypatch:
```python
@api.ApiHandler.apihook("HeapWalk", argc=2)
def HeapWalk(self, emu, argv, ctx=api.NO_CONTEXT):
    hHeap, lpEntry = argv
    ps = emu.get_ptr_size()
    cur = int.from_bytes(emu.mem_read(lpEntry, ps), "little")
    live = sorted({a for a, _n, _h in emu.get_heap_allocs() if self.heap_size(a) is not None})
    nxt = [a for a in live if a > cur] if cur else live
    if not nxt:
        emu.set_last_error(259)  # ERROR_NO_MORE_ITEMS
        return 0
    a = nxt[0]
    emu.mem_write(lpEntry, a.to_bytes(ps, "little") + self.heap_size(a).to_bytes(4, "little")
                  + bytes([0, 0]) + (4).to_bytes(2, "little"))
    return 1
```
The patch ignores `hHeap` and walks all heaps; a real fix should walk only the blocks of `hHeap`. A more general alternative is a fallback rule that makes enumeration APIs (HeapWalk, RegEnum*, Enum*, *Next) fail after the first call, but that needs a list of such APIs.

## Test case
- Sample-based: run the sample with the default limits; assert that `kernel32.HeapUnlock` and `kernel32.FindResourceW` appear in the API events and that HeapWalk is called fewer than 100 times.
- Synthetic: a test PE that allocates three blocks with HeapAlloc, walks the process heap with HeapWalk until it returns FALSE, and checks that each block address appears once and that GetLastError returns 259.

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
