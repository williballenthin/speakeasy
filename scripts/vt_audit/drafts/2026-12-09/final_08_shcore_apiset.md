<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
The signature database declares the shcore DPI functions (SetProcessDpiAwareness, GetProcessDpiAwareness, GetDpiForMonitor, GetScaleFactorForMonitor, …) under the API sets `api-ms-win-shcore-scaling-l1-1-*`, but `DLL_HOSTS` has no entry that maps those API sets to `shcore`. `_lookup_api_set_declaration` therefore rejects the declaration for a call to `shcore!SetProcessDpiAwareness`, and the call runs through the four-argument stdcall stub. The stub pops 16 bytes for a one-argument function, so ESP is 12 bytes too high after the call. In this sample the damaged stack later fails the MSVC frame-cookie check and the run ends with `__fastfail(FAST_FAIL_STACK_COOKIE_CHECK_FAILURE)`.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `yara` stratum (crowdsourced YARA `INDICATOR_EXE_Packed_Enigma`, `INDICATOR_EXE_Packed_Loader`, `HeavensGate`; DIE `Enigma Virtual Box`). The run ended with `unhandled_interrupt` (`int 0x29`, ecx = 2) at `0x5171d3` after 8,389 API events, with `kernel32.IsProcessorFeaturePresent` as the last API. `harness.json` lists `stubbed: {"shcore.SetProcessDpiAwareness": 1}`. mandiant/speakeasy `b266d38` has the same `DLL_HOSTS` table and stops in the same way.

Sample:
- `154fb6eb6cbe2d72d364cffabda2e7bbd37053c137ece3563dc9e45935417864`: Enigma Virtual Box package of a GUI program ("Neat Download Manager 1.4" resources), x86 exe. https://www.virustotal.com/gui/file/154fb6eb6cbe2d72d364cffabda2e7bbd37053c137ece3563dc9e45935417864

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
`speakeasy/windows/common.py:114-145` maps API-set prefixes to host modules. Its only shcore entry maps to other modules:
```python
    (("api-ms-win-shcore-obsolete",), ("shell32", "shlwapi")),
```
There is no `api-ms-win-shcore-scaling` or `api-ms-win-shcore-stream` → `shcore` entry.

`speakeasy/windows/winemu.py:3169`:
```python
def _lookup_api_set_declaration(self, dll: str, name: str) -> sigdb.FuncSig | None:
    sig = db.lookup(dll, name, arch)
    if sig is None or not sig.dll.lower().startswith(("api-ms-win-", "ext-ms-win-")):
        return None
    if winemu.normalize_dll_name(sig.dll).lower() != winemu.normalize_dll_name(dll).lower():
        return None          # api-ms-win-shcore-scaling-l1-1-1 does not normalize to "shcore"
    return db.get_functions(sig.dll, arch).get(name)
```
`db.lookup("shcore", "SetProcessDpiAwareness")` returns a declaration from `api-ms-win-shcore-scaling-l1-1-1`; the database has 10 functions under `api-ms-win-shcore-scaling-l1-1-{0,1,2}` and 3 under `api-ms-win-shcore-stream-winrt-l1-1-0`, and none directly under `shcore`.

API trace, stock run (four-argument stub):
```
kernel32.LoadLibraryW Shcore.dll -> 0x6f087000
kernel32.GetProcAddress 0x6f087000 | SetProcessDpiAwareness -> 0x6f088b90
shcore.SetProcessDpiAwareness 0x1 | 0x4b3c7546 | 0x0 | 0xa -> 0x1
```
With the mapping added:
```
shcore.SetProcessDpiAwareness PROCESS_SYSTEM_DPI_AWARE -> 0x0
```

The guest's C++ EH handler at 0x544cf0 later checks the frame cookie at `ebp-0xb0`. Because ESP was 12 bytes too high after the stub, that slot was below ESP and was overwritten, and the check calls `__fastfail(2)`.

## Impact
With the monkeypatch below, SetProcessDpiAwareness runs from its one-argument signature and returns S_OK, ESP at the later exception is 0x13ffdec (it was 0x13ffdf8), and the `__fastfail` is gone. The run still ends later at an access violation at 0x502b30 (a NULL tree-view sub-object after CreateWindowExW, not analysed), so this sample shows no payload with the fix. The defect is general: every x86 program that imports or resolves SetProcessDpiAwareness, GetDpiForMonitor or GetProcessDpiAwareness from shcore.dll (common in DPI-aware GUI programs and their packers) gets a corrupted stack. It is the same mechanism as #88 and the upstream API-set fix mandiant/speakeasy#728, for another API set.

Not tested: `shcore` also exports functions that the database declares under `shlwapi` (SHCreateMemStream, SHCreateStreamOnFileEx, IStream_Read). They are probably affected in the same way.

## Suggested fix
Add the shcore API sets to `DLL_HOSTS` (the tested monkeypatch prepends this entry):
```python
(("api-ms-win-shcore-scaling", "api-ms-win-shcore-stream"), ("shcore",)),
```
For the shlwapi-declared shcore exports, a `("shcore",) → ("shcore", "shlwapi")` host entry may be needed as well; check it with a test.

## Test case
- Sample-based: run the sample; assert that `harness.json` has no `stubbed` entry for `shcore.SetProcessDpiAwareness` and that there is no `unhandled_interrupt` with ecx = 2.
- Synthetic: a handler-level test that resolves `shcore!SetProcessDpiAwareness` and `shcore!GetDpiForMonitor` through `lookup_api_signature` and checks that each gets a declaration with the right argument count (1 and 4).

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
