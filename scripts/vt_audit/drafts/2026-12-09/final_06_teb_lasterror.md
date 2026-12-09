<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
`set_last_error` and `get_last_error` keep the last-error code only in the Python `Thread.last_error` field and never write `TEB.LastErrorValue` (offset 0x34 on x86, 0x68 on x64). On Windows, GetLastError is just `mov eax, fs:[0x18]; mov eax, [eax+0x34]`, and code that is compiled with an inline GetLastError, or packers that read the TEB on purpose, read the TEB field directly. Under speakeasy that field is always 0, and a value that the guest writes there is invisible to the GetLastError API. In this sample the packer sums the inline last-error values of 200 API calls into a jump target, gets 0 instead of 200 × 234, and jumps into unmapped memory before it decrypts its payload.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `sbx-inject` stratum (VT label `trojan.shiz/zusy`; the VT sandbox saw injection, persistence and AV-driver probes). The stock run ended with `privileged_instruction` (`in al, dx`) at `0x402062` after 6 API events; that stop and the next ones are junk-API checks of the signature fallback (see "Impact"). Once those are patched, the run stops with `invalid_fetch` at `0x44ba4` (edi = 0) in the second stage, which is the defect in this issue. mandiant/speakeasy `b266d38` has the same `set_last_error` code (`winemu.py:1792`).

Sample:
- `8c4e58300d796c50eb082a5bec68d35227380671f198b7c62c3d4aa67969e91c`: Shiz/Simda-style packer, x86 exe. https://www.virustotal.com/gui/file/8c4e58300d796c50eb082a5bec68d35227380671f198b7c62c3d4aa67969e91c

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
`speakeasy/windows/winemu.py:1792-1800`:
```python
def set_last_error(self, code):
    """Set the last error code for the current thread."""
    if self.curr_thread:
        self.curr_thread.last_error = code

def get_last_error(self):
    """Get the last error code for the current thread."""
    if self.curr_thread:
        return self.curr_thread.last_error
```
The TEB structure has the field (`speakeasy/winenv/defs/nt/ntoskrnl.py:520`, `LastErrorValue`), but nothing writes it.

Second-stage code in VirtualAlloc memory at 0x50000:
```
000501ac..0005022a  loop 200 times:
                      a = GlobalAddAtomA(s)
                      GlobalGetAtomNameA(a, s, 11)        ; truncates the name
000501fb  mov  eax, 0x18
          mov  eax, fs:[eax]                ; TEB.Self
          mov  eax, [eax+0x34]              ; inline GetLastError (TEB.LastErrorValue)
00050206  add  edi, eax                     ; sum of the last errors
0005022c  lea  edi, [ebp+edi+0x3fca54]
          push edi / ret                    ; jump to the computed address
```
The sum must be 200 × 234 (`ERROR_MORE_DATA`) = 0xb6d0, which gives 0x44ba4 + 0xb6d0 = 0x50274. That address starts a valid instruction sequence (`mov eax, [esp+0x58]; add eax, [eax+0x3c]`). With the sum 0, the jump goes to 0x44ba4, which is unmapped. That ERROR_MORE_DATA is the expected value comes from this arithmetic; it was not checked on Windows. The atom part is a second defect, filed separately (see the summary issue).

## Impact
Test with all patches in place (the fallback-failure patches for the junk checks, an atom table, and this TEB fix):

| patch set | API events | end of run |
|---|---|---|
| none | 6 | privileged_instruction at 0x402062 |
| junk-check patches (see below) | 631 | invalid_fetch 0x44ba4 |
| + atom table with ERROR_MORE_DATA, TEB not written | 631 | invalid_fetch 0x44ba4 (no change) |
| + TEB.LastErrorValue written (this issue) | 642 | per_run_time_limit, inside the decrypt loop |
| same, per_run_time 240 s | about 3,500 | clean ExitProcess |

The full run finds and decrypts its RCDATA resource, writes `C:\Windows\apppatch\biltpp.exe`, writes the Winlogon key, probes `\\.\KmxAgent` and `\\.\pipe\acsipc_server`, checks mpclient WDEnable, and moves itself to `%TEMP%`. All of these match the VT sandbox behaviour.

The junk-check patches are for known issue classes and are not part of this issue: the signature fallback succeeds for NULL or never-issued handles (RegReplaceKeyW, SHGetDataFromIDListA, Arc, DuplicateIcon, ArrangeIconicWindows; the #31 class, upstream mandiant/speakeasy#575), GetThreadPriority returns 0 for an invalid handle, and CreateColorSpaceW accepts a garbage LOGCOLORSPACE.

Any code that reads `fs:[0x34]` / `gs:[0x68]` directly (to avoid an import, or as an emulator check) sees 0 today. This sample is the only one in this audit run that does it.

## Suggested fix
Make the TEB field the storage of the last error. `set_last_error` writes `TEB.LastErrorValue` of the current thread, and `get_last_error` reads it. This is the tested monkeypatch:
```python
def set_last_error(self, code):
    t = self.curr_thread
    if t:
        t.last_error = code
        if t.teb is not None:
            off = 0x68 if self.get_ptr_size() == 8 else 0x34
            self.mem_write(t.teb.address + off, (code & 0xFFFFFFFF).to_bytes(4, "little"))

def get_last_error(self):
    t = self.curr_thread
    if t:
        if t.teb is not None:
            off = 0x68 if self.get_ptr_size() == 8 else 0x34
            return int.from_bytes(self.mem_read(t.teb.address + off, 4), "little")
        return t.last_error
```
A real fix can drop `Thread.last_error` and use the TEB field only. On WOW64, the 32-bit TEB is the one the guest reads.

## Test case
- Sample-based: with the other patches above applied, assert that the run reaches `kernel32.FindResourceA` and has no `invalid_fetch` at 0x44ba4.
- Synthetic: a test PE that calls `SetLastError(0x1234)` and then reads `fs:[0x34]` directly, and a second one that writes `fs:[0x34] = 0x5678` and calls `GetLastError`; both values must match.

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
