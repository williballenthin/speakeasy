<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
The global atom table is not modelled. `GlobalAddAtomA` returns the constant 0x1234 for every string and stores nothing, `GlobalAddAtomW` and `GlobalGetAtomNameA/W` have no handler and run from their signatures (GlobalGetAtomName returns 0 and writes no name), and `GlobalFindAtom` and `GlobalDeleteAtom` do not see the added strings. The local atom functions (`AddAtom`, `FindAtom`, `GetAtomName`) already have a working table. On Windows, GlobalAddAtom returns a distinct atom per string (0xC000 and up) and GlobalGetAtomName copies the name back. Packers use the add/get round trip as an emulator check; in this sample the check feeds a computed jump, so the run jumps into unmapped memory before the payload is decrypted.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `sbx-inject` stratum (VT label `trojan.shiz/zusy`). The stock run ended with `privileged_instruction` at `0x402062` after 6 API events; after patches for the earlier junk-API checks, it stops with `invalid_fetch` at `0x44ba4` in a loop of GlobalAddAtomA/GlobalGetAtomNameA calls in its second stage. The TEB.LastErrorValue defect in the same loop is filed separately (see the summary issue). mandiant/speakeasy `b266d38` has the same `GlobalAddAtomA` code (`kernel32.py:8351`) and no GlobalGetAtomName handler.

Sample:
- `8c4e58300d796c50eb082a5bec68d35227380671f198b7c62c3d4aa67969e91c`: Shiz/Simda-style packer, x86 exe. https://www.virustotal.com/gui/file/8c4e58300d796c50eb082a5bec68d35227380671f198b7c62c3d4aa67969e91c

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
`speakeasy/winenv/api/usermode/kernel32.py:8483-8491`:
```python
@apihook("GlobalAddAtomA", argc=1)
def GlobalAddAtomA(self, emu, argv, ctx=api.NO_CONTEXT):
    """
    ATOM GlobalAddAtomA(
        LPCSTR lpString
    );
    """
    # Return a fake ATOM value. ATOMs are 16-bit identifiers.
    return 0x1234
```
The local table is in `AddAtom` (`kernel32.py:6989`), `FindAtom` (`kernel32.py:7010`) and `GetAtomName` (`kernel32.py:7036`), which use `add_local_atom`/`get_local_atom_name`.

Second-stage loop (VirtualAlloc memory at 0x50000):
```
000501ac..0005022a  loop 200 times:
                      a = GlobalAddAtomA(s)
                      GlobalGetAtomNameA(a, s, 11)    ; buffer of 11 chars: the name is truncated
                      edi += TEB.LastErrorValue      ; expects ERROR_MORE_DATA (234) each time
0005022c  lea  edi, [ebp+edi+0x3fca54]
          push edi / ret                  ; correct only if all 200 calls behaved
```
The loop expects a truncated GlobalGetAtomNameA to set `ERROR_MORE_DATA` (234). That expectation comes from the jump arithmetic (200 × 234 gives a valid instruction address, 0x50274); it was not checked on Windows.

## Impact
With an atom-table model (below), the TEB last-error fix and patches for the earlier junk-API checks (the #31 class), the run goes from 6 API events to about 3,500 and a clean ExitProcess with a 240 s per-run limit. It decrypts its RCDATA resource, drops `C:\Windows\apppatch\biltpp.exe`, writes the Winlogon key and probes `\\.\KmxAgent` and `\\.\pipe\acsipc_server`, all of which match the VT sandbox. Without the atom model (TEB fix only), the sum stays wrong and the run still ends at `invalid_fetch 0x44ba4`.

Global atoms are also used for inter-process signalling and for "atom bombing" injection (GlobalAddAtom in the injector, GlobalGetAtomName through an APC in the target), so a real table matters beyond this family.

## Suggested fix
Add a global atom table next to the local one, shared by all emulated processes, and implement GlobalAddAtomA/W, GlobalFindAtomA/W, GlobalGetAtomNameA/W and GlobalDeleteAtom like the local functions: case-insensitive names, atoms from 0xC000, integer atoms `#N`, and a reference count. GlobalGetAtomName copies at most nSize-1 characters plus a terminator, returns the number of characters copied, and sets `ERROR_MORE_DATA` when it truncates (per the sample's arithmetic; to be checked on a reference host).

The tested monkeypatch (API hooks with a dict):
```python
atoms = {}
def gaa(emu, api_name, func, argv):           # GlobalAddAtomA/W
    s = read_string(emu, argv[0], api_name.endswith("W"))
    if not s:
        return 0
    for k, v in atoms.items():
        if v.lower() == s.lower():
            return k
    a = 0xC000 + len(atoms)
    atoms[a] = s
    return a

def gga(emu, api_name, func, argv):           # GlobalGetAtomNameA/W
    atom, buf, n = argv[0] & 0xFFFF, argv[1], argv[2]
    s = atoms.get(atom)
    if s is None or n == 0:
        return 0
    if len(s) > n - 1:
        emu.set_last_error(234)               # ERROR_MORE_DATA
    s = s[: n - 1]
    write_string(emu, buf, s, api_name.endswith("W"))
    return len(s)
```

## Test case
- Sample-based: see the TEB.LastErrorValue issue; both fixes are needed for this sample.
- Synthetic: handler-level test: GlobalAddAtomA("abc") and GlobalAddAtomA("ABC") return the same atom ≥ 0xC000; GlobalAddAtomA("xyz") returns another; GlobalGetAtomNameA(atom, buf, 3) returns 2, writes "ab" and sets last error 234; GlobalFindAtomA("abc") returns the atom; after GlobalDeleteAtom it returns 0.

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
