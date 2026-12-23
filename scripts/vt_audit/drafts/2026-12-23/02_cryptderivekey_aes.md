<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
`CryptDeriveKey` derives only RC4 keys. For every other `ALG_ID` it returns FALSE with `NTE_BAD_ALGID`. On Windows, `CryptDeriveKey(CALG_AES_256)` on a SHA-256 hash in a `PROV_RSA_AES` context succeeds, and the key is the first 32 bytes of the digest. Loaders that keep their payload AES-encrypted with a key derived this way do not decrypt it in speakeasy. The loader in this report ignores the failure, parses the ciphertext as a PE, and faults. The AES cipher itself is already modelled (`CryptoApiKey` decrypts AES-128/192/256 keys imported with `PLAINTEXTKEYBLOB`), so only the key derivation is missing.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample came from the `yara` stratum (crowdsourced YARA `ReflectiveLoader`). The run ended with `invalid_read` at 0x1400017c8 (`movzx eax, word ptr [rax + 0x18]`, address 0xfdaaa0d1) after 101 API events. mandiant/speakeasy master `7006c559` stops at the same place.

Sample:
- `e77a9fed2cbf45b3d4bdd2da15517c195a907f9466d576304707e3769df2c574`: loader with an AES-encrypted reflective DLL, which runs msfvenom x64 shellcode; MinGW, x64 exe. https://www.virustotal.com/gui/file/e77a9fed2cbf45b3d4bdd2da15517c195a907f9466d576304707e3769df2c574

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t e77a9fed...exe --limits-per-run-time 30 -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
`speakeasy/winenv/api/usermode/advapi32.py:1804-1835` (upstream `7006c559`: `advapi32.py:1853`, the same check at line 1868):
```python
@apihook("CryptDeriveKey", argc=5)
def CryptDeriveKey(self, emu, argv, ctx=api.NO_CONTEXT):
    """Derive RC4 keys only."""
    hProv, Algid, hBaseData, dwFlags, phKey = argv
    if Algid != adv32defs.CALG_RC4:
        emu.set_last_error(adv32defs.NTE_BAD_ALGID)
        return 0
```
Guest code (the decrypt helper at 0x140001490 and its caller in `main`):
```
0x140001570: mov  edx, 0x6610                 ; Algid = CALG_AES_256
0x140001578: mov  rax, [rip+0x1ec99]          ; IAT CryptDeriveKey
0x14000157f: call rax
0x140001581: test eax, eax
0x140001588: je   0x140001591                  ; success -> CryptDecrypt at 0x1400015bb
0x14000158a: mov  eax, 0xffffffff              ; speakeasy: fail, return -1
...
0x1400019b4: call 0x140001490                  ; decrypt(blob 0x140004000, 0x16fc0, key, 16); result ignored
0x1400019cd: call 0x140002e88                  ; memmove(0x50000, blob, 0x16fc0)
0x1400019f0: call [VirtualProtect]             ; PAGE_EXECUTE_READ
0x1400017b3: mov  eax, [rax+0x3c]              ; e_lfanew from the ciphertext
0x1400017c8: movzx eax, word ptr [rax+0x18]    ; fault
```
API trace (fork, run 2):
```
advapi32.CryptAcquireContextW phProv=0x13ffc78 | szContainer=0x0 | szProvider=0x0 | dwProvType=0x18 (PROV_RSA_AES) | dwFlags=0xf0000000 -> 0x1
advapi32.CryptCreateHash hProv=0xac | Algid=CALG_SHA_256 | hKey=0x0 | dwFlags=0x0 | phHash=0x13ffc70 -> 0x1
advapi32.CryptHashData hHash=0xb0 | pbData=0x14001afc0 | dwDataLen=0x10 | dwFlags=0x0 -> 0x1
advapi32.CryptDeriveKey hProv=0xac | Algid=0x6610 | hBaseData=0xb0 | dwFlags=0x0 | phKey=0x13ffc68 -> 0x0
msvcrt.memmove =0x50000 | =0x140004000 | =0x16fc0 -> 0x50000
kernel32.VirtualProtect lpAddress=0x50000 | dwSize=0x16fc0 | flNewProtect=PAGE_EXECUTE_READ | ... -> 0x1
```

## Impact
A monkeypatch lets `CryptDeriveKey` accept `CALG_AES_128/192/256`. For a SHA-2 hash it takes the first n bytes of the digest; for other hashes it uses the `ipad`/`opad` construction from the `CryptDeriveKey` documentation.

| | runs | API events | distinct APIs | end |
|---|---|---|---|---|
| before | 3 | 101 | 22 | invalid_read at 0x1400017c8 |
| after | 6 | 173 | 39 | the shellcode thread runs |

After the fix the blob decrypts to a PE, `strstr` finds its `_Z16ReflectiveLoaderv` export, and the inner DLL maps itself (`LoadLibraryA`, `GetProcAddress`, `NtFlushInstructionCache`). It starts a thread that does a second AES-256 `CryptDeriveKey`/`CryptDecrypt`; the plaintext starts with `fc 48 83 e4 f0 e8 c0 00` (msfvenom x64). The shellcode runs in a new thread and calls `WinExec("calc.exe")`, which gives a `process_create` event.

AES-256 keys derived from a SHA-256 password hash are a common CryptoAPI pattern in loaders and ransomware, so this is not specific to one family.

## Suggested fix
In `CryptDeriveKey`, accept `CALG_AES_128`, `CALG_AES_192` and `CALG_AES_256` (and `CALG_3DES` if wanted). If the hash is SHA-2 and long enough, the key is the first n bytes of the digest. Otherwise use the documented construction: 64-byte buffers of 0x36 and 0x5C, XOR the digest into each, hash both, and concatenate. A key length in the upper 16 bits of `dwFlags` that does not match the algorithm fails with `NTE_BAD_FLAGS`. `CryptoApiKey` already decrypts AES, so no cipher work is needed.

## Test case
- Sample-based: run the sample with `--limits-per-run-time 30`; assert that `advapi32.CryptDeriveKey` returns 1 and that the report has `kernel32.WinExec`.
- Synthetic: a small program that hashes a password with SHA-256, derives `CALG_AES_256`, and decrypts a ciphertext that real Windows CryptoAPI produced with the same steps (a reference vector, not one built from the spec). Assert the plaintext.

---
_Generated by [Claude Code](https://claude.ai/code)_

</details>
