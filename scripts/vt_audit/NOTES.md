# Speakeasy × VirusTotal loader audit: research notes

This is the research log of the first audit (batches of 2026-11-08). The weekly procedure is in `README.md`, and this file explains why the tooling looks the way it does. Statements about "monkeypatch" results refer to scratch patches, not to code in the repo.

Goal: a periodic, varied corpus of native Windows loaders/packed samples from VT, to find speakeasy correctness bugs and raise the rate at which the inner payload is recovered — without over-specifying the API surface.

## 1. VT access

- The key is on the `hex_rays` group: Intelligence search (90-day lookback), downloads, retrohunt, livehunt.
- The quota is not a constraint for this audit: millions of lookups and downloads per day. One result page (≤300 files with full attributes) is one search. Plain API calls (file objects, `behaviour_summary`, comments, lookups of extracted payloads) are cheap.
- `threat_severity`, `behaviour_calls:` and `have:payloads_extracted` are **not** usable as search modifiers. `behaviour_injected_processes:*` matches everything, so name the processes.

## 2. Selection signals (verified against the API)

| signal | how | notes |
|---|---|---|
| sandbox injection | `behaviour_injected_processes:<exe>` (exact name, e.g. explorer.exe, svchost.exe, regasm.exe, msbuild.exe); `attack_technique:T1055.012` (hollowing) | `behaviour_injected_processes:*` matches everything (useless); per-target names are small but high value (82/week); T1055.012 ≈2.2k/week. `attack_technique:T1055` alone is noisy: CAPA static signatures also emit it (70k/week) |
| sigma | `sigma_rule:*process_injection*` | ≈2.8k/week |
| crowdsourced YARA | `crowdsourced_yara_rule:*loader*`, `*shellcode*` (case-sensitive wildcard) | rule names also give a family label that does not come from AV labels or Backscatter |
| comments | `comment:loader OR comment:crypter OR comment:injector OR comment:shellcode` | VMRay posts "Threat Name: …" comments, which are another independent family label (`/files/{id}/comments`, free) |
| sandbox tags | `tag:detect-debug-environment`, `tag:long-sleeps`, `tag:checks-user-input` | anti-analysis: these are the samples most likely to expose emulator tells |
| malware config | `have:malware_config`, `malware_config:<family>` | Backscatter (Mandiant), see bias below; **cap at ≤25% of a run** |
| packers | `detectiteasy:<name>`, `packer:<name>` | classic compressors, protectors |
| score | `p:`, plus client-side `threat_severity.threat_severity_level`, `sandbox_verdicts`, `unique_sources` | `threat_severity:` and `threat_severity_level:` are **not** search prefixes, so rank pages client side |
| not usable | `behaviour_calls:` (invalid prefix), `have:payloads_extracted` (not allowed), `threat_severity*:` | — |

`collect.py` implements this (it was `collect2.py` in the first audit):
- Strata: `sbx-inject` 25%, `yara-loader` 20%, `comment` 15%, `evasion` 15%, `unlabeled-packed` 25%. All of them use `NOT have:malware_config`. `unlabeled-packed` is `p:15+` plus a client-side "looks packed" check (section entropy ≥7.2, ≤15 imports, or non-standard section names). It is the least labeler-biased population.
- In each page, candidates are ranked by an **interest score** built from free attributes: anti-analysis tags, YARA hits, HIGH severity, ≥2 sandbox verdicts, prevalence, and packed look.
- The shortlist is then checked against `behaviour_summary` (free):
  - +2 if the sandbox saw injection or extracted payloads;
  - +1 if `calls_highlighted` has memory-manipulation APIs (VirtualAlloc/Protect, WriteProcessMemory, NtMapViewOfSection, SetThreadContext, QueueUserAPC, …);
  - +1 if the sandbox recorded IOCs that the oracle can check;
  - **rejected** when the sandbox reveals an interpreter or SFX that DIE missed (mutex `AHK Keybd`, `RarSFX`, `_MEI`, `is-*.tmp`, `ns*.tmp`, AutoIt).
- The merged `collect.py` caps config strata at 25% and gives 15% to classic packers and protectors together; the rest goes to the independent strata.

### Dedup lessons

- AV labels are unreliable family keys. `dfjp`, `bypassuac` and `phantomdriver` are one builder: identical decrypted stub+UPX payload in the heap, and two of them share an imphash. Cap per **imphash** and per VT **vhash** as well as per family, and prefer YARA/config/VMRay names over AV labels.
- Filter `virus.*` labels (Jeefo slipped through), and native CLR hosts (`mscoree.CLRCreateInstance`): those are .NET payloads, which are out of scope.

## 3. Oracle: three independent sources + emulator-internal evidence

The emulator dumps every non-system region (heap and stack included). A sample counts as **PAYLOAD** if any of these fire:

1. **backscatter**: a Backscatter config indicator (C2, mutex, campaign id, …) that is *not* in the file bytes appears in emulated memory or API arguments. Schema tokens (`PLAINTEXT`, `HKEY_*`) are ignored.
2. **sandbox_ioc** (independent of Mandiant): hidden sandbox IOCs from `behaviour_summary`: `mutexes_created`, `memory_pattern_domains/urls/ips`, `dns_lookups`, `http_conversations`. Generic noise is removed with a static list (OS/CA/CDN domains, CTF/MSCTF/ZonesCache mutexes, …) plus any indicator seen in ≥3 different families of the batch.
3. **sandbox_payload** (independent of Mandiant): `payloads_extracted` sha256 values (mostly CAPE) are looked up on VT (free). A match is an exact sha256 of a memory buffer, or the md5 of a payload section found at a candidate image base in emulated memory. Sections that are also in the file bytes don't count: Themida/VMProtect leave `.rsrc` untouched, which gave false matches before this filter.
4. **intrinsic** (no labeler at all): a carved PE that is not in the file in plain form, or, for classic packers, the image rebuilt in place (>50% of section bytes changed).

### Bias check (Backscatter vs the rest)

| run | strata | PAYLOAD | oracles that fired | Backscatter-only |
|---|---|---|---|---|
| 1 | config-heavy (40) | 17 (43%) | backscatter 8, intrinsic 10, sandbox_ioc 6, sandbox_payload 2 | 4 |
| 2 | no Backscatter (29) | 11 (38%; 9 distinct builders) | intrinsic 6, sandbox_ioc 4, sandbox_payload 2 | 0 |

How the runs ended:
- Run 1: clean 15, timeout 8, max_api_count 6, invalid fetch/read 8.
- Run 2: **max_api_count 9**, invalid_read 5, unsupported_api 3, timeout 3.

The non-Backscatter population fails differently: more loops and junk-API hammering, more CRT gaps. A Backscatter-only corpus would under-sample exactly these failures.

## 4. Speakeasy behaviours that surprised us: needed options / fixes

1. **`snapshot_memory_regions` always skips heap and stack.** `EXCLUDED_TAG_PREFIXES = ("emu.stack", "api.heap", "emu.process_heap")` at `speakeasy/windows/win32.py:696`, with no option. Crypters often decrypt into `HeapAlloc` buffers. In these runs the decrypted PEs of prochijack, Trik/Xylonite, dfjp/bypassuac/phantomdriver and `foreign` were **only** in the heap, so the stock CLI output would not show them. → Option: `snapshot_memory_regions: {none, non_heap, all}`, or coalesce heap blocks into one region per heap.
2. **The in-memory string scan skips the sample's own image.** `get_mem_strings` scans only `emu.stack*` and `api*` tags (`speakeasy/binemu.py:785`). Strings that in-place unpackers write into the image are missing from `strings.in_memory`. Found only in the rewritten image:
- Padodor and Darkmoss C2s;
- Spectre's `rainmeter.co`;
- the UPX-packed Draftor's ESET-named mutex and `bbs.vc52.cn`. → Scan image regions whose bytes changed since load, or add an option for it.
3. **Snapshots exist only at the end of a run.** There is no capture when dynamic code first executes, so sleep-obfuscation (Havoc/Ekko-style re-encryption), `VirtualFree`, or overwrites hide the payload. `keep_memory_on_free` helps only with frees. → Option: `dynamic_code_segments[*].data_ref` = region bytes at first execution.
4. **Child-process emulation covers only `CreateProcess*`.** `child=True` is passed only at `kernel32.py:1131`, so `WinExec`, `ShellExecute(Ex)` and `CreateProcessAsUser` processes never run with `--emulate-children`. Separately, **ShellExecute joins `lpDirectory` onto an absolute `lpFile`** (`shell32.py:208`), giving `C:\Windows\temp\\C:\Windows\temp\hasfj.exe`; the command line also drops the program path. With both fixed (monkeypatch), Upatre's dropped second stage ran. No option is needed, these are bugs.
5. **Signature-fallback calls are not marked in the report.** You only see them with `--verbose` ("no handler for"). To decide which handlers are worth adding without over-specifying, the report should carry a per-event flag (e.g. `handler: "signature"`). Then a batch can rank fallback APIs by how often they come right before a crash or loop.
6. **Exports run with fake arguments under `all_entrypoints`.** For reflective-loader DLLs (Cobalt Strike, Gandcrab `ReflectiveLoader` exports), this produces garbage crashes inside API traps (`invalid_read` at the trap address 0xf000ed00). → Skip known loader exports, or record export runs as "synthetic" so triage can ignore them.
7. **Cross-process `mem_write` events keep only the first 1 KB** (`profiler.py:541`). The target process memory is in the dumps, so this matters only for report-only consumers.
8. **Unicorn 2.1.4 has no AVX** (CPUID does not advertise it, and `vmovups ymm` is invalid). Binaries built with `/arch:AVX*` die at the first AVX instruction (the `stealer` DLL). Nothing to fix in speakeasy beyond reporting it as a distinct stop reason, but count it per batch.

## 5. Harness

See `README.md`. `collect.py` merges the first two collectors (config/packer/protector, and behaviour/YARA/comment/evasion/unlabeled). `run_audit.sh` runs the whole batch, and `triage.py` groups the stops.

## 6. Root causes found so far (each fix tested by monkeypatch; the repo is unchanged)

Scripts are in `investigate/api/`.

| sample | stop | root cause | class | fix tested → result |
|---|---|---|---|---|
| Lumma crypter `edfd278e` | `invalid_fetch` @0 | `RegEnumValueA` runs from its signature. Its out-param zero-fill trusts the guest's `*lpcchValueName` = 0x8488840 (capped at `MAX_OUT_ZERO_FILL`=0x10000, `winemu.py:2846-2870`) and zeroes 0x40a028–0x41a028. That range includes the **read-only IAT**, because `mem_write` ignores page protection. Also, the NULL `hKey` should fail with ERROR_INVALID_HANDLE, but the fallback returns success, which flips an opaque predicate. | **bug** (signature fallback) | zero-fill only inside guest-writable pages, cap 0x1000, and NULL required handle → type's error value: real path taken, then a CPU-bound decrypt loop (30 s limit) |
| Metasploit x64 `81bc054d` | clean exit, no payload | shellcode is decrypted (BCryptDecrypt) into a section view and started via `CreateTimerQueueTimer` + `SleepEx(INFINITE, TRUE)`. The timer runs from its signature, so the callback never runs | missing execution primitive | queue the callback as a run → payload runs: ws2_32, `connect 192.168.126.131:4444`, `CreateProcessA("cmd")` |
| DarkComet `630a568a` | `unsupported_api shfolder.SHGetFolderPathA` | no shfolder export manifest and no `DLL_HOSTS` alias, although forwarders work when a manifest declares them | module alias gap | `shfolder→shell32` alias → RAT main logic: mutex, C2 `kfwrflcknt.localto.net:3147`, threads, message loop |
| ScreenConnect launcher `a24904e7` | `invalid_fetch` @0 | `LoadLibraryA("dfshim")` returns 0 (a DLL with no manifest fails unless `modules_always_exist`), and the sample doesn't check for NULL | environment | `modules_always_exist` + `functions_always_exist` → `ShOpenVerbApplicationW` called with the ClickOnce payload URL, clean exit |
| Vidar x64 `343b4ff8` | `invalid_read` | the TLS callback maps `C:\Windows\system32\ntdll.dll` from disk to parse its exports, but configured module files have **empty content** (`fileman.py:526`), so the view is zeros. Also, user-mode `NtProtectVirtualMemory` resolves to the kernel `ZwProtectVirtualMemory` handler, which **does nothing** (no protection change, no OldProtect). Next: direct `syscall`s with SSNs extracted from the decoy stubs (which have no `mov eax, SSN`), and speakeasy treats `syscall` as a no-op | bugs + missing model | decoy image as file content + real Nt* virtual-memory calls → TLS callback completes; stops next on direct syscalls |

### Callback-execution primitives (survey)

- **Run the callback:** CreateThread/RemoteThread/NtCreateThreadEx, QueueUserAPC, EnumWindows, CallWindowProc, CreateWindowEx, DialogBoxParam, EnumResource*, InitOnceExecuteOnce, StartServiceCtrlDispatcher, qsort.
- **Only through the message loop:** SetTimer.
- **Handler exists but never calls the callback:** SetWaitableTimer, EnumDisplayMonitors, SetWindowsHookEx.
- **Signature only, callback never runs (~60 APIs):** the timer queue, the thread pool (Tp*/Rtl*), RegisterWaitForSingleObject, QueueUserWorkItem, NtQueueApcThread, fibers, EnumSystemLocales/CodePages/Calendar/Date/UILanguages/Geo, EnumChildWindows/ThreadWindows/Desktops, CertEnumSystemStore, CryptEnumOIDInfo, EnumFonts*, EnumObjects, LineDDA, GrayString, CopyFileEx/progress routines, ReadFileEx/WriteFileEx, SymEnum*, timeSetEvent, …
- **Unsupported:** EtwpCreateEtwThread, RtlUserFiberStart, shell32.SHCreateThread.

**Proposal (avoids over-specifying):** one declarative table, `(dll, name) → (callback arg index, arg template, sync|queued)`, applied in the signature fallback. Synchronous enumerators call the callback once; asynchronous primitives queue a run. An alertable or infinite wait should also yield to queued runs, not only ExitProcess.

### Fixes ranked by leverage

1. **Harden the signature fallback:**
   - never zero-fill non-writable pages, and use a small cap;
   - a NULL required handle fails with the type's error value.
2. **Callback table** in the signature fallback.
3. **User-mode `Nt{Protect,Query,Allocate}VirtualMemory`** backed by the kernel32 memory core; fix the no-op `ZwProtectVirtualMemory`.
4. **Forwarder-only manifests for shim DLLs** (shfolder→shell32, icmp→iphlpapi, security→secur32, …), plus a list of known System32 DLLs so that `LoadLibrary` of a common DLL succeeds.
5. **Decoy system-DLL file bytes, plus syscall stubs with real SSNs** (`mov r10,rcx; mov eax,SSN; syscall`), with the `syscall` instruction routed by SSN to the handler. This covers Hell's Gate, SysWhispers and VMProtect.

### Loader / memory-protection cases (`investigate/loader/`)

| sample | stop | root cause | class | fix tested → result |
|---|---|---|---|---|
| VMProtect x64 `e3b0ce16` | `invalid_protect_write` | VMProtect calls `ZwProtectVirtualMemory(RWX)` on each packed section, but user-mode Zw* calls route to the **kernel stub** (`api_resolution.py:116` → `kernelmode/ntoskrnl.py:1280`), which returns success and changes nothing. The decompression write faults, and its handler is still-packed code, so it faults again; that second fault is the reported error | **bug** (core memory API) | protect through a shared VirtualProtect helper → decompression runs. The next stop is `ZwQuerySystemInformation(SystemBasicInformation)` = 0xC0000003, then VMProtect's `ExitProcess(0xdeadc0de)`. With both fixed: 343 APIs, the run reaches the original entry point, then the payload deletes its own file |
| VMProtect x64 `9b02b8a6` | timeout | its file integrity check maps and checksums its own file, which takes ~23 s; the 30 s/run limit expires (not a hang). Next comes the same ZwProtect gap | time budget + same bug | 120 s budget → passes the check |
| "MPRESS" Upatre `8ea868d0` | `invalid_protect_write` | the file is a broken **unpacked dump**: the merged section has no write flag and the entry point is the original WinMain. Windows would crash the same way | bad input | forcing rwx → 21 APIs and its window is created. Separate gap: **`PostMessage` is a no-op** (`user32.py:835`), so BM_CLICK never reaches the window procedure where the payload is |
| Cobalt Strike DLL `b02ae11e` | `invalid_fetch` 0x5b000000 | the file contents are shifted 0xC00 from the section table, so the import, export and load-config directories land on garbage. Windows would refuse to load it; speakeasy skips the bad import descriptors with only a warning (`loaders.py:386`) and runs DllMain anyway | bad input / triage gap | none; record skipped descriptors as `invalid_image` problems so triage can drop these files |

Two of these four are bad inputs, not emulator bugs. Corpus triage should mark them: entry point == original WinMain in an "MPRESS" section, or descriptors that don't parse. The collector could also look for VT `tag:invalid-rich-pe-linker-version`-style signals or a large mismatch between section table and content, but the cheapest place to catch them is a speakeasy `invalid_image` problem.

### Loops / early exits (`investigate/loops/`)

Each case pairs a deliberate anti-emulation trick with a speakeasy bug or a missing model that stops it from getting past the trick.

| sample | stop | root cause | fixes tested → result |
|---|---|---|---|
| SmokeLoader crypter `f519e814` | max_api_count | fixed-count junk loops: 5M, 8M and 404M iterations, plus about 21k junk API calls. The idle deferred-work **code hook is only flagged off, never removed** (`windows/winemu.py:499-508`, `common.py:100-103`), so every instruction still pays a Python callback. After that, stage 2 needs **PostMessage → GetMessage** (PostMessage is a stub, `user32.py:835`) | api_hammering + hook removal + a message queue → **full process hollowing** (CreateProcess suspended, VirtualAllocEx, NtWriteVirtualMemory, Set/GetThreadContext, ResumeThread), and the injected stage runs until `CreateFileMappingW(SEC_IMAGE)` on ntdll |
| Pony `d78223eb` | max_api_count | `GetTickCount() % 10 == 5` timing loop: the tick advances by a **fixed +20** from 86,400,000, so the remainder is always 0 (`kernel32.py:2796`). Then 19M GetTickCount calls of API hammering through `call rel32` → `jmp [IAT]` thunks, which **`hammer.py` cannot patch** (only `call [mem]`/`call reg`), plus one log line per call | 64 Hz tick granularity + an `E8` patch in hammer.py → Pony main in 3 s; the next stop is CreateStreamOnHGlobal returning S_OK with no IStream |
| Remus x64 `0d82bc8e` | 3 APIs, then exit | **Hell's Gate**: no `4C 8B D1 B8 <SSN>` in the decoy ntdll stubs (`api_image.py:41`), and guest `syscall` is a no-op. Then a "cancel the run" `NtRaiseHardError` prompt, then **CPUID anti-VM**: Unicorn sets the hypervisor bit (CPUID.1:ECX bit 31) and leaf 0x40000000 is all zeros | syscall stubs with SSNs + SSN dispatch, NtRaiseHardError → OK, NtCreateSemaphore, a CPUID hook that clears bit 31 → 3 → 71 APIs: WMI queries, host recon, then NtOpenKeyEx returns handle 0 |
| Havoc demon DLL `0a7df3f6` | timeout in DllMain | its SSN/gadget scanner has no length limit and spins through the decoy ntdll. Then SharedSleep busy-waits on **KUSER_SHARED_DATA.SystemTime, which is never updated** (`winemu.py:956-985`) | syscall stubs + KUSER_SHARED_DATA kept in sync → 13 → 12,923 APIs: indirect syscalls, recon, **WinHTTP check-in POST to https://146.70.113.188:443/** (the Backscatter C2), then sleep/retry cycles |
| Raccoon/RecordBreaker Delphi `2a2853d5` | max_api_count | 64M×2 junk DeleteDC(0)/GetDlgCtrlID(0) loops through `E8` thunks (hammer gap). Then: WM_CREATE goes to the **stale class wndproc** after VCL subclasses during WM_NCCREATE (`user32.py:588`, same in UpdateWindow); no GetClassInfoA handler; **FindResource matches the type case-sensitively** (`kernel32.py:384`); **GetDlgCtrlID always returns 1** (`user32.py:1702`), and that value feeds the payload decryption key | all fixed → resource GGGR decrypted into RWX memory, shellcode maps **Raccoon v2 over its own image** (stealer strings "Login Data", "wallet.dat", …), then a crash entering the remapped image |

## 7. Merged fix list, by leverage

Every item below was tested by monkeypatch on at least one real sample.

1. **Direct and indirect syscalls.** ntdll Nt*/Zw* decoy stubs should carry a real prologue (`4C 8B D1 B8 <SSN> … 0F 05 C3`), and the `syscall` instruction should dispatch by SSN to the Nt handler. Also serve decoy DLL bytes as the file content of `C:\Windows\system32\*.dll`. *(Remus, Havoc, Vidar, VMProtect; Hell's Gate/SysWhispers-style loaders in general.)*
2. **Real user-mode `Nt/Zw{Protect,Query,Allocate}VirtualMemory`** through one helper shared with VirtualProtect/VirtualAlloc; the current Zw kernel stub does nothing. Add `SystemBasicInformation`. *(VMProtect ×2, Vidar.)*
3. **Harden the signature fallback:** zero-fill only writable pages, a small cap, and a NULL required handle fails. *(Lumma.)*
4. **Callback table in the signature fallback** (~60 APIs: timer queues, thread pool, APC, fibers, Enum*), and alertable/infinite waits yield to queued runs. *(Metasploit x64.)*
5. **Clock realism:** GetTickCount with 15.6 ms granularity tied to the emulated clock; KUSER_SHARED_DATA InterruptTime/SystemTime/TickCount kept in sync. *(Pony, Havoc.)*
6. **API hammering and speed:**
   - `hammer.py` should patch `call rel32` (E8) and x64 call sites and log once per site;
   - remove the idle deferred-work code hook from Unicorn instead of flagging it off.
   *(SmokeLoader, Pony, Raccoon.)*
7. **CPUID:** a default hook that clears the hypervisor bit, so the CPU looks like bare metal; report AVX as a distinct stop reason. *(Remus; AVX-built stealer.)*
8. **User32 message and window model:**
   - PostMessage/PostThreadMessage/PostQuitMessage queue messages, and GetMessage delivers them;
   - WM_CREATE and UpdateWindow use the current wndproc;
   - add GetClassInfo;
   - GetDlgCtrlID(NULL) = 0.
   *(SmokeLoader, Raccoon, Upatre/MPRESS dump.)*
9. **Process creation:** `child=True` for WinExec/ShellExecute(Ex)/CreateProcessAsUser, and the ShellExecute path join. *(Upatre.)*
10. **Module resolution:** forwarder-only manifests for shim DLLs (shfolder→shell32, …), and a list of known System32 DLLs. *(DarkComet, ScreenConnect.)*
11. **Small models:**
    - NtRaiseHardError (answer OK), NtCreateSemaphore, NtOpenKeyEx;
    - CreateStreamOnHGlobal/IStream;
    - case-insensitive FindResource types;
    - `CreateFileMapping(SEC_IMAGE)` on system DLLs.
12. **Report/triage options:**
    - heap in snapshots, and the image in the in-memory string scan;
    - a snapshot of dynamic code at first execution;
    - a per-event signature-fallback flag;
    - `invalid_image` for skipped descriptors;
    - mark synthetic export runs.

Items 1, 5 and 7 are the anti-emulation "tells" that recur across unrelated families. Items 2–4 are correctness bugs. None of them needs per-family handlers, which fits the goal of not over-specifying the API surface.

## 8. Periodic assessment

See `README.md`. Decision (2026-11-09): no regression re-runs for now. Each week tests only new files seen in the wild, and `seen.txt` prevents repeats.

## 9. Filed issues (williballenthin/speakeasy, label `vt-audit`; mirrored upstream as mandiant/speakeasy #565–#594)

- #21 — snapshot_memory_regions never captures heap memory, so payloads that loaders unpack into HeapAlloc buffers are missing from the report
- #22 — strings.in_memory does not scan the sample's own image, so strings that in-place unpackers write are missing
- #23 — Dynamic code regions are only captured at the end of the run, after multi-stage unpackers have overwritten them
- #24 — The report does not show which API calls ran from a signature instead of a handler
- #25 — all_entrypoints runs a ReflectiveLoader export on the mapped image, which always crashes; running it from raw file bytes works
- #26 — AVX instructions end the run as a generic invalid_instruction; report unsupported CPU features as their own stop reason
- #27 — --emulate-children ignores processes started with ShellExecute(Ex), WinExec and CreateProcessAsUser
- #28 — ShellExecute prepends lpDirectory to an absolute lpFile, giving paths like C:\Windows\temp\\C:\Windows\temp\x.exe
- #29 — Runs stop on unsupported CRT and PSAPI imports: _create_locale, _Thrd_detach, EnumDeviceDrivers
- #30 — Signature fallback zero-fills an Out buffer with a guest-supplied size of up to 64 KiB, writes through read-only pages and wipes the IAT
- #31 — A signature-only API called with a NULL required handle returns success, so opaque predicates that rely on the failure take the wrong branch
- #32 — CreateTimerQueueTimer and about 60 other callback APIs run from a signature and never call the callback, so callback-launched shellcode never runs
- #33 — Imports from forwarder-only shim DLLs such as shfolder.dll are "unsupported" even though the target handler exists (shfolder!SHGetFolderPathA -> shell32)
- #34 — Enhancement: LoadLibrary returns NULL for standard System32 DLLs that Speakeasy does not model (dfshim.dll), so launchers call a NULL function pointer
- #35 — Configured system DLL files are empty on the emulated disk, so mapping C:\Windows\system32\ntdll.dll from disk yields zeros
- #36 — ntdll Nt/ZwProtectVirtualMemory in user mode resolves to the ntoskrnl stub, which returns STATUS_SUCCESS but changes no page protection
- #37 — ZwQuerySystemInformation returns STATUS_INVALID_INFO_CLASS for SystemBasicInformation (class 0), so VMProtect stops with a hard error and ExitProcess(0xdeadc0de)
- #38 — Malformed import descriptors are only logged, not reported as invalid_image, so speakeasy runs DllMain of a DLL that Windows would refuse to load
- #39 — Enhancement (low priority): add an optional analysis mode that maps the input image RWX, for unpacked memory dumps whose section headers lost the write bit
- #40 — Direct and indirect syscalls fail: the decoy ntdll stubs have no `mov r10, rcx; mov eax, SSN` prologue, and a guest `syscall` instruction does nothing
- #41 — KUSER_SHARED_DATA time fields never advance, so busy-waits on SystemTime spin forever
- #42 — GetTickCount always advances by exactly 20 ms, so `GetTickCount() % 10` never changes and a modulo wait loop never ends
- #43 — CPUID reports "hypervisor present" (leaf 1 ECX bit 31) but leaf 0x40000000 returns zeros, which trips VM checks
- #44 — API hammering mitigation cannot patch `call rel32` sites (calls through `jmp [IAT]` thunks), and it logs on every call after the threshold
- #45 — The deferred-work code hook stays registered in Unicorn after it is disabled, so every guest instruction can pay for a Python callback
- #46 — PostMessage and PostThreadMessage do not queue the message, so GetMessage never returns it
- #47 — WM_CREATE and UpdateWindow use the class window procedure captured before WM_NCCREATE, which ignores a window subclassed with SetWindowLong(GWL_WNDPROC)
- #48 — GetDlgCtrlID always returns 1, also for a NULL window
- #49 — FindResource compares string resource types case-sensitively, so a "gggr" lookup misses a "GGGR" resource
- #50 — Missing API models that report success but leave the out-parameter zero: NtRaiseHardError, NtCreateSemaphore, NtOpenKeyEx, CreateStreamOnHGlobal

## 10. Run 2026-11-09 (master `588cb575`)

Fork #21–#50 were moved upstream on 2026-11-09 (open there as mandiant/speakeasy #565–#594, fork #N = upstream #N+544); the fork copies are closed "not planned", which does not mean fixed. Treat them as open upstream issues.

Filed as summary #51 with sub-issues #52–#62 (all confirmed by monkeypatch). The scheduled session itself could not file them: it had no GitHub MCP tools and no push access to the fork (git proxy 403), so the drafts and the branch commits were published from another session. A scheduled task needs the fork attached as a source with push access.

| sample | issue | root cause |
|---|---|---|
| xworm `f28f53b5` | #52 | waits on a thread handle return WAIT_OBJECT_0 before the thread runs; the worker runs after ExitProcess |
| respawner `b99b85e7` | #53 | the child loop in `run_module` ignores `max_total_time` (harness 300 s kill) |
| dacic `bd058498` | #54 | VirtualAlloc(Ex) with lpAddress returns another address; PEB.ImageBaseAddress 0 for file-backed children |
| BlackMatter `60b94ca5` | #55 | KUSER_SHARED_DATA.NtSystemRoot empty; FindFirstFile does not list configured modules |
| Cobalt Strike `d522cbbd` | #56 | named-pipe client is the `\\.\pipe*` stager.bin file; ReadFile never blocks |
| tedy `2e8c63ab` | #57 | ExitProcess does not close the process's handles; named mutexes outlive it |
| Donut .cpl `8507f3fa` | #58 | CPlApplet export run gets placeholder args instead of CPL_INIT |
| Snowhush `ec806791` | #59 | SHGetKnownFolderPath knows 16 GUIDs; combase has no ole32 alias (#577 class) |
| blackmoon `d56f664c` | #60, #61 | input path without extension → no '.' in GetModuleFileName (MFC crash); child: VirtualProtect size 0 → UC_ERR_ARG |
| injector `62c31f3e` | #62 | run at a synthetic decoy child's MZ header; `get_module_from_addr` inclusive end |

Corrections: the VMProtect "time budget" cases (9b02b8a6 here, e3136233/cddb73e9 this run) are upstream #589 overhead, not a slow check. New #594-class members: CryptBinaryToString, BCryptCreateHash, EnumDisplaySettings. #585 also breaks string keys derived from InterruptTime deltas (StoneDrill). FreshyCalls-style resolvers jump to `Zw* stub + 8` (#584 fix must keep +8 valid).

Tooling: `analyze.py` needed Python 3.12 for an f-string (the venv is 3.11); fixed. A hard-timeout kill is now `first_error: harness_timeout`. The report collapses identical consecutive API events, so "41 APIs + max_api_count" can be ~20k calls of one API.

## 11. Run 2026-11-11 (master `588cb575`, same commit as the 2026-11-09 run)

The fork's master was 55 commits behind mandiant/speakeasy master `3d1629b`, which already fixes most of the 2026-11-09 findings (#574, #577, #573, #580, #589, #585, …). The whole batch was re-run on upstream to separate stops that upstream has already fixed (now `compare.sh`). Several upstream copies were closed "completed" but declined in a comment (#575: "too specific"; #594 closed with no handler added), so check the comments before calling an upstream issue fixed.

Filed as summary #63 with sub-issues #64–#73 (all confirmed by monkeypatch):

| sample | issue | root cause |
|---|---|---|
| AdaptixC2 loader `f77b051d` | #64 | TlsSetValue never writes TEB.TlsSlots; x64 TEB is mapped as 1 page and gs:[0x1480] lands in the PEB |
| hzlvlvv `67079b8b` | #65 | VirtualProtect old protection and new `mm.prot` are per MemMap, not per page |
| Phorpiex/Trik `b9c5a268` | #66 | GetFileAttributes counts by_ext/default handlers as existing files (`.txt`/`.exe` markers) |
| Vertex RAT `e2acc195` | #67 | wsock32 ordinal imports bound with ws2_32 ordinal numbers |
| Cobalt Strike ghosting `8d2d1a8a` | #68 | NtCreateSection ignores SEC_IMAGE; NtMapViewOfSection with *Base maps nothing |
| Themida `ae12d97a` | #69 | RtlGetNativeSystemInformation not aliased to ZwQuerySystemInformation → "kernel debugger present" |
| APC injector `121a5fe3` | #70 | default command line `svchost.exe myarg1 myarg2` → argc 3 |
| Impolice ransomware `29c9a86b` | #71 | run-to-completion FIFO threads; burner threads use up max_total_time |
| Remus `077188a9`, `dfdc6109`, `a028c5d3` | #72 | fallback leaves GetLastInputInfo / GetThreadPreferredUILanguages / GetPrivateProfile* results unwritten |
| VMProtect `93811dad`, `2a0792e2` | #73 | upstream-only: call-site block hook (a01d430) costs a Python call per block |

Lessons:
- #52/#618 (no yielding on waits) showed up in 4 samples via new triggers: event waits in MFC `CWinThread::CreateThread`, `WaitForSingleObjectEx`, and an empty `GetMessage`. It also matters because each run reuses the zeroed shared stack, so a deferred thread loses data passed by pointer into the creator's stack.
- Bad inputs this week: a memory dump with stale heap pointers in `.data`, and a file with a zeroed import directory. Neither is worth filing.
- `unhandled_interrupt` with a `push` instruction is `int 0x29` (`__fastfail`); the reported pc is the next instruction.

## 12. Run 2026-11-18 (master `588cb575`, unchanged; compared with mandiant/speakeasy `df05a906`)

Filed as summary #75 with sub-issues #76–#78 (all confirmed by monkeypatch; the same stop on upstream):

| sample | issue | root cause |
|---|---|---|
| kerneldrutil `33959ce2` | #76 | `RtlImageNtHeader` has no handler; the fallback returns NULL for the pointer |
| exeheaderl `ca366a12` | #77 | `CheckRemoteDebuggerPresent` ignores hProcess, succeeds for NULL (anti-emulation gate) |
| chromelevator `f19e34cf` | #78 | fallback `GetTopWindow`/`GetWindow` mint a new HWND per call, the window walk never ends |

Evidence comments: #66 (new Trik/Xylonite variant reaches its C2 download with the fix), #73 (7 samples time out with 0–1 APIs on upstream; ulise 3 s on the fork vs 35 s on upstream, not caused by `dynamic_code_contents`).

Lessons:
- **Harness bug fixed:** samples were loaded under a bare sha256 with no extension. MFC/Delphi startup (`strrchr(path, '.')`) then crashes; upstream declined to handle it (fork #60, "the caller's job"). `run_one.py` now copies the sample to `<out>/input/<sha>.<exe|dll|sys>`. Loading from the samples directory also mounted every other sample of the batch into the guest's current directory. farfli: 233 APIs → 4,608 APIs and PAYLOAD.
- mandiant/speakeasy master is speakeasy 2.0: a nested strict config (`limits.per_run_time`, `memory.accesses`, `runs.children`, ...) and a report with `runs` instead of `entry_points` and renamed error types (`api_call_limit`, `per_run_time_limit`, `api_loop_limit`). `run_one.py` and `analyze.py` handle both.
- Upstream with `memory.accesses` off still counts every instruction while `memory.dynamic_code_contents` is on (documented); turn it off for speed comparisons. Upstream's `api_loop_limit` (5000 calls with no new call site, #644) cuts finite junk-API delay loops (androm); that is an accepted trade-off upstream.
- Bad inputs this week: two memory dumps (stale 0x7ffd... pointers in `.data`; a stale `__pioinfo`), an import directory RVA outside the image, an entry point mid-instruction. Signs of a dump: raw offset == RVA and raw size == virtual size for every section.
- FreshyCalls-style `Zw* stub + 8` (Meterpreter ReflectiveLoader) seen again; with a +8 redirect the raw-bytes export run maps the whole payload (#584).

## 13. Run 2026-11-27 (master `588cb575`, unchanged; compared with mandiant/speakeasy `34b45ebc`)

The scheduled run of 2026-11-25 could not select samples: the key had no Intelligence search or download quota left, and its monthly API quota was used up, so the first search returned a bare `ForbiddenError`. `collect.py` now runs a quota preflight. The quota can be granted to the user or inherited from the `hex_rays` group (2026-11-27: user 0, group 2000), and either one is enough. The batch was re-run on 2026-11-27 with the window 2026-11-20..2026-11-27.

Filed as summary #79 with sub-issues #80–#82 (all confirmed by monkeypatch; the root cause is in the same code upstream):

| sample | issue | root cause |
|---|---|---|
| gandcrab-labelled USB backdoor `f823e7ef`, mikey `75af1c18` | #80 | `_lookup_api_declaration` tries only `normalize_dll_name` (the first DLL_HOSTS host), so kernelbase never falls back to kernel32 declarations: 544 exports are `unsupported_api` (fork) or hit the 4-arg stub (upstream `apis.stubs`) |
| cryptowall `e2f75999` | #81 | `ZwAllocateVirtualMemory` drops `*BaseAddress` and always succeeds; the loop needs STATUS_CONFLICTING_ADDRESSES (0xC0000018) when it reserves its own image base |
| zenpak `d3956294` | #82 | `open_process` searches `processes` only, not `child_processes`: OpenProcess(child pid) fails |

Lessons:
- Upstream defaults `apis.stubs` (and `modules.stubs`) to on. A missing declaration therefore no longer stops a run there; it gets a stdcall stub with 4 arguments, which silently corrupts the x86 stack for other arities. When upstream "gets past" a fork `unsupported_api`, check the argc of the stubbed events before you call the stop fixed upstream (remcos/arkmblk `msvcp` imports look like this, unanalysed).
- The fork's timeouts are often #45 (upstream #589, fixed upstream): zenpak's 28e9-instruction delay loop runs at about 4M instructions/s on the fork and about 500–700M/s with the hook removed. Upstream's 30 s per-run limit is still too short for it (about 38 s).
- `FlsGetValue2` as last_api in triage is a red herring: it is called by the CRT exception filter after the fault.
- Metasploit metsrv's ReflectiveLoader resolves SSNs by sorting the `Zw*` exports by address and calls `export + 8` (#584).
- Bad inputs this week: an import directory past SizeOfImage with stale absolute IAT pointers, an entry point in the middle of an instruction, and a file infector (fujack) that the `virus.*` filter missed.
- Side observations, not filed: `gethostbyname` of an IP literal returns the configured default address; `ZwResumeProcess` has no handler.

## 14. Run 2026-12-02 (master `34b45ebc`; compared with mandiant/speakeasy `b266d38`)

The fork's `master` was reset to an earlier mandiant/speakeasy master (`34b45ebc`, speakeasy 2.0). Upstream `b266d38` is 12 commits ahead with the fixes for #80 to #84. The two checkouts gave the same outcome for all 60 samples.

Filed as summary #85 with sub-issues #86 to #89 (all confirmed by monkeypatch; the same code is upstream):

| sample | issue | root cause |
|---|---|---|
| tofsee `fbf9f424` | #86 | `RegEnumValueA/W` has no handler; the fallback returns `ERROR_SUCCESS` for every index |
| Trik `54937738` | #87 | `recvfrom` has no handler; the fallback returns 0, never `SOCKET_ERROR`/`WSAEWOULDBLOCK` |
| Qakbot `41bc7aef`, Trik `54937738` | #88 | `_chkstk`, `_ftol2_sse`, `_aulldiv` run through the stdcall four-argument stub |
| "lazy" `2c806f15` | #89 | msi.dll has no manifest or ordinal file; `build_api_image` invents ordinals in name order |

Evidence comments: #66 ("Enterotoxin" `161b4155` and Trik; `MoveFileEx` has the same `does_file_exist` check), #71 (hxmj `e76acb89`, timer-driven `GetMessage` loop waits for a worker flag).

Lessons:
- With `apis.stubs` on (now also the fork default), a missing helper no longer stops the run as `unsupported_api`. It silently corrupts the stack, and the crash comes later at an unrelated place. `run_one.py` now records stubbed calls (`stubbed` in `harness.json`); look at that list first for x86 crashes with garbage registers.
- An `int 0x29` with ecx=2 (`FAST_FAIL_STACK_COOKIE_CHECK_FAILURE`) can come from a stdcall argument-count mismatch; with ecx=5 (`FAST_FAIL_INVALID_ARG`) it was a real CRT parameter check (`sprintf_s` overflow, `933ff6af`).
- Enumeration APIs that run from a signature return success forever (`RegEnumValue`, `MsiEnumRelatedProductsW`). Check the enumeration APIs in the fallback list when a loop has a growing index argument.
- The collector's CLR-host filter misses hosts that resolve `CLRCreateInstance` with `GetProcAddress` (tedy `f58cc525`).
- The code of a protected sample can be encrypted in the file; disassemble from `regions/`, not from the PE (`2c806f15`).
- Not analysed: the MPRESS2 import stub of `ec04c788` stops at the first 0xffffffff in the decompressed import list, so later DLLs stay unresolved.

## 15. Run 2026-12-09 (master `34b45ebc`, unchanged; compared with mandiant/speakeasy `b266d38`, unchanged)

The two checkouts gave the same outcome for all 60 samples. Nine root causes were confirmed by monkeypatch, and the same code is upstream. The scheduled session could not file them: the permission classifier refused the `gh api` POST that creates the summary issue. The drafts are in `drafts/2026-12-09/` (issue bodies, titles in `titles.tsv`, the summary with `#N1`–`#N9` placeholders, and two evidence comments for #72 and #88).

| sample | draft | root cause |
|---|---|---|
| Trik `9d22847c` | 01 | `HeapWalk` from the signature returns TRUE forever; `lpEntry` is in/out, so nothing is written |
| DarkLock `97a0fb9a` | 02 | `ShowCursor` from the signature returns 0; `while (ShowCursor(FALSE) >= 0)` |
| MinGW loader `5ab8b191` | 03 | kernel32 LDR entry is lowercase; a case-sensitive djb2 of `KERNEL32.DLL` finds nothing |
| hXOR packer `cf7b445b` | 04 | `msvcrt.rewind` through the 4-arg stub: no seek, fread at EOF reads 0 |
| Andromeda `abbc6be0` | 05 | `codepage.get_codec` rejects 1251 and every other non-1252/437/UTF-8 code page |
| Shiz `8c4e5830` | 06, 07 | `TEB.LastErrorValue` never written; global atoms not modelled (GlobalAddAtomA = 0x1234) |
| Enigma VB `154fb6eb` | 08 | `DLL_HOSTS` lacks `api-ms-win-shcore-scaling` → `shcore`, so SetProcessDpiAwareness is stubbed |
| bypassuac `564de2db` | 09 | `run_module` creates the EXE process in session 0 (ignores `is_main_exe` session 1; #478 fixed only `load_container`) |

Lessons:
- The signature fallback keeps producing loops through enumeration and counter APIs (`HeapWalk`, `ShowCursor`); look at fallback APIs with in/out struct arguments or signed counters first.
- Packers that test emulators compare API results with inline TEB reads (`fs:[0x34]`) and junk calls with bogus handles (Shiz: CreateColorSpaceW, RegReplaceKeyW(NULL), Arc(hdc=1), GetThreadPriority(5)). The #31 class covers only NULL handles; never-issued non-NULL handles also succeed.
- `<pi-ms-win-…` DLL names (an altered host CRT) load as empty stub modules with `modules.stubs` on, so the CRT does not use its kernel32 fallback. Not filed (one host).
- `LDR_DATA_TABLE_ENTRY` ends at `LoadCount`; `HashLinks` overlaps the DLL path string. Seen only in a synthetic export run (`914067c4`), not filed.
- Memory dumps that pass the "raw offset == RVA" test still show stale pointers in `.data` (`__pioinfo`, cached module handles 0x76xxxxxx/0x7ffxxxxxxxxx) and writable `.rdata`.
- `9f638119` was killed by the cgroup OOM killer at about 13 GB on both checkouts, but finishes normally under `ulimit -v`; the batch scripts now set an 8 GB limit per sample.
- An agent that runs `cat … | python -c` one-liners got stuck on a permission prompt in the unattended run; give triage agents script files instead.

## 16. Run 2026-12-16 (master `34b45ebc`, unchanged; compared with mandiant/speakeasy `3139c02e`)

Upstream is 72 commits ahead of the fork and has the fixes for #86 to #92. The two checkouts gave the same outcome for 59 of 60 samples; only zamg `263b4a2e` gets further upstream (stack-probe helpers, #88).

Filed as summary #93 with sub-issues #94 to #101 (all confirmed by monkeypatch; the same code is upstream):

| sample | issue | root cause |
|---|---|---|
| Cobalt Strike `7833a27f` | #94 | `msvcrt.clock` adds 200 per call and ignores `Sleep`; `clock/Sleep/clock` sleep-skip check |
| khalesi `848b00a1` | #95 | `StartServiceCtrlDispatcher` succeeds in a CreateProcess child; dual-mode agent takes the service branch |
| Andromeda `ab272b12` | #96 | `codepage.get_codec` rejects 1251 (the unfiled 2026-12-09 draft 05, now filed with both samples) |
| chromelevator `57c4821d` | #97 | fallback-minted handles are not in the handle table; `CloseHandle` fails and the STL aborts |
| Remcos `f2e45b9e` | #98 | `RegQueryValueEx`/`RegGetValue` succeed with zeros for a missing value |
| Batlum `af54aa69` | #99 | x64 `RtlUnwindEx` ignores `STATUS_UNWIND_CONSOLIDATE`; C++ catch blocks never run |
| Metasploit `ee9f5495` | #100 | the deferred-work hook deletes itself mid-block; Unicorn 2.1.4 then misses self-modifying writes in that block |
| XWorm loader `39cf038d` | #101 | resource APIs map a NULL module to `emu.modules[0]` (ntoskrnl in a child) |

Lessons:
- A triage stop can come from a synthetic export run while the real cause is in a child process (khalesi). Check every run, not only the run with the error.
- `int 0x29` with ecx = 7 is `abort()`. Two causes this week: an uncaught C++ exception after a registry read that should have failed, and the STL treating a failed `CloseHandle` as fatal.
- The #45 fix (remove the hook instead of flagging it off) has a cost: `uc_hook_del` inside a running code hook turns off the self-modifying-code check for the rest of the block. `uc_smc6.py`-style probes in pure Unicorn separate Unicorn behaviour from speakeasy behaviour.
- On x64 the four-argument stub leaves xmm0 unchanged, so a stubbed `double` function returns its first argument.
- Upstream `ntdll` falls back to `ntoskrnl` handlers for names it lacks, so a kernel-only handler (for example `_aulldvrm`) also covers user mode there.
- Drafts 01, 02, 07, 08 and 09 of 2026-12-09 are still unfiled; only 03, 04 and 06 were filed (#90 to #92), and 05 is now #96.
- Not filed: msvcp140 data imports bound to function stubs (`1b118888`, #548 class), `create_process` cutting an unquoted command line at the first space (`e1d7627c`), `ZwOpenProcess` ignoring a `PAGE_GUARD` ClientId (`ab272b12`).

## 17. Run 2026-12-23 (master `34b45ebc`, unchanged; compared with mandiant/speakeasy `7006c559`)

Upstream is 84 commits ahead of the fork. The two checkouts stop for the same reason on 59 of 60 samples; only VB6 `e1330f62` gets further upstream (`msvbvm60` manifest and `ThunRTMain`). Seven root causes were confirmed by monkeypatch. The scheduled session had no GitHub MCP tools, and the stored prompt allows `gh` only for search, so nothing was filed. The drafts are in `drafts/2026-12-23/` (titles in `titles.tsv`, the summary with `#N1`–`#N7`, `#SUMMARY` and `#COMMENT72` placeholders, and one evidence comment for #72).

| sample | draft | root cause |
|---|---|---|
| Meterpreter `327d3b81` | 01 | x86 decoy `Nt*`/`Zw*` stubs start with the hot-patch prologue; `call export+5` runs `pop ebp` and loses the return address (x86 form of #40/#584, which leaves x86 out) |
| AES reflective loader `e77a9fed` | 02 | `CryptDeriveKey` derives only RC4 keys; AES-256 from SHA-256 fails |
| VMProtect `0b0b1d35` | 03 | `NtQueryInformationThread` has no handler; the `ThreadHideFromDebugger` read-back gives FALSE |
| XMRig dropper `a5fedeeb` | 04 | `RTL_USER_PROCESS_PARAMETERS.Environment` is NULL (reached after a #40 workaround) |
| Telegram stealer `4da688c5` | 05 | x64 handlers get 32-bit arguments with stale upper halves (`WinHttpSendRequest` length 0x100000625) |
| Delphi stealer `ed6b04cf` | 06 | `LoadLibraryEx` of a missing full path returns a stub module; on upstream every Delphi VCL program loads an empty `.ENU` resource module |
| ValleyRAT `06536c79` | 07 | `RtlDecompressBufferEx` has no handler (reached after a #72 workaround in the child) |

Lessons:
- Four of six triage agents named a scratch helper `dis.py`, which shadows the stdlib `dis` module (imported by `inspect`) when the scratch directory is on `sys.path`, and the speakeasy import fails. Tell agents to avoid stdlib module names.
- The fork CLI is speakeasy 2.0: `--limits-per-run-time`, `--runs-children`; `--max-run-time` and `--emulate-children` no longer exist. Earlier issue bodies use the old flags.
- To replace a handler in a monkeypatch, set `__apihook__` on the new function; `ApiHandler` reads `(name, func, argc, conv, ordinal)` from it at init.
- The report renders arguments cut to the signature size, but handlers get the raw 64-bit value; a correct-looking event argument can hide a wrong handler input on x64.
- Upstream `GetThreadLocale` returns 0x409 now, so Delphi programs call `LoadLibraryEx("<exe>.ENU", LOAD_LIBRARY_AS_DATAFILE)` there; with `modules.stubs` on this loads an empty stub (draft 06).
- The triage "last API" of a respawn loop (ValleyRAT: `GetTempPathA` in the parent) can point away from the block, which was two fallback results deep in the children.
- Not filed (see the summary draft): the `security.dll` shim (#33 class), `FindFirstFile` not listing created files, `GetExitCodeProcess` never `STILL_ACTIVE`, `RtlExitUserThread` with no handler.
