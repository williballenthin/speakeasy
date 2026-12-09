<details open>
<summary><h2>Claude: VT audit 2026-12-09</h2></summary>

Weekly VT audit of williballenthin/speakeasy `master`.

**Window and commit:** first seen on VirusTotal 2026-12-02 to 2026-12-09. Code under test: `master` at `34b45ebcdbb7541c010d4d4239bab6c8cb32ce0e` (unchanged since the 2026-12-02 run). Every sample was also run again on mandiant/speakeasy master `b266d38` (`compare.sh`), which is 12 commits ahead. 60 samples were selected:

| stratum | config-exe-x86 | config-exe-x64 | config-dll | packer | protector | sbx-inject | yara | comment | evasion | unlabeled |
|---|---|---|---|---|---|---|---|---|---|---|
| samples | 7 | 5 | 3 | 6 | 3 | 9 | 7 | 6 | 6 | 8 |

Rejected during selection: DIE (interpreter/installer/runtime) 156, duplicate 96, third-party 87, not packed 75, file infector 58, installer 50, CLR host 16, machine 13, sandbox-seen interpreter or SFX 3, already seen 1.

**Outcome:** the fork and upstream give the same outcome for all 60 samples (four samples differ only in the pc or API count of a timeout or loop stop).

| | fork `34b45ebc` | mandiant/speakeasy `b266d38` |
|---|---|---|
| PAYLOAD | 27 | 27 |
| PARTIAL | 1 | 1 |
| STOPPED | 22 | 22 |
| RAN-NO-PAYLOAD | 9 | 9 |
| HARNESS-CRASH | 1 | 1 |

Oracles that fired: sandbox_ioc 21, intrinsic 11, sandbox_payload 6, backscatter 5. How each sample's first failing run ended: api_loop_limit 19, clean 16, invalid_read 15, timeout 3, invalid_write 2, unhandled_interrupt 2, privileged_instruction 1, invalid_fetch 1, harness kill 1.

## New findings
Each one was confirmed by a monkeypatch, and the same code is in mandiant/speakeasy master `b266d38`.
- #N1: `HeapWalk` has no handler; the signature fallback returns TRUE forever and does not fill the entry. Trik `9d22847c…`: a heap walk for a marked block never ends; with a handler the loader reaches its resources, CreateThread and the cabinet extraction (747 → 7,242 API events).
- #N2: `ShowCursor` has no handler; the fallback returns 0, so `while (ShowCursor(FALSE) >= 0)` never ends. "DarkLock" locker `97a0fb9a…`: with a counter, Run-key and policy writes, low-level keyboard and mouse hooks, five `cmd.exe` children (328 → 5,690).
- #N3: the kernel32 loader entry is `kernel32.dll` in lowercase; a resolver that hashes `KERNEL32.DLL` case-sensitively finds nothing. MinGW loader `5ab8b191…`: with the uppercase name it decrypts its overlay PE and hollows svchost (25 → 80).
- #N4: `msvcrt!rewind` runs through the four-argument stub, which does not seek and pops 16 bytes. "hXOR Un-Packer" `cf7b445b…`: `fread` after `rewind` reads 0 bytes; with a handler, RunPE into a suspended copy of itself.
- #N5: code pages other than 1252/437/UTF-8 fail in `MultiByteToWideChar`, `WideCharToMultiByte` and `GetCPInfo`. Andromeda-family `abbc6be0…`: code page 1251 gives a NULL string and `invalid_read`; with the fix (and `_aulldvrm`, see #88) it creates its MSCTF/CTF mutexes and threads (28 → 1,265).
- #N6: `SetLastError`/`GetLastError` never use `TEB.LastErrorValue`. Shiz `8c4e5830…`: the packer sums inline `fs:[0x34]` reads into a jump target.
- #N7: the global atom table is not modelled (`GlobalAddAtomA` returns 0x1234, `GlobalGetAtomName` runs from its signature). Shiz `8c4e5830…`: the same loop checks the atom round trip. With #N6, #N7 and patches for three junk-API checks: 6 → about 3,500 API events, the RCDATA payload is decrypted and `apppatch\biltpp.exe` is dropped, as in the VT sandbox.
- #N8: `DLL_HOSTS` does not map `api-ms-win-shcore-scaling` to `shcore`, so `SetProcessDpiAwareness` gets the four-argument stub. Enigma Virtual Box package `154fb6eb…`: the stack damage ends in `__fastfail(2)`.
- #N9: an EXE input runs in session 0 because `run_module` ignores the session of the `is_main_exe` entry (the EXE-path counterpart of mandiant/speakeasy#478, closed as completed). UAC-bypass client `564de2db…`: it takes its service branch and waits for a user session; in session 1 it decodes its C2 `154.211.92[.]109` and installs a keylogger.

## Re-observed (existing issues)
- #88 (x86 helpers through the four-argument stub): comment __C88__ adds `_aulldvrm` (Andromeda-family `abbc6be0…`).
- #72 (fallback succeeds without writing the result): comment __C72__ adds `GetLogicalProcessorInformationEx`, which ends a statically linked ConcRT program in `abort()` (fakedoc `dfcf89af…`).
- #66 (`GetFileAttributes` counts `by_ext` handlers as files): two more Xylonite/Trik droppers, `a2949306…` and `a5c128dc…`, skip their download of `hxxp://85.193.68[.]206/{32,64}.exe` because `%APPDATA%\windrx.txt` "exists". Not commented, because the issue already has samples of this family.
- mandiant/speakeasy#618 (fork #52, a wait on a thread handle returns before the thread runs): draftor `065d1ec9…`, 24 worker threads run after ExitProcess with a zeroed main stack. Not commented, because the issue is upstream.
- mandiant/speakeasy#620 (fork #54, `VirtualAllocEx` with an explicit address returns another one): the next stop of `5ab8b191…` (#N3) and `cf7b445b…` (#N4) after their fixes. Not commented.
- mandiant/speakeasy#584 (fork #40, syscall stubs): Meterpreter DLL `451c45df…`, a FreshyCalls-style jump to `ZwAllocateVirtualMemory + 8` lands in the trap qword. Not commented.
- Declined upstream: mandiant/speakeasy#569 (fork #25, ReflectiveLoader export run on the mapped image): "hack" DLL `4b3bc36d…`, the same stop as `bf181cd5…` in the 2026-12-02 run.

## Out-of-scope stops
- Bad inputs that Windows would also fail on (6): memory dumps with stale pointers in `.data` or the IAT: medusalocker `ac2200b3…`, tofsee `ef509d0b…`, "lazy" clipbanker DLL `e129dd92…`, HijackLoader stub `be9979fa…` (import directory past SizeOfImage); a truncated Enigma Virtual Box file, katusha `2a3fe197…` (entry point mid-instruction, imports in the missing part); donutloader `84064eef…` (entry point patched into `.reloc`, dereferences an unset r12; the VT sandbox shows a WER crash too).
- Caused by the sample's own code or a missing companion (5): fragtor `86978d82…` reverse-shell loop that leaves only when `recv` returns -1; stealer `59923aba…` Telegram bot `getUpdates` polling loop (reaches `api[.]telegram[.]org`); `9f638119…` game-patch launcher that exits because `aokana_patch.dll` is not beside it; "hack" DLL `4b3bc36d…` worker thread waits for a registry-stored stage that this file does not contain; valleyrat `a7bb6a4f…` downloads its next stage with BITS (download only).
- Finite loops cut by `api_loop_limit`, an accepted trade-off upstream (mandiant/speakeasy#644) (1): lockscreen `c3a92a53…`, a 5-second fake progress animation with `GetTickCount64`/`printf`; with no loop limit it reaches its registry writes, window and message loop.
- Payload already reached, stop not analysed: the PAYLOAD samples that end in `api_loop_limit` on `Sleep`, heap or network loops, the PAYLOAD samples with a late `invalid_read`/`invalid_write`, and the remcos and sfuzuan timeouts.

## Unconfirmed leads
- genericfca `162dcad8…`: copies itself to `%LOCALAPPDATA%\Programs\Catalogo Medico\…`, starts the copy and exits, and the child does the same again (82 runs until `total_time_limit`). The "already installed" check fails for a reason that was not found (candidates: the known-folder path compared with the module path, the mutex state across processes, `FindFirstFileW` after `CopyFileW`).
- fakedoc `dfcf89af…` after the `GetLogicalProcessorInformationEx` fix (see #72 above): ConcRT throws because `CreateThreadpoolWait` runs from its signature and returns NULL (the #32 class, mandiant/speakeasy#576), then the worker runs after the main thread (#71). No payload evidence.
- Enigma `154fb6eb…` after the shcore fix: `invalid_read` at 0x502b30 on a NULL tree-view sub-object after `CreateWindowExW`. Not analysed; possibly the window-procedure issue mandiant/speakeasy#591 (fork #47).
- trik+xylonite `a5c128dc…`: the host CRT carries api-ms DLL names that start with `<` (`<pi-ms-win-core-synch-l1-2-0`). With `modules.stubs` on, `LoadLibraryExW` of that name succeeds with an empty stub module, so the CRT does not fall back to kernel32 and calls `InitializeCriticalSectionEx` through the four-argument stub, which corrupts the stack (10 APIs). Rejecting names with reserved file-name characters gives 1,675 APIs; then #66 stops the infector stub. Only one host shows the altered names, so it was not filed.
- `ntoskrnl.LDR_DATA_TABLE_ENTRY` ends at `LoadCount` (0x70 bytes on x64) and the full DLL name is written right after it, so `HashLinks` reads path characters. Confirmed with a monkeypatch on `914067c4…` (a MemoryModulePP-style DLL), but only in a synthetic export run (`MmInitialize`), so it was not filed.
- `RegQueryValueEx` returns `ERROR_SUCCESS` with a zero-filled buffer for a value that does not exist (`speakeasy/winenv/api/usermode/advapi32.py:181-191`); Windows returns `ERROR_FILE_NOT_FOUND`. Code reading only; no sample in this run depends on it.
- shiz `8c4e5830…` needed three small patches besides the two filed defects: the signature fallback succeeds for handles that speakeasy never issued (1, 5, 7 for Arc, DuplicateIcon, ArrangeIconicWindows; an extension of the #31 class, mandiant/speakeasy#575, closed as too specific), `GetThreadPriority` returns 0 for an invalid handle (Windows: `THREAD_PRIORITY_ERROR_RETURN`), and `CreateColorSpaceW` accepts a garbage `LOGCOLORSPACE`.
- bypassuac `564de2db…`: `WTSQuerySessionInformationA` and `WTSQueryUserToken` run from their signatures and leave the out-parameters unwritten (#72 class).
- `9f638119…` was killed by the cgroup OOM killer (about 13 GB) on both checkouts, after its report was written. A re-run with an 8 GB virtual-memory limit finishes normally with the same report, so the large allocation was not found. The batch scripts now set that limit per sample.

## Tooling
- `compare.sh` crashed on a sample with no report (`KeyError: n_api_total`); fixed.
- `run_audit.sh` and `compare.sh` set an 8 GB virtual-memory limit for each sample, so one runaway sample cannot cause the OOM killer to end other runs.
- `run_one.py` selects memory maps before it reads them and records maps larger than 64 MiB in `regions_too_large`.

## Sample list
Also in `scripts/vt_audit/runs/2026-12-09.tsv` on the `vt-audit` branch.

| sha256 | stratum | family | outcome | first error |
|---|---|---|---|---|
| `a5c128dceaab82c1babc46b01b813e04b9ef5747cfda841bd7b02118abb30f05` | config-exe-x86 | trik+xylonite | STOPPED | invalid_read pc=0x461080 last=&lt;pi-ms-win-core-synch-l1-2-0.InitializeCriticalSectionEx |
| `f3d8bce02253e904f5530f3819663f90e0083bf36375a4825e43ec02a6cc5dab` | config-exe-x86 | remcos | PAYLOAD | timeout pc=0x4338e9 last=kernel32.HeapAlloc |
| `ea9c2689e66fc358f1fa0511e4f993aa7fa7f9eafa82ff98061784e7a701f0fa` | config-exe-x86 | amadey | PAYLOAD | api_loop_limit pc=0x415c05 last=kernel32.Sleep |
| `9d22847c3e5969a1639d380d5a5c6fa1f9a5b77d0b99c377bcf26f5d58bd1e87` | config-exe-x86 | trik | STOPPED | api_loop_limit pc=0x440f1f last=kernel32.HeapWalk |
| `f38eb8ff12f4758b20befed2ecb38e9d01331e634e978f4b571c3a4f99bd13e8` | config-exe-x86 | telemon | PAYLOAD | api_loop_limit pc=0x40a425 last=kernel32.Sleep |
| `ec703dbc84b165a8c660f3c2f1065241c71d9fa9f3d55a1e07e12181a6dafaf0` | config-exe-x86 | darkcomet | PAYLOAD | invalid_write pc=0x401b95 last=shell32.SHGetPathFromIDListA |
| `df263f142908ca6d7ab43a0737454645fac909867cc8cc2694d4b9ba87713997` | config-exe-x86 | remus | PAYLOAD |  |
| `a29493062fd6c5bb6429b15cfe7f20ecd2ec1ecdd87c3bb9f0b345eb2473aef8` | config-exe-x64 | xylonite | RAN-NO-PAYLOAD |  |
| `47da9ed017fc9bc66186ac6d13dc930c6339956e30fa6a92194962c6e37f9402` | config-exe-x64 | xworm | RAN-NO-PAYLOAD |  |
| `00ce2391ba0e850789ea654f778a329a071f834fa4a1e03b582651e22dca8f50` | config-exe-x64 | salatstealer | PAYLOAD | api_loop_limit pc=0x140482038 last=kernel32.QueryPerformanceCounter |
| `a7bb6a4f41b2521741ff0f424a838ba5ebf39a5f87fc0cd5bdd42dfaa5a44f90` | config-exe-x64 | valleyrat+windstrike | RAN-NO-PAYLOAD |  |
| `f064cc0b3f6426cf1a26d3a2ca39616c9e7c79db8de44127f52924f2bd052239` | config-exe-x64 | donut | PAYLOAD | invalid_read pc=0x17d22c last=kernel32.MultiByteToWideChar |
| `47d5165da5c33757913d3f1e4ff7aa7e4eba4a136d6da829484cc56e1a8d111e` | config-dll | blackwidow | PAYLOAD |  |
| `451c45df28c5fad8260e6aa893c526debd0ecdb6aa54e55cc42238dce1352cff` | config-dll | meterpreter | STOPPED | invalid_read pc=0x7c00fbb8 last=None |
| `fdef13a3d188044d4bde5ed35bde1b2d4ece87162b5fcfde418d4d673efcbb1f` | config-dll | beacon+cobaltstrike | PAYLOAD | invalid_read pc=0x1800205d9 last=kernel32.LoadLibraryA |
| `bb016c57f00c6ae488e820fa1cc94037aac0882f861259c1669163dee8439044` | packer | tedy | PAYLOAD | invalid_read pc=0x4021f8 last=kernel32.SetLastError |
| `95bc5258d2254e7df86ac7b3cc41c355b8d5490cbc0ea79ae0c2bb1fa09581e2` | packer | trojan. | PAYLOAD | invalid_read pc=0x1403534b7 last=msvcrt._seh_filter_exe |
| `bcc9dff0b78aa2d2866be84f9352abc69063e48b257a1374be0eb98fd90487d4` | packer | cryptocoin | PAYLOAD | api_loop_limit pc=0x140104190 last=msvcrt.memcpy |
| `36ba4c4bf52799de3cd6cd0a773d2779e3162548b2f61cf10d184c9f48b784bd` | packer | imps | PAYLOAD |  |
| `897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc` | packer | agentb | PAYLOAD | api_loop_limit pc=0x1437563d2 last=kernel32.HeapFree |
| `336c3ee7591519a742f03476c883f4ee954f09039214f759e62aff47b6eebba5` | packer | shutdown | PAYLOAD |  |
| `e03d55e3f685ce19c66f446c752f28c1c01c81f501953d24e34d9b6cb0d57a6d` | protector | virtob | PAYLOAD | api_loop_limit pc=0x5a997 last=kernel32.Sleep |
| `f40be9ecada86044b77990df49a22a8714b70ad3d4ce69ccfb2ffdf479412832` | protector | mira | PARTIAL | api_loop_limit pc=0x410640 last=msvcrt.memcpy |
| `5fd81a58c6bb9c59437263d3de3f27aec3ddadee56388a682724fe12a1e2971e` | protector | reconyc | PAYLOAD |  |
| `8c4e58300d796c50eb082a5bec68d35227380671f198b7c62c3d4aa67969e91c` | sbx-inject | shiz | STOPPED | privileged_instruction pc=0x402062 last=gdi32.CreateColorSpaceW |
| `9f6381193dba293890e08f71d7c5fe71329bb76c78c38e69b2c7263269cf6413` | sbx-inject | unknown | HARNESS-CRASH | harness_timeout pc=None last=None |
| `abbc6be05bf418c1ed5bd48d4bd2e17e3dadefa3b55ba39b5c7b3f0efd7aeb38` | sbx-inject | androm | STOPPED | invalid_read pc=0x63e3aa last=kernel32.SetLastError |
| `eeb16ff974296ea38d2502da83c57f2619d0a05ae6447d97d1c9bf6f06003115` | sbx-inject | sfuzuan | PAYLOAD | timeout pc=0x4025e6 last=kernel32.WideCharToMultiByte |
| `ef509d0b13c223edbe018e3f14b6dadf16625c9ffbee6c9f9f446e36b2d3ad71` | sbx-inject | tofsee | STOPPED | invalid_read pc=0x8dda1 last=kernel32.GetCurrentThreadId |
| `5ab8b191ec3261a05f3f6ff1a8fcee9a0f95d8573d97d32d4d7b36484f8fda33` | sbx-inject | dgzlogucdi28j3fhha | RAN-NO-PAYLOAD |  |
| `83558ad118ff336fb981b96bc069f194af5bcac80429c5111b42ed4e18c70a66` | sbx-inject | stonedrill | PAYLOAD |  |
| `cf7b445b9fd63a4bd8cf4442ab8e0fba9c5cb7a1ce610d02b0a04dd9dfa95eaf` | sbx-inject | dacic | RAN-NO-PAYLOAD |  |
| `cc15b7989cc1088ee3f78431c8d26c218003ebfa2f8a29f42410f9b0ac8979a2` | sbx-inject | crack | RAN-NO-PAYLOAD |  |
| `86978d82f927297f92c38105a6563dc96d924dba078002f4e835d9aa2f03b332` | yara | fragtor | STOPPED | api_loop_limit pc=0x140005070 last=msvcrt.strstr |
| `4b3bc36dfa7b4702387740c0a4bb86c283389de3a83eccd95fc7d8ae4f037861` | yara | hack | STOPPED | invalid_read pc=0x1800012f0 last=kernel32.LoadLibraryA |
| `154fb6eb6cbe2d72d364cffabda2e7bbd37053c137ece3563dc9e45935417864` | yara | enigmaprotector | STOPPED | unhandled_interrupt pc=0x5171d3 last=kernel32.IsProcessorFeaturePresent |
| `be9979fa42f10c9374cd90d2810cebd123cb36076e9af57ba5f73990f88e77f2` | yara | anomalous | STOPPED | invalid_fetch pc=0x76e90b70 last=None |
| `84064eefa6246056226ead9c7531671b30403de1465adbc4eb554a320d83d93d` | yara | donutloader | STOPPED | invalid_read pc=0x1400cd83b last=None |
| `e129dd9254e67459e609746949cf570bdc68152ac946bb04d5c57d0278f3b1cf` | yara | lazy | STOPPED | invalid_read pc=0x18000b330 last=kernel32.EnterCriticalSection |
| `2a3fe19734ab53bfe7070751f999e13825e3e11f5f5fb01b40c36df6e6ea4cc4` | yara | katusha | STOPPED | invalid_read pc=0x517b7e last=None |
| `96cbb3e37130beb9e18ad44253e2fbf1dd562db5c555f90e4cf0b41fcf64cb66` | comment | sydr | PAYLOAD | api_loop_limit pc=0x402c8b last=user32.wsprintfA |
| `1865c5d808dc2e1e09108236d1e4039061b13524113de107af165dff45efa810` | comment | pswdump | RAN-NO-PAYLOAD |  |
| `c3a92a539860157c79eeb2d1aac05e0451e4a0e0bba855dda65b0ad61e6339aa` | comment | lockscreen | STOPPED | api_loop_limit pc=0x140016db0 last=msvcrt.fputc |
| `065d1ec940532264b6ab27890bde433529185f7765038edb4a1073e811ae32cc` | comment | draftor | STOPPED | invalid_write pc=0x40116f last=kernel32.FlsGetValue2 |
| `2d5d12680da822e921327c417350a55c193efecc3bd58de4f226e143f6269c52` | comment | cerbu | RAN-NO-PAYLOAD |  |
| `914067c436113e842b621527bf691edab60b841bb7508887adf21e33667c218a` | comment | r06eh09l426 | STOPPED | invalid_read pc=0x1800247b8 last=None |
| `ac2200b316989848e275a72499ce6bac2a9019c95e2a5572c152306544c99607` | evasion | medusalocker | STOPPED | invalid_read pc=0x464bdf last=kernel32.GetStartupInfoW |
| `59923abad243bb5c5e3b6476dded12182404c3374210dddc740800fa22b95b62` | evasion | stealer | STOPPED | api_loop_limit pc=0x140033cbe last=kernel32.HeapAlloc |
| `1168335dcc34d989702ed4d95d1913b9eae8495abf14a1c06a06c8b0948f0384` | evasion | hjgl | PAYLOAD | invalid_read pc=0x14009d440 last=msvcrt.signal |
| `97a0fb9a378b1d954845f973a56a29d520e2808350acb0b5500f9ed353956790` | evasion | diztakun | STOPPED | api_loop_limit pc=0x140009fe5 last=user32.ShowCursor |
| `0f9a286c9716d6e9dc251ea9c2a1bb0fc12aa6b4b423685634239a9e8c496075` | evasion | filerepmalware | PAYLOAD | api_loop_limit pc=0x1400af140 last=kernel32.Sleep |
| `a9f19e9faa8f6eb81a5a6ebc443ab64ba4ce13e93966360f512e2375c3b84a78` | evasion | cobaltstrike | PAYLOAD | api_loop_limit pc=0x14006f827 last=bcrypt.BCryptHashData |
| `52437130f819a90fc2f4c97d96c16ce76ee61c944d8b3bc635fbc6ab4361eb93` | unlabeled | lockfile | PAYLOAD | api_loop_limit pc=0x140001747 last=user32.GetAsyncKeyState |
| `6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a` | unlabeled | murphy | PAYLOAD | api_loop_limit pc=0x14005227e last=kernel32.HeapAlloc |
| `564de2db4d2f13c0ca84808f4f98aa13e042d5014d5b5433467c415cdc735b49` | unlabeled | bypassuac | STOPPED | api_loop_limit pc=0x14000b1a4 last=kernel32.Sleep |
| `2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf` | unlabeled | babadeda | RAN-NO-PAYLOAD |  |
| `162dcad83a4b855c44a20c5da94291d9fc4e82de56b56b163026545b256db62d` | unlabeled | genericfca | STOPPED | timeout pc=0x140045eb4 last=kernel32.HeapAlloc |
| `05c5af395caf3f8d171aa45df7fa6a45edeac774a5e3f39295b330c9561d5027` | unlabeled | doina | PAYLOAD |  |
| `e9db5133814ccb3e04abc6b2e6673a2202c6f6d9b7ad7a8aca54bc6c8549e6d2` | unlabeled | misc | PAYLOAD | api_loop_limit pc=0x14000ce92 last=kernel32.GetTickCount |
| `dfcf89afff02cbfa22aee805b26adb8d898d1d6da5b4c6dd814975f483876c97` | unlabeled | fakedoc | STOPPED | unhandled_interrupt pc=0x465713 last=kernel32.IsProcessorFeaturePresent |

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
