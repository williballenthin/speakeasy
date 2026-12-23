<details open>
<summary><h2>Claude: VT audit summary</h2></summary>

This is the weekly VT audit of speakeasy `master` at commit `34b45ebc` (unchanged since 2026-12-02). It tested 60 native Windows samples first seen on VirusTotal from 2026-12-16 to 2026-12-23. The batch was also run on mandiant/speakeasy master `7006c559`, which is 84 commits ahead of the fork. The two checkouts gave the same stop for all samples except the VB6 sample `e1330f62`, which upstream handles with its new `msvbvm60` model; 8 other samples differ in pc, API count or last API, but stop for the same reason. Seven root causes were confirmed by monkeypatch. The code of all seven is the same on both checkouts; #N6 shows only on upstream, because upstream's `GetThreadLocale` change makes Delphi programs reach it.

Samples per stratum: config-exe-x86 7, config-exe-x64 5, config-dll 3, packer 6, protector 3, sbx-inject 9, yara 7, comment 6, evasion 6, unlabeled 8.

## Outcomes

| outcome | samples |
|---|---|
| PAYLOAD | 22 |
| PARTIAL | 3 |
| STOPPED | 15 |
| RAN-NO-PAYLOAD | 20 |

Oracles that fired: sandbox_ioc 14, intrinsic 11, backscatter 5, sandbox_payload 3.

## New findings

| issue | sample | root cause |
|---|---|---|
| #N1 | Meterpreter `327d3b81` | the x86 decoy `Nt*`/`Zw*` stubs start with the hot-patch prologue, so an indirect syscall to `export + 5` runs `pop ebp` and loses its return address |
| #N2 | AES reflective loader `e77a9fed` | `CryptDeriveKey` derives only RC4 keys, so an AES-256 key from a SHA-256 hash fails and the payload stays encrypted |
| #N3 | VMProtect `0b0b1d35` | `NtQueryInformationThread` has no handler, so the `ThreadHideFromDebugger` read-back gives FALSE and VMProtect reports a debugger |
| #N4 | XMRig dropper `a5fedeeb` | `RTL_USER_PROCESS_PARAMETERS.Environment` is NULL, so code that walks the environment from the PEB reads address 0 |
| #N5 | Telegram stealer `4da688c5` | x64 handlers get 32-bit arguments with stale upper halves, so `WinHttpSendRequest` reads 4 GiB and faults |
| #N6 | Delphi stealer `ed6b04cf` | `LoadLibraryEx` of a missing full path returns a stub module, so the Delphi RTL loads an empty `.ENU` resource module (upstream) |
| #N7 | ValleyRAT `06536c79` | `RtlDecompressBufferEx` has no handler, so the LZNT1-compressed main module is never decompressed |

## Re-observed

One comment was added: #72 (open), with ValleyRAT `06536c79` (`GetLastInputInfo`) and Trik/Xylonite `f5135753` (`GetThreadPreferredUILanguages`); see #COMMENT72. The other new samples add no evidence beyond what the open issues already have.
- #66 (open): Trik/Xylonite `f5135753` sees its marker `%appdata%\windrx.txt` as existing and starts its decoy GUI; with the file reported as missing it downloads its next stage.
- #96 (open): Andromeda `3c8b63e1` (the same builder as `ab272b12`) fails `MultiByteToWideChar(1251)` and reads a NULL string.
- #98 (open): Remcos `80192b7a` (child `symg.exe`) sees a missing `time` value as present; with the fix the child sends its registration and reconnects 48 times.
- #40, open upstream as mandiant/speakeasy#584: the XMRig dropper `a5fedeeb` searches the x64 `Zw*` stubs for a `syscall` gadget until the timeout. #N1 is the x86 form.
- #52, open upstream as mandiant/speakeasy#618: DarkComet `e0bb237f` (an empty `GetMessage` returns at once, the threads run after `ExitProcess`, 565 → 3,141 API events with a yield), Venice locker `c1dcee75` (`SleepConditionVariableSRW` from the signature returns at once).
- #25, upstream mandiant/speakeasy#569: the ReflectiveLoader export run of Cobalt Strike `a9c5e68f` crashes on the mapped image and runs from the raw file bytes.
- #32, upstream mandiant/speakeasy#576: Andromeda `3c8b63e1` calls `EnumWindowStationsW`, which never calls its callback.

Fixed upstream, not yet in the fork:
- #82 / `open_process` of a child: ValleyRAT `06536c79` respawns its child on every watchdog pass.
- #88 (x86 helpers): `_aulldvrm` in Andromeda `3c8b63e1` after the #96 fix.
- #47, mandiant/speakeasy#591 (open, but the code is fixed by `04a4ac1d`): WM_CREATE to the stale window procedure in `f5135753` and `ed6b04cf`.
- `msvbvm60!ThunRTMain` (upstream `f61abf11`, `427658b2`): VB6 `e1330f62` returns from the four-argument stub into its header data on the fork.

## Out-of-scope stops

- Network-dependent stages (C2 loops, or a stage that only comes from a server): `bb48da34`, `887de0d5`, `dcd0b83c`, `6fa89975` (needs a download of at least 10,000 bytes), `1186978b`.
- Console input required (license-key prompt read with `fgets(stdin)`): `6bb14df8`, `f2bb32ad`.
- Interpreter stage: `46108697` writes a 553 KB batch file and runs it with `cmd.exe`.
- GUI message loops that also run forever on Windows: `c1dcee75`, `1186978b`.
- Finite loops that `api_loop_limit` cuts (the accepted upstream trade-off): `2805fbc8` (8 MB screenshot read in 4 KiB blocks, then Telegram exfiltration at about 10k calls), `f85d6a10` (byte-by-byte self-scan, then a dropped USB worm at about 1.08M calls).
- A real 10–16 s busy wait on `_time64`: `6317aaf9` (after a clock skip it copies itself, registers a scheduled task and injects into `explorer.exe` with an early-bird APC).
- Bad inputs: Havoc `5cee7dbe` (the builder reads its global `Instance` pointer in DllMain before it sets it; Windows faults the same way), Cobalt Strike `fe803e41` (a memory dump with stale absolute pointers).
- Third-party DLL: `3bd6b6c8` (`d2d1.D2D1ComputeMaximumScaleFactor`).
- .NET/CLR host: `f09b9def` (`mscoree.CLRCreateInstance`).

## Unconfirmed leads

- `ed6b04cf` (Delphi/Indy, packer stratum): `security.dll` is a forwarder shim to `secur32`, has no `DLL_HOSTS` entry, and its `InitSecurityInterfaceA` goes through the four-argument stub, which corrupts the stack. A `security → secur32` host entry gives the right arity, and a handler that returns a function table gets the run further (5,399 → 6,874 API events), but the run then needs #47. This is the #33 class (mandiant/speakeasy#577, closed after a fix for `shfolder` only). Not filed, because it needs a new handler and the payload was not reached.
- `2805fbc8`: `FindFirstFile` does not list files that the guest created (`FileManager.walk_files` yields only configured files). A monkeypatch makes the sample delete its old screenshot, as on Windows; no effect on the payload.
- `06536c79`: `GetExitCodeProcess` always writes 0, not `STILL_ACTIVE` (259), for a running child; this adds respawns but does not cause the loop.
- `e77a9fed`: `ntdll.RtlExitUserThread` has no handler, so the msfvenom thread runs on into garbage after its payload ran.
- `dcd0b83c`: a synchronous `NotifyAddrChange` from the signature returns at once; on Windows it blocks.
- `bb48da34`, `f85d6a10`: `CreateProcess` and `ShellExecute` of a file that does not exist succeed; `fopen` on a drive that does not exist succeeds.
- `f5135753`: `GetUserDefaultUILanguage` and `GetThreadUILanguage` return 0xFFFF on the fork, and `GetThreadLocale` returns 0xC000, for which `GetLocaleInfoW` fails.
- `1186978b`: `msvcrt.atan2` runs through the four-argument stub, which on x64 returns its first argument; it only changes a spinner.
- Not triaged this run: the PAYLOAD and PARTIAL samples, and the RAN-NO-PAYLOAD samples `bfc8c616`, `47661656`, `3c9560b7`, `f37f69cc`, `4fab3966`, `7495a51d`, `f35c96ca`, `94b2ae90`, `9350d09a`, `7b840951`, `7b77f9c1`, `66ff71d7`, `4ae649e2`, `abd56b4f`.

## Sample list

The same list is in `scripts/vt_audit/runs/2026-12-23.tsv` on the `vt-audit` branch.

| sha256 | stratum | family | outcome | first error |
|---|---|---|---|---|
| `f5135753e070a3b8431d471a90a2ed67c835db69ab71508b4f4c681f308aaa38` | config-exe-x86 | lockbit_black+trik+xylonite (x86 peexe) | RAN-NO-PAYLOAD |  |
| `e0bb237fe67334a9cfea25262f6cde76b6ad4986f177bfb8da06b5d4cef13d12` | config-exe-x86 | darkcomet (x86 peexe) | PAYLOAD | invalid_write pc=0x401b95 last=shell32.SHGetPathFromIDListA |
| `bfc8c616bacc5e9ba55481161103f3bc4673bcb4a941a5e2df0407d5507d2780` | config-exe-x86 | trik+xylonite (x86 peexe) | RAN-NO-PAYLOAD |  |
| `b93f61065c36f52b1149d9e93b3071a89f2327d6041c9ae5f215fefe3be3ccfa` | config-exe-x86 | telemon (x86 peexe) | PAYLOAD | api_loop_limit pc=0x40a425 last=kernel32.Sleep |
| `c679d4af03bd40cc3852692e586481ab7c4373ef02d0815260d79e774d45c654` | config-exe-x86 | warzone+warzone_v2 (x86 peexe) | PAYLOAD | api_loop_limit pc=0x405914 last=kernel32.VirtualAlloc |
| `80192b7a193a0742b857ff624c1da473fbd122e582723ffc9618308a3479e987` | config-exe-x86 | remcos (x86 peexe) | PAYLOAD | invalid_read pc=0x440fb0 last=kernel32.SetLastError |
| `06536c79f9e86459c40305217642389d8b71c682e3479abb7363ac31ba10bf2d` | config-exe-x86 | valleyrat (x86 peexe) | STOPPED | api_loop_limit pc=0x41a084 last=kernel32.GetTempPathA |
| `9f3048e1933be6bb418720d2113e71b90c06344737db38e5dd61e21c3b20a0f4` | config-exe-x64 | salatstealer (x64 peexe) | PAYLOAD | api_loop_limit pc=0x9374f8 last=kernel32.QueryPerformanceCounter |
| `46108697abd17e130dc45f62c52723b4bbe1a95df335125b1ecd47e6396e1825` | config-exe-x64 | xworm (x64 peexe) | RAN-NO-PAYLOAD |  |
| `23e5e5820561a401bbc664cf71ef513fbabf065427ed85c1f4eb5893337eed6f` | config-exe-x64 | donut+quasarrat (x64 peexe) | PAYLOAD |  |
| `a5fedeeb4e38301514c9eaa01cdd07836227ab6a5a662e98f8d8de07ab099a93` | config-exe-x64 | xylonite (x64 peexe) | PAYLOAD | timeout pc=0x140009bdf last=msvcrt.malloc |
| `47661656a4734341982a8dfba07a9200cd9c5cd3ddf97da36ad68c0c41738806` | config-exe-x64 | zinccask (x64 peexe) | RAN-NO-PAYLOAD |  |
| `3c9560b7f50090642ad65e4747817aefc855f29c957140c5463e1e66c4943841` | config-dll | donut (x64 pedll) | RAN-NO-PAYLOAD |  |
| `5cee7dbe8811837832d4bc6b6fd6c8b8889f6a67aa33a71fe408f0a5515796ff` | config-dll | havocdemon (x86 pedll) | STOPPED | invalid_read pc=0x6bf0ddcd |
| `a9c5e68f92b960823c25869e71090cfbe18a11f8bc9702eb5f2d8ec6921f0eb9` | config-dll | beacon+cobaltstrike (x86 pedll) | STOPPED | invalid_read pc=0x10008fd4 last=kernel32.LoadLibraryA |
| `f09b9deff6314f4a4265c6a0dcc0ff0734db56f9d4d5f69b73b56d6db5a9cf08` | packer | razy (x86 peexe) | PAYLOAD | invalid_read pc=0x4021f8 last=kernel32.SetLastError |
| `f37f69cc17645d95219ce82c4c514054c663a712888b45dc8ca64ccc3abcbf10` | packer | unknown (x64 peexe) | RAN-NO-PAYLOAD |  |
| `ed6b04cf3aefdbfaae334cfcb0468a9b3dd7ac174061460257aea475867c8074` | packer | stealer (x86 peexe) | PAYLOAD | invalid_fetch pc=0x0 last=security.InitSecurityInterfaceA |
| `e8b39fcc1e63527d3a42be1df8eebb053555f95c71b57645caa46110e62303f4` | packer | dphe (x86 peexe) | PAYLOAD |  |
| `e1330f62e39157dfc8e0e35325d4c34a684710cde5873131a1c775c5efaaf8da` | packer | rungbu (x86 peexe) | PAYLOAD | invalid_read pc=0x4011da last=msvbvm60.ordinal_100 |
| `d1c31e1637181984e8ec549e2053e0e4f9368c85f772dfdc0f744c193f48e427` | packer | urelas (x86 peexe) | PAYLOAD | api_loop_limit pc=0x40137a last=kernel32.Sleep |
| `0b0b1d35eabacd05850481698079c865ee0449093bdb7a5fa829d6a3d2c4d7eb` | protector | vmprotect (x64 peexe) | RAN-NO-PAYLOAD |  |
| `f85d6a1053cc6e77bdf0a496bbea6602f85c8a9119c93fe5be7a5673c97a9a7a` | protector | mira (x86 peexe) | PARTIAL | api_loop_limit pc=0x410640 last=msvcrt.memcpy |
| `43d03e6f0abb007b7ab588e4b868257359c918f26532f5e4c1fa5f5977130532` | protector | virtob (x86 peexe) | PAYLOAD | api_loop_limit pc=0x5a997 last=kernel32.Sleep |
| `6bb14df803bac9a94986834f2ca30038f1b3912648e7336a86ee623549250fdb` | sbx-inject | abapplication (x64 peexe) | RAN-NO-PAYLOAD |  |
| `f2bb32adbb6cfe848921a3139f5182393f883b9ab735cdba483b2131ccc18eac` | sbx-inject | trojan. (x64 peexe) | RAN-NO-PAYLOAD |  |
| `a92ed34570484273c560a98a71626539664e5ed1ea083f050eeebf078837e769` | sbx-inject | taskdisabler (x64 peexe) | PARTIAL |  |
| `c1dcee75eee08d60e524c778be23f2d5db71f4f1e32be39de1d3d6d38f34ceee` | sbx-inject | spora (x64 peexe) | STOPPED | api_loop_limit pc=0x140004663 last=user32.GetSystemMetrics |
| `6317aaf94113d788eb476007c605a4164c531cd612e277618166bc6f32678363` | sbx-inject | lazy (x64 peexe) | PAYLOAD | timeout pc=0x14002b768 last=msvcrt._time64 |
| `f9f0bf1320f160291f3ae5b547007ebc0edf6510a4e0cbd91b141d4f8b3f867e` | sbx-inject | iacg (x64 peexe) | PAYLOAD | api_loop_limit pc=0x140001a3f last=bcrypt.BCryptEncrypt |
| `df117b947eacaa43f09c8ed0f3e5a7574aea6c4ed00ff6f4c004f85ea223797e` | sbx-inject | processkiller (x64 pedll) | PAYLOAD | api_loop_limit pc=0x2cb5b24e5 last=kernel32.Sleep |
| `1186978b6ea19c8e740efd6a285646380fca8efeb81136827861a0bcdf939ed3` | sbx-inject | doina (x64 peexe) | STOPPED | api_loop_limit pc=0x140060c22 last=user32.InvalidateRect |
| `3c8b63e1209d2e093960b5cd9506a57b09719bb9bdb7b212c70ee3a2ae634fd5` | sbx-inject | androm (x86 peexe) | STOPPED | invalid_read pc=0xb9e3aa last=kernel32.SetLastError |
| `dcd0b83c3182cd1fb86f81feda80c7eca1191ee198dc87d8732e179f67bd675a` | yara | defender (x64 peexe) | STOPPED | api_loop_limit pc=0x1401023a2 last=user32.GetThreadDesktop |
| `bb48da34d82af5b61a6de1a52f758fb090374d592e06f5631331b927028635e0` | yara | fragtor (x64 peexe) | STOPPED | api_loop_limit pc=0x140005070 last=msvcrt.strstr |
| `fe803e4147fc4afbc7c705bc5e269303cb27979f767d49090849fa858eb60aad` | yara | cobaltstrike (x64 pedll) | STOPPED | invalid_read pc=0x18001ae9a last=kernel32.EncodePointer |
| `887de0d593a28b5c6ac6f9c007f9e5c6e43fac065ad10bca04bbebceb7bc65f7` | yara | coffloader (x64 peexe) | STOPPED | api_loop_limit pc=0x14002cb08 last=msvcrt.fputc |
| `e77a9fed2cbf45b3d4bdd2da15517c195a907f9466d576304707e3769df2c574` | yara | shellcode (x64 peexe) | STOPPED | invalid_read pc=0x1400017c8 last=msvcrt.signal |
| `cc547cc71309f36440b7d9de12d450a27e5be234ab90100a31e181e5d8a28bbd` | yara | celestybinderloader (x86 peexe) | PARTIAL |  |
| `4fab3966fbe8aa9b6dd4be08352b660a5f653fc9251e78131ec431bc0ce22922` | yara | ransomware. (x64 peexe) | RAN-NO-PAYLOAD |  |
| `7495a51d862fbdae6987ddc40c29ffb2ccf37e2cf9ff381a274173b02e0a2bf8` | comment | agentb (x64 peexe) | RAN-NO-PAYLOAD |  |
| `327d3b81e9e05fddcfb4c21a66d39345a2afe974f1e60fbebe19fdaa7de4bb99` | comment | meterpreter (x86 peexe) | STOPPED | invalid_fetch pc=0xffffffff last=ntdll.ZwAllocateVirtualMemory |
| `f35c96ca2395ec9bcf660aae2d56a4efbaa2d7ef2ccaf415370ff286152c3226` | comment | pswdump (x64 peexe) | RAN-NO-PAYLOAD |  |
| `94b2ae903404df6197cfd90e98c81c14701d4ba58168effc23ece0043a4ea624` | comment | hack (x64 peexe) | RAN-NO-PAYLOAD |  |
| `1be9a624cc7839584733dee0c90e235639b679aa038704898ae448ff5eebedf9` | comment | phorpiex (x86 peexe) | PAYLOAD | api_loop_limit pc=0x40e99b last=shlwapi.StrStrIA |
| `74b5193877b5fd6af94171a0033896c264716d925453006af3eb7f89c7759f11` | comment | valley (x64 pedll) | PAYLOAD | api_loop_limit pc=0x1800280f3 last=kernel32.FlsGetValue2 |
| `3bd6b6c8ea3194fbc9948c851c97019aa4316ab4ce2f476c5e56fb255547a614` | evasion | misc (x64 peexe) | STOPPED | unsupported_api pc=0x140042098 last=d2d1.D2D1ComputeMaximumScaleFactor |
| `4da688c561ab126e8e9a9588f5e9547695731a66a18d04626cf61a47b1bd3f8b` | evasion | greedy (x64 peexe) | STOPPED | invalid_read pc=0x14000bc84 last=kernel32.FlsGetValue2 |
| `9350d09aa47ff4cb91a31216f3b2f663df0ec73b7b07c4099f4d7f7ec8f59f02` | evasion | aydo (x86 peexe) | RAN-NO-PAYLOAD |  |
| `58c9caa46cd3b92faeb40b57ebb001f5eaa6e0f7f2d8373782303275e5692526` | evasion | gholodgssx (x64 peexe) | PAYLOAD | api_loop_limit pc=0x14007f38c last=ntdll.NtGetNextThread |
| `7b84095139338e0ae8f54f5b7da3d88d5ae885243e030159e7a3a0625f187caa` | evasion | abtrojan (x64 peexe) | RAN-NO-PAYLOAD |  |
| `7b77f9c1848bcbeb4e8b1bd93e950dcac59b499c508c6e97aaabe07d0b795913` | evasion | crit (x64 peexe) | RAN-NO-PAYLOAD |  |
| `66ff71d79c19d3bb5a1fc3e51d67a87b75a8e1dae4d7414b541013f48e1dd37c` | unlabeled | gamehack (x64 peexe) | RAN-NO-PAYLOAD |  |
| `6fa899753c5b0970ad9cf3022d0bbb0e31b43bbf39ef0264146e82622881e8ee` | unlabeled | scar (x86 peexe) | RAN-NO-PAYLOAD |  |
| `343a841ff71b570a78017da77a7f6db4ca955c9b65e62b018d7c8b1e2838d3da` | unlabeled | midie (x64 peexe) | PAYLOAD |  |
| `d2740aa4d7b119a8e6763573d288b17c67d270df659ec4da279b762f42372dff` | unlabeled | convagent (x64 peexe) | PAYLOAD | api_loop_limit pc=0x140001d8c last=gdiplus.GdipClosePathFigure |
| `b84bb26a883fb8acedd5dda8e54557f5302b23a3d776e0d8781123a60c4682a4` | unlabeled | shellcoderunner (x64 peexe) | PAYLOAD | api_loop_limit pc=0x46b978 last=kernel32.HeapAlloc |
| `2805fbc8008ee0f63dc602f4e9102e5842d3f9bb78dc92a36e9a09e6ee3d63f1` | unlabeled | mint (x64 peexe) | STOPPED | api_loop_limit pc=0x140025230 last=kernel32.LeaveCriticalSection |
| `4ae649e2168c5b89757e3a7ec4541c264a072e2f49922e308b2405202228b897` | unlabeled | vulndriver (x64 peexe) | RAN-NO-PAYLOAD |  |
| `abd56b4fcdaf52f6bc3f2e99c2b7cfcb2715e84571d6175ea33119360242a53f` | unlabeled | yogi (x64 peexe) | RAN-NO-PAYLOAD |  |

---
_Generated by [Claude Code](https://claude.ai/code)_

</details>
