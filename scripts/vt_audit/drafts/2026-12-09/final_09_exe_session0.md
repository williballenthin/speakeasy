<details open>
<summary><h2>Claude: VT audit finding</h2></summary>

## Summary
When speakeasy runs an EXE, `run_module` creates the process of the EXE without a `session` argument, so it runs in session 0, the services session. The default config has `"session": 1` in the `is_main_exe` entry, and `load_container` already uses it (mandiant/speakeasy#478, closed as completed), but the EXE path does not. ProcessIdToSessionId and WTSGetActiveConsoleSessionId therefore return 0, while WTSEnumerateSessions reports only session 1. On Windows a program started by a user runs in session 1 or higher. Malware that branches on "am I running as a service in session 0" takes the service/watchdog branch under speakeasy and waits forever for a user session, so the user-mode payload (keylogger, C2) never runs.

## How we found it
This came from the weekly VT audit of speakeasy `master` at commit `34b45ebc` (run: #SUMMARY). The sample was selected in the `unlabeled` stratum (packed look, VT label `bypassuac`). The run ended with `api_loop_limit` at pc `0x14000b1a4` (Sleep(60000) loop) after 5,257 API events. The main thread printed `[SB] bridged child is up, staying watchdog-only` with OutputDebugStringA, and a second thread looped on WTSEnumerateSessionsA → WTSQuerySessionInformationA → WTSGetActiveConsoleSessionId (returns 0) → Sleep(2000). mandiant/speakeasy `b266d38` has the same code at `win32.py:302` and stops in the same way.

Sample:
- `564de2db4d2f13c0ca84808f4f98aa13e042d5014d5b5433467c415cdc735b49`: UAC-bypass client with a keylogger ("silent-uac + SYSTEM-boot + keylog-pump" build string), x64 exe. https://www.virustotal.com/gui/file/564de2db4d2f13c0ca84808f4f98aa13e042d5014d5b5433467c415cdc735b49

Reproduce:
```
git -C speakeasy checkout 34b45ebc
python -m speakeasy -t <sample>.exe -o report.json
# or: scripts/vt_audit/run_one.py <sample> <outdir>   (vt-audit branch)
```

## Details
`speakeasy/windows/win32.py:299-302` (EXE path, no session):
```python
        # The main module gets a new process if there is no container process.
        if self.curr_process is None:
            cmdline = self.get_main_command_line(module.emu_path)
            p = objman.Process(self, path=module.emu_path, base=module.base, pe=module, cmdline=cmdline)
```
`speakeasy/windows/objman.py:435` gives `session=0` as the default. Compare the container path, `speakeasy/windows/win32.py:692`: `session=entry.session or 0`. The `is_main_exe` entry in `speakeasy/config.py:178-184` has `"session": 1`.

`WTSGetActiveConsoleSessionId` returns the session of the current process (`speakeasy/winenv/api/usermode/kernel32.py:8274-8279`), and `ProcessIdToSessionId` writes `p.session`. `WTSEnumerateSessions` (`speakeasy/winenv/api/usermode/wtsapi32.py:56`) reports a single session with SessionId 1. So the emulated system has one user session, 1, and the sample runs outside it.

The guest code is control-flow flattened (a state dispatcher at 0x14002753d), so the branch is not one compare. The relevant calls:
```
1400282dc  mov  r8d, 1
1400282e2  call [rbp-0x78]           ; WTSEnumerateSessionsA(0, 0, 1, &info, &count)
1400282eb  setne [rbp+0x12a]         ; ok flag
140028605  call [rbp+0x20]           ; WTSGetActiveConsoleSessionId -> 0
14002860c  mov  [rbp+0x64], eax      ; active session id
14002860f  inc  eax / mov [rbp+0x68], eax   ; 0xFFFFFFFF + 1 check
```

API trace (stock run):
```
kernel32.OutputDebugStringA "[client] BUILD 2026-11-19 silent-uac + SYSTEM-boot + keylog-pump"
kernel32.ProcessIdToSessionId 0x4d8, 0x12ff88c -> 0x1      (*pSessionId = 0)
kernel32.WTSGetActiveConsoleSessionId -> 0x0
kernel32.OutputDebugStringA "[SB] bridged child is up, staying watchdog-only"
kernel32.Sleep 60000        (until api_loop_limit)
```

## Impact
With the monkeypatch below (the main EXE process in session 1), all three runs end without an error and the main thread takes the user-mode path:
- it writes `HKCU\Control Panel\Desktop\LowLevelHooksTimeout`;
- it decodes its C2 and prints it with `OutputDebugStringA("154.211.92[.]109")`; that IP is in the VT sandbox behaviour of this sample;
- a thread installs `SetWindowsHookExW(WH_KEYBOARD_LL)` and pumps messages (keylogger);
- another thread opens the "Power" service and creates a `MyApp_<name>_Mutex` mutex;
- the process calls ExitProcess(0).

Session checks are common in malware that installs itself as a service or as a SYSTEM task and has a separate user-session branch (keyloggers, screen capture, UAC bypass).

## Suggested fix
In `run_module`, take the session (and pid, if set) from the `is_main_exe` entry of the process config, as `load_container` does, with 1 as a fallback. The tested monkeypatch sets session 1 for the process that is created with `pe=`:
```python
orig = objman.Process.__init__
def proc_init(self, *a, **kw):
    orig(self, *a, **kw)
    if kw.get("pe") is not None:
        self.session = 1
objman.Process.__init__ = proc_init
```
Child processes that the sample creates with CreateProcess should probably inherit the session of their parent; that was not tested.

Side gaps seen in the service-branch loop (not the root cause): `WTSQuerySessionInformationA` and `WTSQueryUserToken` have no handler and run from the signature fallback, which returns success without writing the out-parameters (the #72 class).

## Test case
- Sample-based: run the sample; assert that `kernel32.WTSGetActiveConsoleSessionId` returns 1 and that `user32.SetWindowsHookExW` with WH_KEYBOARD_LL is reached.
- Synthetic: a test EXE that calls `ProcessIdToSessionId(GetCurrentProcessId(), &s)` and returns `s` as its exit code; the exit code must be 1 with the default config.

---
_Generated by [Claude Code](https://claude.ai/code)_
</details>
