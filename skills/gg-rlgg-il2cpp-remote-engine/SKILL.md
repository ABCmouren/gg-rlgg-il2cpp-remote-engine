---
name: gg-rlgg-il2cpp-remote-engine
description: Use when working with GG (GameGuardian) or RLGG and the GG/RLGG IL2CPP Remote Engine (libggx.so root helper, com.je.skgame / SceneSystem): build/modify its APKs, use the v1.2.1+ generic ARM64 dynamic Hook agent (HOOK_INJECT, HOOK_REQ, HOOK_POLL, INTERCEPT/PROXY by address or symbol, events), read/search/find/write IL2CPP fields through the legacy helper API, write or debug its Lua client, fix idx=0 or helper/mailbox problems, or work on FINDINST / RLGG performance. Covers app-private-cache transport, dynamic-hook ABI limits and lifecycle, v1.2.1 INTERCEPT_SYM fix, role detection and adaptive polling.
---

# GG / RLGG IL2CPP Remote Engine + Generic ARM64 GGHook — Agent Skill

## 0. Scope and repository

- Upstream/source: https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine
- Latest release (fixed generic hook, v1.2.1+): https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine/releases/latest
- v1.2.0 had a shared `INTERCEPT_SYM` parser bug in both GG and RLGG packages (`ERR bad-address`); use v1.2.1+ fixed assets for symbol intercepts.
- Core sources: `native/gghook_agent.cpp` + bundled ShadowHook v2.0.1 (generic ARM64 hook agent), `src/ggx_helper.c` (root helper and mailbox), `src/ggx_launch.c` (launcher), `native/build_gghook.py`, `tools/build_native.py`, `tools/package_apk.py`.
- Read `docs/GGHOOK.md` for architecture and the complete Chinese hook tutorial in section 9 below before calling hook commands.
- License: MIT for our original code and ShadowHook; base GG/RLGG APKs are third-party and not stored in git.

### Hard constraints (do not violate)

1. Only modify GG/RLGG packages. Never edit the target game APK, game SO, game data, or game directory.
2. The legacy IL2CPP field engine is a non-injecting UID 0 helper opened via `su`. The separate v1.2.1+ dynamic-hook path explicitly calls `HOOK_INJECT` to load the generic ARM64 agent into the target process in memory; it must not modify the game APK/SO/data on disk. Hook core is ARM64-only: do not add x86/x86_64 hook or injector paths.
3. Do NOT put engine files in `/data/local/tmp` or `/sdcard`. Host engine files live only in the host app's `/data/user/0/<host-pkg>/cache`. The hook injector temporarily materializes the agent under the target app's private cache as `.gghook_agent_<pid>.so` and unlinks it after load; the in-process agent uses target-cache `.gghook_req` / `.gghook_resp`.
4. The final Lua script must not write a log file. Output goes to `gg.alert` only.
5. A clean machine means: install GG/RLGG, open once and allow root, run Lua. No manual client deployment.
6. Helper singleton is `flock` on the helper ELF itself, not a lock file.
7. The hook agent is generic: no game class names, field layouts, event decoders or business watch catalogs belong in `libgghook_agent.so`. Lua/business listeners are a separate, intentionally deferred layer.

## 1. Roles, packages and transport

| Role | Package | App private cache | Request / response |
| --- | --- | --- | --- |
| Original GG | `com.tprmc.l` | `/data/user/0/com.tprmc.l/cache` | `.ggx_req_gg` / `.ggx_resp_gg` |
| Original RLGG | `com.eec6e1e69aeee6f6` | `/data/user/0/com.eec6e1e69aeee6f6/cache` | `.ggx_req_rlgg` / `.ggx_resp_rlgg` |
| Repackaged / renamed GG or RLGG | any package returned by `gg.PACKAGE` | `/data/user/0/<SELF_PKG>/cache` | `.ggx_req` / `.ggx_resp` (role `app`, **no suffix**) |

- Helper executable: `<cache>/.ggx_server`, written by the launcher from embedded bytes and executed directly by `su`.
- Transport is line-oriented files in the same private cache: write one command line to `REQ`, wait for non-empty `RESP`, read one line. The helper removes `REQ` after reading and writes `RESP` atomically via `.tmp` rename.
- The legacy memory-engine transport above and the hook control path share the host helper mailbox. For hooks, send `HOOK_INJECT` / `HOOK_REQ` / `HOOK_POLL` / `HOOK_PING` through that mailbox. The helper forwards to the target process through the target's own `.gghook_req` / `.gghook_resp`; Lua normally never touches those target files directly. See section 9.
- `libggx.so` runs in the GG/RLGG app process. In `JNI_OnLoad` it reads `/proc/self/cmdline`: `com.tprmc.l` → role `gg`; `com.eec6e1e69aeee6f6` → role `rlgg`; anything else (including any renamed/repackage) → role `app`. It writes the embedded helper to `<cache>/.ggx_server`, then `su -c "exec <helper> <role> <cacheDir> <helperPath>"`. For role `app` the helper uses suffix `""`, so the mailbox is `<cache>/.ggx_req` / `<cache>/.ggx_resp`.
- Old helper instances from previous builds are killed by matching exact argv tokens for the current helper path and legacy `/data/local/tmp/.ggx_srv_<role>`. Legacy `/data/local/tmp/.ggx_*`, `/sdcard/.ggx_req*`, `/sdcard/.ggx_resp*` and `/sdcard/il2cpp_engine_remote_result.txt` are unlinked on helper start (when not running a test binary from `/data/local/tmp`).

### RLGG/GG detection, host package and role (critical)

- **Detect RLGG vs GG with the global `getrlyunyz` function, not with the package name or `gg.getTargetInfo()`:**

```lua
if type(getrlyunyz) ~= 'function' then
  -- GG
else
  -- RLGG (type(getrlyunyz) == 'function')
end
-- or: local IS_RLGG = (type(getrlyunyz) == 'function')
```

- Separately, use `gg.PACKAGE` to get the **host app's own package name** for the cache path. It is a **string constant, not a function**, and GG and RLGG both implement it. Verified on the same MuMu instance:
  - GG 101.1 (16142): `gg.PACKAGE == "com.tprmc.l"`
  - RLGG 2.0.9.2: `gg.PACKAGE == "com.eec6e1e69aeee6f6"`
- The function name `gg.getPackageName()` does **not** exist: both environments returned `type(gg.getPackageName) == "nil"`. Do not call it.
- Do **not** use `gg.getTargetInfo()` or `gg.getTargetPackage()` for host detection. Both refer to the selected target process (e.g. `com.je.skgame`), not the host; this caused the old `idx=0` bug.
- `app` is RLGG-only (nil in GG). `app.getPackageName()` works in RLGG but is not portable; use `gg.PACKAGE` for the package and `getrlyunyz` for RLGG/GG detection.
- Derive the cache directory and helper suffix from the host package value. Do **not** reject unknown package names — the same code must work for every repackaged/renamed GG or RLGG APK. Keep `getrlyunyz` role detection separate from the helper mailbox suffix: `getrlyunyz` tells the Lua script whether it is GG or RLGG; the suffix depends on what role the installed `libggx.so` launcher actually passed to the helper.

```lua
local SELF_PKG = tostring(gg.PACKAGE or "") -- host's own package, NOT the game; arbitrary when repackaged
if SELF_PKG == "" then
  local ok, p = pcall(function()
    local f = io.open("/proc/self/cmdline", "rb")
    if not f then return "" end
    local s = f:read("*a") or ""; f:close()
    local z = s:find("\0", 1, true)
    if z then s = s:sub(1, z - 1) end
    return s:gsub(":.*$", "")
  end)
  if ok then SELF_PKG = p or "" end
end
local IS_RLGG = (type(getrlyunyz) == 'function') -- true = RLGG, false = GG; independent of package name
local ROLE = IS_RLGG and 'rlgg' or 'gg'

-- Mailbox suffix follows the installed libggx launcher's role, not ROLE above.
-- Current shipped launcher: original names get _gg/_rlgg; any renamed package is role app -> no suffix.
local SUFFIX = ""
if SELF_PKG == "com.eec6e1e69aeee6f6" then SUFFIX = "_rlgg"  -- original RLGG package only
elseif SELF_PKG == "com.tprmc.l" then SUFFIX = "_gg"       -- original GG package only
end
local CACHE_DIR = "/data/user/0/" .. SELF_PKG .. "/cache"
local REQ  = CACHE_DIR .. "/.ggx_req" .. SUFFIX
local RESP = CACHE_DIR .. "/.ggx_resp" .. SUFFIX
```

- The package comparisons above only preserve the two original packages' suffixed mailboxes. **For any other/renamed package, leave `SUFFIX = ""`** because the shipped `libggx.so` launches the helper as role `app`, which opens unsuffixed `.ggx_req` / `.ggx_resp` in that package's cache. Never hardcode another host's cache path or force `_gg`/`_rlgg` on a renamed package (`ERR:request-write`). Multiple renamed copies coexist safely because their cache directories differ even though both use the unsuffixed mailbox names.
- If you rebuild the launcher with a custom package→role table, keep the Lua suffix mapping in sync. Simplest: treat all custom package names as role `app` / empty suffix; no launcher rebuild is required for arbitrary package names.
- `CONFIG.PACKAGE` in the test script is the **target game** package (default `"com.je.skgame"`), unrelated to `gg.PACKAGE` (host package). Keep the game explicit so RLGG can query it even when `com.tprmc.l` is selected.
- **The helper's target PID and RLGG's selected process are two different things.** Helper commands use the PID returned by `PING com.je.skgame` and read `/proc/<pid>/mem`; they do not change RLGG's selected process. Any Lua that then calls `gg.getValues` / other direct `gg.*` memory APIs reads RLGG's *currently selected* process. On RLGG, call `gg.setProcess('com.je.skgame')` before those reads (and recheck with `gg.getTargetInfo()`), otherwise the helper can initialize successfully while every direct read returns empty and the script reports `未读取到玩家，请稍后再试`.

## 2. Quick agent workflow

1. Detect RLGG/GG with `type(getrlyunyz) == 'function'`, read the host package with `gg.PACKAGE`, derive the mailbox suffix and set `CACHE_DIR`, `REQ`, `RESP` as in section 1.
2. Send `PING com.je.skgame` (or pid) and parse `pid`, `idx`, `lvl`. First call may build the class index (hundreds of ms). If `idx==0`, check diag fields and see section 7.
3. Send `CLASS <pid> - SceneSystem` (or `<ns> <name>`); get `KLASS 0x...`.
4. Use `FIELDS` to enumerate, `SEARCH` for substring, `FIELD` for exact field → `FIELD 0x<desc> <offset>`.
5. Use `FINDINST <pid> <klass> <max> [aligned_goal]` to get instance candidates; page-aligned (`addr & 0xfff == 0`) candidates are usually static singletons. Returned list is sorted.
6. Verify object header with `READ <pid> <addr> 8` equal to the little-endian class pointer when needed.
7. Read with `GETFIELD`; write with `SETFIELD`. Always save the old value first and restore it after testing.
8. Success invariant for the bundled smoke test: `RESULT: PASS | PASS=9 FAIL=0 SKIP=0`.

### RPC client pattern (Lua)

Use the bundled script as the reference for the RPC polling pattern. Its `rpc(cmd, timeout_ms)` writes one line, then polls `RESP` adaptively (older v1.0.0 copies still use RLGG-only `app.getPID` for role detection; new clients must use `type(getrlyunyz) == 'function'` for RLGG/GG detection and `gg.PACKAGE` for the host package/cache snippet in section 1 instead):

```lua
-- 2ms for the first 3 tries, then 6ms, then 20ms; never spin at 1-5ms forever
local waited, tries = 0, 0
while waited < limit do
  tries = tries + 1
  local step = (tries <= 3) and 2 or ((tries <= 8) and 6 or 20)
  gg.sleep(step); waited = waited + step
  local f = io.open(RESP, "r")
  if f then local s = f:read("*a"); f:close(); if #s > 0 then return (s:gsub("[\r\n]+$", "")) end end
end
return "ERR:timeout"
```

- Fewer wakeups matter especially in RLGG; fixed 2–5ms polling caused RLGG total time to be 2× worse.
- Use generous timeouts: PING up to 120 s (real devices/level 2), CLASS 20 s, FINDINST 60 s, others 12–15 s.
- Do not call PING repeatedly in a loop: repeated PING on same pid reuses index (fast). After CLASS/NONE the helper may automatically upgrade index levels.

## 3. Lua script configuration and helpers

File: `lua/GG_IL2CPP_RemoteEngine_Test.lua`.

```lua
local CONFIG = {
  PACKAGE      = "com.je.skgame", -- explicit target; nil = current selected process (GG target / RLGG selected target)
  CLASS_NAME   = nil,             -- e.g. "SceneSystem" or "Qqpd.Modules.Scene.BaseActor"
  FIELD_NAME   = nil,             -- e.g. "lastPing"; "" = metadata only
  WRITE_VALUE  = nil,             -- integer string; nil = default 424242 for SceneSystem; "" = no write
  INSTANCE     = nil,             -- "0x..." fixed object; nil = auto FINDINST
  ASK_ALWAYS   = false,           -- true = prompt input (GG UI)
  MAX_INST     = 24,              -- 1..256 candidates requested
  FIND_ALIGNED = 1,               -- 1 = stop after first page-aligned candidate; 0 = full max
}
```

Helper functions inside the bundled script:

| Function | Input | Behavior / output |
| --- | --- | --- |
| `say(s)` | any | append a line to in-memory `out`; never writes a file |
| `trim(s)` | any | string with leading/trailing whitespace removed |
| `msleep(ms)` | number | `gg.sleep(ms)` if available, else `os.execute("sleep ...")` |
| `uptime_sec()` | none | wall-clock seconds; uses LuaJ `os.clock()` first (millisecond wall clock; verified in GG/RLGG), falls back `/proc/uptime` |
| `check(cond, name, detail)` | bool, string, string | increments `pass`/`fail`, appends `[PASS]`/`[FAIL]` line, returns cond |
| `skipped(name, why)` | string | increments `skip`, appends `[SKIP]` line |
| `rpc(cmd, timeout_ms)` | command string, timeout | returns response line without trailing CR/LF, or `ERR:open-req ...`, `ERR:write-req`, `ERR:timeout`; records per-command elapsed ms in `timings` |
| `le64(hex)` | hex string | reverses the 16 hex chars to little-endian bytes for object-header comparison |
| `getfield(obj)` | hex string | calls GETFIELD and returns raw response plus parsed `type,value,size,offset,addr` |
| `headerOK(obj)` | hex string | calls READ 8 and checks it equals `le64(klass)`; returns ok, raw, got |
| `finish()` | none | appends `[INFO] 耗时ms: ... TOTAL=...` when timings exist, joins `out`, shows `gg.alert(text,"关闭")`; writes no file |

`finish()` is the only output path; no logfile is written. At script start it calls `os.remove(CACHE_DIR.."/il2cpp_engine_remote_result.txt")` and `os.remove("/sdcard/il2cpp_engine_remote_result.txt")` only to clean logs left by older script versions.

## 4. Legacy memory-reading engine command/function reference (still present in helper source)

All commands are single lines. `<pid>` decimal; hex args with `0x`; `ns` `-` means no namespace. Errors start with `ERR`.

### 4.1 `PING <package-or-pid>`

- Parses package → pid (reads `/proc/*/cmdline` exactly) or accepts decimal pid.
- Opens/keeps `/proc/<pid>/mem`; builds/reuses class index.
- Fast level 0 uses scudo secondary / malloc / heap. If `idx < 256`, upgrades level 1 (scudo primary etc.) then level 2 (generic private rw non-exec anonymous). `CLASS` miss also triggers upgrades.
- Return: `PONG pid=<int> resolved=1 ver=3 idx=<int> build_ms=<f> maps_ms=<f> scan_ms=<f> looks=<int> su=0 partial=<0|1> mask=0x0 lvl=<0|1|2> regions=<int> mb=<f> generic=<0|1>`
- `partial=0` means no further level is available/needed; `partial=1` when current plan is a subset.
- `lvl=0` is the fast path; real phone v83: `idx=21578 build_ms=255.50 lvl=0 regions=16 mb=200.0`. MuMu: `idx=20435 build_ms~150–250ms`.
- With no scudo VMA names, a level-0 scan can see `regions=0/looks=0`, then the same PING automatically runs level 2 and returns final `idx/lvl/regions/mb`.
- Errors: `ERR:pid-not-found <arg>`, `ERR:bad-pid`, `ERR:open-mem errno=<e>`, `ERR:maps-or-index errno=<e>`.

### 4.2 `CLASS <pid> <ns-or--> <class-name>`

- Finds an Il2CppClass by short name and optional namespace. `ns=-` matches short name regardless of namespace.
- Return: `KLASS 0x<hex>` or `NONE`.
- If not found in fast index, helper rebuilds higher levels automatically before answering `NONE`.
- Example: `CLASS 1980 - SceneSystem` → `KLASS 0x731824b662b0`.

### 4.3 `FIELDS <pid> <klass>`

- Enumerates instance fields from `Il2CppClass::fields` (+0x80 pointer) with 32-byte FieldInfo entries: name ptr, type ptr, klass ptr, offset (u32). Stops at first invalid entry/class mismatch or 8192.
- Return: `FIELDS <count> [{"name":"...","offset":<int>,"desc":"0x...","type":"..."},...]` (single line).
- `desc` = FieldInfo address; `type` = kind name from type bits.
- Instance fields only; no static fields, no methods. Example count=263 for SceneSystem.
- Error: `ERR fields`, `ERR too-big`.

### 4.4 `SEARCH <pid> <klass> <substring>`

- Case-sensitive substring (`strstr`) filter over field names. Returns same JSON entry format as FIELDS.
- Return: `SEARCH <count> [{"name":...},...]`; count can be 0 (not an ERR). Example: `SEARCH 1980 0x7318... lastPing` → `SEARCH 1 [{"name":"lastPing","offset":40,"desc":"0x731825f11978","type":"int"}]`.
- Use FIELD for exact-name lookup.

### 4.5 `FIELD <pid> <klass> <field-name>`

- Exact field name lookup (same loop as FIELDS).
- Return: `FIELD 0x<desc> <offset>` or `NONE`. Example `FIELD 0x731825f11978 40`.

### 4.6 `FINDINST <pid> <klass> <max> [aligned_goal]`

- Scans qwords equal to `klass` in private/rw/non-exec/anonymous mappings (size 8..768 MB each), skipping the class’s own mapping and shared/exec/file mappings and Houdini/dalvik/CFI/guard arenas.
- `max`: 1..256. `aligned_goal`: optional 0..8; scanner stops when that many page-aligned (`addr & 0xfff == 0`) hits have been seen. Omitted/0 means scan to max. Bundled Lua sends 1 by default.
- Work is parallel: 4–8 threads (online CPUs, capped 8), 4 MB read chunks, shared atomic region queue, atomic early stop; returned hits are sorted ascending.
- Return: `INST <count> [0x<addr> ...] ms=<f> mb=<f> regions=<int>`; count ≤ max; with early stop count may be 1 even if max=24.
- Example: `FINDINST 1980 0x731824b662b0 24 1` → `INST 1 0x7318c4647000 ms=250.4 mb=1032.1 regions=314`.
- On MuMu: old single-thread/full was ~910 ms (2 GB); optimized full ~370–400 ms (~1.67 GB); page-aligned early stop ~250–320 ms. On phone, use early stop unless you truly need all instances.
- Error: `ERR max` (out of range), `ERR maps` (unexpected scan failure).

### 4.7 `READ <pid> <addr> <len>`

- Reads raw bytes via pread; `len` 1..32768 and range must be mapped/readable via `range_ok(addr,len,0)`.
- Return: `READ <lowercase hex>`; e.g. `READ 1980 0x7318c4647000 8` → `READ b062b62418730000` (little-endian class pointer).
- Errors: `ERR read-range`, `ERR read`, `ERR oom`.

### 4.8 `GETFIELD <pid> <obj> <klass> <field-name>`

- Finds field by exact name; derives kind from `type+8` bits `(bits>>16)&0xff`; checks field size/kind; checks mapped readable range; reads via pread; formats value.
- Return: `VALUE <type> <value> size=<n> offset=<off> addr=0x<addr>`
- Example: `VALUE int 16 size=4 offset=40 addr=0x7318c4647028`.
- Supported kinds and formats:

| kind ids | formatted output | size |
| --- | --- | --- |
| 2 bool | `true` / `false` | 1 |
| 3 char | unsigned 16-bit number | 2 |
| 4 sbyte / 5 byte | decimal (byte printed as unsigned char via snprintf) | 1 |
| 6 short / 7 ushort | decimal | 2 |
| 8 int / 9 uint | decimal | 4 |
| 10 long / 11 ulong | decimal | 8 |
| 12 float / 13 double | decimal (%.7g / %.12g) | 4 / 8 |
| 14 string / 15 ptr / 18 class / 20 array / 21 genericinst / 24 intptr / 25 uintptr / 27 fnptr / 28 object / 29 szarray / 30 mvar | `0x%llx` pointer value; string is NOT dereferenced | 8 |
| 17 valuetype | unsupported → `ERR unsupported-type kind=17` | — |

- Errors: `ERR field-not-found`, `ERR unsupported-type kind=<n>`, `ERR read-range`, `ERR read`.

### 4.9 `SETFIELD <pid> <obj> <klass> <field-name> <value>`

- Exact field lookup, kind/size validation, `range_ok(addr,sz,1)` requires mapped writable range, pread/pwrite. Does NOT auto-restore previous value; caller must read before write and restore.
- Return: `OK wrote=<n> readback=<value> addr=0x<addr>`; readback is formatted from the written buffer (same fmt_value as GETFIELD).
- Parsing of `<value>`:
  - bool: `1`/`true` true, anything else false
  - char/short/ushort/sbyte/byte/int/uint/long/ulong: `strtoll` (decimal, `0x` accepted)
  - float/double: `strtod`; pointers/string/class/array/etc: `strtoull(...,16)` (pass hex, `0x` optional)
- Example: save `16`; `SETFIELD ... lastPing 424242` → `OK wrote=4 readback=424242 addr=0x7318c4647028`; restore `SETFIELD ... lastPing 16` → `OK wrote=4 readback=16 addr=0x7318c4647028`.
- Errors: `ERR field-not-found`, `ERR unsupported-type kind=<n>`, `ERR write-range`, `ERR write`.

### 4.10 Error strings (complete set)

`ERR:pid-not-found <arg>`, `ERR:bad-pid`, `ERR:open-mem errno=<n>`, `ERR:maps-or-index errno=<n>`, `ERR fields`, `ERR too-big`, `ERR search`, `ERR oom`, `ERR cmd`, `ERR field-not-found`, `ERR unsupported-type kind=<n>`, `ERR read-range`, `ERR read`, `ERR write-range`, `ERR write`, `ERR maps`, `ERR max`, `ERR:open-req ...`, `ERR:write-req`, `ERR:timeout`.

## 5. Correctness/performance pitfalls

- **Never classify the host with `gg.getTargetInfo()` / `gg.getTargetPackage()`** — both refer to the selected target, not the script host. Use `gg.PACKAGE` (string constant) as above. `gg.getPackageName` does not exist in either host.
- **Direct API reads need the selected process, the helper does not.** In RLGG, `gg.setProcess('com.je.skgame')` first; helper `PING` resolving the game PID does not select it for `gg.getValues`. A GG script that works does not prove RLGG is selecting the game. To make one script work in both hosts regardless of RLGG's selected process, route every memory read through the helper's `READ <pid> ...` (the pid from `PING`), as in `太空杀_身份透视_v16_通用.lua`; then no `gg.getValues`/`setProcess` is needed.
- **First PING builds index**: do not assume `idx=0` means broken; inspect `lvl/regions/mb/generic`. `regions=0` on a device with no recognized allocator names triggers automatic level 2 in the same PING (v83+).
- **FINDINST object header**: verify with `READ 8` comparing little-endian class pointer if a candidate fails field read. Page-aligned first candidate is preferred for static singleton classes.
- **Range checks**: GETFIELD/SETFIELD/READ require address range inside a mapped readable (write requires writable) region; unmapped/overflow returns `ERR *-range`.
- **Pointer-like fields**: GETFIELD returns the pointer value, not dereferenced string/object. Array/valuetype/generic element access and method calls are not implemented.
- **Threading**: FINDINST uses up to 8 pthreads with atomic shared queue; `max` clamp 256. Do not run two simultaneous requests to the same helper (single mailbox); one command at a time.
- **RLGG slowness**: use adaptive polling in Lua (2 ms → 6 ms → 20 ms), not 5 ms fixed. In MuMu final: GG `TOTAL=780ms`, RLGG `TOTAL=580ms`.
- **File hygiene**: if you add a new script, do not write logs. Only app-private `.ggx_server`, `.ggx_req_*`, `.ggx_resp_*` remain; uninstall removes them. Do not create `/data/local/tmp` or `/sdcard/.ggx_*` files.
- **Build from source**: `python tools/build_native.py --ndk "$ANDROID_NDK_HOME"`; generates helper+header+two libs. `python tools/package_apk.py ...` repacks a patched base APK (base must already have `System.loadLibrary("ggx")` in Application). See `docs/BUILD.md`.

## 6. Internal C functions (maintenance reference)

`src/ggx_helper.c`:

| Function | Returns / behavior |
| --- | --- |
| `now_ms()` | `double` monotonic ms via `clock_gettime(CLOCK_MONOTONIC)` |
| `proc_cmdline_has_token(pid, want)` | `int` 1 if exact NUL-separated argv token `want` exists in `/proc/<pid>/cmdline` |
| `kill_older_helpers(role, selfpath)` | void; two passes SIGTERM/SIGKILL older helpers matching current `selfpath` or legacy `/data/local/tmp/.ggx_srv_<role>`; sleeps 200ms between |
| `cleanup_legacy_files(role, selfpath)` | void; unlink legacy sdcard mailbox/log, and if selfpath not in /data/local/tmp, unlink all `.ggx_*` files there |
| `rm(addr,buf,len)` | int 0 if pread full len from g_fd, else -1 |
| `wm(addr,buf,len)` | int 0 if pwrite full len, else -1 |
| `ga_mapped(addr,len)` | int 1 if [addr,addr+len) inside one mapped g_rng region; legacy helper used by unused bmap code |
| `range_ok(addr,len,write)` | int 1 iff range mapped, readable, and writable if `write!=0` |
| `bmap_build(ranges,nr)` / `block_mapped(addr)` | legacy page bitmap helpers (unused) returning 0/1 or -1 |
| `rstr(addr,out,cap)` | int length of NUL-terminated printable ASCII string read via pread, or -1 |
| `inspect_class(k,out)` | int 1 if k looks like Il2CppClass: reads header 0xa8 bytes at k, name at +0x10, type bits at +0x28, requires type 1..0x30 and printable non-empty name; fills `ci_t{k,ns_ptr,name}` |
| `ci_add_entry(e)` | void; deduplicates by class ptr using 1M-entry open-addressed table (shift>>4 hash), grows g_ci up to 262144 entries |
| `try_add(k)` | int 1 if `inspect_class` succeeds; appends entry |
| `add_run(q,n)` | int 1 if first 4 of n candidates include a valid class; legacy helper (unused) |
| `load_maps(pid,scan,&nscan,maxscan)` | int 0 if maps nonempty else -1; fills g_rng readable ranges, iscan for private/rw/non-exec anonymous non-bad mappings, and planner arrays g_alist/g_glist; records g_plan_regions/g_plan_mb/g_has_alloc_more/g_has_generic |
| `validate_worker(arg)` | pthread worker: each qword candidate → inspect_class; returns ci_t array |
| `run_filter_worker(arg)` | pthread worker: for each pointer run checks first up to 4 entries; sets run.active |
| `pool_push(pool,&n,&cap,v)` | int 0 growth/push, -1 on realloc failure |
| `run_push(runs,&n,&cap,r)` | int 0 growth/push, -1 on realloc failure |
| `scan_region(job,s,e)` | void; pread in 4 MB chunks; finds runs of plausible pointers (threshold 64 fast / 16 full), pushes pool+runs |
| `scan_worker(job)` | pthread worker; pulls atomic region index g_scan_next and calls scan_region |
| `build_index()` | int 0/-1; loads maps, parallel region scans, stage A parallel run filter, stage B parallel class validation and inserts into g_ci; sets timing globals and logs `GGXEngine: index ...`; advances g_index_level only as requested |
| `ensure_target(pid,err,cap)` | int 0/-1; on pid change resets index/maps/fd, opens `/proc/pid/mem`; triggers build_index if not ready |
| `resolve_pid(arg)` | int pid; numeric arg directly else exact `/proc/*/cmdline` match |
| `find_class(ns,name)` | uint64 class ptr or 0; optional ns exact match via rstr |
| `get_fp(k,&fp)` | int 0/-1; reads fields pointer at class+0x80 |
| `read_field(k,fp,i,&namep,&typep,&off)` | int 1 if FieldInfo at fp+i*32 has e[2]==k; outputs name/type/offset |
| `find_field(k,name,&desc,&typep,&off)` | int 1 if exact field found among up to 8192 entries; gives FieldInfo desc, type ptr, offset |
| `ga_kind(typep)` | int `(bits>>16)&0xff` from typeptr+8, -1 on read failure |
| `kind_size(k)` | int byte size 1/2/4/8 for supported kinds, -1 otherwise |
| `kind_name(k)` | const char* type name used in FIELDS/GETFIELD |
| `fmt_value(k,raw,out,cap)` | void; formats scalar/pointer value as described in 4.8 |
| `fields_json(k,out,cap)` | int field count or -1; writes JSON array up to cap |
| `search_json(k,needle,out,cap)` | int match count or -1; JSON array filtered by substring |
| `find_scan_buf(buf,got,base)` | inline void; scans qword buffer for `g_find.klass`, records hits atomically; stops after `aligned_goal` page-aligned hits; sets stop at max |
| `find_worker(unused)` | pthread worker; atomically claims regions, 4 MB pread, calls find_scan_buf; tracks bytes/regions |
| `cmp_u64(pa,pb)` | qsort comparator ascending |
| `scan_instances(klass,max,hits,aligned_goal)` | int count (clamped max) or -1; initializes g_find, starts 1..8 workers + main help, joins, sorts hits, sets g_find_mb/g_find_regions |
| `rebuild_index(level)` | int build_index result; no-op if already >=level; resets g_ci/g_seen and g_idx_ready=0 |
| `handle_cmd(line,resp,cap)` | void; parses and executes all commands above, writes one response line to resp |
| `mailbox_loop(unused)` | void* thread never returns; `usleep(2000)` poll; read g_req, remove it; handle_cmd; write g_resp.tmp then rename to g_resp |
| `main(argc,argv)` | int; args `role [mailbox_dir] [self_path]` or `role <numeric test level>`; forks daemon, setsid, /dev/null, kill old helpers, cleanup legacy, flock helper ELF, unlink stale resp, logs start, enters mailbox loop |

`src/ggx_launch.c`:

| Function | Returns / behavior |
| --- | --- |
| `find_su()` | const char* first X_OK of `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/data/adb/ksu/bin/su`, `/data/adb/magisk/su`, or NULL |
| `JNI_OnLoad(vm,reserved)` | jint JNI_VERSION_1_6 always; reads `/proc/self/cmdline` → role gg/rlgg/app; ensures `/data/user/0/<pkg>/cache`; writes embedded `ggx_helper_elf` to `<cache>/.ggx_server` chmod 0700; forks; child `execl(su,"su","-c","exec <helper> <role> <cacheDir> <helperPath>")`; logs `GGXLaunch: launch ...`; never waits |

## 7. Failure diagnosis checklist

| Symptom | Check / fix |
| --- | --- |
| Raw PING `idx=0`, `regions=0`, `looks=0` | Old v82 only scudo. Use v83+ (level 2 generic fallback). Verify `lvl`, `generic=1`, and APK version. |
| `ERR:open-mem` / no PONG timeout | Root not granted to GG/RLGG; `su` or helper exec failed. Check `logcat -s GGXLaunch:* GGXEngine:*`. |
| RLGG sees `package=com.tprmc.l` / idx 0 | Old script used `gg.getTargetInfo()`/`getTargetPackage()` for host detection. Detect RLGG/GG with `type(getrlyunyz) == 'function'` (function → RLGG, non-function → GG), use `gg.PACKAGE` only for host cache/suffix, keep default target `com.je.skgame`. For original RLGG confirm `role=RLGG mailbox=/data/user/0/com.eec.../cache/.ggx_resp_rlgg`; for a renamed package expect the unsuffixed `.ggx_resp` in its own cache. |
| `ERR:request-write` in RLGG with GG v16 | Script hardcodes GG's private cache `/data/user/0/com.tprmc.l/cache/.ggx_req_gg`. Detect RLGG vs GG with `getrlyunyz`; derive `CACHE_DIR` from `gg.PACKAGE`; use `_gg` only for original GG, `_rlgg` only for original RLGG, and `""` for any renamed package (unless the launcher was rebuilt with a different role mapping). |
| Renamed/repackaged GG or RLGG cannot connect to helper | Check `gg.PACKAGE` gives the new package and that the launcher is present; unknown packages launch helper with role `app`, so use `.ggx_req` / `.ggx_resp` (no suffix) under `/data/user/0/<new-package>/cache`. Do not copy the old `_gg`/`_rlgg` suffix or path. |
| RLGG initializes helper successfully, then `未读取到玩家，请稍后再试` | Helper `PING` uses the game PID directly, but direct `gg.getValues` reads RLGG's currently selected process. Either call `gg.setProcess('com.je.skgame')` before direct reads, or route all reads through helper `READ <pid> ...` (as in `太空杀_身份透视_v16_通用.lua`) so the selected process does not matter. |
| RLGG slower than GG | Use final adaptive polling (2→6→20 ms), not fixed 5 ms. Check `TOTAL` line; if RLGG TOTAL similar but wall slower, RLGG cloud module load (~0.4 s) is outside script timer. |
| `NONE` from CLASS | Class/namespace wrong, or Unity layout version differs (fields offsets name+0x10/ns+0x18/bits+0x28/fields+0x80, FieldInfo 32B). Check `lvl/regions/mb`. |
| `ERR unsupported-type kind=17` | Inline valuetype is not implemented; use pointer/scalar fields only. |
| `ERR write-range` / `read-range` | Computed field address falls outside mapped readable/writable range; verify obj address and offset. |
| Object header mismatch | Candidate is not instance; try next FINDINST candidate or specify valid `INSTANCE`. |
| Files reappear in `/data/local/tmp` or `/sdcard` | You are running an old APK/launcher; v84/v55 helper runs from app private cache and cleans legacy files at start. |

## 8. Verification commands

```bash
# should print only final deliverables + clean gh_repo
ls -lh GG_Bridge_v84_clean.apk RLGG_Bridge_v55_clean.apk GG_IL2CPP_RemoteEngine_Test.lua README_RemoteEngine_Clean.md GG_RLGG_RemoteEngine_Standalone.zip
# repo build reproducibility (outputs lib hash equal to APKs)
python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
# device cleanliness after running the Lua once
adb shell su -c 'ls -la /data/local/tmp | grep .ggx_ || echo TMP_CLEAN'
adb shell su -c 'ls -la /sdcard | grep -E "ggx|il2cpp_engine" || echo SDCARD_CLEAN'
```

Expected in-app result: first INFO line shows `role=GG` or `role=RLGG` and private-cache mailbox; final lines show `RESULT: PASS | PASS=9 FAIL=0 SKIP=0` and `[INFO] 耗时ms ... TOTAL=...`.


---

## 9. 通用 ARM64 动态 Hook 使用教程（v1.2.1+ / generic-4）

> 本节是 v1.2.1+ 新增能力，面向后续 Agent 和调用方。页面顶部的“禁止注入”只描述旧的 IL2CPP 内存读取引擎；动态 Hook 明确通过 `HOOK_INJECT` 在内存中加载通用 agent，不修改游戏磁盘文件。

### 9.1 能力边界与前置条件

- 内核：官方 ShadowHook v2.0.1（上游 `bytedance/android-inline-hook`，tag `v2.0.1`，commit `854c775c2c3676e57a0f383597ebf420b5204161`）静态链接进 `native/dist/libgghook_agent.so`；仅 ARM64（AArch64，API 28）。`armeabi-v7a/libggx.so` 只是旧 32 位启动兼容壳，不含 GGHook；没有 x86/x86_64 Hook。
- `libggx.so`（GG/RLGG 内）内嵌 ARM64 helper；helper 内嵌唯一通用 agent。helper 进程以 root 身份运行；注入目标是 ARM64 guest 进程。当前 helper 的引导路径依赖 Unity 目标（`libunity.so`）并已在 MuMu Houdini 上的 `com.je.skgame` 实测，不应假定任意非 Unity 进程都能注入。
- 通用 agent 只提供：模块/符号解析；按地址或符号安装 **intercept（只观察入口寄存器）**；按地址或符号安装 **proxy（转发原函数并记录入参/返回值）**；槽位/事件管理。没有游戏字段解码、没有业务监听目录。
- `v1.2.0` 的 `INTERCEPT_SYM` 在 GG、RLGG 两边都返回 `ERR bad-address`（分发时被 `INTERCEPT` 分支抢占）。`v1.2.1+` 已把 `INTERCEPT_SYM` 分支放在 `INTERCEPT` 之前；PONG 的 `version=generic-4` 没变，必须按发布版本/实测行为判断，不能只靠该字段区分 `v1.2.0` 与修复版。
- 当前通用 proxy ABI：最多 8 个整数/指针参数，返回整数/指针/void 的低 64 位；不捕获 FP/SIMD 的 v0–v7，不支持浮点/向量参数、结构体按值返回、C++ 异常展开。事件里的 x0–x7/a0–a7 是机器寄存器快照，不代表被调函数真的声明了这么多参数。
- 本次实测的是地址/符号 × intercept/proxy 四种安装方式、两个自检、事件、计数清零和卸载；未逐个占满 16 proxy + 48 intercept 槽位做容量压力测试。

### 9.2 两层命令与邮箱

| 层 | 邮箱/通道 | 发送方 | 主要命令 |
| --- | --- | --- | --- |
| 调用方 → 宿主 helper | 宿主 app cache：GG `.ggx_req_gg/.ggx_resp_gg`；RLGG `.ggx_req_rlgg/.ggx_resp_rlgg`；改名包无后缀 | Lua 的 `rpc()`、`tools/hook_ctl.py`、adb root | `HOOK_INJECT`、`HOOK_REQ`、`HOOK_POLL`、`HOOK_PING` |
| 宿主 helper → 目标进程 agent | 目标 app cache 的 `.gghook_req` / `.gghook_resp`（无后缀） | 仅 helper 转发 | `PING`、`MODULES`、`RESOLVE`、`INTERCEPT*`、`PROXY*`、`HOOKS`、`EVENTS` 等 |

代理内部细节：

- `HOOK_INJECT <pkg|pid>`：解析目标 PID；将内嵌 ARM64 agent 临时写到目标 cache 的 `.gghook_agent_<pid>.so`；原生 ARM64 与翻译 ARM 环境走同一路径：先给 Unity `nativePause` JNI 入口装一次性代码洞，再用标准 VIEW intent 让已在前台的启动 Activity 单顶重入，回调执行代码洞并 dlopen agent；全程不发送 HOME 键、不启动 launcher、不切换任务。非 Unity 目标再尝试数据 GOT 槽/冷入口候选；成功后 unlink 临时文件。
- `HOOK_INJECT_ASYNC <pkg|pid>` / `HOOK_INJECT_STATUS`：helper 后台线程注入并立即返回，邮箱仍可响应短 PING/状态查询；Lua 客户端用它们做非阻塞挂接，旧固定 120 秒 socket 超时由 `@<ms> <cmd>` 前缀覆盖。
- `HOOK_REQ <target> <agent command>`：`<target>` 是包名或数字 PID；后面整行原样转发。例：`HOOK_REQ com.je.skgame PROXY_SYM libc.so getpid demo_getpid`。
- `HOOK_POLL <target> <since> [max]`：等价的原始事件接口，内部发 `EVENTS <since> <max>`；`max<=0` 或 `>192` 会被 agent 改成 96。适合只需要事件轮询时使用。
- `HOOK_PING <target>`：内部发 `PING`；用于确认 agent 是否在线和读取全局计数。
- helper 对 agent 的多行响应会把 `\n`/`\r` 压成 `|` 后放入宿主 `.ggx_resp_*`。所以通过 `HOOK_REQ ... EVENTS` 或 `HOOK_POLL` 读到的是一条用 `|` 分隔的文本：`OK events=... from=...|E kind=...|...|END ...`；直接读 agent 的 `.gghook_resp` 才是真正换行。
- 同步 `HOOK_INJECT` 未完成时 helper 邮箱会等待；脚本侧应优先用 `HOOK_INJECT_ASYNC` 并短轮询 `HOOK_INJECT_STATUS`/`HOOK_PING`。agent 邮箱只做单线程顺序处理。

### 9.3 开发机 CLI 快速开始（`tools/hook_ctl.py`）

`tools/hook_ctl.py` 默认连接 RLGG 宿主、serial `192.168.1.3:5555`。首次使用先打开宿主 app 让其写出并启动 `.ggx_server`；然后用 root helper 注入目标：

```bash
cd C:/tksdump/gh_remote
# RLGG（默认 MAILDIR=/data/user/0/com.eec6e1e69aeee6f6/cache, SFX=_rlgg）
python tools/hook_ctl.py HOOK_INJECT com.je.skgame
python tools/hook_ctl.py HOOK_PING com.je.skgame
python tools/hook_ctl.py HOOK_REQ com.je.skgame SELFTEST
python tools/hook_ctl.py HOOK_REQ com.je.skgame SELFTEST_PROXY
```

GG 宿主使用自己的邮箱后缀（Windows Git Bash 要禁止 POSIX 路径自动转换，否则 `/data/...` 会变成 `C:/Program Files/Git/...`）：

```bash
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
GGX_MAILDIR=/data/user/0/com.tprmc.l/cache GGX_SFX=_gg \
  python tools/hook_ctl.py HOOK_REQ com.je.skgame PING
```

- `GGX_MAILDIR` 指定宿主 cache，`GGX_SFX` 为 `_gg`/`_rlgg`（改名包为空）；`GGX_WAIT_TICKS` 每个 tick 约 50 ms，默认 600 ticks≈30 s；`ADB`、`SERIAL` 可覆盖 adb 路径/设备。
- `HOOK_INJECT` 可能超过几秒；若 CLI 没及时打印，先看宿主 `.ggx_resp_*` 或 `ps -A | grep ggx_server`，再 `HOOK_PING`，不要盲目重复注入。
- 注入后目标 `/proc/<pid>/maps` 可看到 `.gghook_agent_<pid>.so (deleted)` 以及 `[anon:shadowhook-island]`；前者正常，因为 helper 加载后已 unlink。

### 9.4 Lua 中封装 Hook RPC

复用旧章节的 `rpc(cmd, timeout_ms)`（宿主邮箱由 `gg.PACKAGE`/`getrlyunyz` 推导）。在 `rpc` 外层加 Hook 函数即可；不要让 Lua 直接写游戏 cache：

```lua
local TARGET = "com.je.skgame"   -- 或 PING 返回的数字 pid
local function hook_inject(timeout_ms)
  -- 首次注入给足 30~60 秒；只有需要时才调用，失败后先用 HOOK_PING 判断状态
  return rpc("HOOK_INJECT " .. TARGET, timeout_ms or 60000)
end
local function hook_req(agent_cmd, timeout_ms)
  -- agent_cmd 是 PING/MODULES/EVENTS/PROXY_SYM... 等不带 HOOK_ 前缀的命令
  return rpc("HOOK_REQ " .. TARGET .. " " .. agent_cmd, timeout_ms or 12000)
end
local function hook_ping()
  return hook_req("PING", 12000)
end
local function hook_poll(since, maxn)
  return rpc(("HOOK_POLL %s %d %d"):format(TARGET, since or 0, maxn or 96), 12000)
end
local function hook_events(since, maxn)
  return hook_req(("EVENTS %d %d"):format(since or 0, maxn or 96), 12000)
end
```

解析示例：

```lua
local pong = hook_ping()
-- PONG pid=29428 version=generic-4 hooks=0 events=2056 calls=8 arming=shadowhook-upstream-2.0.1
local pid = tonumber(pong:match("pid=(%d+)"))
local total = tonumber(pong:match("events=(%d+)")) or 0
local raw = hook_events(total, 32)       -- 只看 seq > total 的新事件
for seg in raw:gmatch("[^|]+") do     -- helper 把换行压成 |
  if seg:match("^E kind=pre ") or seg:match("^E kind=proxy ") then
    local kind = seg:match("kind=(%w+)")
    local label = seg:match("label=([^ ]+)")
    local ret = seg:match("kind=proxy .* r0=([0-9a-f]+)") -- 无 0x 的 unsigned hex
    -- 按 label/kind 分发给上层策略；通用内核不解释游戏语义
  end
end
```

### 9.5 Agent 命令逐项参考

所有命令都是单行、区分大小写；标签 `<label>` 取一个无空格 token（>0x20 且 <0x7f，最长 47 字符，其他字符由 agent 替换成 `_`）。成功不一定以 `OK` 开头，例如 `PING` 返回 `PONG`。`<hex>` 是无符号十六进制，可带或不带 `0x`。

#### 9.5.1 `PING` / `MODULES` / `RESOLVE`

- `PING`（无参数）：返回 `PONG pid=<dec> version=generic-4 hooks=<active> events=<global-seq> calls=<global-hits> arming=shadowhook-upstream-2.0.1`。`hooks` 是当前占用槽位数；`events` 是全局事件序号（包含后来已卸载槽位的历史事件，也受 RESET 影响）；`calls` 是 agent 启动以来所有槽位实际发布事件总数。
- `MODULES`：返回一行 `OK modules M base=0x<lo> end=0x<hi> path=<path>` 重复。当前只列路径含 `/arm64/` 的已装载 ELF；不要期望列出 agent 自身或宿主 x86 翻译层模块。
- `RESOLVE <lib> <sym>`：调用 `shadowhook_dlopen(lib)` + `shadowhook_dlsym(handle,sym)`，返回 `OK lib=<lib> sym=<sym> addr=0x<hex>`；失败 `ERR unresolved lib=<lib> sym=<sym> errno=<n>`。地址只对当前进程/当前启动有效，重启或 ASLR 后要重解。

```text
> MODULES
OK modules M base=0x400020040000 end=0x400020050000 path=/system/lib64/arm64/libdl.so ...
> RESOLVE libc.so getpid
OK lib=libc.so sym=getpid addr=0x4000204a2d18
```

#### 9.5.2 安装 intercept（观察入口，不替换原函数）

- `INTERCEPT <hex_addr> <label>`：对已解析的函数地址安装。`addr < 0x1000` 返回 `ERR bad-address`。成功：`OK id=<17..64> kind=intercept target=0x<addr> stub=0x<stub>`。
- `INTERCEPT_SYM <lib> <sym> <label>`：按库名/符号安装（v1.2.1 修复项）。成功：`OK id=<17..64> kind=intercept lib=<lib> sym=<sym> stub=0x<stub>`。
- 底层：`shadowhook_intercept_func_addr` 或 `shadowhook_intercept_sym_name`，pre callback 内记录 ARM64 `x0..x7`、`sp`、`lr`（x30），随后原函数照常执行；不能在此模式下修改寄存器或返回值。
- 返回的 `id` 用于 `HOOKS/CLEAR/UNHOOK/EVENTS`；`stub` 是管理句柄，不是调用入口。回调每次命中发布一条 `kind=pre` 事件，因此高频函数会较快占满 2048 环并有运行时开销。

#### 9.5.3 安装 proxy（转发原函数并记录参数/返回）

- `PROXY_ADDR <hex_addr> <label>`：对已解析地址安装。成功：`OK id=<1..16> kind=proxy target=0x<addr> stub=0x<stub> orig=0x<orig> args=8 abi=integer-pointer`；`addr < 0x1000` → `ERR bad-address`。
- `PROXY_SYM <lib> <sym> <label>`：按符号安装。成功：`OK id=<1..16> kind=proxy lib=<lib> sym=<sym> stub=0x<stub> orig=0x<orig> args=8 abi=integer-pointer`。
- 底层：`shadowhook_hook_func_addr` / `shadowhook_hook_sym_name`；16 个槽位各绑定独立 replacement `proxy_0..proxy_15`，签名统一为 8 个 `uint64_t` 入参、返回 `uint64_t`。包装器通过 `SHADOWHOOK_CALL_PREV` 把原参数传给原函数，原样返回其值，然后发布 `kind=proxy` 事件。当前版本不能改写入参或返回值，只是透明观察代理。
- 适用于普通 C ABI 的整数/指针参数及整数/指针/void 返回；void/小整数只看相关低位；有符号数需按目标函数返回宽度自行解释。浮点/向量参数、结构体返回、C++ 异常展开不支持。

#### 9.5.4 `HOOKS` / `CLEAR` / `UNHOOK`

- `HOOKS`：返回 `OK hooks`，随后按槽位 id 升序附 ` #<id>:<proxy|intercept>:<label>=<命中数>`；没有槽位时就是 `OK hooks`。示例：`OK hooks #1:proxy:px_sym=2 #17:intercept:it_sym=1`。
- `CLEAR <id>`：仅对活动槽位把命中计数清零（`OK clear id=<id>`），不会清除事件环里的旧事件，也不卸载；找不到 `ERR not-found`。
- `UNHOOK <id>`：proxy 调 `shadowhook_unhook(stub)`，intercept 调 `shadowhook_unintercept(stub)`；成功 `OK unhook id=<id>` 并释放槽位。无效 id → `ERR not-found`；底层失败 → `ERR unhook code=<rc>`。目标进程重启/退出后所有内存 Hook 自动消失，无需清理持久文件。

#### 9.5.5 `EVENTS` / `HOOK_POLL` / `RESET_EVENTS`

- `EVENTS [since] [max]`：读取全局事件环中 `seq > since` 的前 `max` 条。`max` 范围 1..192，其余值回退为 96；`since=0` 从最旧仍有效事件开始，`since>0` 从 `since+1` 开始，过旧会自动夹到环下界。
- HOOK 层返回多行；经 `HOOK_REQ`/`HOOK_POLL` 时变成 `|` 连接的文本：

```text
OK events=2050 from=2049
E kind=pre id=17 seq=2049 ts=6831551049892 c=1 label=self-test-intercept x=28,2,<x2>,<x3>,<x4>,<x5>,<x6>,<x7> sp=<sp> lr=<lr>
E kind=proxy id=1 seq=2050 ts=6832899217810 c=1 label=self-test-proxy a=28,2,<a2>,<a3>,<a4>,<a5>,<a6>,<a7> r0=2a
END emitted=2 last=2050 more=0
```

- `kind=pre`（intercept）：`id/seq/ts/c/label`，`x=x0,x1,...,x7`、`sp`、`lr`（x30）。`ts` 是入口回调的 `CLOCK_MONOTONIC` 纳秒；只读快照，无 `r0`。
- `kind=proxy`：`id/seq/ts/c/label`，`a=a0,...,a7`（包装器的 8 个 uint64 入参），`r0=<unsigned hex>`（原函数返回值的低 64 位）。`ts` 是进入包装器、调用原函数之前的时间；无 `sp/lr`。十六进制均不带 `0x`。
- `seq` 全局递增事件序号；`c` 是该槽位自身第几次命中（从 1 起）；`last` 是本次成功发出的最后序号；若 `ring` 被覆盖或响应缓冲将满，`emitted` 可以小于请求，`more` 指示仍有后续。环容量 2048，满了覆盖最旧。
- `RESET_EVENTS`：把 2048 个环项的 `seq` 清 0 并让全局序号 `events` 再增加 2048，旧事件全部作废；不卸载 Hook、不清零槽位 `calls`。返回 `OK reset-events events=<新total>`。
- 普通 `PING` 内部调用 `getpid()`；当临时 proxy 的目标是 `libc.so!getpid` 时，下一次 `PING` 自身就会触发代理事件，可用作最小端到端验证。其他线程也可能调用目标函数，所以事件数量不一定恰好为 1。

#### 9.5.6 两个自检

- `SELFTEST`：找第一个空闲 intercept 槽（通常 id 17），对内部 `gghook_selftest_fn(40,2)` 安装 intercept，调用后卸载；返回 `OK result=42 calls=1`，并留下 `kind=pre label=self-test-intercept x=28,2,...` 事件。无槽位返回 `ERR no-slot`。
- `SELFTEST_PROXY`：固定使用 proxy id 1（若槽位1已被占用→`ERR no-proxy-slot`），用 `proxy_0` 包装内部 `gghook_selftest_proxy_fn(40,2)`，调用后卸载；返回 `OK result=42 calls=1`，并留下 `kind=proxy label=self-test-proxy ... r0=2a` 事件。

#### 9.5.7 常见错误

| 响应 | 含义/处理 |
| --- | --- |
| `ERR cmd` | agent 不认识该命令；检查大小写/拼写、是否漏了 `HOOK_REQ <target>` 前缀 |
| `ERR bad-address` | 地址式传给 `strtoull` 的值小于 0x1000；若调用的是 `INTERCEPT_SYM`，说明用了有 bug 的 v1.2.0，换 v1.2.1+ |
| `ERR no-slot` / `ERR no-proxy-slot` | intercept 48 槽/proxy 16 槽已满或 SELFTEST_PROXY 的 id1 被占；查看 `HOOKS`，先卸载不用的 id |
| `ERR intercept code=<n> msg=<text>` | ShadowHook 安装失败；检查目标是 ARM64 模块导出、地址有效、是否有重复/冲突 Hook；`code/msg` 为 ShadowHook errno/文本 |
| `ERR proxy code=<n> msg=<text>` | ShadowHook proxy 安装失败；不要对不可 Hook 的极小/特殊指令序列或错误 ABI 目标强装 |
| `ERR unresolved lib=... errno=<n>` | 模块没加载或符号名错误；先 `MODULES`/`nm` 核对，或等模块加载后再 RESOLVE |
| `ERR not-found` / `ERR unhook code=<rc>` | CLEAR/UNHOOK 的 id 不存在或卸载底层失败；先 `HOOKS` 查活动槽位 |
| helper `ERR hook-pid-not-found <target>` | 包没运行或名字错；先解析到进程 |
| helper `ERR hook-no-response pid=<pid>` | 目标进程没有可用 agent（未注入/已退出/注入仍在进行），先 `HOOK_PING`，必要时重新启动宿主 app 并注入 |
| helper `ERR hook-agent-write-failed ...` / `ERR hook-inject ...` | 目标私有 cache 写权限/注入跳板失败；检查 root、SELinux、目标 ARM64/Unity 映射与 logcat `GGHookCore` |
| helper `ERR hook-args` / `ERR hook-cmd` | HOOK_* 命令格式错误（HOOK_REQ 必须同时给 target 和 agent 命令） |

### 9.6 端到端示例（可直接按顺序发送）

以下 `> ` 是发送给宿主 helper 的命令，下一行是响应要点。示例目标 `com.je.skgame`；实际 PID/地址/序号以实时返回为准。

#### 9.6.1 注入与自检

```text
> HOOK_INJECT com.je.skgame
OK injected pid=<pid> agent=arm64 PONG pid=<pid> version=generic-4 hooks=0 events=0 calls=0 arming=shadowhook-upstream-2.0.1 ...
> HOOK_PING com.je.skgame
PONG pid=<pid> version=generic-4 hooks=0 events=<T> calls=0 arming=shadowhook-upstream-2.0.1
> HOOK_REQ com.je.skgame SELFTEST
OK result=42 calls=1
> HOOK_REQ com.je.skgame SELFTEST_PROXY
OK result=42 calls=1
> HOOK_REQ com.je.skgame EVENTS <T> 16
OK events=<T+2> from=<T+1>|E kind=pre id=17 ... label=self-test-intercept x=28,2,... sp=... lr=...|E kind=proxy id=1 ... label=self-test-proxy a=28,2,... r0=2a|END emitted=2 last=<T+2> more=0
```

两个 SELFTEST 安装后会自行卸载，但事件仍保留在环里；测试后 `HOOKS` 应为空。

#### 9.6.2 符号 intercept：观察 `libc.so!getpid`

```text
> HOOK_PING com.je.skgame
PONG pid=<pid> version=generic-4 hooks=0 events=<T> ...
> HOOK_REQ com.je.skgame INTERCEPT_SYM libc.so getpid it_getpid
OK id=17 kind=intercept lib=libc.so sym=getpid stub=0x...
> HOOK_PING com.je.skgame
PONG pid=<pid> version=generic-4 hooks=1 events=<T+1> ...   # PING 里的 getpid 触发 Hook
> HOOK_REQ com.je.skgame HOOKS
OK hooks #17:intercept:it_getpid=1
> HOOK_REQ com.je.skgame EVENTS <T> 32
OK events=<T+1> from=<T+1>|E kind=pre id=17 seq=<T+1> ts=<ns> c=1 label=it_getpid x=...,... sp=<sp> lr=<lr>|END emitted=1 last=<T+1> more=0
> HOOK_REQ com.je.skgame CLEAR 17
OK clear id=17
> HOOK_REQ com.je.skgame HOOKS                 # 尚未再次触发时不再有 =旧计数
OK hooks #17:intercept:it_getpid=0
> HOOK_PING com.je.skgame                    # 再触发一次
> HOOK_REQ com.je.skgame HOOKS
OK hooks #17:intercept:it_getpid=1
> HOOK_REQ com.je.skgame UNHOOK 17
OK unhook id=17
> HOOK_REQ com.je.skgame HOOKS
OK hooks
```

`x=` 的值是 CPU 寄存器快照；`getpid` 没有声明参数，所以不要把随机寄存器值解释成函数入参。此模式原函数仍照常返回真实 PID。

#### 9.6.3 符号 proxy：转发 `libc.so!getpid` 并检查返回值

```text
> HOOK_PING com.je.skgame
PONG pid=<pid> version=generic-4 hooks=0 events=<T> ...
> HOOK_REQ com.je.skgame PROXY_SYM libc.so getpid px_getpid
OK id=1 kind=proxy lib=libc.so sym=getpid stub=0x... orig=0x... args=8 abi=integer-pointer
> HOOK_PING com.je.skgame
PONG pid=<pid> version=generic-4 hooks=1 events=<T+1> ...   # 返回值仍等于原进程 PID
> HOOK_REQ com.je.skgame HOOKS
OK hooks #1:proxy:px_getpid=1
> HOOK_REQ com.je.skgame EVENTS <T> 32
OK events=<T+1> from=<T+1>|E kind=proxy id=1 seq=<T+1> ts=<ns> c=1 label=px_getpid a=...,... r0=<pid的十六进制无0x>|END emitted=1 last=<T+1> more=0
> HOOK_REQ com.je.skgame CLEAR 1
OK clear id=1
> HOOK_PING com.je.skgame
> HOOK_REQ com.je.skgame HOOKS
OK hooks #1:proxy:px_getpid=1
> HOOK_REQ com.je.skgame UNHOOK 1
OK unhook id=1
> HOOK_REQ com.je.skgame HOOKS
OK hooks
```

验证点：`PONG pid` 与之前相同，说明 proxy 透明转发；事件的 `r0` 是该 PID 的无 `0x` 十六进制（例如 PID 28269=0x6e6d、29428=0x72f4），`a=` 前几个位置也未必全为0，因为只声明两个参数的函数仍会用 x0/x1，其他 x 寄存器是调用现场残留。

#### 9.6.4 地址式 `INTERCEPT` / `PROXY_ADDR`

```text
> HOOK_REQ com.je.skgame RESOLVE libc.so getpid
OK lib=libc.so sym=getpid addr=0x<runtime_addr>
> HOOK_REQ com.je.skgame INTERCEPT 0x<runtime_addr> it_by_addr
OK id=17 kind=intercept target=0x<runtime_addr> stub=0x<stub>
> HOOK_PING com.je.skgame
> HOOK_REQ com.je.skgame EVENTS <T> 32
OK events=...|E kind=pre id=17 ... label=it_by_addr x=... sp=... lr=...|END ...
> HOOK_REQ com.je.skgame UNHOOK 17
OK unhook id=17
> HOOK_REQ com.je.skgame PROXY_ADDR 0x<runtime_addr> px_by_addr
OK id=1 kind=proxy target=0x<runtime_addr> stub=0x... orig=0x... args=8 abi=integer-pointer
> HOOK_PING com.je.skgame
> HOOK_REQ com.je.skgame EVENTS <T2> 32
OK events=...|E kind=proxy id=1 ... label=px_by_addr a=... r0=<pid hex>|END ...
> HOOK_REQ com.je.skgame UNHOOK 1
OK unhook id=1
```

`<runtime_addr>` 必须来自同一进程当前运行的 `RESOLVE`（或外部等效的模块基址+偏移）；不要硬编码上一次启动的地址，也不要对 `libc.so` 与 `libc.so (deleted)` 混用符号查找名。

### 9.7 稳定使用规则

1. 先 `HOOK_INJECT` 或 `HOOK_PING` 确认在线，再安装；不要在 PING 失败时假装 Hook 成功。
2. 安装前记下 `T=PONG.events`；安装并触发后 `EVENTS T 32` 只看新增事件。不要把 `events` 当命中数或环内条数。
3. 从安装响应记录返回的 `id`；不要硬猜（通常首个 proxy=1、首个 intercept=17，但已有槽位时会顺延）。`SELFTEST_PROXY` 例外，它固定要槽位1空闲。
4. 用 `finally/after-success` 思路保证 `UNHOOK`；常规顺序：停止新安装 → 逐个 `UNHOOK id` → `HOOKS` 确认只剩 `OK hooks` → `HOOK_PING` 确认 `hooks=0`。若目标退出，Hook 会随进程消失。
5. 不要长期 Hook 极高频函数；每次命中都会写事件环并增加开销。调试用 `getpid`、`clock_gettime` 等时尽量短时开启，不要同时 Hook 同地址的 intercept 与 proxy。
6. 事件发布与计数更新位于实际调用路径；少量线程竞争时 `c` 顺序可能与 `seq` 读取先后不同，但二者都是原子计数。环满后旧事件合理丢失。
7. 需要更复杂逻辑（读/改参数、改返回值或业务监听）时不要在文档里假装当前通用 proxy 已支持；应在上层另行实现专用 ABI 包装器/策略，并明确 ABI 和恢复方式。

### 9.8 导出 C API（维护参考）

`libgghook_agent.so` 的 version script 导出 `gghook_agent_ping`、自检函数和官方 `shadowhook_*`。常规调用优先用邮箱命令；在已加载到同一进程的原生模块中可直接 `dlsym` 这些符号：

- `int gghook_agent_ping(void)`：ShadowHook 初始化成功且邮箱就绪返回 1，否则 0（不提供 PID/计数）。
- `int shadowhook_init(shadowhook_mode_t default_mode, bool debuggable)`：ShadowHook 初始化；agent constructor 已用 `SHADOWHOOK_MODE_SHARED,false` 调过。`shadowhook_get_errno()`/`shadowhook_to_errmsg(int)` 获取并解释错误。
- `void *shadowhook_hook_func_addr(void *func_addr, void *new_addr, void **orig_addr)`、`shadowhook_hook_sym_name(lib,sym,new_addr,&orig)`：安装代理返回 stub，原函数入口写 `*orig_addr`；`int shadowhook_unhook(stub)` 恢复。
- `void *shadowhook_intercept_func_addr(func,pre,data,flags)`、`shadowhook_intercept_sym_name(lib,sym,pre,data,flags)`：安装入口观察器，`pre(shadowhook_cpu_context_t*,void*)` 回调；`int shadowhook_unintercept(stub)` 移除。agent 使用 `flags=0`，因此只捕获通用寄存器，不保证 FP/SIMD 上下文。
- `shadowhook_dlopen(name)` / `shadowhook_dlsym(handle,symbol)`（以及 ShadowHook 头文件里的其他官方 API）；RESOLVE 命令就是这两个调用的薄封装。
- `gghook_selftest_fn` / `gghook_selftest_proxy_fn` 只为 SELFTEST 保留，不是业务 API。

### 9.9 实测基线与排查入口

MuMu Houdini ARM64 guest、目标 `com.je.skgame` 上，用修复后的 RLGG v61 与 GG v90 构建分别注入全新进程，两边同一矩阵均通过：

- RLGG 注入 PID 28269：`INTERCEPT_SYM`、地址 `INTERCEPT`、`PROXY_SYM`、`PROXY_ADDR` 全部成功；getpid proxy 事件 `r0=6e6d`，最终 `hooks=0`。
- GG 注入 PID 29428：同样全部成功；getpid proxy 事件 `r0=72f4`，最终 `hooks=0`。
- 两边的 `SELFTEST`/`SELFTEST_PROXY` 均 `result=42 calls=1`，事件分别有 `x=28,2,...` 与 `r0=2a`。

排查顺序：`ps -A | grep ggx_server` 看宿主 helper → `logcat -s GGHookCore GGXLaunch` 看 agent 初始化 → `HOOK_PING <target>` 看 agent 是否在线、`hooks/events/calls` 是否变化 → `HOOKS` 看槽位与命中数 → `EVENTS <T> <n>` 看原始事件。若 `.ggx_resp` 缺失，先确认宿主 app 已启动且 role/suffix 正确；若 `HOOK_INJECT` 长时间无响应，确认目标 PID 仍存活、等待已有注入结束，不要同时发多条命令。
