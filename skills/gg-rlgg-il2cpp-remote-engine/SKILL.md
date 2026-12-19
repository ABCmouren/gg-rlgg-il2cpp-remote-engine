---
name: gg-rlgg-il2cpp-remote-engine
description: Use when working with GG (GameGuardian) or RLGG and the GG/RLGG IL2CPP Remote Engine (libggx.so root helper, com.je.skgame / SceneSystem): build/modify its APKs, read/search/find/write IL2CPP fields through the helper command API, write or debug its Lua client, fix idx=0 or root-helper/mailbox problems, or work on FINDINST / RLGG performance. Covers app-private-cache transport, no /data/local/tmp or /sdcard engine files, RLGG role detection, adaptive polling and all helper functions.
---

# GG / RLGG IL2CPP Remote Engine — Agent Skill

## 0. Scope and repository

- Upstream/source: https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine
- Release: https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine/releases/tag/v1.0.0
- Core sources: `src/ggx_helper.c` (root helper), `src/ggx_launch.c` (`libggx.so` launcher), `lua/GG_IL2CPP_RemoteEngine_Test.lua` (client/reference).
- Build instructions: `docs/BUILD.md`; build scripts: `tools/build_native.py`, `tools/package_apk.py`.
- License: MIT for our original code. Base GG/RLGG APKs are third-party and not in git.

### Hard constraints (do not violate)

1. Only modify GG/RLGG packages. Never edit the target game APK, game SO, game data, or game directory.
2. Do not inject the game. The helper is an independent UID 0 process opened via `su`.
3. Do NOT put engine files in `/data/local/tmp` or `/sdcard`. Engine files live only in the app-private cache `/data/user/0/<pkg>/cache`.
4. The final Lua script must not write a log file. Output goes to `gg.alert` only.
5. A clean machine means: install GG/RLGG, open once and allow root, run Lua. No manual client deployment.
6. Helper singleton is `flock` on the helper ELF itself, not a lock file.

## 1. Roles, packages and transport

| Role | Package | App private cache | Request / response |
| --- | --- | --- | --- |
| GG | `com.tprmc.l` | `/data/user/0/com.tprmc.l/cache` | `.ggx_req_gg` / `.ggx_resp_gg` |
| RLGG | `com.eec6e1e69aeee6f6` | `/data/user/0/com.eec6e1e69aeee6f6/cache` | `.ggx_req_rlgg` / `.ggx_resp_rlgg` |

- Helper executable: `<cache>/.ggx_server`, written by the launcher from embedded bytes and executed directly by `su`.
- Transport is line-oriented files in the same private cache: write one command line to `REQ`, wait for non-empty `RESP`, read one line. The helper removes `REQ` after reading and writes `RESP` atomically via `.tmp` rename.
- `libggx.so` runs in the GG/RLGG app process. In `JNI_OnLoad` it reads `/proc/self/cmdline`: `com.tprmc.l` → role `gg`; `com.eec6e1e69aeee6f6` → role `rlgg`; anything else → `app`. It writes the embedded helper to `<cache>/.ggx_server`, then `su -c "exec <helper> <role> <cacheDir> <helperPath>"`.
- Old helper instances from previous builds are killed by matching exact argv tokens for the current helper path and legacy `/data/local/tmp/.ggx_srv_<role>`. Legacy `/data/local/tmp/.ggx_*`, `/sdcard/.ggx_req*`, `/sdcard/.ggx_resp*` and `/sdcard/il2cpp_engine_remote_result.txt` are unlinked on helper start (when not running a test binary from `/data/local/tmp`).

### RLGG role detection (critical)

- RLGG also exposes `gg.getTargetInfo()`, so do NOT use that to decide whether you are in GG or RLGG. In RLGG it returns RLGG’s currently selected target (often `com.tprmc.l`). Using it for the role caused the old bug: app looked for `_gg` mailbox and scanned GG itself (`idx=0`).
- Detect RLGG with its dedicated global: `type(app)=="table" and type(app.getPID)=="function" and type(app.getPackageInfo)=="function"`.
- In Lua: `IS_RLGG` true → suffix `_rlgg`; else `_gg`.
- Default `CONFIG.PACKAGE` is `"com.je.skgame"`; only when it is `nil`/`""` call `gg.getTargetInfo()`. Thus RLGG can have `com.tprmc.l` selected and still correctly query the game process.

## 2. Quick agent workflow

1. Decide the role and set `CACHE_DIR`, `REQ`, `RESP` as in section 1.
2. Send `PING com.je.skgame` (or pid) and parse `pid`, `idx`, `lvl`. First call may build the class index (hundreds of ms). If `idx==0`, check diag fields and see section 7.
3. Send `CLASS <pid> - SceneSystem` (or `<ns> <name>`); get `KLASS 0x...`.
4. Use `FIELDS` to enumerate, `SEARCH` for substring, `FIELD` for exact field → `FIELD 0x<desc> <offset>`.
5. Use `FINDINST <pid> <klass> <max> [aligned_goal]` to get instance candidates; page-aligned (`addr & 0xfff == 0`) candidates are usually static singletons. Returned list is sorted.
6. Verify object header with `READ <pid> <addr> 8` equal to the little-endian class pointer when needed.
7. Read with `GETFIELD`; write with `SETFIELD`. Always save the old value first and restore it after testing.
8. Success invariant for the bundled smoke test: `RESULT: PASS | PASS=9 FAIL=0 SKIP=0`.

### RPC client pattern (Lua)

Use the bundled script as the reference client. Its `rpc(cmd, timeout_ms)` writes one line, then polls `RESP` adaptively:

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

## 4. Engine command/function reference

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

- **Never classify role with `gg.getTargetInfo()`** — both GG and RLGG implement it. Use `app.getPID` for RLGG as above.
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
| RLGG sees `package=com.tprmc.l` / idx 0 | Using old Lua or old script copy: get final script that detects `app.getPID`, uses `_rlgg`, default `PACKAGE=com.je.skgame`. Confirm INFO line `role=RLGG mailbox=/data/user/0/com.eec.../cache/.ggx_resp_rlgg`. |
| RLGG slower than GG | Use final adaptive polling (2→6→20 ms), not fixed 5 ms. Check `TOTAL` line; if RLGG TOTAL similar but wall slower, RLGG cloud module load (~0.4 s) is outside script timer. |
| `NONE` from CLASS | Class/namespace wrong, or Unity layout version differs (fields offsets name+0x10/ns+0x18/bits+0x28/fields+0x80, FieldInfo 32B). Check `lvl/regions/mb`. |
| `ERR unsupported-type kind=17` | Inline valuetype is not implemented; use pointer/scalar fields only. |
| `ERR write-range` / `read-range` | Computed field address falls outside mapped readable/writable range; verify obj address and offset. |
| Object header mismatch | Candidate is not instance; try next FINDINST candidate or specify valid `INSTANCE`. |
| Files reappear in `/data/local/tmp` or `/sdcard` | You are running an old APK/launcher; v84/v55 helper runs from app private cache and cleans legacy files at start. |

## 8. Verification commands

```bash
# should print only final deliverables + clean gh_repo
ls -lh GG_Bridge_v86_net.apk RLGG_Bridge_v57_net.apk GG_RLGG_Net.lua GG_RLGG_封包工具.lua GG_RLGG_服务器换装.lua
# repo build reproducibility (outputs lib hash equal to APKs)
python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
# device cleanliness after running the Lua once
adb shell su -c 'ls -la /data/local/tmp | grep .ggx_ || echo TMP_CLEAN'
adb shell su -c 'ls -la /sdcard | grep -E "ggx|il2cpp_engine" || echo SDCARD_CLEAN'
```

Expected in-app result: first INFO line shows `role=GG` or `role=RLGG` and private-cache mailbox; final lines show `RESULT: PASS | PASS=9 FAIL=0 SKIP=0` and `[INFO] 耗时ms ... TOTAL=...`.

## 9. Network layer (v86_net / v57_net)

### Files

- `lua/GG_RLGG_Net.lua` — reusable Lua API (`ggnet.list/capture/sendUdp/sendTcp/roomDress/peerSend/peerPoll/decodeServerReply`) and global aliases `gg_net_*`. It tries to attach `gg.netList/netCapture/sendUdpPacket/sendTcpPacket/roomDress` if `gg` is writable.
- `lua/GG_RLGG_封包工具.lua` — interactive tool; deploy as `/sdcard/net_tool.lua` or `/mnt/shared/MuMuShared/net_tool.lua`. Menu: read packets, NETLIST, send UDP, send TCP, peer send, peer pop.
- `lua/GG_RLGG_服务器换装.lua` — standalone room-dress UI. Menu items 1/2 are **修改单件** (M3 C24) / **修改全套** (M3 C44); success alert is only `修改成功`.

### Helper commands (same app-private-cache mailbox)

- `NETLIST <package-or-pid>` → `NETLIST n=N item=<proto>,<lport>,<laddr>,<raddr>,<state>,<inode> ...`
- `NETCAP <package-or-pid> <timeout_ms> <max>` → `NETCAP n=N ms=T item=<rel_ms>,<out|in>,<udp|tcp>,<sip>,<sport>,<dip>,<dport>,<len>,<hex> ...`
  - `timeout_ms=0`: return latest matching payloads from the background ring immediately (measured `n=8 helper_ms=1`).
  - `timeout_ms>0`: wait for new matching payloads until `max` (1..32) or timeout. Ring is 512 packets; each stored payload is capped at 1024 bytes.
- `NETSEND udp <pid> <lport> <ip> <rport> <hex>` → `NETSEND ok proto=udp sent=N lport=... rip=... rport=... ms=...`
- `NETSEND tcp <pid> <lport> <hex>` → writes raw bytes to the existing TCP stream and returns `NETSEND ok proto=tcp sent=N ...`.
- `UDPDRESS <pid-or-package> c44|c24 <ids> [share]` → room dress via `ShareCloth=1`. For c44 `ids` is comma-separated ClothIds; for c24 exactly one. Response `UDP SENT=<bytes> lport=... rip=... rport=... cmd=... ms=... reply=<hex>`; `ms` is invocation-to-sendto (23–26 ms measured, excluding the 15 ms stop and up to 1.5 s reply wait).
- `PEERSEND <text>` / `PEERPOP` → one-line cross-host messages. Sender writes the other host's app-private `cache/.ggx_peer_inbox`; receiver pops its own inbox. `PEERPOP` returns `PEERPOP msg=<text>` or `PEERPOP none`. Messages cannot contain newlines.

### Implementation invariants

- Background sniffer is started once in `main()` (`ggx_start_sniffer`); it uses `AF_PACKET/SOCK_RAW` to record IPv4 UDP/TCP payloads into `g_pkt_ring[512]` and M3 flow headers into `g_flows[32]` under separate pthread mutexes. If socket creation fails, `g_sniffer_state=-1` and `UDPDRESS` returns `ERR udp-sniffer-denied`.
- `UDPDRESS` selects the newest flow whose lport is owned by the target and age ≤ 30 s. It stops the game (`SIGSTOP`), waits 15 ms for the sniffer to drain, re-reads the freshest flow, builds header from the template (sn+1, idx+1, timestamp + elapsed), sends through a `pidfd_getfd` clone of the game's UDP socket, sleeps 8 ms, `SIGCONT`s, then waits up to 1.5 s for inbound M3 C44/C24 or error cmd 4. If no cached flow exists it waits at most 800 ms → `ERR udp-no-fresh-flow`; no room socket → `ERR udp-no-room-socket`.
- `NETSEND` and `NETCAP` do not stop the game. `NETSEND tcp` writes to a live byte stream; callers are responsible for stream framing/sequence correctness.
- Only `arm64-v8a` and `armeabi-v7a` libggx.so are built and packaged; never add x86/x86_64 SOs.
- Network layer does not write `/data/local/tmp` or `/sdcard` engine files. Peer messages live in app-private cache; scripts/Lua files live wherever the user puts them.

### Verification evidence (MuMu Android 15, Houdini)

- `NETCAP com.je.skgame 0 8` via GG Lua: `NETCAP n=8 helper_ms=1`, including UDP room traffic and TCP lobby traffic with payload hex.
- Both installed helpers (GG/RLGG) with live `NETCAP ... 1000 3`: `n=3` in about 0.87 s.
- `PEERSEND` from GG → `PEERPOP` on RLGG and reverse both returned the exact message.
- Test account `168155566`: unowned suit ClothIds `3000561,3000562,3000563` accepted by server via M3 C44 ShareCloth=1, echoed by `MsgRoomSetClothes`; send measured 23–26 ms.
