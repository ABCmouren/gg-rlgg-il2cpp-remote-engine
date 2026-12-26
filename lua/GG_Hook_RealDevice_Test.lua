--[[
  GG / RLGG 真机 Hook 自测（generic-11）· 独立 Lua，无外部脚本/模块依赖
  ============================================================
  用法：目标游戏先运行，在 GG/RLGG 中直接执行本文件。默认目标 com.je.skgame。
        修改目标包名改 CONFIG.TARGET；无需进入对局，在大厅或匹配界面即可。
  环境：本项目 GG v114+ / RLGG v89+ / 云更 framework（generic-11 ARM64 Hook agent）。
        没有 agent 时脚本会自动启动后台注入；首次真机注入可能需数秒。

  核心判定（只有这些失败才显示 HOOK CORE: FAIL）：
    1. 宿主原生 RPC 桥可用；自动等待 GG 的 JNI 桥注入。
    2. agent 在线，PONG 的 pid/version/arming 正确（ShadowHook 已 armed）。
    3. SELFTEST：在当前进程内用地址对 agent 自带函数安装 intercept，调用后
       原函数仍返回 42，且回调计数 calls=1 —— 证明拦截 Hook 真正执行。
    4. SELFTEST_PROXY：对 agent 自带函数安装透明 proxy，原函数返回 42、
       calls=1 —— 证明透明代理和原函数 trampoline 真正执行。
       若 1..16 号代理槽全被其它脚本占用，本项 SKIP（不算失败）。
    5. 测试挂入的 Hook 均成功卸载，脚本退出后无 hst_ 残留。

  附加诊断（显示 WARN/OK，不影响核心判定）：
    - 读取 HOOK_POLL 事件正文：验证 label/寄存器/SP/LR/r0 是否可读。
      旧版 v105/v80 helper 的抽象 socket 只读到首个换行，事件常只回
      "OK events=... from=..." 计数头；v106/v81 已把多行编码为 | 分隔整包回传。
    - 可选现场探针：临时对 libc.so!getpid 安装透明 PROXY_SYM，然后发 PING
      触发并读取调用计数。某些模拟器（MuMu x86_64 + ARM 转译）或系统 libc
      直接走 syscall 时可能观察不到命中，所以只记为 WARN/OK，不判核心失败。
      getpid 原值会原样返回；测试后立即 UNHOOK。

  边界：只操作标签前缀 hst_ 的测试 Hook；不卸载、不清零、不重置其它脚本的
        Hook。不会写游戏内存、改包或发游戏封包。若中途强停，重开宿主或重跑
        本脚本会清理 hst_ 残留；游戏进程退出则 Hook 自动消失。
  日志：/sdcard/Download/HookSelfTest_generic9_<unix秒>.log（失败回退 /sdcard）。
]]

if type(gg) ~= "table" then return end

local CONFIG = {
  TARGET          = "com.je.skgame", -- 目标包名，或数字 PID 字符串
  AUTO_INJECT     = true,
  INJECT_WAIT_MS  = 60000,
  BRIDGE_WAIT_MS  = 30000,
  HELPER_WAIT_MS  = 60000,            -- 新版 APK 启动 root helper 的等待时间（su 授权/复制到 /data/local/tmp）
  TEST_BUILTIN    = true,
  TEST_LIVE_PROXY = true,            -- 仅附加诊断，不计入 HOOK CORE
  PROBE_LIB       = "libc.so",
  PROBE_SYM       = "getpid",
  PREFIX          = "hst_",
  SAVE_LOG        = true,
}

local G = gg
local TARGET = tostring(CONFIG.TARGET or "com.je.skgame")
local PREFIX = tostring(CONFIG.PREFIX or "hst_")
local LIB = tostring(CONFIG.PROBE_LIB or "libc.so")
local SYM = tostring(CONFIG.PROBE_SYM or "getpid")
local out, rawlog, tracked = {}, {}, {}
local pass, fail, skip, warn = 0, 0, 0, 0

local function say(s) out[#out + 1] = tostring(s) end
local function lograw(s) rawlog[#rawlog + 1] = tostring(s or "") end
local function trim(s) return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", "")) end
local function one(s) return (tostring(s or ""):gsub("[\r\n]+", " ")) end
local function short(s, n)
  s = one(s); n = n or 180
  if #s > n then return s:sub(1, n) .. "..." end
  return s
end
local function info(s) say("[INFO] " .. tostring(s)) end
local function check(cond, name, detail)
  if cond then pass = pass + 1 else fail = fail + 1 end
  local line = "[" .. (cond and "PASS" or "FAIL") .. "] " .. tostring(name)
  if detail and detail ~= "" then line = line .. " | " .. tostring(detail) end
  say(line)
  return cond and true or false
end
local function skipped(name, why)
  skip = skip + 1
  say("[SKIP] " .. tostring(name) .. " | " .. tostring(why or ""))
end
local function warning(name, detail)
  warn = warn + 1
  local line = "[WARN] " .. tostring(name)
  if detail and detail ~= "" then line = line .. " | " .. tostring(detail) end
  say(line)
end
local function diagnostic_ok(name, detail)
  local line = "[OK] " .. tostring(name)
  if detail and detail ~= "" then line = line .. " | " .. tostring(detail) end
  say(line)
end
local function sleep(ms)
  if G and type(G.sleep) == "function" then pcall(G.sleep, ms); return end
  pcall(os.execute, string.format("sleep %.3f", ms / 1000))
end

-- ===================== 1. 宿主识别 + 原生 RPC =====================
local function read_self_pkg()
  local ok, s = pcall(function()
    local f = io.open("/proc/self/cmdline", "rb")
    if not f then return "" end
    local v = f:read("*a") or ""; f:close()
    local z = v:find("\0", 1, true)
    if z then v = v:sub(1, z - 1) end
    return (v:gsub(":.*$", ""))
  end)
  if ok and type(s) == "string" then return s end
  return ""
end

local SELF_PKG = ""
pcall(function() if G.PACKAGE ~= nil then SELF_PKG = tostring(G.PACKAGE) end end)
if SELF_PKG == "" then SELF_PKG = read_self_pkg() end

local LJ = nil
do
  local ok, v = pcall(function() return luajava end)
  if ok and v ~= nil then LJ = v end
end
local IS_RLGG = LJ ~= nil
if not IS_RLGG then
  local ok, v = pcall(function() return getrlyunyz end)
  if ok and v ~= nil then IS_RLGG = true end
end

local function pick_host_rpc()
  local f = rawget(_G, "__ggx_native_rpc")
  if type(f) == "function" then return f end
  local ok, v = pcall(function() return _G["__ggx_native_rpc"] end)
  if ok and type(v) == "function" then return v end
  ok, v = pcall(function() return __ggx_native_rpc end)
  if ok and type(v) == "function" then return v end
  return nil
end

local HOST_RPC, RL_APP, RL_METHOD, RL_CLASS_NAME = nil, nil, nil, nil

local function discover_rlgg_app()
  if LJ == nil then return end
  local names, seen = {}, {}
  local function add_name(n)
    if type(n) == "string" and n ~= "" and not seen[n] then seen[n] = true; names[#names + 1] = n end
  end
  add_name(SELF_PKG ~= "" and (SELF_PKG .. ".Application") or nil)
  pcall(function()
    local AT = LJ.bindClass("android.app.ActivityThread")
    if not AT then return end
    local okT, th = pcall(function() return AT.currentActivityThread() end)
    if not okT or not th then okT, th = pcall(function() return AT:currentActivityThread() end) end
    if not okT or not th then return end
    local okA, appObj = pcall(function() return th.getApplication() end)
    if not okA or not appObj then okA, appObj = pcall(function() return th:getApplication() end) end
    if not okA or not appObj then return end
    local okC, cn = pcall(function() return appObj:getClass():getName() end)
    if (not okC or not cn) then okC, cn = pcall(function() return appObj.getClass():getName() end) end
    if okC and cn then add_name(tostring(cn)) end
  end)
  add_name("com.eec6e1e69aeee6f6.Application")
  add_name("com.tprmc.l.Application")
  add_name("com.ABCfuzhu.Application")
  for _, cn in ipairs(names) do
    local ok, cls = pcall(function() return LJ.bindClass(cn) end)
    if ok and cls then
      local method = nil
      local ok1, f1 = pcall(function() return cls.nativeAgentCommand end)
      if ok1 and f1 ~= nil then method = "nativeAgentCommand" end
      if not method then
        local ok2, f2 = pcall(function() return cls.nativeModule end)
        if ok2 and f2 ~= nil then method = "nativeModule" end
      end
      RL_APP, RL_METHOD, RL_CLASS_NAME = cls, method or "nativeAgentCommand", cn
      return
    end
  end
end

local function wait_host_bridge()
  HOST_RPC = pick_host_rpc()
  if LJ ~= nil and RL_APP == nil then discover_rlgg_app() end
  if HOST_RPC ~= nil or RL_APP ~= nil then return true end
  local waited = 0
  while waited < CONFIG.BRIDGE_WAIT_MS do
    sleep(100); waited = waited + 100
    HOST_RPC = pick_host_rpc()
    if HOST_RPC ~= nil then return true end
  end
  return HOST_RPC ~= nil or RL_APP ~= nil
end

local function norm_res(s) return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", "")) end
local function stamp(cmd, timeout_ms)
  local ms = math.floor(tonumber(timeout_ms) or 15000)
  if ms < 50 then ms = 50 elseif ms > 120000 then ms = 120000 end
  -- LuaJ tostring(5000.0) 会带小数点，原生只认 @<整数>。
  return "@" .. string.format("%d", ms) .. " " .. tostring(cmd)
end

local helper_wait_done = false
local function rpc_once(cmd, timeout_ms)
  if RL_APP ~= nil then
    local payload = stamp("HELPER " .. tostring(cmd), timeout_ms)
    local ok, res
    if RL_METHOD == "nativeModule" then
      ok, res = pcall(function() return RL_APP:nativeModule(0, payload) end)
    else
      ok, res = pcall(function() return RL_APP:nativeAgentCommand(0, payload) end)
      if not ok then
        local ok2, res2 = pcall(function() return RL_APP:nativeModule(0, payload) end)
        if ok2 then ok, res, RL_METHOD = true, res2, "nativeModule" end
      end
    end
    if ok then
      local r = norm_res(res)
      if r ~= "" and not r:match("^ERR:jni") then
        if r:match("^ERR:helper%-socket") then return nil, r end
        return r, nil
      end
    end
  end
  if type(HOST_RPC) ~= "function" then HOST_RPC = pick_host_rpc() end
  if type(HOST_RPC) ~= "function" then return nil, "no-native-bridge" end
  local ok, res = pcall(HOST_RPC, stamp(cmd, timeout_ms))
  if not ok then return nil, "jni " .. tostring(res) end
  local r = norm_res(res)
  if r == "" then return nil, "jni-empty" end
  if r:match("^ERR:helper%-socket") then return nil, r end
  return r, nil
end

-- 新版原生层把 helper 暂存到 /data/local/tmp 再通过 su 执行；真机首次启动/授权
-- 可能晚于宿主注入 Lua 几秒。这里仅在 helper-socket 未就绪时等待重试，拿到响应后
-- 后续调用不再等待；若始终没有 socket，则只等一次并返回原始错误。
local function rpc(cmd, timeout_ms)
  local r, e = rpc_once(cmd, timeout_ms)
  local function no_socket(x, y)
    return tostring(x or y or ""):find("helper%-socket") ~= nil
  end
  if r == nil and no_socket(e) and not helper_wait_done then
    local budget = tonumber(CONFIG.HELPER_WAIT_MS) or 30000
    local waited = 0
    while waited < budget do
      sleep(300); waited = waited + 300
      r, e = rpc_once(cmd, timeout_ms)
      if r ~= nil or not no_socket(e) then break end
    end
    helper_wait_done = true
  elseif r ~= nil then
    helper_wait_done = true
  end
  return r, e
end

local function as_text(r, e)
  if r ~= nil then return tostring(r) end
  local s = tostring(e or "no-response")
  if s:match("^ERR:") then return s end
  return "ERR:" .. s
end
local function hook_ping(t) return as_text(rpc("HOOK_PING " .. TARGET, t or 12000)) end
local function agent_cmd(cmd, t) return as_text(rpc("HOOK_REQ " .. TARGET .. " " .. tostring(cmd), t or 12000)) end
local function hook_poll(since, maxn)
  return as_text(rpc(string.format("HOOK_POLL %s %d %d", TARGET, tonumber(since) or 0, maxn or 48), 12000))
end

local function parse_pong(s)
  s = tostring(s or "")
  local p = { raw = s, ok = s:match("^PONG ") ~= nil }
  p.pid = tonumber(s:match("pid=(%d+)")) or 0
  p.version = s:match("version=(%S+)") or "?"
  p.hooks = tonumber(s:match("hooks=(%d+)")) or 0
  p.events = tonumber(s:match("events=(%d+)")) or 0
  p.calls = tonumber(s:match("calls=(%d+)")) or 0
  p.arming = s:match("arming=(%S+)") or "?"
  return p
end
local function fetch_pong(t)
  local raw = hook_ping(t or 12000)
  local p = parse_pong(raw)
  if p.ok then return p, raw end
  return nil, raw
end

local function list_hooks()
  local raw = agent_cmd("HOOKS", 12000)
  local arr = {}
  if raw:match("^OK hooks") then
    for id, kind, label, calls in raw:gmatch("#(%d+):(%a+):([^=]+)=(%d+)") do
      arr[#arr + 1] = { id = tonumber(id), kind = kind, label = label, calls = tonumber(calls) }
    end
  end
  return arr, raw
end

local function count_of(raw, id, kind, label)
  local pat = "#" .. tostring(id) .. ":" .. tostring(kind) .. ":" .. tostring(label) .. "=(%d+)"
  return tonumber(tostring(raw):match(pat))
end

local function find_event_line(events, needles)
  -- 原生 helper 用 | 分隔多条记录（抽象 socket 只读一个逻辑首行）。
  events = tostring(events or ""):gsub("|", "\n")
  for line in events:gmatch("[^\r\n]+") do
    local all = true
    for _, n in ipairs(needles) do
      if not line:find(n, 1, true) then all = false; break end
    end
    if all then return line end
  end
  return nil
end

local function wait_armed(p, budget_ms)
  local waited = 0
  while p and waited <= budget_ms do
    if p.arming == "shadowhook-upstream-2.0.1" then return p end
    if tostring(p.arming):find("failed", 1, true) then return p end
    sleep(400); waited = waited + 400
    local q = fetch_pong(12000); if q then p = q end
  end
  return p
end

-- ===================== 2. agent 在线/自动注入 =====================
local function ensure_agent()
  local p, raw = fetch_pong(12000)
  if p then
    check(true, "Hook agent 在线（复用已有实例）", short(raw, 170))
    return p
  end
  raw = tostring(raw or "")
  lograw("first HOOK_PING -> " .. raw)
  if raw:find("hook%-pid%-not%-found") or raw:find("pid-not-found") then
    check(false, "查找目标进程", short(raw, 180)); return nil
  end
  if not CONFIG.AUTO_INJECT then check(false, "Hook agent 在线", short(raw, 180)); return nil end
  info("agent 尚未响应，启动后台 ARM64 注入（真机首次可能需要数秒）")
  local started = as_text(rpc("HOOK_INJECT_ASYNC " .. TARGET, 4000))
  lograw("HOOK_INJECT_ASYNC -> " .. started)
  if not started:match("^OK inject%-async") then
    if started:find("ERR cmd", 1, true) or started:find("unknown", 1, true) then
      info("当前 helper 不支持异步注入，回退同步 HOOK_INJECT")
      local inj = as_text(rpc("HOOK_INJECT " .. TARGET, 90000))
      lograw("HOOK_INJECT -> " .. inj)
      if not check(inj:match("^OK injected") ~= nil, "同步 HOOK_INJECT", short(inj, 220)) then return nil end
    else
      check(false, "启动后台注入 HOOK_INJECT_ASYNC", short(started, 220)); return nil
    end
  else
    check(true, "启动后台注入 HOOK_INJECT_ASYNC", short(started, 180))
  end

  local waited, last_status = 0, ""
  while waited < CONFIG.INJECT_WAIT_MS do
    sleep(400); waited = waited + 400
    local st = as_text(rpc("HOOK_INJECT_STATUS", 2000))
    if st ~= last_status and st:find("inject%-status") then
      last_status = st; lograw("inject status @" .. tostring(waited) .. "ms -> " .. st)
    end
    if st:match("state=3") then
      check(false, "ARM64 agent 注入", short(st:match("msg=(.*)") or st, 300)); return nil
    end
    if st:match("state=2") then
      sleep(200)
      local okp, praw = fetch_pong(12000)
      if okp then
        check(true, "目标进程注入并收到 PONG", "pid=" .. tostring(okp.pid) .. " / " .. short(praw, 170))
        return okp
      end
    end
    if waited % 2000 == 0 and not st:find("inject%-status") then
      local okp, praw = fetch_pong(3000)
      if okp then
        check(true, "目标进程注入并收到 PONG", "pid=" .. tostring(okp.pid) .. " / " .. short(praw, 170))
        return okp
      end
    end
  end
  local last = as_text(rpc("HOOK_INJECT_STATUS", 2000))
  check(false, "等待 agent 注入超时", short(last, 260) .. " ; 首次 PING=" .. short(raw, 110))
  return nil
end

-- ===================== 3. 自有 Hook 清理 =====================
local function unhook_own(id, kind, label, why)
  local r = agent_cmd("UNHOOK " .. tostring(id), 12000)
  local ok = (r == "OK unhook id=" .. tostring(id))
  if ok then tracked[id] = nil end
  check(ok, (why or "卸载") .. " " .. tostring(kind) .. " id=" .. tostring(id), short(r, 160))
  if ok then
    local arr, raw = list_hooks()
    local still = false
    for _, h in ipairs(arr) do if h.id == id then still = true end end
    check(not still, "确认 Hook id=" .. tostring(id) .. " 已从 HOOKS 消失", short(raw, 180))
  end
  return ok
end

local function cleanup_stale()
  local arr, raw = list_hooks()
  if not check(raw:match("^OK hooks") ~= nil, "读取 HOOKS 列表", short(raw, 180)) then return false end
  local stale = {}
  for _, h in ipairs(arr) do
    if tostring(h.label):sub(1, #PREFIX) == PREFIX then stale[#stale + 1] = h end
  end
  for _, h in ipairs(stale) do
    local rr = agent_cmd("UNHOOK " .. tostring(h.id), 12000)
    info("清理上次残留 " .. h.kind .. " id=" .. tostring(h.id) .. " " .. h.label .. " -> " .. short(rr, 100))
  end
  if #stale > 0 then arr, raw = list_hooks() end
  local left = false
  for _, h in ipairs(arr) do if tostring(h.label):sub(1, #PREFIX) == PREFIX then left = true end end
  if not check(not left, "无本脚本历史残留", #stale == 0 and "无残留" or short(raw, 180)) then return false end
  local others = {}
  for _, h in ipairs(arr) do others[#others + 1] = h.kind .. ":" .. h.label end
  info("当前已有 Hook " .. tostring(#arr) .. " 个（保留不动）" .. (#arr > 0 and ("：" .. table.concat(others, ", ")) or ""))
  return true
end

-- ===================== 4. 核心内置自检 =====================
local function diagnose_event(ev, needles, what, expected)
  local line = find_event_line(ev, needles)
  if line then
    diagnostic_ok(what .. "事件正文可读", expected or "已到达 HOOK_POLL")
    return line
  end
  if ev:match("^OK events=") and not ev:find("kind=", 1, true) then
    warning(what .. "事件正文未回传", "回调已命中，但 HOOK_POLL 只收到头部 [" .. short(ev, 95) .. "]（旧版 helper 只读首行；v106/v81 应回传 | 分隔正文）")
  else
    warning(what .. "事件正文未读取到", short(ev, 160))
  end
  return nil
end

local function builtin_intercept()
  local b = fetch_pong(12000)
  if not check(b ~= nil, "SELFTEST 基线 PONG", b and ("events=" .. tostring(b.events)) or "无响应") then return end
  local r = agent_cmd("SELFTEST", 12000)
  lograw("SELFTEST -> " .. r)
  if not check(r:match("^OK result=42 calls=1") ~= nil,
      "内置拦截 SELFTEST：原函数返回 42，回调实际命中 1 次", short(r, 180)) then return end
  local ev = hook_poll(b.events, 32)
  lograw("EVENTS after SELFTEST -> " .. ev)
  diagnose_event(ev, { "kind=pre", "label=self-test-intercept", "x=28,2,", "sp=", "lr=" },
    "拦截", "kind=pre / label / x0=0x28 / x1=0x2 / SP / LR 均存在")
end

local function builtin_proxy()
  local b = fetch_pong(12000)
  if not check(b ~= nil, "SELFTEST_PROXY 基线 PONG", b and ("events=" .. tostring(b.events)) or "无响应") then return end
  local r = agent_cmd("SELFTEST_PROXY", 12000)
  lograw("SELFTEST_PROXY -> " .. r)
  if r:find("no%-proxy%-slot") then
    skipped("内置透明代理 SELFTEST_PROXY", "代理槽 1..16 已被其它脚本占用；核心拦截已验证，卸载其它 Hook 后可复测")
    return
  end
  if not check(r:match("^OK result=42 calls=1") ~= nil,
      "内置透明代理 SELFTEST_PROXY：原函数返回 42，代理回调命中 1 次", short(r, 180)) then return end
  local ev = hook_poll(b.events, 32)
  lograw("EVENTS after SELFTEST_PROXY -> " .. ev)
  diagnose_event(ev, { "kind=proxy", "label=self-test-proxy", "a=28,2,", " r0=2a" },
    "代理", "kind=proxy / label / a0=0x28 / a1=0x2 / r0=0x2a 均存在")
end

-- ===================== 5. 附加：现场 libc 代理探针 =====================
local function live_proxy_probe()
  local b = fetch_pong(12000)
  if not b then skipped("现场 PROXY_SYM 探针", "基线 PING 无响应"); return end
  local label = PREFIX .. "px_" .. tostring(SYM)
  local r = agent_cmd("PROXY_SYM " .. LIB .. " " .. SYM .. " " .. label, 12000)
  lograw("PROXY_SYM " .. LIB .. " " .. SYM .. " -> " .. r)
  local id = tonumber(r:match("^OK id=(%d+) kind=proxy"))
  if not id then
    if r:find("no%-proxy%-slot") then skipped("现场 PROXY_SYM " .. LIB .. "!" .. SYM, "代理槽 1..16 已满")
    else warning("现场探针 PROXY_SYM 安装失败", short(r, 220)) end
    return
  end
  tracked[id] = { kind = "proxy", label = label }
  if not (r:find("orig=0x", 1, true) and r:find("args=8 abi=integer-pointer", 1, true)) then
    warning("现场探针 PROXY_SYM 返回异常", short(r, 220))
    unhook_own(id, "proxy", label); return
  end
  diagnostic_ok("现场探针 PROXY_SYM 已安装", "id=" .. tostring(id) .. " / " .. short(r, 170))

  local p = fetch_pong(12000)
  if p and p.pid == b.pid then
    diagnostic_ok("透明转发：PING 仍返回原进程的 PONG", "pid=" .. tostring(p.pid))
  else
    warning("探针挂载期间 PING 未返回原 PID", p and short(p.raw, 150) or "PING 无响应")
  end

  local hr = agent_cmd("HOOKS", 12000)
  local hits = count_of(hr, id, "proxy", label)
  if hits and hits >= 1 then
    diagnostic_ok("现场探针命中计数", "hits=" .. tostring(hits) .. "（libc!" .. SYM .. " 确实调用了被 hook 的地址）")
  else
    warning("现场探针未观察到命中", "hits=" .. tostring(hits) .. "；MuMu(x86_64+ARM转译) 或 libc 直走 syscall 时常见，核心代理自检已单独验证")
  end
  local ev = hook_poll(b.events, 48)
  lograw("EVENTS live proxy -> " .. ev)
  if hits and hits >= 1 then
    local line = diagnose_event(ev, { "kind=proxy", " id=" .. tostring(id) .. " ", "label=" .. label, " r0=" }, "现场代理", nil)
    if line then
      local r0hex = line:match(" r0=([%x]+)")
      local r0 = r0hex and tonumber(r0hex, 16) or nil
      if r0 == b.pid then diagnostic_ok("代理事件 r0 等于 getpid 返回的目标 PID", "r0=" .. tostring(r0hex) .. " pid=" .. tostring(b.pid))
      else warning("代理事件 r0 与目标 PID 不一致", "r0=" .. tostring(r0hex) .. " pid=" .. tostring(b.pid)) end
    end
  end
  local uok = unhook_own(id, "proxy", label, "探针测试后还原 PROXY_SYM")
  if uok then
    local p2 = fetch_pong(12000)
    check(p2 ~= nil and p2.pid == b.pid, "探针卸载后 agent 仍正常", p2 and ("pid=" .. tostring(p2.pid)) or "PING 无响应")
  end
end

local function cleanup_tracked()
  local ids = {}
  for id, _ in pairs(tracked) do ids[#ids + 1] = id end
  table.sort(ids)
  for _, id in ipairs(ids) do
    local info = tracked[id] or {}
    local r = agent_cmd("UNHOOK " .. tostring(id), 12000)
    if r == "OK unhook id=" .. tostring(id) then
      tracked[id] = nil
      info("finally 清理测试 Hook id=" .. tostring(id) .. " " .. tostring(info.label or ""))
    else
      check(false, "finally 清理测试 Hook id=" .. tostring(id), short(r, 180))
    end
  end
end

local function save_log(text)
  if not CONFIG.SAVE_LOG then return nil end
  local ts = tostring(os.time and os.time() or 0)
  local candidates = {
    "/sdcard/Download/HookSelfTest_generic9_" .. ts .. ".log",
    "/sdcard/HookSelfTest_generic9_last.log",
  }
  for _, path in ipairs(candidates) do
    local ok, f = pcall(io.open, path, "w")
    if ok and f then
      local wok = pcall(function() f:write(text); f:close() end)
      if wok then return path end
      pcall(function() f:close() end)
    end
  end
  return nil
end

-- ===================== 6. 主流程 =====================
local function run_all()
  say("GG/RLGG 真机 Hook 自测  generic-11  " .. os.date("%Y-%m-%d %H:%M:%S"))
  info("host=" .. (IS_RLGG and "RLGG/LuaJava" or "GG") .. " pkg=" .. (SELF_PKG ~= "" and SELF_PKG or "?") .. " target=" .. TARGET)

  if not check(wait_host_bridge(), "宿主原生 RPC 桥就绪",
      RL_APP and ("app=" .. tostring(RL_CLASS_NAME) .. " method=" .. tostring(RL_METHOD)) or (HOST_RPC and "__ggx_native_rpc" or "未发现 JNI 桥")) then
    info("确认已安装本项目最新 bridge APK（GG v114 / RLGG v89 / 云更 framework），并重启宿主后再执行脚本。")
    return
  end

  local p = ensure_agent()
  if not p then
    info("确认目标进程正在运行且为 ARM64；真机首次注入需要 root 授权与悬浮窗/脚本服务。")
    return
  end
  p = wait_armed(p, 5000) or p
  check(p.pid > 0, "PONG 带目标进程 PID", "pid=" .. tostring(p.pid))
  check(p.version == "generic-11", "agent 版本 generic-11", "version=" .. tostring(p.version) .. "（旧包请换 v114/v89/云更 framework）")
  check(p.arming == "shadowhook-upstream-2.0.1", "ShadowHook 2.0.1 已 armed",
    "arming=" .. tostring(p.arming) .. " hooks=" .. tostring(p.hooks) .. " calls=" .. tostring(p.calls) .. " events=" .. tostring(p.events))
  if fail > 0 then return end

  if not cleanup_stale() then return end

  if CONFIG.TEST_BUILTIN then
    builtin_intercept()
    builtin_proxy()
  end

  if CONFIG.TEST_LIVE_PROXY then
    local okx, ex = pcall(live_proxy_probe)
    if not okx then
      warning("现场 PROXY_SYM 探针运行时异常", short(ex, 220))
      for id, inf in pairs(tracked) do
        if inf and inf.kind == "proxy" then pcall(unhook_own, id, "proxy", inf.label, "异常回滚") end
      end
    end
  end

  local rr = as_text(rpc("HOOK_REQ " .. TARGET .. " RESOLVE " .. LIB .. " " .. SYM, 12000))
  lograw("RESOLVE -> " .. rr)
  info("符号定位 RESOLVE " .. LIB .. "!" .. SYM .. " -> " .. short(rr, 170))
end

local ok_main, err_main = pcall(run_all)
if not ok_main then check(false, "Lua 运行时异常", short(err_main, 300)) end
local ok_clean, err_clean = pcall(cleanup_tracked)
if not ok_clean then check(false, "清理阶段异常", short(err_clean, 260)) end

if #rawlog > 0 then
  local arr, raw = list_hooks()
  if raw:match("^OK hooks") then
    local left = false
    for _, h in ipairs(arr) do if tostring(h.label):sub(1, #PREFIX) == PREFIX then left = true end end
    check(not left, "最终无本脚本残留 Hook", left and short(raw, 200) or ("剩余 " .. tostring(#arr) .. " 个均为已有/非测试 Hook"))
  end
end

local result = (fail == 0) and "PASS" or "FAIL"
say(string.format("HOOK CORE: %s | PASS=%d FAIL=%d SKIP=%d WARN=%d", result, pass, fail, skip, warn))
if warn > 0 then
  say("说明：WARN 为附加诊断（事件正文回传/转译环境现场探针），不代表内置 Hook 自检失败。")
end
local final_text = table.concat(out, "\n")
local log_text = final_text .. "\n\n===== RAW =====\n" .. table.concat(rawlog, "\n") .. "\n"
local log_path = save_log(log_text)
if log_path then final_text = final_text .. "\n\n日志: " .. log_path end
if G and type(G.toast) == "function" then
  pcall(G.toast, "Hook 核心 " .. result .. " PASS=" .. tostring(pass) .. " FAIL=" .. tostring(fail) .. " WARN=" .. tostring(warn))
end
if G and type(G.alert) == "function" then pcall(G.alert, final_text, "关闭") else print(final_text) end
