--[[
  GG / RLGG 通用 ARM64 Hook 自测脚本（手机端一键运行）
  适用：带 libgghook_agent generic-4 的 RLGG v61+ / GG v90+（建议 v1.2.1 修复版）
  用法：把本文件放到手机，在 GG 或 RLGG 中执行；默认测试 com.je.skgame。
  脚本只 Hook libc!getpid 做自检，不读写游戏数据；结束时卸载全部测试 Hook。
  修改目标：改下面 CONFIG.TARGET 为其它包名；确保目标已运行且宿主已获 root。
--]]

local CONFIG = {
  TARGET            = "com.je.skgame", -- 目标包名（也可写数字 PID 字符串）
  AUTO_INJECT       = true,             -- 目标没有 agent 时自动 HOOK_INJECT（需目标已运行）
  SYMBOL_LIB        = "libc.so",
  SYMBOL_NAME       = "getpid",
  RUN_SELFTESTS     = true,
  RUN_SYMBOL_TESTS  = true,             -- INTERCEPT_SYM / PROXY_SYM
  RUN_ADDRESS_TESTS = true,             -- INTERCEPT <addr> / PROXY_ADDR
  RUN_RESET_EVENTS  = true,
}

local PREFIX = "lht_"                   -- 本脚本创建的标签前缀，用于清理和识别
local TARGET = tostring(CONFIG.TARGET or "com.je.skgame")
local LIB = tostring(CONFIG.SYMBOL_LIB or "libc.so")
local SYM = tostring(CONFIG.SYMBOL_NAME or "getpid")
local G = type(gg) == "table" and gg or nil

local out, pass, fail, skip = {}, 0, 0, 0
local function say(s) out[#out + 1] = tostring(s) end
local function short(s, n)
  s = tostring(s or ""):gsub("[\r\n]+", " ")
  n = n or 160
  if #s > n then return s:sub(1, n) .. "..." end
  return s
end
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

-- 1. 识别宿主（GG / RLGG / 改名包）与宿主私有邮箱
local IS_RLGG = (type(getrlyunyz) == "function")
local function read_self_pkg()
  local ok, p = pcall(function()
    local f = io.open("/proc/self/cmdline", "rb")
    if not f then return "" end
    local s = f:read("*a") or ""; f:close()
    local z = s:find("\0", 1, true)
    if z then s = s:sub(1, z - 1) end
    return (s:gsub(":.*$", ""))
  end)
  if ok and type(p) == "string" then return p end
  return ""
end
local SELF_PKG = ""
if G and G.PACKAGE ~= nil then SELF_PKG = tostring(G.PACKAGE) end
if SELF_PKG == "" then SELF_PKG = read_self_pkg() end
if SELF_PKG == "" then SELF_PKG = IS_RLGG and "com.eec6e1e69aeee6f6" or "com.tprmc.l" end
local SUFFIX = ""
if SELF_PKG == "com.eec6e1e69aeee6f6" then SUFFIX = "_rlgg"
elseif SELF_PKG == "com.tprmc.l" then SUFFIX = "_gg" end
local CACHE_DIR = "/data/user/0/" .. SELF_PKG .. "/cache"
local REQ  = CACHE_DIR .. "/.ggx_req" .. SUFFIX
local RESP = CACHE_DIR .. "/.ggx_resp" .. SUFFIX

local function msleep(ms)
  if G and type(G.sleep) == "function" then pcall(G.sleep, ms); return end
  pcall(os.execute, string.format("sleep %.3f", ms / 1000))
end

-- 通过宿主 helper 邮箱发一条命令；resp 可能被 helper 用 | 压平多行。
local function rpc(cmd, timeout_ms)
  pcall(os.remove, RESP)
  local f, e = io.open(REQ, "w")
  if not f then return "ERR:open-req " .. tostring(e) end
  local ok = pcall(function() f:write(cmd, "\n") end)
  f:close()
  if not ok then return "ERR:write-req" end
  local limit = timeout_ms or 15000
  local waited, tries = 0, 0
  while waited < limit do
    tries = tries + 1
    local step
    if tries <= 3 then step = 2 elseif tries <= 8 then step = 6 elseif tries <= 60 then step = 20 else step = 50 end
    msleep(step); waited = waited + step
    local r = io.open(RESP, "r")
    if r then
      local s = r:read("*a"); r:close()
      if s and #s > 0 then return (s:gsub("[\r\n]+$", "")) end
    end
  end
  pcall(os.remove, REQ)
  return "ERR:timeout"
end

local function hook_ping(timeout_ms) return rpc("HOOK_PING " .. TARGET, timeout_ms or 20000) end
local function agent(cmd, timeout_ms) return rpc("HOOK_REQ " .. TARGET .. " " .. cmd, timeout_ms or 12000) end
local function hook_poll(since, maxn) return rpc(string.format("HOOK_POLL %s %d %d", TARGET, since, maxn or 32), 15000) end

local function parse_pong(s)
  return {
    raw = s,
    pid = tonumber(tostring(s):match("pid=(%d+)")) or 0,
    version = tostring(s):match("version=(%S+)") or "?",
    hooks = tonumber(tostring(s):match("hooks=(%d+)")) or 0,
    events = tonumber(tostring(s):match("events=(%d+)")) or 0,
    calls = tonumber(tostring(s):match("calls=(%d+)")) or 0,
    arming = tostring(s):match("arming=(%S+)") or "?",
  }
end
local function fetch_pong(timeout_ms)
  local raw = hook_ping(timeout_ms)
  if tostring(raw):match("^PONG ") then return parse_pong(raw), raw end
  return nil, raw
end

local tracked = {}  -- id -> {kind=..., label=...}，只跟踪本脚本安装的 Hook
local function remember(id, kind, label) tracked[id] = { kind = kind, label = label } end
local function forget(id) tracked[id] = nil end
local function count_of(hooks_resp, id, kind, label)
  return tonumber(tostring(hooks_resp):match("#" .. id .. ":" .. kind .. ":" .. label .. "=(%d+)") or "")
end

local function ensure_agent()
  local raw = hook_ping(20000)
  if tostring(raw):match("^PONG ") then
    local p = parse_pong(raw)
    check(true, "helper/agent 在线（复用已有 agent）", short(raw, 160))
    check(p.pid > 0 and p.version == "generic-4" and p.arming == "shadowhook-upstream-2.0.1", "PONG generic-4 内核", short(raw, 180))
    return p
  end
  if tostring(raw):find("hook-no-response", 1, true) then
    if not CONFIG.AUTO_INJECT then check(false, "agent 在线", short(raw, 180)); return nil end
    say("[INFO] 目标尚无 agent，执行 HOOK_INJECT " .. TARGET .. "（首次可能较慢）")
    local inj = rpc("HOOK_INJECT " .. TARGET, 90000)
    if not tostring(inj):match("^OK injected") or not tostring(inj):find("PONG", 1, true) then
      check(false, "HOOK_INJECT", short(inj, 200))
      say("[HINT] 确认目标正在运行、ARM64 guest、宿主已获 root；旧版包可能没有 HOOK_INJECT。")
      return nil
    end
    check(true, "HOOK_INJECT 注入", "OK injected / 已收到 PONG")
    raw = hook_ping(20000)
    if tostring(raw):match("^PONG ") then
      local p = parse_pong(raw)
      check(p.pid > 0 and p.version == "generic-4" and p.arming == "shadowhook-upstream-2.0.1", "注入后 generic-4 PONG", short(raw, 180))
      return p
    end
    check(false, "注入后 HOOK_PING", short(raw, 200)); return nil
  end
  check(false, "helper/agent 响应", short(raw, 200))
  say("[HINT] 若 ERR:timeout：先打开/重启 GG 或 RLGG，确认 root 已允许、helper 进程已启动。")
  say("[HINT] 若是未知命令：安装最新 v1.2.1+ 的 RLGG v61 / GG v90 钩子包。")
  return nil
end

local function cleanup_stale_ours()
  local hr = agent("HOOKS", 12000)
  if not check(tostring(hr):match("^OK hooks"), "读取 HOOKS", short(hr, 180)) then return false end
  local stale = {}
  for id, _, label in tostring(hr):gmatch("#(%d+):(%a+):([^=]+)=") do
    if label:sub(1, #PREFIX) == PREFIX then stale[#stale + 1] = tonumber(id) end
  end
  for _, id in ipairs(stale) do
    local rr = agent("UNHOOK " .. id, 12000)
    say("[INFO] 清理上次测试残留 id=" .. id .. " " .. short(rr, 100))
  end
  if #stale > 0 then hr = agent("HOOKS", 12000) end
  if hr ~= "OK hooks" then say("[INFO] 检测到已有非本脚本 Hook（不会卸载）: " .. short(hr, 200)) end
  return true
end

local function verify_clear(id, kind, label)
  local c = agent("CLEAR " .. id, 12000)
  if not check(c == "OK clear id=" .. id, "CLEAR " .. kind .. " id=" .. id, short(c, 120)) then return end
  local h0 = agent("HOOKS", 12000)
  local n0 = count_of(h0, id, kind, label)
  if n0 == 0 then check(true, "CLEAR 后计数归零 " .. kind, "")
  else say("[INFO] CLEAR 后立即读到计数=" .. tostring(n0) .. "（可能有其它线程并发命中）") end
  local p, raw = fetch_pong(20000)
  if not p then say("[WARN] CLEAR 后触发 PING 无响应: " .. short(raw, 140)); return end
  local h1 = agent("HOOKS", 12000)
  local n1 = count_of(h1, id, kind, label)
  check(n1 ~= nil and n1 >= 1, "CLEAR 后可重新命中 " .. kind, short(h1, 200))
end

local function run_intercept_case(tag, install_cmd, label)
  local before, braw = fetch_pong(20000)
  if not check(before ~= nil, "INTERCEPT[" .. tag .. "] 基线 PONG", before and ("events=" .. before.events) or short(braw, 160)) then return end
  local resp = agent(install_cmd, 15000)
  local idstr = tostring(resp):match("^OK id=(%d+) kind=intercept ")
  local ok = idstr ~= nil and tostring(resp):find("stub=0x", 1, true) ~= nil
  if not check(ok, "INTERCEPT[" .. tag .. "] 安装", short(resp, 220)) then
    if tostring(resp):find("bad%-address") or tostring(resp):find("bad-address", 1, true) then
      say("[HINT] bad-address：这是 v1.2.0 的 INTERCEPT_SYM 已知 Bug，请用 v1.2.1+ 修复包（RLGG v61 / GG v90）。")
    end
    return
  end
  local id = tonumber(idstr); remember(id, "intercept", label)
  local p1, raw1 = fetch_pong(20000)
  local trig = p1 ~= nil and p1.pid == before.pid and p1.hooks >= before.hooks + 1 and p1.events > before.events
  check(trig, "INTERCEPT[" .. tag .. "] 触发", p1 and ("hooks=" .. p1.hooks .. " events+" .. (p1.events - before.events)) or short(raw1, 180))
  local hk = agent("HOOKS", 12000)
  local n = count_of(hk, id, "intercept", label)
  check(n ~= nil and n >= 1, "HOOKS 命中计数[" .. tag .. "]", short(hk, 200))
  local ev = agent("EVENTS " .. before.events .. " 32", 12000)
  local e = tostring(ev)
  local good = (e:find("kind=pre", 1, true) and e:find("label=" .. label .. " x=", 1, true) and e:find(" sp=", 1, true) and e:find(" lr=", 1, true)) and true or false
  check(good, "EVENTS pre x0-x7/SP/LR[" .. tag .. "]", good and ("id=" .. id) or short(ev, 260))
  verify_clear(id, "intercept", label)
  local u = agent("UNHOOK " .. id, 12000)
  local uok = tostring(u) == "OK unhook id=" .. id
  check(uok, "UNHOOK intercept[" .. tag .. "]", short(u, 160))
  if uok then forget(id) end
end

local function run_proxy_case(tag, install_cmd, label)
  local before, braw = fetch_pong(20000)
  if not check(before ~= nil, "PROXY[" .. tag .. "] 基线 PONG", before and ("events=" .. before.events) or short(braw, 160)) then return end
  local resp = agent(install_cmd, 15000)
  local idstr = tostring(resp):match("^OK id=(%d+) kind=proxy ")
  local ok = idstr ~= nil and tostring(resp):find("orig=0x", 1, true) ~= nil and tostring(resp):find("args=8 abi=integer-pointer", 1, true) ~= nil
  if not check(ok, "PROXY[" .. tag .. "] 安装", short(resp, 240)) then
    if tostring(resp):find("bad%-address") or tostring(resp):find("bad-address", 1, true) then
      say("[HINT] 地址无效或安装失败；地址必须来自当前进程的 RESOLVE。")
    end
    return
  end
  local id = tonumber(idstr); remember(id, "proxy", label)
  local p1, raw1 = fetch_pong(20000)
  local trig = p1 ~= nil and p1.pid == before.pid and p1.hooks >= before.hooks + 1 and p1.events > before.events
  check(trig, "PROXY[" .. tag .. "] 透明转发并触发", p1 and ("pid=" .. p1.pid .. " hooks=" .. p1.hooks) or short(raw1, 180))
  local hk = agent("HOOKS", 12000)
  local n = count_of(hk, id, "proxy", label)
  check(n ~= nil and n >= 1, "HOOKS 命中计数[" .. tag .. "]", short(hk, 200))
  local ev = agent("EVENTS " .. before.events .. " 32", 12000)
  local e = tostring(ev)
  local r0 = e:match("kind=proxy [^|]-label=" .. label .. " a=[^|]-r0=(%x+)")
  local dec = r0 and tonumber(r0, 16) or nil
  check(r0 ~= nil and dec == before.pid, "EVENTS proxy r0==目标PID[" .. tag .. "]", "r0=" .. tostring(r0) .. " decimal=" .. tostring(dec) .. " pid=" .. before.pid)
  verify_clear(id, "proxy", label)
  local u = agent("UNHOOK " .. id, 12000)
  local uok = tostring(u) == "OK unhook id=" .. id
  check(uok, "UNHOOK proxy[" .. tag .. "]", short(u, 160))
  if uok then forget(id) end
end

local function main()
  say("[INFO] host role=" .. (IS_RLGG and "RLGG" or "GG") .. " pkg=" .. SELF_PKG)
  say("[INFO] helper mailbox=" .. RESP)
  say("[INFO] target=" .. TARGET .. " probe=" .. LIB .. "!" .. SYM)
  if SELF_PKG ~= "com.eec6e1e69aeee6f6" and SELF_PKG ~= "com.tprmc.l" and type(getrlyunyz) == "function" and type(app) == "table" and app.getPackageName then
    local okp, ap = pcall(app.getPackageName)
    if okp and ap and tostring(ap) ~= SELF_PKG then say("[INFO] app.getPackageName=" .. tostring(ap) ) end
  end
  local p0 = ensure_agent(); if not p0 then return end
  if not cleanup_stale_ours() then return end

  -- MODULES：Houdini 路径含 /arm64/ 时列出；原生 ARM64 可能被内核过滤成 0 项，不据此判失败。
  local mods = agent("MODULES", 12000)
  if tostring(mods):match("^OK modules") then
    local _, nmod = tostring(mods):gsub("M base=", "")
    if nmod > 0 then
      check(nmod > 0, "MODULES ARM64 模块", "count=" .. nmod .. "（只作信息检查；原生系统 libc 路径可不在 /arm64/ 下）")
    else skipped("MODULES", "返回 0 项（原生 ARM64 模块路径可能不含 /arm64/，不影响 RESOLVE/实际 Hook）") end
  else check(false, "MODULES", short(mods, 180)) end

  if CONFIG.RUN_SELFTESTS then
    local b = fetch_pong(20000)
    if b then
      local r = agent("SELFTEST", 12000)
      if check(tostring(r):match("^OK result=42 calls=1"), "SELFTEST", short(r, 180)) then
        local ev = hook_poll(b.events, 16)
        local e = tostring(ev)
        local good = (e:find("kind=pre", 1, true) and e:find("label=self-test-intercept", 1, true) and e:find("x=28,2,", 1, true) and e:find(" sp=", 1, true) and e:find(" lr=", 1, true)) and true or false
        check(good, "HOOK_POLL pre 自检事件", good and ("from=" .. b.events) or short(ev, 260))
      end
    else check(false, "SELFTEST 基线 PONG", "无响应") end
    local b2 = fetch_pong(20000)
    if b2 then
      local r = agent("SELFTEST_PROXY", 12000)
      if check(tostring(r):match("^OK result=42 calls=1"), "SELFTEST_PROXY", short(r, 180)) then
        local ev = hook_poll(b2.events, 16)
        local e = tostring(ev)
        local good = (e:find("kind=proxy", 1, true) and e:find("label=self-test-proxy", 1, true) and e:find("a=28,2,", 1, true) and e:find(" r0=2a", 1, true)) and true or false
        check(good, "HOOK_POLL proxy 自检事件 r0=2a", good and ("from=" .. b2.events) or short(ev, 260))
      end
    else check(false, "SELFTEST_PROXY 基线 PONG", "无响应") end
  end

  if CONFIG.RUN_SYMBOL_TESTS then
    run_intercept_case("SYM", "INTERCEPT_SYM " .. LIB .. " " .. SYM .. " " .. PREFIX .. "sym_it", PREFIX .. "sym_it")
    run_proxy_case("SYM", "PROXY_SYM " .. LIB .. " " .. SYM .. " " .. PREFIX .. "sym_px", PREFIX .. "sym_px")
  end

  if CONFIG.RUN_ADDRESS_TESTS then
    local rr = agent("RESOLVE " .. LIB .. " " .. SYM, 15000)
    local addr = tostring(rr):match("^OK lib=%S+ sym=%S+ addr=(0x%x+)")
    if check(addr ~= nil, "RESOLVE " .. LIB .. " " .. SYM, addr or short(rr, 200)) then
      run_intercept_case("ADDR", "INTERCEPT " .. addr .. " " .. PREFIX .. "addr_it", PREFIX .. "addr_it")
      run_proxy_case("ADDR", "PROXY_ADDR " .. addr .. " " .. PREFIX .. "addr_px", PREFIX .. "addr_px")
    else skipped("地址式 Hook 测试", "RESOLVE 失败，无法取得当前进程地址") end
  end
end

local function cleanup_tracked()
  local ids = {}
  for id, _ in pairs(tracked) do ids[#ids + 1] = id end
  table.sort(ids)
  for _, id in ipairs(ids) do
    local info = tracked[id]
    local r = agent("UNHOOK " .. id, 12000)
    if tostring(r) == "OK unhook id=" .. id then
      tracked[id] = nil; say("[INFO] finally 清理残留 Hook id=" .. id .. " " .. tostring(info and info.label or ""))
    else check(false, "finally 清理 Hook id=" .. id, short(r, 180)) end
  end
end

local ok, err = pcall(main)
if not ok then check(false, "Lua 运行时异常", short(err, 300)) end
cleanup_tracked()
if tostring(RESP) ~= "" and (#out > 0) then
  -- 只有 helper 曾响应时才做最终状态确认，避免 helper 未启动时白等超时
  local any_ready = false
  for _, line in ipairs(out) do if tostring(line):find("[PASS] helper/agent 在线", 1, true) or tostring(line):find("[PASS] HOOK_INJECT 注入", 1, true) then any_ready = true; break end end
  if any_ready then
    local hr = agent("HOOKS", 12000)
    local clean = tostring(hr):match("^OK hooks") ~= nil and tostring(hr):find(":" .. PREFIX, 1, true) == nil
    check(clean, "最终无本脚本残留 Hook", short(hr, 200))
    if CONFIG.RUN_RESET_EVENTS then
      local rr = agent("RESET_EVENTS", 12000)
      local total = tonumber(tostring(rr):match("^OK reset%-events events=(%d+)"))
      check(total ~= nil, "RESET_EVENTS", short(rr, 160))
      if total then
        local p, praw = fetch_pong(20000)
        check(p ~= nil and p.events >= total, "RESET 后事件序号有效", p and ("events=" .. p.events) or short(praw, 160))
      end
    end
  end
end
say(string.format("RESULT: %s | PASS=%d FAIL=%d SKIP=%d", fail == 0 and "PASS" or "FAIL", pass, fail, skip))
local text = table.concat(out, "\n")
if G and type(G.alert) == "function" then pcall(G.alert, text, "关闭") else print(text) end
