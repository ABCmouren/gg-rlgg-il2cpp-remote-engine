--[[
  GG / RLGG 通用原生引擎自测（干净版）
  运行环境：已安装带 libggx.so 的 GG_Bridge_v84_clean.apk 或 RLGG_Bridge_v55_clean.apk
  引擎运行在 GG/RLGG 自己进程内，通过 root 读 /proc/<game>/mem。
  不注入游戏、不修改游戏 SO、不向游戏目录写任何文件，不需要 /data/local/tmp 客户端。

  默认自动测 com.je.skgame 的 SceneSystem.lastPing（读 + 写入 424242 后恢复）。
  其它游戏改下面 CONFIG 后运行；PACKAGE=nil 时才使用当前选择进程。
--]]

local CONFIG = {
  PACKAGE     = "com.je.skgame", -- 明确目标包名；nil = 使用当前选择进程（GG）/ RLGG 当前目标
  CLASS_NAME  = nil,   -- 如 "SceneSystem" 或 "Qqpd.Modules.Scene.BaseActor"
  FIELD_NAME  = nil,   -- 如 "lastPing"；"" = 只测类/字段表
  WRITE_VALUE = nil,   -- 整数写入值；nil = 本游戏默认 424242；"" = 不写
  INSTANCE    = nil,   -- 指定实例 "0x..."；nil = 自动找
  ASK_ALWAYS  = false, -- true = 总是弹窗（仅 GG）
  MAX_INST    = 24,
  FIND_ALIGNED = 1,    -- 找到 1 个页对齐实例就提前结束 FINDINST；0 = 扫满 MAX_INST
}
-- GG 与 RLGG 各用自己的邮箱文件，两个同时运行也不抢请求。
-- RLGG 也提供 gg.getTargetInfo()，不能靠它区分；RLGG 专有全局 app.getPID()。
local IS_RLGG = (type(app) == "table" and type(app.getPID) == "function" and type(app.getPackageInfo) == "function")
local SUFFIX = IS_RLGG and "_rlgg" or "_gg"
-- 邮箱放在 GG/RLGG 自己的私有 cache，不再向 /sdcard 或 /data/local/tmp 写任何引擎文件
local CACHE_DIR = IS_RLGG and "/data/user/0/com.eec6e1e69aeee6f6/cache" or "/data/user/0/com.tprmc.l/cache"
local REQ, RESP = CACHE_DIR .. "/.ggx_req" .. SUFFIX, CACHE_DIR .. "/.ggx_resp" .. SUFFIX
-- 不写任何日志文件；只清理旧版脚本留下的日志
pcall(os.remove, CACHE_DIR .. "/il2cpp_engine_remote_result.txt")
pcall(os.remove, "/sdcard/il2cpp_engine_remote_result.txt")
local DEF_PKG, DEF_CLS, DEF_FLD, DEF_WRITE = "com.je.skgame", "SceneSystem", "lastPing", "424242"
local G = gg
local out, pass, fail, skip = {}, 0, 0, 0
local timings = {}

local function uptime_sec()
  -- LuaJ 的 os.clock() 在 GG/RLGG 里取 System.currentTimeMillis()，毫秒精度且真机可读；
  -- 不依赖 /proc/uptime（部分真机上会被 SELinux 回退成秒级甚至读不到）。
  local ok, c = pcall(os.clock)
  if ok and type(c) == "number" then return c end
  local f = io.open("/proc/uptime", "r")
  if not f then return os.time() end
  local line = f:read("*l"); f:close()
  return tonumber(line and line:match("^([%d%.]+)") or 0) or 0
end
local T0 = uptime_sec()

local function say(s) out[#out + 1] = tostring(s) end
local function trim(s) s = tostring(s or ""); return (s:gsub("^%s+", ""):gsub("%s+$", "")) end
local function msleep(ms)
  if G and G.sleep then G.sleep(ms); return end
  pcall(os.execute, string.format("sleep %.3f", ms / 1000))
end
local function finish()
  if #timings > 0 then
    out[#out + 1] = string.format("[INFO] 耗时ms: %s TOTAL=%.0f", table.concat(timings, " "), (uptime_sec() - T0) * 1000)
  end
  local text = table.concat(out, "\n")
  if G and G.alert then G.alert(text, "关闭") else print(text) end
end
local function check(cond, name, detail)
  if cond then pass = pass + 1 else fail = fail + 1 end
  local line = string.format("[%s] %s", cond and "PASS" or "FAIL", name)
  if detail and detail ~= "" then line = line .. " | " .. tostring(detail) end
  say(line)
  return cond
end
local function skipped(name, why) skip = skip + 1; say(string.format("[SKIP] %s | %s", name, tostring(why))) end

local function rpc(cmd, timeout_ms)
  local t0 = uptime_sec()
  local function done(res)
    local name = tostring(cmd):match("^(%S+)") or "RPC"
    timings[#timings + 1] = string.format("%s=%.0f", name, (uptime_sec() - t0) * 1000)
    return res
  end
  os.remove(RESP)
  local f, e = io.open(REQ, "w")
  if not f then return done("ERR:open-req " .. tostring(e)) end
  local ok = pcall(function() f:write(cmd, "\n") end)
  f:close()
  if not ok then return done("ERR:write-req") end
  local limit = timeout_ms or 15000
  local waited, tries = 0, 0
  while waited < limit do
    tries = tries + 1
    -- 短命令 2ms 起轮询保证低延迟；PING/FINDINST 等长命令逐步退避到 20ms，
    -- 避免脚本线程高频打开文件与 helper 抢 CPU（RLGG 下差异尤其明显）。
    local step = (tries <= 3) and 2 or ((tries <= 8) and 6 or 20)
    msleep(step)
    waited = waited + step
    local r = io.open(RESP, "r")
    if r then
      local s = r:read("*a"); r:close()
      if s and #s > 0 then return done((s:gsub("[\r\n]+$", ""))) end
    end
  end
  return done("ERR:timeout")
end

-- 1) 目标包名
local pkg = CONFIG.PACKAGE
if (pkg == nil or pkg == "") and G and G.getTargetInfo then
  local ok, ti = pcall(G.getTargetInfo)
  if ok and type(ti) == "table" and ti.packageName and tostring(ti.packageName) ~= "" then pkg = tostring(ti.packageName) end
end
if pkg == nil or pkg == "" then pkg = DEF_PKG end
say("[INFO] package=" .. pkg .. " role=" .. (IS_RLGG and "RLGG" or "GG") .. " mailbox=" .. RESP)

-- 2) PING + 建类索引（引擎自动解析 pid）
local pong = rpc("PING " .. pkg, 120000)
local pid = tonumber(pong:match("pid=(%d+)")) or 0
local resolved = tonumber(pong:match("resolved=(%d+)")) or 0
local ver = tonumber(pong:match("ver=(%d+)")) or 0
local idx = tonumber(pong:match("idx=(%d+)")) or 0
local build = pong:match("build_ms=([%d%.]+)") or "?"
say("[INFO] raw PING: " .. pong)
if not check(pid > 0 and resolved == 1 and ver == 3 and idx > 0, "PING/类索引", string.format("pid=%d resolved=%s ver=%s idx=%d build_ms=%s", pid, resolved, ver, idx, build)) then
  say("[HINT] 确认装的是 GG_Bridge_v84_clean.apk / RLGG_Bridge_v55_clean.apk；确认已授予 root。")
  say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
end

-- 3) 目标类/字段
local clsIn = CONFIG.CLASS_NAME
local fldIn = CONFIG.FIELD_NAME
local writeIn = CONFIG.WRITE_VALUE
local instIn = CONFIG.INSTANCE
if pkg == DEF_PKG then
  if clsIn == nil then clsIn = DEF_CLS end
  if fldIn == nil then fldIn = DEF_FLD end
  if writeIn == nil then writeIn = DEF_WRITE end
end
if clsIn == nil or CONFIG.ASK_ALWAYS then
  if G and G.prompt then
    local L1, L2, L3, L4 = "类名（可带命名空间，留空只测PING）", "字段名（留空只测类/字段表）", "写入测试值（整数，留空不写）", "对象地址（0x...，留空自动找实例）"
    local ans = G.prompt({L1, L2, L3, L4}, {tostring(clsIn or ""), tostring(fldIn or ""), tostring(writeIn or ""), tostring(instIn or "")}, {"text", "text", "text", "text"})
    if ans == nil then say("[ABORT] 用户取消"); say("RESULT: ABORT"); finish(); return end
    local function pick(k, i) if ans[k] ~= nil then return ans[k] end return ans[i] end
    clsIn = trim(pick(L1, 1)); fldIn = trim(pick(L2, 2)); writeIn = trim(pick(L3, 3)); instIn = trim(pick(L4, 4))
    if clsIn == "" then clsIn = nil end
    if instIn == "" then instIn = nil end
  else
    clsIn = tostring(clsIn or ""); fldIn = tostring(fldIn or ""); writeIn = tostring(writeIn or "")
  end
end
clsIn = trim(clsIn or ""); fldIn = trim(fldIn or ""); writeIn = trim(writeIn or "")
if clsIn == "" then
  say("[INFO] 未提供类名，仅完成 PING/类索引测试")
  say(string.format("RESULT: PARTIAL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
end

local ns, cname = "-", clsIn
local p0, p1 = string.find(clsIn, ".*%.")
if p0 then ns = string.sub(clsIn, 1, p1 - 1); cname = string.sub(clsIn, p1 + 1) end
if ns == "" then ns = "-" end

-- 4) CLASS
local cr = rpc(string.format("CLASS %d %s %s", pid, ns, cname), 20000)
local khex = tostring(cr):match("^KLASS%s+0x(%x+)")
if not check(khex ~= nil, "CLASS 定位", string.format("class=%s raw=%s", clsIn, cr)) then
  say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
end
local klass = "0x" .. khex:lower()

-- 5) FIELDS / SEARCH / FIELD
local fresp = rpc(string.format("FIELDS %d %s", pid, klass), 30000)
local nfields = 0
for _ in fresp:gmatch('"name":') do nfields = nfields + 1 end
check(fresp:match("^FIELDS") ~= nil and nfields > 0, "FIELDS 枚举", string.format("count=%d", nfields))
if fldIn == "" then
  say("[INFO] 未提供字段名，跳过实例/读写")
  say(string.format("RESULT: PASS (仅元数据) | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
end
local sr = rpc(string.format("SEARCH %d %s %s", pid, klass, fldIn), 15000)
local sn = tonumber(tostring(sr):match("^SEARCH%s+(%d+)")) or 0
check(sn >= 1 and tostring(sr):find('"name":"' .. fldIn .. '"', 1, true) ~= nil, "SEARCH 字段名", "matches=" .. sn)
local fr = rpc(string.format("FIELD %d %s %s", pid, klass, fldIn), 15000)
local fdescHex, foff = tostring(fr):match("^FIELD%s+0x(%x+)%s+(%d+)")
if not check(foff ~= nil, "FIELD 定位", string.format("field=%s offset=%s", fldIn, tostring(foff))) then
  say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
end

-- 6) 实例
local function le64(h)
  h = tostring(h):gsub("^0x", ""):lower()
  if #h < 16 then h = string.rep("0", 16 - #h) .. h end
  if #h > 16 then h = h:sub(-16) end
  local t = {}
  for i = 1, 16, 2 do table.insert(t, 1, h:sub(i, i + 1)) end
  return table.concat(t)
end
local wantLE = le64(khex)
local function getfield(obj)
  local r = rpc(string.format("GETFIELD %d 0x%s %s %s", pid, obj, klass, fldIn), 12000)
  local ft, fv, fs, fo, fa = tostring(r):match("^VALUE%s+(%S+)%s+(%S+)%s+size=(%d+)%s+offset=(%d+)%s+addr=(0x%x+)")
  return r, ft, fv, fs, fo, fa
end
local function headerOK(obj)
  local r = rpc(string.format("READ %d 0x%s 8", pid, obj), 10000)
  local got = tostring(r):match("^READ%s+(%x+)")
  return got ~= nil and got:lower() == wantLE, r, got
end
local inst, r, ftype, fval, fsize, foffs, faddr
if instIn and instIn ~= "" then
  inst = trim(instIn):gsub("^0x", ""):lower()
  local hok, hr, hgot = headerOK(inst)
  if not check(hok, "对象头校验(指定实例)", string.format("inst=0x%s got=%s", inst, tostring(hgot))) then
    say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
  end
  r, ftype, fval, fsize, foffs, faddr = getfield(inst)
  if not check(fval ~= nil, "GETFIELD 读取", string.format("raw=%s", r)) then
    say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
  end
else
  local ir = rpc(string.format("FINDINST %d %s %d %d", pid, klass, math.min(math.max(CONFIG.MAX_INST or 24, 1), 256), math.max(0, math.min(8, tonumber(CONFIG.FIND_ALIGNED) or 2))), 60000)
  local inum = tonumber(tostring(ir):match("^INST%s+(%d+)")) or 0
  local cands = {}
  local tail = tostring(ir):match("^INST%s+%d+%s*(.*)")
  if tail then for h in tail:gmatch("0x(%x+)") do cands[#cands + 1] = h:lower() end end
  check(inum > 0 and #cands > 0, "FINDINST 扫描候选", "count=" .. inum)
  if inum <= 0 or #cands == 0 then
    say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
  end
  local chosen, fallback, checked, readable = nil, nil, 0, 0
  for _, h in ipairs(cands) do
    local high = h:sub(1, 1):match("[4-9a-f]") ~= nil
    if high and h:sub(1, 3) ~= "400" then
      checked = checked + 1
      local hok = headerOK(h)
      if hok then
        local gr, gt, gv, gs, go, ga = getfield(h)
        if gv ~= nil then
          readable = readable + 1
          if not fallback then fallback = { h = h, r = gr, ft = gt, fv = gv, fs = gs, fo = go, fa = ga } end
          if h:sub(-3) == "000" then chosen = { h = h, r = gr, ft = gt, fv = gv, fs = gs, fo = go, fa = ga }; break end
        end
      end
    end
  end
  if not chosen then chosen = fallback end
  if not chosen then
    check(false, "实例对象读取", string.format("checked=%d readable=%d", checked, readable))
    say(string.format("RESULT: FAIL | PASS=%d FAIL=%d SKIP=%d", pass, fail, skip)); finish(); return
  end
  inst, r, ftype, fval, fsize, foffs, faddr = chosen.h, chosen.r, chosen.ft, chosen.fv, chosen.fs, chosen.fo, chosen.fa
  check(true, "实例对象读取", string.format("inst=0x%s type=%s value=%s offset=%s addr=%s", inst, tostring(ftype), tostring(fval), tostring(foffs), tostring(faddr)))
  say(string.format("[INFO] 候选=%d 检查=%d 可读=%d（qword==klass，页首优先）", #cands, checked, readable))
end
say(string.format("[INFO] 原值: type=%s value=%s size=%s offset=%s addr=%s", tostring(ftype), tostring(fval), tostring(fsize), tostring(foffs), tostring(faddr)))

-- 7) 写入/回读/恢复
if writeIn == "" then
  skipped("WRITE 写入测试", "未提供写入值")
else
  local origNum, testNum = tonumber(fval), tonumber(writeIn)
  if not origNum or not testNum or not tostring(fval):match("^%-?%d+$") then
    skipped("WRITE 写入测试", string.format("非整数类型 (type=%s value=%s write=%s)", tostring(ftype), tostring(fval), tostring(writeIn)))
  else
    if testNum == origNum then testNum = origNum + 1 end
    local origStr, testStr = string.format("%d", origNum), string.format("%d", testNum)
    local function setfield(v) return rpc(string.format("SETFIELD %d 0x%s %s %s %s", pid, inst, klass, fldIn, v), 15000) end
    local wr = setfield(testStr)
    local wre = tostring(wr):match("^OK") ~= nil and tostring(wr):match("readback=([^%s]+)") == testStr
    local rr, rt, rv = getfield(inst)
    local restored, restoreDetail = false, ""
    for i = 1, 3 do
      local w2 = setfield(origStr)
      local r2, t2, v2 = getfield(inst)
      restoreDetail = string.format("cmd=%s read=%s", tostring(w2), tostring(v2))
      if tostring(w2):match("^OK") and v2 == origStr then restored = true; break end
      msleep(80)
    end
    check(wre and rv == testStr, "SETFIELD 写入并回读", string.format("%s -> %s read=%s raw=%s", origStr, testStr, tostring(rv), tostring(wr)))
    check(restored, "GETFIELD 恢复原值", string.format("%s -> %s -> %s (%s)", origStr, testStr, origStr, restoreDetail))
  end
end

say("")
say(string.format("RESULT: %s | PASS=%d FAIL=%d SKIP=%d", fail == 0 and "PASS" or "FAIL", pass, fail, skip))
finish()
