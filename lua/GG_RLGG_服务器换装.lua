-- 太空杀：场景服务器换装（纯 GG / RLGG Lua，内置 root helper 发包）
-- 运行环境：安装同版本的 GG_Bridge_v86_udp.apk 或 RLGG_Bridge_v57_udp.apk。
-- 不依赖 PC、ADB、tcpdump、文件邮箱或 HTTP；经宿主 libggx.so 的 JNI 直调 helper 抽象 socket。
-- 原理：helper 用 AF_PACKET 找到游戏下一条场景 UDP 心跳并暂停游戏，通过 pidfd_getfd 复用游戏
-- 自己的 UDP socket 发送 M3 C44 ReqRoomSetClothes / M3 C24 ReqRoomDress（ShareCloth=1），
-- 再把服务器广播的 MsgRoomSetClothes / MsgRoomDress 原样解析出来。

local GAME_PACKAGE = "com.je.skgame"
local IS_RLGG = (type(app) == "table" and type(app.getPID) == "function" and type(app.getPackageInfo) == "function")
local ROLE = IS_RLGG and "RLGG" or "GG"
local RL_APP = nil
if IS_RLGG and rawget(_G, "luajava") ~= nil then
  local names = {}
  local okp, pn = pcall(function() return app.getPackageName() end)
  if okp and type(pn) == "string" and pn ~= "" then names[#names + 1] = pn .. ".Application" end
  names[#names + 1] = "com.eec6e1e69aeee6f6.Application"
  for _, cn in ipairs(names) do
    local ok, c = pcall(function() return luajava.bindClass(cn) end)
    if ok and c then RL_APP = c; break end
  end
end
local HOST_RPC = rawget(_G, "__ggx_native_rpc")

-- 方便输入：套装 ID -> ClothId 列表（其它套装直接输入 ClothId，逗号分隔）
local SUIT_ALIAS = {
  ["300056"] = {3000561, 3000562, 3000563},
  ["310524"] = {3105241},
}

local function toast(s, long) pcall(gg.toast, s, long or false) end
local function alert(s) pcall(gg.alert, s, "关闭") end
local function trim(s) s = tostring(s or ""); return (s:gsub("^%s+", ""):gsub("%s+$", "")) end

local function rpc(cmd, timeout_ms)
  local ok, res
  if RL_APP then
    ok, res = pcall(function() return RL_APP:nativeAgentCommand(0, "HELPER " .. cmd) end)
  elseif type(HOST_RPC) == "function" then
    ok, res = pcall(HOST_RPC, cmd)
  else
    return nil, "ERR:no-native-bridge (GG framework must expose __ggx_native_rpc via Application.nativeModule)"
  end
  if not ok then return nil, "ERR:jni " .. tostring(res) end
  res = tostring(res or "")
  if res == "" then return nil, "ERR:jni-empty" end
  res = res:gsub("[\r\n]+$", "")
  if res:match("^ERR:helper%-socket") then return nil, res end
  return res
end

local function read_varint(b, i)
  local r, shift = 0, 0
  while i <= #b do
    local x = b:byte(i); i = i + 1
    r = r + (x % 128) * (2 ^ shift)
    if x < 128 then return r, i end
    shift = shift + 7
    if shift > 56 then return nil, i end
  end
  return nil, i
end

local function decode_packed(s)
  local out, i = {}, 1
  while i <= #s do
    local v, ni = read_varint(s, i)
    if not v then return nil end
    out[#out + 1] = v; i = ni
  end
  return out
end

local function decode_server_reply(hex)
  local bytes = (hex or ""):gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end)
  if #bytes < 14 then return nil, "server reply too short" end
  local cmd = bytes:byte(13) * 256 + bytes:byte(14)
  local i, fields = 15, {}
  while i <= #bytes do
    local key, ni = read_varint(bytes, i)
    if not key then return nil, "bad protobuf key" end
    local field, wire = math.floor(key / 8), key % 8
    i = ni
    local item = {}
    if wire == 0 then
      local v; v, i = read_varint(bytes, i)
      if not v then return nil, "bad protobuf varint" end
      item.varint = v
    elseif wire == 2 then
      local ln; ln, i = read_varint(bytes, i)
      if not ln or i + ln - 1 > #bytes then return nil, "bad protobuf bytes" end
      item.bytes = bytes:sub(i, i + ln - 1); i = i + ln
    elseif wire == 1 then
      if i + 7 > #bytes then return nil, "bad fixed64" end
      item.bytes = bytes:sub(i, i + 7); i = i + 8
    elseif wire == 5 then
      if i + 3 > #bytes then return nil, "bad fixed32" end
      item.bytes = bytes:sub(i, i + 3); i = i + 4
    else
      return nil, "unsupported wire type " .. tostring(wire)
    end
    fields[field] = fields[field] or {}
    fields[field][#fields[field] + 1] = item
  end
  local function first_var(field)
    if fields[field] and fields[field][1] then return fields[field][1].varint end
  end
  local ids = {}
  for _, it in ipairs(fields[2] or {}) do
    if it.varint then
      ids[#ids + 1] = it.varint
    elseif it.bytes then
      local vals = decode_packed(it.bytes)
      if not vals then return nil, "bad packed ClothIds" end
      for _, v in ipairs(vals) do ids[#ids + 1] = v end
    end
  end
  return {
    cmd = cmd,
    player = first_var(1),
    ids = ids,
    somato = (cmd == 44) and first_var(5) or first_var(3),
    share = (cmd == 44) and first_var(6) or first_var(4),
    error_code = (cmd == 4) and first_var(1) or nil,
  }
end

local function same_ids(a, b)
  if #a ~= #b then return false end
  local x, y = {}, {}
  for i = 1, #a do x[i] = a[i]; y[i] = b[i] end
  table.sort(x); table.sort(y)
  for i = 1, #x do if x[i] ~= y[i] then return false end end
  return true
end

local function parse_ids(raw)
  local s = trim(raw):gsub("%s+", "")
  if s == "" then return nil end
  if SUIT_ALIAS[s] then
    local out = {}
    for i, v in ipairs(SUIT_ALIAS[s]) do out[i] = v end
    return out,s
  end
  local out = {}
  for part in s:gmatch("[^,]+") do
    if not part:match("^%d+$") then return nil end
    local v = tonumber(part)
    if not v or v <= 0 or v > 4294967295 then return nil end
    out[#out + 1] = v
  end
  if #out == 0 then return nil end
  return out,s
end

-- 脚本运行时如果 GG 正处于暂停状态，先恢复，否则抓不到场景心跳。
if gg.processResume then pcall(gg.processResume) end

local mode = gg.choice({
  "修改单件",
  "修改全套",
  "取消",
}, nil, "服务器换装 · " .. ROLE .. " 内置发包")
if not mode or mode == 3 then toast("已取消"); return end

local is_single = (mode == 1)
local default_text = is_single and "3105241" or "3000561,3000562,3000563"
local label = is_single
  and "单个 ClothId（输入 310524 自动展开 Dark Zero）"
  or  "ClothId 列表（逗号分隔；输入 300056 自动展开整套）"
local input = gg.prompt({label}, {default_text}, {"text"})
if not input then toast("已取消"); return end
local ids, shown = parse_ids(input[1])
if not ids then alert("输入格式错误：只能填数字、逗号，或已知套装 ID。"); return end
if is_single and #ids ~= 1 then alert("修改单件只接受一个 ClothId；多件请用修改全套。"); return end

local subcmd = is_single and "c24" or "c44"
local wanted_cmd = is_single and 24 or 44
local cmd = "UDPDRESS " .. GAME_PACKAGE .. " " .. subcmd .. " " .. table.concat(ids, ",") .. " 1"
local res, err = rpc(cmd, 30000)
if not res then alert("内置 helper 没有响应：" .. tostring(err) .. "\n\n请确认已覆盖安装含 UDPDRESS 的新 GG/RLGG，并重新打开过一次。"); return end
if res:match("^ERR") then
  local hint = ""
  if res:find("udp-no-fresh-flow", 1, true) or res:find("udp-capture-timeout", 1, true) then
    hint = "\n\n后台没有可用的新场景心跳（通常是不在房间/游戏被暂停）。正常在房间内只要有最近 15 秒内的心跳就立即发送，不会等 6~7 秒。"
  elseif res:find("udp-sniffer", 1, true) then
    hint = "\n\n内置抓包线程没有权限打开 AF_PACKET；请确认 GG/RLGG 以 root 运行。"
  elseif res:find("udp-no-room-socket", 1, true) then
    hint = "\n\n游戏进程没有处于房间场景的 UDP socket；请先进入房间/训练。"
  elseif res:find("udp-args", 1, true) or res:find("cmd", 1, true) then
    hint = "\n\n当前安装的 GG/RLGG 仍是旧 helper，不包含 UDPDRESS 命令。"
  end
  alert("服务器换装未执行\n\n" .. res .. hint); return
end

local hex = res:match("reply=([0-9a-fA-F]+)")
if not hex then
  alert("已发出换装帧，但 3 秒内没有收到服务器回包。\n\n" .. res .. "\n\n请确认仍在房间中；没有回包时不要连续重发。"); return
end
local got, derr = decode_server_reply(hex)
if not got then alert("收到回包但解析失败：" .. tostring(derr) .. "\n\n" .. hex); return end
if got.cmd == 4 then
  alert("服务器拒绝换装：ERR " .. tostring(got.error_code or "?") .. "\n\n回包：" .. hex); return
end
if got.cmd ~= wanted_cmd then
  alert("服务器回包命令不匹配：期望 3/" .. wanted_cmd .. "，收到 3/" .. got.cmd .. "\n\n" .. hex); return
end
if not same_ids(got.ids, ids) then
  alert("服务器回包没有回显目标 ClothId，可能被过滤。\n\n请求：" .. table.concat(ids, ",") .. "\n回显：" .. table.concat(got.ids, ",") .. "\n\n" .. hex); return
end

alert("修改成功")
