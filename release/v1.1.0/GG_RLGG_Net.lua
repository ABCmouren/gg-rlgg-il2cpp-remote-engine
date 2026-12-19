-- GG / RLGG 原生网络与封包函数库
-- 依赖：GG_Bridge_v86_net.apk / RLGG_Bridge_v57_net.apk（内置 root helper）。
-- 用法：local ggnet = dofile("/sdcard/GG_RLGG_Net.lua")
-- 所有函数自动识别 GG / RLGG，不依赖 PC、ADB、HTTP 桥或 /data/local/tmp。

local ggnet = {}
ggnet.package = "com.je.skgame"
local IS_RLGG = (type(app) == "table" and type(app.getPID) == "function" and type(app.getPackageInfo) == "function")
local SUFFIX = IS_RLGG and "_rlgg" or "_gg"
local CACHE_DIR = IS_RLGG and "/data/user/0/com.eec6e1e69aeee6f6/cache" or "/data/user/0/com.tprmc.l/cache"
local REQ = CACHE_DIR .. "/.ggx_req" .. SUFFIX
local RESP = CACHE_DIR .. "/.ggx_resp" .. SUFFIX
ggnet.role = IS_RLGG and "RLGG" or "GG"
ggnet.mailbox = { request = REQ, response = RESP }

function ggnet.rpc(cmd, timeout_ms)
  os.remove(RESP)
  local f, e = io.open(REQ, "w")
  if not f then return nil, "ERR:open-req " .. tostring(e) end
  local ok = pcall(function() f:write(cmd, "\n") end)
  f:close()
  if not ok then return nil, "ERR:write-req" end
  local waited, step, limit = 0, 5, timeout_ms or 10000
  while waited < limit do
    pcall(gg.sleep, step)
    waited = waited + step
    local r = io.open(RESP, "r")
    if r then
      local s = r:read("*a"); r:close()
      if s and #s > 0 then return (s:gsub("[\r\n]+$", "")) end
    end
  end
  return nil, "ERR:timeout"
end

local function split_fields(item)
  local out = {}
  for v in (item .. ","):gmatch("([^,]*),") do out[#out + 1] = v end
  return out
end

function ggnet.list(target, timeout_ms)
  local res, err = ggnet.rpc("NETLIST " .. tostring(target or ggnet.package), timeout_ms or 3000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  local out = {}
  for item in res:gmatch("item=([^ ]+)") do
    local f = split_fields(item)
    out[#out + 1] = { proto = f[1], lport = tonumber(f[2]), laddr = f[3], raddr = f[4], state = f[5], inode = f[6] }
  end
  return out, tonumber(res:match("n=(%d+)")) or #out
end

function ggnet.capture(target, timeout_ms, max_packets)
  local res, err = ggnet.rpc(string.format("NETCAP %s %d %d", tostring(target or ggnet.package), timeout_ms or 0, max_packets or 1), (timeout_ms or 0) + 3000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  local out = {}
  for item in res:gmatch("item=([^ ]+)") do
    local f = split_fields(item)
    out[#out + 1] = {
      rel_ms = tonumber(f[1]), dir = f[2], proto = f[3],
      sip = f[4], sport = tonumber(f[5]), dip = f[6], dport = tonumber(f[7]),
      len = tonumber(f[8]), hex = f[9],
    }
  end
  local meta = { n = tonumber(res:match("n=(%d+)")) or #out, ms = tonumber(res:match("ms=(%d+)")) or 0, raw = res }
  return out, meta
end

function ggnet.sendUdp(target, lport, ip, rport, hex, timeout_ms)
  local res, err = ggnet.rpc(string.format("NETSEND udp %s %d %s %d %s", tostring(target or ggnet.package), lport, ip, rport, hex), timeout_ms or 3000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  local sent = tonumber(res:match("sent=(%d+)"))
  local ms = tonumber(res:match("ms=(%d+)"))
  return true, { sent = sent, ms = ms, raw = res }
end

function ggnet.sendTcp(target, lport, hex, timeout_ms)
  local res, err = ggnet.rpc(string.format("NETSEND tcp %s %d %s", tostring(target or ggnet.package), lport, hex), timeout_ms or 3000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  return true, { sent = tonumber(res:match("sent=(%d+)")), ms = tonumber(res:match("ms=(%d+)")), raw = res }
end

-- mode: "c44" (整套/多件 ReqRoomSetClothes) 或 "c24" (单件 ReqRoomDress)
function ggnet.roomDress(target, mode, ids, share, timeout_ms)
  if type(ids) == "table" then ids = table.concat(ids, ",") end
  local res, err = ggnet.rpc(string.format("UDPDRESS %s %s %s %d", tostring(target or ggnet.package), mode, tostring(ids), share == nil and 1 or share), timeout_ms or 5000)
  if not res then return nil, err end
  return res
end

function ggnet.peerSend(message, timeout_ms)
  message = tostring(message or ""):gsub("[\r\n]+", " ")
  if message == "" then return nil, "empty message" end
  local res, err = ggnet.rpc("PEERSEND " .. message, timeout_ms or 2000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  return true, res
end

function ggnet.peerPoll(timeout_ms)
  local res, err = ggnet.rpc("PEERPOP", timeout_ms or 2000)
  if not res then return nil, err end
  if res:match("^ERR") then return nil, res end
  local msg = res:match("^PEERPOP msg=(.*)$")
  if msg then return msg end
  return nil
end

function ggnet.hexDecode(hex)
  hex = tostring(hex or ""):gsub("%s+", "")
  return (hex:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end))
end

function ggnet.hexEncode(bytes)
  return (tostring(bytes or ""):gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

-- 解析服务器 14 字节头 + protobuf 回包（用于核对 MsgRoomSetClothes / MsgRoomDress）
function ggnet.decodeServerReply(hex)
  local b = ggnet.hexDecode(hex)
  if #b < 14 then return nil, "reply too short" end
  local function varint(s, i)
    local r, sh = 0, 0
    while i <= #s do local x = s:byte(i); i = i + 1; r = r + (x % 128) * (2 ^ sh); if x < 128 then return r, i end; sh = sh + 7; if sh > 56 then break end end
    return nil, i
  end
  local cmd = b:byte(13) * 256 + b:byte(14)
  local fields, i = {}, 15
  while i <= #b do
    local k; k, i = varint(b, i); if not k then return nil, "bad key" end
    local fld, wire = math.floor(k / 8), k % 8
    local it = {}
    if wire == 0 then it.varint, i = varint(b, i)
    elseif wire == 2 then local n; n, i = varint(b, i); if not n then return nil, "bad len" end; it.bytes = b:sub(i, i + n - 1); i = i + n
    elseif wire == 1 then it.bytes = b:sub(i, i + 7); i = i + 8
    elseif wire == 5 then it.bytes = b:sub(i, i + 3); i = i + 4
    else return nil, "wire " .. wire end
    fields[fld] = fields[fld] or {}; fields[fld][#fields[fld] + 1] = it
  end
  local function v1(fld) return fields[fld] and fields[fld][1] and fields[fld][1].varint end
  local ids = {}
  for _, it in ipairs(fields[2] or {}) do
    if it.varint then ids[#ids + 1] = it.varint
    elseif it.bytes then local j = 1; while j <= #it.bytes do local v; v, j = varint(it.bytes, j); if not v then break end; ids[#ids + 1] = v end end
  end
  return { cmd = cmd, player = v1(1), ids = ids, somato = (cmd == 44) and v1(5) or v1(3), share = (cmd == 44) and v1(6) or v1(4), error_code = (cmd == 4) and v1(1) or nil }
end

-- 便捷全局函数。尝试同时挂到 gg 表；若 gg 是只读 userdata，仍可用 ggnet.* 或 gg_net_* 全局函数。
_G.ggnet = ggnet
_G.gg_net_list = ggnet.list
_G.gg_net_capture = ggnet.capture
_G.gg_net_send_udp = ggnet.sendUdp
_G.gg_net_send_tcp = ggnet.sendTcp
_G.gg_net_room_dress = ggnet.roomDress
pcall(function()
  gg.netList = ggnet.list
  gg.netCapture = ggnet.capture
  gg.sendUdpPacket = ggnet.sendUdp
  gg.sendTcpPacket = ggnet.sendTcp
  gg.roomDress = ggnet.roomDress
  gg.ggnet = ggnet
end)
return ggnet
