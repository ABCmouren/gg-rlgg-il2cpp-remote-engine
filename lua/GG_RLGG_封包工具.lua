-- GG/RLGG 封包工具：读取数据包、发送 UDP/TCP 包、两个脚本互发消息
-- 需要同版本的 GG_Bridge_v86_net.apk / RLGG_Bridge_v57_net.apk，以及 /sdcard/GG_RLGG_Net.lua
local function load_net()
  local paths = { "/sdcard/GG_RLGG_Net.lua", "/storage/emulated/0/GG_RLGG_Net.lua", "/mnt/shared/MuMuShared/GG_RLGG_Net.lua" }
  for _, p in ipairs(paths) do
    local ok, m = pcall(dofile, p)
    if ok and type(m) == "table" and m.capture then return m end
  end
  return nil
end
local net = load_net()
if not net then gg.alert("找不到 GG_RLGG_Net.lua\n\n请把 GG_RLGG_Net.lua 放到 /sdcard/，并确认安装的是 GG_Bridge_v86_net.apk / RLGG_Bridge_v57_net.apk。", "关闭"); return end
local function show(s) pcall(gg.alert, s, "关闭") end
local function trim(s) s = tostring(s or ""); return (s:gsub("^%s+", ""):gsub("%s+$", "")) end
local function trimhex(s) s = tostring(s or ""):gsub("%s+", ""); if not s:match("^[0-9a-fA-F]+$") or #s % 2 ~= 0 then return nil end; return s end
local function default_udp_lport(pkg)
  local socks = net.list(pkg, 3000)
  if type(socks) == "table" then for _, s in ipairs(socks) do if s.proto == "udp" then return tostring(s.lport) end end end
  return ""
end
local function default_tcp_lport(pkg)
  local socks = net.list(pkg, 3000)
  if type(socks) == "table" then for _, s in ipairs(socks) do if s.proto == "tcp" and tostring(s.raddr):sub(1, 7) ~= "0.0.0.0" then return tostring(s.lport) end end end
  return ""
end
local pkg = net.package
pcall(gg.toast, "封包工具已加载 · " .. net.role, false)
while true do
  local c = gg.choice({
    "读取数据包（0=立即取最近缓存，>0=等新的）",
    "查看目标 socket 列表（NETLIST）",
    "发送任意 UDP 包（复用游戏 UDP socket）",
    "发送任意 TCP 包（复用游戏 TCP 流）",
    "给另一个脚本发消息（GG ↔ RLGG）",
    "读取另一个脚本发来的消息",
    "退出",
  }, nil, "GG/RLGG 封包工具 · " .. net.role)
  if not c or c == 7 then break end
  if c == 1 then
    local ans = gg.prompt({"目标包名", "等待毫秒（0=立即返回最近缓存）", "最多读取包数（1~32）"}, {pkg, "0", "8"}, {"text", "text", "text"})
    if ans then
      pkg = trim(ans[1]); local wait = tonumber(trim(ans[2])) or 0; local maxn = tonumber(trim(ans[3])) or 8
      local pkts, meta = net.capture(pkg, wait, maxn)
      if not pkts then show("NETCAP 失败：" .. tostring(meta)) else
        local lines = { string.format("NETCAP n=%d helper_ms=%s", #pkts, tostring(meta.ms)) }
        for i, p in ipairs(pkts) do
          if i > maxn then break end
          local h = p.hex; if #h > 220 then h = h:sub(1, 220) .. "..." end
          lines[#lines + 1] = string.format("%s %s %s %s:%d -> %s:%d len=%d\n%s", tostring(p.dir), p.proto, tostring(p.rel_ms) .. "ms", p.sip, p.sport, p.dip, p.dport, p.len, h)
        end
        show(table.concat(lines, "\n"))
      end
    end
  elseif c == 2 then
    local ans = gg.prompt({"目标包名"}, {pkg}, {"text"})
    if ans then pkg = trim(ans[1]); local socks, err = net.list(pkg, 3000); if not socks then show("NETLIST 失败：" .. tostring(err)) else local lines = {}; for _, s in ipairs(socks) do lines[#lines + 1] = string.format("%s lport=%d %s -> %s state=%s inode=%s", s.proto, s.lport, s.laddr, s.raddr, s.state, s.inode) end; show(table.concat(lines, "\n")) end end
  elseif c == 3 then
    local dl = default_udp_lport(pkg)
    local ans = gg.prompt({"目标包名", "游戏 UDP 本地端口 lport", "目标 IP", "目标端口", "载荷 hex（不带 0x）"}, {pkg, dl, "", "", ""}, {"text", "text", "text", "text", "text"})
    if ans then
      pkg = trim(ans[1]); local lport = tonumber(trim(ans[2])); local ip = trim(ans[3]); local rport = tonumber(trim(ans[4])); local hex = trimhex(ans[5])
      if not lport or not rport or not hex or ip == "" then show("参数不完整或 hex 不合法") else local ok, d = net.sendUdp(pkg, lport, ip, rport, hex, 3000); show(ok and ("已发送：" .. d.raw) or ("发送失败：" .. tostring(d))) end
    end
  elseif c == 4 then
    local dl = default_tcp_lport(pkg)
    local ans = gg.prompt({"目标包名", "游戏 TCP 本地端口 lport", "要写入的原始字节 hex"}, {pkg, dl, ""}, {"text", "text", "text"})
    if ans then
      pkg = trim(ans[1]); local lport = tonumber(trim(ans[2])); local hex = trimhex(ans[3])
      if not lport or not hex then show("参数不完整或 hex 不合法") else local ok, d = net.sendTcp(pkg, lport, hex, 3000); show(ok and ("已写入 TCP 流：" .. d.raw) or ("发送失败：" .. tostring(d))) end
    end
  elseif c == 5 then
    local ans = gg.prompt({"要发给另一个脚本的消息（纯文本）"}, {"hello from " .. net.role}, {"text"})
    if ans then local ok, d = net.peerSend(ans[1]); show(ok and ("已发送：" .. d) or ("发送失败：" .. tostring(d))) end
  elseif c == 6 then
    pcall(gg.toast, "等待 3 秒，读取另一个脚本的消息...", true)
    local msg = nil
    for i = 1, 600 do local m, e = net.peerPoll(); if m then msg = m; break end; gg.sleep(5) end
    if msg then show("收到消息：\n\n" .. msg) else show("3 秒内没有新消息。先让另一个脚本执行“给另一个脚本发消息”。") end
  end
end
