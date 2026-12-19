# GG / RLGG IL2CPP Remote Engine

在 GG（GameGuardian）或 RLGG 中按**类名 / 字段名**读取、搜索、定位、修改 IL2CPP 字段。由独立的 **root helper 进程**直接读取目标进程的 `/proc/<pid>/mem`，不需要注入游戏、不修改游戏 SO、不向游戏目录写文件。

> 最终 APK 与脚本：[release/v1.1.0](release/v1.1.0/) · 版本说明：[v1.1.0 Release](https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine/releases/tag/v1.1.0)

## 特性

- **只改 GG / RLGG 安装包**：只新增 `libggx.so`（launcher + 内嵌 root helper）。
- **独立 root helper（UID 0）**：直接打开游戏 `/proc/<pid>/mem`、`/proc/<pid>/maps`，不向 app 传 memfd、不走 SCM_RIGHTS。
- **不向 `/data/local/tmp` 或 `/sdcard` 写引擎文件**：
  - helper 直接运行自 app 私有目录 `/data/user/0/<pkg>/cache/.ggx_server`
  - 单实例锁是 helper ELF 自身的 `flock`，没有 lock 文件
  - 邮箱是 app 私有 cache 下的 `.ggx_req_gg / .ggx_resp_gg` 或 `_rlgg`
  - Lua 脚本只把测试结果打到 `gg.alert`，不写日志文件
- **分级区域回退**：level 0 scudo secondary / malloc / heap；level 1 全部分配器；level 2 通用匿名 rw 私有映射；某些手机没有 scudo VMA 名也能建类索引。
- **高速 FINDINST**：只扫 private rw 非执行匿名映射；4MB 块；4–8 线程共享队列；找到页对齐候选可提前停止。
- **自适应 RPC 轮询**：短命令 2ms 起，长命令退避到 20ms，避免 Lua 线程与 helper 抢 CPU（RLGG 下改善明显）。
- **GG / RLGG 同时可用**：独立 helper、邮箱、lock。
- **RLGG 目标修正**：用 RLGG 专有 `app.getPID()` 识别 RLGG（不依赖 GG 也有的 `gg.getTargetInfo()`），默认显式目标 `com.je.skgame`，使用 `_rlgg` 邮箱。
- **Lua 侧耗时统计**：输出 `[INFO] 耗时ms: PING=... FINDINST=... TOTAL=...`。
- **网络层（v86_net / v57_net）**：helper 启动后台 AF_PACKET 线程，缓存最近 512 个 UDP/TCP 载荷与最近 32 条 M3 数据流心跳；`NETLIST`、`NETCAP`、`NETSEND`、`PEERSEND`、`PEERPOP`、`UDPDRESS` 全部可用。
- **零等待发包**：`UDPDRESS` 复用最近一次场景心跳的 id/sn/idx，只暂停游戏约 23~26ms 写入 socket 后恢复，不等待下一次 6~7 秒心跳。
- **服务器实体换装**：M3 C44 `ReqRoomSetClothes` / M3 C24 `ReqRoomDress` 带 `ShareCloth=1`，服务器广播 `MsgRoomSetClothes` / `MsgRoomDress`，同房间玩家可见。
- **GG ↔ RLGG 互通**：`PEERSEND` / `PEERPOP` 使用双方 app 私有 cache 的 `.ggx_peer_inbox`，两个脚本可互相发送消息。
- **只带 ARM SO**：构建与 APK 只含 `arm64-v8a` / `armeabi-v7a` 的 `libggx.so`，不加入 x86 / x86_64。

## 目录

```
src/ggx_helper.c      root helper：进程扫描、类索引、FIELDS/SEARCH/FIELD/FINDINST/GETFIELD/SETFIELD
src/ggx_launch.c      libggx.so：JNI_OnLoad 写 helper 到 app 私有 cache，su 直接执行
lua/GG_IL2CPP_RemoteEngine_Test.lua   GG/RLGG 通用自测/使用脚本
lua/GG_RLGG_Net.lua                  网络层函数库（读取/发送/服务器换装/互通）
lua/GG_RLGG_封包工具.lua             NETCAP / NETSEND / PEER 的交互工具
lua/GG_RLGG_服务器换装.lua           “修改单件 / 修改全套”纯 GG Lua 脚本
tools/build_native.py 用 Android NDK 编译两个 ABI 的 helper 和内嵌 header
tools/package_apk.py  替换/添加 libggx.so、zipalign、apksigner
docs/BUILD.md         从 base APK 构建发布包的完整步骤（含 DEX 改动）
skills/gg-rlgg-il2cpp-remote-engine/SKILL.md  给后续 Agent 使用的完整 Skill（命令、返回格式、维护函数、排错）
```

后续 Agent 直接加载 Skill：`skills/gg-rlgg-il2cpp-remote-engine/SKILL.md`。

## 发布文件

当前 `v1.1.0` 的最终文件在 [release/v1.1.0](release/v1.1.0/)（Release 页提供版本说明）：

- `GG_Bridge_v86_net.apk`
- `RLGG_Bridge_v57_net.apk`
- `GG_RLGG_Net.lua`
- `GG_RLGG_封包工具.lua`
- `GG_RLGG_服务器换装.lua`
- `GG_IL2CPP_RemoteEngine_Test.lua`

旧 `v1.0.0` 的 `GG_Bridge_v84_clean.apk` / `RLGG_Bridge_v55_clean.apk` 保留在历史 Releases。

APK 是覆盖安装包，签名证书固定；只新增 `libggx.so`，DEX 只在 Application 构造中加了 `System.loadLibrary("ggx")`（RLGG 另有原包的 libstub.so，字节未改）。未包含 base APK 本体，构建方法见 [docs/BUILD.md](docs/BUILD.md)。

## 使用

1. 覆盖安装 `GG_Bridge_v86_net.apk` 和/或 `RLGG_Bridge_v57_net.apk`，首次打开允许 root。
2. 启动游戏。
3. 把 `lua/GG_IL2CPP_RemoteEngine_Test.lua` 复制到手机 /sdcard/。
4. GG：选中游戏进程 → 菜单 → 执行脚本 → 选该 Lua → 执行。
   RLGG：悬浮面板点“开启辅助” → 播放/执行入口 → 确认执行脚本 → 执行。
   即使 RLGG 当前选中的进程不是游戏也可以（脚本会显式 PING `CONFIG.PACKAGE`）。
5. 默认测 `com.je.skgame` 的 `SceneSystem.lastPing`（写入 424242 后恢复 16）。

Lua 顶部 `CONFIG`：

| 字段 | 说明 |
| --- | --- |
| `PACKAGE` | 默认 `"com.je.skgame"`；设为 `nil` 才使用当前选择进程 |
| `CLASS_NAME` | 如 `SceneSystem` 或带命名空间的完整类名 |
| `FIELD_NAME` | 如 `lastPing`；`""` 只测类/字段表 |
| `WRITE_VALUE` | 整数写入测试值；`""` 只读 |
| `INSTANCE` | 指定实例地址；`nil` 自动 FINDINST |
| `MAX_INST` | FINDINST 最多返回候选数，默认 24 |
| `FIND_ALIGNED` | 默认 1：找到第一个页对齐候选就提前停止；0 = 扫满 MAX_INST |

### 网络工具 / 数据包读取

1. 把 `lua/GG_RLGG_Net.lua` 放到 `/sdcard/`，把 `lua/GG_RLGG_封包工具.lua` 放到 `/sdcard/net_tool.lua`（MuMu 共享目录为 `/mnt/shared/MuMuShared/`）。
2. 在 GG/RLGG 中执行 `net_tool.lua`：
   - **读取数据包**：`等待毫秒=0` 立即取后台环形缓存中的最近包（实测 `NETCAP n=8 helper_ms=1`）；`>0` 等新包，集满 max 或超时返回。
   - **查看目标 socket 列表**：显示 UDP/TCP 的 lport、raddr、state、inode。
   - **发送任意 UDP/TCP 包**：将 hex 原样写入复用游戏 socket 的载荷。
   - **给另一个脚本发消息 / 读取另一个脚本发来的消息**：GG 与 RLGG 各运行同一工具即可互通。
3. 其它 Lua 可 `local ggnet = dofile("/sdcard/GG_RLGG_Net.lua")`，使用 `ggnet.capture/sendUdp/sendTcp/list/roomDress/peerSend/peerPoll`。

## 引擎命令 / 函数 API（完整）

helper 是一个按行处理命令的 root 进程，Lua 脚本的 `rpc()` 通过 app 私有 cache 里的请求/响应文件调用它：

- GG：请求 `/data/user/0/com.tprmc.l/cache/.ggx_req_gg`，响应 `.../.ggx_resp_gg`
- RLGG：请求 `/data/user/0/com.eec6e1e69aeee6f6/cache/.ggx_req_rlgg`，响应 `.../.ggx_resp_rlgg`
- 写法：往请求文件写一行命令并换行，等待响应文件出现一行结果；一次只发一条。

通用约定：

- 参数中的 `pid` 是十进制进程号；`klass`、`obj`、`desc`、`addr` 都是 `0x` 开头的十六进制。
- `ns` 写 `-` 表示不限定命名空间。
- 失败返回 `ERR:...`（见每项说明）；成功返回单行文本。

### 1. `PING <package-or-pid>`

作用：解析目标进程、打开 `/proc/<pid>/mem` 与 maps、建立或复用类索引。`package-or-pid` 可为包名（如 `com.je.skgame`）或十进制 pid。第一次调用会做扫描；后续复用索引。

返回字段：

```text
PONG pid=1980 resolved=1 ver=3 idx=20435 build_ms=186.94 maps_ms=43.97 scan_ms=142.97 looks=20588 su=0 partial=1 mask=0x0 lvl=0 regions=80 mb=89.2 generic=1
```

| 字段 | 含义 |
| --- | --- |
| `pid` | 解析到的进程号 |
| `idx` | 当前类索引中已验证的 Il2CppClass 数量 |
| `build_ms/maps_ms/scan_ms` | 索引总耗时 / 读 maps 耗时 / 扫描耗时 |
| `looks` | 校验过的候选类指针次数 |
| `lvl` | 最终扫描级别：0 快速分配器；1 全分配器；2 通用匿名映射 |
| `regions` | 本次实际参与索引扫描的映射数 |
| `mb` | 扫描映射总 MB |
| `generic` | 是否存在通用匿名区候选（0/1） |
| `partial` | 0 = 已扫完当前可覆盖的映射；1 = 仍是快速索引（后续可按需升级） |

自动升级：`idx<256` 时，PING 会在同一次调用内按需从 level 0 升到 level 1（全分配器）→ level 2（通用匿名 rw 私有映射）；CLASS 未命中时也会升级。失败：`ERR:pid-not-found <arg>`、`ERR:bad-pid`、`ERR:open-mem errno=N`、`ERR:maps-or-index errno=N`。

### 2. `CLASS <pid> <ns-or--> <class-name>`

按类名查 `Il2CppClass`。`class-name` 是不带命名空间的短名；带命名空间时把完整前缀放在 `ns`。`ns=-` 时只匹配短名。

```text
> CLASS 1980 - SceneSystem
< KLASS 0x731824b662b0
```

找不到返回 `NONE`。

### 3. `FIELDS <pid> <klass>`

枚举实例字段（FieldInfo 32 字节：name、type、klass、offset）。返回 JSON 数组，`desc` 是 FieldInfo 描述地址（可用来进一步分析），一般用 FIELD 按名查即可。

```text
> FIELDS 1980 0x731824b662b0
< FIELDS 263 [{"name":"UseMotifyType","offset":16,"desc":"0x731825f11918","type":"bool"}, ...]
```

只包含实例字段，不包含 static 字段，也不包含方法。

### 4. `SEARCH <pid> <klass> <name-substring>`

字段名子串搜索（区分大小写），用于只知道字段名一部分时。返回匹配的字段列表，格式同 FIELDS：

```text
> SEARCH 1980 0x731824b662b0 lastPing
< SEARCH 1 [{"name":"lastPing","offset":40,"desc":"0x731825f11978","type":"int"}]
```

### 5. `FIELD <pid> <klass> <field-name>`

精确字段名 → 描述地址 + 偏移；找不到返回 `NONE`。

```text
> FIELD 1980 0x731824b662b0 lastPing
< FIELD 0x731825f11978 40
```

### 6. `FINDINST <pid> <klass> <max> [aligned_goal]`

在目标进程的 **private、rw、非执行、匿名** 映射里搜索 qword == `klass` 的位置，即对象头指向该类的实例。`max` 范围 1–256；可选 `aligned_goal` 范围 0–8：

- 省略或 0：扫完候选映射，最多返回 `max` 个，按地址升序。
- 1–8：发现 N 个页对齐（`addr & 0xfff == 0`）候选后提前停止；返回数量可能少于 `max`，仍按地址升序。静态单例通常在页首，最终 Lua 默认把 `aligned_goal` 设为 1 以加速。

```text
> FINDINST 1980 0x731824b662b0 24 1
< INST 1 0x7318c4647000 ms=250.4 mb=1032.1 regions=314
```

响应尾部 `ms` 为扫描耗时、`mb` 为实际读取 MB、`regions` 为读取映射数。扫描线程数在 4–8 之间（按 CPU 数）；只扫描独立私有匿名映射，跳过共享 JIT/ashmem/APK/执行/Houdini/dalvik。错误：`ERR max`、`ERR maps`。

### 7. `READ <pid> <addr> <len>`

从目标地址读原始字节并返回十六进制；`len` 为 1–32768。用于验证对象头 qword 是否等于 `klass`。

```text
> READ 1980 0x7318c4647000 8
< READ b062b62418730000
```

越界/未映射返回 `ERR read-range`，读取失败 `ERR read`。

### 8. `GETFIELD <pid> <obj> <klass> <field-name>`

按实例地址 + 类 + 字段名读取一个标量或指针字段。

```text
> GETFIELD 1980 0x7318c4647000 0x731824b662b0 lastPing
< VALUE int 16 size=4 offset=40 addr=0x7318c4647028
```

响应格式：`VALUE <type> <value> size=<字节数> offset=<字段偏移> addr=<实际地址>`。支持的类型：

| IL2CPP kind | 读出格式 | 大小 |
| --- | --- | --- |
| bool | `true`/`false` | 1 |
| char / short / ushort | 无符号十进制 | 2 |
| sbyte / byte | 有符号/原始十进制 | 1 |
| int / uint | 十进制 | 4 |
| long / ulong | 十进制 | 8 |
| float / double | 十进制浮点 | 4 / 8 |
| string / ptr / class / array / genericinst / object / szarray 等引用类型 | `0x...` 指针值（不自动解引用字符串/对象） | 8 |

`inline valuetype`（kind=17）不支持，返回 `ERR unsupported-type kind=17`；未映射/越界返回 `ERR read-range`；字段不存在返回 `ERR field-not-found`。

### 9. `SETFIELD <pid> <obj> <klass> <field-name> <value>`

写入字段并返回写入字节数与回读值。不会自动保存/恢复旧值，调用方应先读旧值，测试或修改完成后自行写回。

```text
> SETFIELD 1980 0x7318c4647000 0x731824b662b0 lastPing 424242
< OK wrote=4 readback=424242 addr=0x7318c4647028
> SETFIELD 1980 0x7318c4647000 0x731824b662b0 lastPing 16
< OK wrote=4 readback=16 addr=0x7318c4647028
```

`value` 解析规则：整数/浮点用十进制（也接受 `strtoll` 的 0x 前缀）；bool 用 `1/0/true/false`；指针/引用类字段按十六进制解析（`0x...` 或纯 hex 字符串）。写入前会做 `range_ok` 映射与可写权限检查；失败：`ERR field-not-found`、`ERR unsupported-type kind=N`、`ERR write-range`、`ERR write`、`ERR read`。

### 10. Lua 配置 / 脚本函数

`GG_IL2CPP_RemoteEngine_Test.lua` 中：

| 名称 | 用法 |
| --- | --- |
| `CONFIG.PACKAGE` | 默认 `"com.je.skgame"`；设 `nil` 才使用 GG/RLGG 当前选择进程 |
| `CONFIG.CLASS_NAME` | 类名，可带命名空间，如 `"Qqpd.Modules.Scene.BaseActor"` |
| `CONFIG.FIELD_NAME` | 字段名；`""` 只测类/字段表 |
| `CONFIG.WRITE_VALUE` | 整数写入值；`""` 不写 |
| `CONFIG.INSTANCE` | 指定实例地址 `0x...`；`nil` 自动 FINDINST |
| `CONFIG.MAX_INST` | FINDINST 最大候选数，默认 24 |
| `CONFIG.FIND_ALIGNED` | 默认 1：找到 1 个页对齐候选即停；0 = 扫满 MAX_INST |
| `rpc(cmd, timeout_ms)` | 发送一行命令并等待响应，脚本内部函数；可在自己的 Lua 脚本中复用（需按 role 设置上面的 cache 请求/响应路径） |
| `finish()` | 将输出通过 `gg.alert` 显示并结束；不写日志文件 |

接入其它游戏的完整步骤：

1. 改 `CONFIG.PACKAGE` 为目标包名；用 `CLASS_NAME`、`FIELD_NAME` 指定目标；
2. 要写值就设置 `WRITE_VALUE`（整数），只读保持 `""`；
3. 直接运行脚本。脚本依次执行 PING → CLASS → FIELDS → SEARCH → FIELD → FINDINST → READ/GETFIELD → SETFIELD → GETFIELD。
4. 若目标类不在 level 0 索引，CLASS 会自动升级 level 1/2；如果仍 `NONE`，查看 PONG 的 `lvl/regions/mb/generic` 并确认类名与 Unity 版本布局。

最小 Lua 调用示例（假设已复用脚本里的 `rpc` 与路径常量）：

```lua
local pong = rpc("PING com.je.skgame", 120000)
local pid = tonumber(pong:match("pid=(%d+)"))
local kl  = rpc(string.format("CLASS %d - SceneSystem", pid), 20000)
local klass = kl:match("0x%x+")
local inr = rpc(string.format("FINDINST %d %s 24 1", pid, klass), 60000)
local inst = inr:match("0x%x+")
local old = rpc(string.format("GETFIELD %d %s %s lastPing", pid, inst, klass), 12000)
--- 从 old 的 VALUE 行取值；修改请保存旧值，再用 SETFIELD 写回
```

### 11. 错误值汇总

`ERR:pid-not-found <arg>`、`ERR:bad-pid`、`ERR:open-mem errno=N`、`ERR:maps-or-index errno=N`、`ERR field-not-found`、`ERR unsupported-type kind=N`、`ERR read-range`、`ERR write-range`、`ERR read`、`ERR write`、`ERR maps`、`ERR max`、`ERR cmd`。

## 网络层命令 / 函数 API（v86_net / v57_net）

helper 启动后创建后台 AF_PACKET 线程，持续记录目标 socket 的 IPv4 UDP/TCP 载荷（环形缓存 512 包，单个最多 1024 字节），并保持最近 32 条 `M3` 数据流心跳头。以下命令仍使用同一个 app 私有 cache 单行邮箱。

### 1. `NETLIST <package-or-pid>`

列出目标进程的 UDP/TCP socket：

```text
NETLIST n=3 item=udp,35249,0.0.0.0:35249,0.0.0.0:0,07,53913 item=tcp,46652,192.168.1.3:46652,101.132.224.118:8090,01,49226
```

字段：`proto,lport,laddr,raddr,state,inode`。未 connect 的房间 UDP socket 的 `raddr` 为 `0.0.0.0:0`，当前对端以 `NETCAP` 抓到的包为准。

### 2. `NETCAP <package-or-pid> <timeout_ms> <max>`

读取目标 socket 的 UDP/TCP 载荷。`timeout_ms=0` 时立即返回环形缓存里最近 `max` 个匹配包；`timeout_ms>0` 时等待新包，达到 `max` 或超时后返回。`max` 范围 1..32。

```text
NETCAP n=8 ms=1 item=0,out,udp,192.168.1.3,39321,117.185.228.117,8134,6,00073cdc1f00 ...
```

每个 item 字段：`相对毫秒,out|in,udp|tcp,源IP,源端口,目的IP,目的端口,载荷长度,载荷hex`。载荷最多返回前 1024 字节。

### 3. `NETSEND udp <pid> <lport> <ip> <rport> <hex>`

通过 `pidfd_getfd` 复用目标进程 `lport` 对应的 UDP socket，立刻 `sendto` 给定载荷并返回 `NETSEND ok proto=udp sent=N ... ms=N`。

### 4. `NETSEND tcp <pid> <lport> <hex>`

复用目标进程的已有 TCP 连接，直接将 hex 字节写入该 TCP 流；返回 `NETSEND ok proto=tcp sent=N lport=N ms=N`。字节流状态由调用方维护。

### 5. `UDPDRESS <pid-or-package> c44|c24 <ids> [share]`

服务器场景换装：

- `c44`：`ReqRoomSetClothes`，tag1 为逗号分隔的 ClothIds，tag4 SomatoType=1，tag5 ShareCloth=1。
- `c24`：`ReqRoomDress`，TypeId=1，ObjId 为唯一一个 ClothId，SomatoId=1，ShareCloth=1。
- `share` 省略时默认 1。

helper 从后台缓存取最近一次 M3 场景数据心跳（id/sn/idx），短暂 `SIGSTOP` 游戏后复用同一个 UDP socket 发帧、恢复游戏，再等服务器 `M3 C44/C24` 广播（或 `cmd=4` 错误包）。

```text
UDP SENT=36 lport=35249 rip=117.185.228.117 rport=8110 cmd=44 ms=23 reply=<hex>
```

`ms` 是从命令开始到 `sendto` 完成的耗时（实测 23~26ms，不包含 15ms 的短暂停与之后最多 1.5s 的回包等待）。如果缓存中没有新的心跳，最多等 800ms 后返回 `ERR udp-no-fresh-flow`。

### 6. `PEERSEND <message>` / `PEERPOP`

- `PEERSEND`：把一行文本追加到另一宿主（GG ↔ RLGG）app 私有 cache 的 `.ggx_peer_inbox`。
- `PEERPOP`：取出自己 inbox 的第一条消息；返回 `PEERPOP msg=<文本>`，无消息返回 `PEERPOP none`。
- 消息不能含换行；一次一条。

### 7. Lua 函数库

`lua/GG_RLGG_Net.lua` 返回 `ggnet` 表，并注册全局别名：

- `ggnet.list(target[, timeout_ms])` → socket 数组
- `ggnet.capture(target, timeout_ms, max)` → 包数组 + `{n, ms, raw}`
- `ggnet.sendUdp(target, lport, ip, rport, hex)` → `true, {sent, ms}`
- `ggnet.sendTcp(target, lport, hex)` → `true, {sent, ms}`
- `ggnet.roomDress(target, "c44"|"c24", ids, share)` → helper 原始回包
- `ggnet.peerSend(message)` / `ggnet.peerPoll([timeout_ms])`
- `ggnet.decodeServerReply(hex)` → 解析 14 字节服务器头 + protobuf 的 player/ids/somato/share/cmd
- 全局别名：`gg_net_list`、`gg_net_capture`、`gg_net_send_udp`、`gg_net_send_tcp`、`gg_net_room_dress`；若宿主 `gg` 表可写，还会尝试挂 `gg.netList` / `gg.netCapture` / `gg.sendUdpPacket` / `gg.sendTcpPacket` / `gg.roomDress`。

`lua/GG_RLGG_服务器换装.lua` 是封装好的交互脚本：菜单为“修改单件 / 修改全套”，成功只显示“修改成功”。

## 性能记录（MuMu Android 15 / x86_64 Houdini，pid=1980）

- 旧 v83/v54、旧脚本：`TOTAL=1580ms`（PING 280、FIELDS 60、FINDINST 910）。
- GG v84 + 最终 Lua（首次 PING 建索引）：`TOTAL=780ms`；PING=280, FIELDS=80, FINDINST=320（候选 count=1）。
- RLGG v55 + 最终 Lua（首次，RLGG 选中进程仍为 com.tprmc.l）：`TOTAL=580ms`；PING=170, FIELDS=60, FINDINST=250。
- 真机 GG v83（用户提供）：`idx=21578 build_ms=255.50 looks=33741 lvl=0 regions=16 mb=200.0`，完整脚本 `PASS=9`。
- 真机 GG v84（用户提供，历史日志）：`pid=2248 idx=21514 build_ms=321.86 lvl=0 regions=15 mb=200.0`，`PASS=9`。
- 网络层（MuMu Android 15 / Houdini）：`NETCAP` 立即读 8 包 `helper_ms=1`；`UDPDRESS` 写入 socket `ms=23~26`；GG/RLGG 两个 helper 实时读取 3 包约 0.87s（1000ms 等待窗）；测试号 `168155566` 的未拥有整套 `3000561/3000562/3000563` 被服务器接受并原样广播。

> 真机 v84 日志中 PING=0 / READ=1000 是旧脚本用 `/proc/uptime` 计时在真机权限下回退到秒级所致，不影响 PASS；后续 Lua 已改用 LuaJ 的 `os.clock()` 毫秒时钟（不再依赖 `/proc/uptime`），并保留自适应轮询与耗时统计。

## 安全与边界

- 需要 root；首次允许 GG/RLGG 的 su 请求。
- 只带 arm64-v8a / armeabi-v7a。
- 类索引依赖 Il2CppClass 的 name/namespace/type bits/fields 偏移（name +0x10, namespace +0x18, bits +0x28, fields +0x80）和 FieldInfo 32 字节布局，不是所有 Unity 版本通杀。
- 支持标量/指针字段读写；inline valuetype 结构体、数组/泛型元素、方法调用未实现。
- 仅供授权测试/研究；请遵守目标游戏与所在地区的规定。
- 本项目不含 GG/RLGG 原版 APK 的源码或资源；仅包含我们新增的 native helper/launcher 与 Lua 脚本的 MIT 源码。发布 APK 是基于用户自备底包的修改版本。

## License

MIT（见 [LICENSE](LICENSE)）。
