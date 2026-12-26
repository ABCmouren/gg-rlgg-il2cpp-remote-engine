# GG / RLGG IL2CPP Remote Engine

> **当前最终版 v1.3.1（generic-10）**：Releases 提供 `RLGG_Bridge_v87_rxtrim.apk` 与 `GG_Bridge_v112_rxtrim.apk`。本版在保持 v1.3.0 原生 Android 分阶段 root helper / SELinux cache 邮箱回退 / HybridCLR 懒注入的基础上，将下行 Move 过滤升级为 `generic-10`：`cmd50` 批量包与 `cmd51` 单条包都只剔除 `sceneId==本人场景 && IsTeleport=true` 的拉回纠正项，普通本人回显和其它玩家移动原样保留。自测脚本 `lua/GG_Hook_RealDevice_Test.lua` 已更新为校验 `generic-10`。两个 APK 的 `arm64-v8a/libggx.so` 同源，SHA-256 为 `33f3f255523bcf29b5dab2307d148cbd78acae6578aca71631009d5e8c7fd393`。

> **v1.2.4 mailbox transport update（socket + direct JNI，中间版本）**：文件邮箱已整体移除。helper 控制面为抽象 Unix 域套接字 @ggx_<宿主UID>；目标进程 agent 为 @gghook_<目标PID>；GG↔RLGG peer inbox 改为 helper 间内存队列广播。不再写 .ggx_req/.ggx_resp/.gghook_req/.gghook_resp/.ggx_peer_inbox，不依赖包名，不轮询缓存目录，不使用 HTTP。RLGG Lua 通过既有的 Application.nativeAgentCommand(0, "HELPER <cmd>") 直调 helper、通过 (pid, "<cmd>") 直通 agent；GG 侧复用已有 Application.nativeModule(int, String) native 槽提供同一 RPC。改动只在 ARM .so，GG 与 RLGG 同一份源码同步构建。**v1.3.1 保留上述 socket + direct JNI 快速路径，并在 socket 连接被 SELinux 拒绝时回退到宿主 cache 的 nonce 文件邮箱（`.ggx_freq_*` / `.ggx_fresp_*`）；下方历史文件邮箱描述以本段和顶部 v1.3.1 说明为准。**

> **历史发布 v1.2.2**：release 附件 RLGG v66 / GG v95 内嵌纯 ARM64 通用动态 Hook 内核（ShadowHook v2.0.1），在 MuMu Houdini 与原生 ARM64 手机均通过真机自测。本版修复原生 Android 上的映射截断/删除路径兼容、APK 覆盖安装后旧 helper 不替换、以及 `dlopen` 构造阶段初始化 ShadowHook 的自锁问题；同时修复 v1.2.0 的 `INTERCEPT_SYM` 分发 Bug。历史手机自测脚本：`lua/GG_Hook_SelfTest.lua`；函数级教程见 [`skills/gg-rlgg-il2cpp-remote-engine/SKILL.md` 第 9 节](skills/gg-rlgg-il2cpp-remote-engine/SKILL.md)。下方 README 保留的是不注入的旧版 IL2CPP 内存读取引擎说明；两套 helper 命令仍可共存于同一个 `.ggx_server`。
> **v1.2.3 native invoke bridge**：ARM64 agent 增加最小 IL2CPP `runtime_invoke` 调用桥，邮箱命令 `IL2CPP_STATUS`、`IL2CPP_TEST <obj>`、`FISH_CALL <obj> <uid_hex> <targetId_offset>`。`FISH_CALL` 在调用前临时写 `targetId`，直接调用 `BaseNewAbility.ReqUseAbility()` 并恢复原值；GG 与 RLGG 的 ARM64 helper 使用同一份更新后的 agent 同步构建。

在 GG（GameGuardian）或 RLGG 中按**类名 / 字段名**读取、搜索、定位、修改 IL2CPP 字段。由独立的 **root helper 进程**直接读取目标进程的 `/proc/<pid>/mem`，不需要注入游戏、不修改游戏 SO、不向游戏目录写文件。

> 发布页 / 最终 APK 与脚本下载：[Releases](https://github.com/ABCmouren/gg-rlgg-il2cpp-remote-engine/releases/latest)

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

## 目录

```
src/ggx_helper.c      root helper：进程扫描、类索引、FIELDS/SEARCH/FIELD/FINDINST/GETFIELD/SETFIELD
src/ggx_launch.c      libggx.so：JNI_OnLoad 写 helper 到 app 私有 cache，su 直接执行
lua/GG_IL2CPP_RemoteEngine_Test.lua   GG/RLGG 通用自测/使用脚本
tools/build_native.py 用 Android NDK 编译两个 ABI 的 helper 和内嵌 header
tools/package_apk.py  替换/添加 libggx.so、zipalign、apksigner
docs/BUILD.md         从 base APK 构建发布包的完整步骤（含 DEX 改动）
skills/gg-rlgg-il2cpp-remote-engine/SKILL.md  给后续 Agent 使用的完整 Skill（命令、返回格式、维护函数、排错）
```

后续 Agent 直接加载 Skill：`skills/gg-rlgg-il2cpp-remote-engine/SKILL.md`。

## 发布文件

Releases 提供：

- `GG_Bridge_v84_clean.apk`
- `RLGG_Bridge_v55_clean.apk`
- `GG_IL2CPP_RemoteEngine_Test.lua`
- `GG_RLGG_RemoteEngine_Standalone.zip`

APK 是覆盖安装包，签名证书固定；只新增 `libggx.so`，DEX 只在 Application 构造中加了 `System.loadLibrary("ggx")`（RLGG 另有原包的 libstub.so，字节未改）。未包含 base APK 本体，构建方法见 [docs/BUILD.md](docs/BUILD.md)。

## 使用

1. 覆盖安装 `GG_Bridge_v84_clean.apk` 和/或 `RLGG_Bridge_v55_clean.apk`，首次打开允许 root。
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

## 性能记录（MuMu Android 15 / x86_64 Houdini，pid=1980）

- 旧 v83/v54、旧脚本：`TOTAL=1580ms`（PING 280、FIELDS 60、FINDINST 910）。
- GG v84 + 最终 Lua（首次 PING 建索引）：`TOTAL=780ms`；PING=280, FIELDS=80, FINDINST=320（候选 count=1）。
- RLGG v55 + 最终 Lua（首次，RLGG 选中进程仍为 com.tprmc.l）：`TOTAL=580ms`；PING=170, FIELDS=60, FINDINST=250。
- 真机 GG v83（用户提供）：`idx=21578 build_ms=255.50 looks=33741 lvl=0 regions=16 mb=200.0`，完整脚本 `PASS=9`。
- 真机 GG v84（用户提供，历史日志）：`pid=2248 idx=21514 build_ms=321.86 lvl=0 regions=15 mb=200.0`，`PASS=9`。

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


---

## GGHook 通用 ARM64 动态 Hook 内核

GG/RLGG 改包内置一份与具体游戏无关的 ARM64 动态 Hook 核心，配合改包内现有 root helper 与纯 ARM64 自注入机制使用。

- 只修改 GG / RLGG 包；不修改游戏 APK，不向游戏目录写入修改文件。
- Hook 执行模块只有 `arm64-v8a` 的 `libgghook_agent.so`；不包含 x86 / x86_64 Hook 或注入器。
- Hook 内核基于官方 MIT 开源的 ShadowHook v2.0.1（提交 `854c775c2c3676e57a0f383597ebf420b5204161`）。仅增加一处可移植性补丁：在翻译层环境无法取得 Android linker 符号时跳过构造函数 hook；显式地址/符号 Hook 不依赖它。
- 导出官方 `shadowhook_*` C API，同时提供进程内文本邮箱的通用命令：
  - `RESOLVE / MODULES`：模块与符号解析；
  - `INTERCEPT / INTERCEPT_SYM`：入口寄存器观察型 inline hook；
  - `PROXY_ADDR / PROXY_SYM`：整数/指针 ABI（最多 8 参数）的通用 proxy hook，可调用原函数并采集入参与返回 `x0`；
  - `EVENTS / HOOKS / UNHOOK / CLEAR / RESET_EVENTS`：事件与 Hook 生命周期；
  - `SELFTEST / SELFTEST_PROXY`：通用拦截与转发自检。
- 核心不包含任何游戏类名、字段布局、技能事件目录、脚本解析或 HybridCLR 逻辑。监听功能以后作为独立 Lua 脚本/策略层在通用 Hook 原语之上实现，不进入核心 SO。

构建方式：

```bash
python native/build_gghook.py --ndk "$ANDROID_NDK_HOME"
python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
python tools/package_apk.py --base RLGG_base.apk --libs dist/lib --out RLGG_hook.apk ...
```

详见 [docs/GGHOOK.md](docs/GGHOOK.md)。
