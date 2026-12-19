# GG / RLGG IL2CPP Remote Engine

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
docs/real_phone_GG_v83_pass.txt      真机 PASS 日志
docs/test_GG_v84_mumu.txt            本机 MuMu GG v84 实测
docs/test_RLGG_v55_mumu.txt          本机 MuMu RLGG v55 实测
```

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

## 引擎协议（摘要）

Lua 通过私有 cache 文件邮箱发送行命令，helper 返回单行结果：

| 命令 | 返回 |
| --- | --- |
| `PING <pkg-or-pid>` | `PONG pid=.. idx=.. build_ms=.. lvl=.. regions=.. mb=.. generic=..` |
| `CLASS <pid> <ns-or--> <name>` | `KLASS 0x...` |
| `FIELDS <pid> <klass>` | `FIELDS <count> [{name,offset,desc,type},...]` |
| `SEARCH <pid> <klass> <substr>` | `SEARCH <count> [...]` |
| `FIELD <pid> <klass> <name>` | `FIELD 0x<desc> <offset>` |
| `FINDINST <pid> <klass> <max> [aligned_goal]` | `INST <n> 0x... ... ms=.. mb=.. regions=..` |
| `READ <pid> <addr> <len>` | `READ <hex>` |
| `GETFIELD <pid> <obj> <klass> <name>` | `VALUE <type> <value> size=.. offset=.. addr=..` |
| `SETFIELD <pid> <obj> <klass> <name> <value>` | `OK wrote=<n> readback=<value> addr=...` |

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
