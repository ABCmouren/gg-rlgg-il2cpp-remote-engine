# GGHook：GG / RLGG 通用 ARM64 动态 Hook 内核

> **v1.2.4**：邮箱改为抽象 Unix 域套接字：helper @ggx_<host_uid>，agent @gghook_<pid>。无文件邮箱、无 HTTP、无包名依赖；Lua 侧走宿主 libggx.so 的 JNI 原生直调。旧 `.gghook_req/.gghook_resp` 与 `.ggx_req/.ggx_resp` 说明仅作历史记录。

> 函数级使用教程（两层命令、CLI/Lua 示例、返回格式、事件、ABI、卸载与排错）：见 `skills/gg-rlgg-il2cpp-remote-engine/SKILL.md` 第 9 节。

## v1.2.2 通用 ARM64 修复（MuMu + 原生手机）

- helper 的 `/proc/<pid>/maps` 容量从 2048 提高到 32768，并识别 `libc.so (deleted)` 及 `/proc/<pid>/map_files` 回退，修复原生 Android 映射较多或 APEX 删除映射时误报 `libc-base-not-found`。
- `ggx_launch.c` 改为写临时 inode 后原子 `rename`，修复覆盖安装 APK 后旧 root helper 继续存活（`ETXTBSY` 写入失败）；新 helper 启动后终止旧 helper 并接管邮箱。
- 原生 ARM64 的 `dlopen` 构造阶段不再二次 Hook linker 的 `soinfo::call_constructors/destructors`；agent 先启动邮箱服务，再在独立线程中完成 ShadowHook 初始化，修复 `alive=1 mapped=1` 但无 PONG 的初始化自锁。
- agent 临时文件名带版本化长度前缀，避免旧失败映射与后续构建同名；若初始化失败，PONG 的 `arming=shadowhook-init-failed-<errno>` 可直接诊断。
- 真机验证（Xiaomi / Android 15 原生 ARM64，`com.je.skgame`）：`HOOK_INJECT` 成功，`SELFTEST`/`SELFTEST_PROXY` 均 `result=42 calls=1`，`INTERCEPT_SYM`、地址式 `INTERCEPT`、`PROXY_SYM`、`PROXY_ADDR`、事件与全部卸载均 PASS。仅 `MODULES` 的旧测试断言把“原生系统 libc 路径不含 `/arm64/`”误判为失败，已修正 Lua 脚本。
- MuMu Houdini 回归同样通过；同一个 AArch64 agent 在两种环境通用。

## v1.2.1 修复

- v1.2.0 的 GG、RLGG 包共用同一份分发代码：`INTERCEPT_SYM` 被前面的 `INTERCEPT %s %s` 分支截获，返回 `ERR bad-address`。
- v1.2.1 将 `INTERCEPT_SYM` 的完整匹配移到地址式 `INTERCEPT` 之前；`PROXY_SYM`、`PROXY_ADDR`、`INTERCEPT <addr>`、`SELFTEST`、`SELFTEST_PROXY` 等不变。
- 修复后分别覆盖安装 RLGG v61 / GG v90，并在 MuMu Houdini ARM64 guest 的 `com.je.skgame` 全新进程上独立注入：两边 `SELFTEST`/`SELFTEST_PROXY` 均为 `result=42 calls=1`，四种安装路径均成功，`getpid` proxy 返回值分别等于目标 PID 28269 / 29428（事件 `r0=6e6d` / `r0=72f4`），`CLEAR`/`UNHOOK` 后 `hooks=0`。
- 注意：`PONG` 的 `version=generic-4` 字符串未变，不能仅靠该字段区分 v1.2.0 与 v1.2.1；请按发布版本或实测 `INTERCEPT_SYM` 判断。

## 定位

`libgghook_agent.so` 是纯 ARM64 的通用动态 Hook 运行时，不包含任何游戏业务监听逻辑。它只做四类通用能力：

1. 模块查询与符号解析；
2. 按地址/符号安装 inline intercept，捕获入口通用寄存器；
3. 按地址/符号安装整数/指针 ABI proxy，转发原函数，捕获入口参数和返回寄存器 `x0`；
4. 通过进程内文本邮箱管理 Hook、读取事件环和运行自检。

业务监听、IL2CPP 字段解析、HybridCLR 适配等属于上层策略，不在本核心 SO 中。后续 Lua 层只通过这里的通用命令使用 Hook。

## 组成

- 官方 ShadowHook v2.0.1，MIT License：
  - 上游：https://github.com/bytedance/android-inline-hook
  - 标签：`v2.0.1`
  - 提交：`854c775c2c3676e57a0f383597ebf420b5204161`
  - 源码位于 `native/third_party/shadowhook/src`，完整保留上游许可。
- 本项目的 `native/gghook_agent.cpp`：
  - 通用邮箱线程；
  - `HookSlot` 管理与事件环；
  - 16 个静态通用 proxy 包装器（每个槽位独立函数地址，供 ShadowHook 识别原函数）；
  - 对外导出 `shadowhook_*` C API 与 `gghook_agent_ping`。
- 构建脚本将 ShadowHook 与 agent 静态链接为单一 `libgghook_agent.so`（AArch64 ELF，API 28）。`libggx.so` 的 ARM64 helper 内嵌该 SO，并通过纯 ARM64 跳板注入目标进程。

## 可移植性

上游 ShadowHook 初始化时会尝试 Hook Android bionic linker 的 `soinfo::call_constructors/destructors`；在 MuMu 等翻译层环境中，ARM64 guest 进程的 linker 符号可能不可见，上游因此返回 errno 12。本项目在 MIT 许可下做了一处最小修改：`sh_linker.c` 在取不到 linker 构造/析构符号时跳过该步骤，继续初始化显式地址/符号 Hook。该路径与具体游戏无关。

## 邮箱命令

控制通道位于目标 app 私有 cache 的 `.gghook_req` / `.gghook_resp`。helper 负责把命令转发到目标进程，测试工具为 `tools/hook_ctl.py`。

| 命令 | 说明 |
|---|---|
| `PING` | 返回 `PONG ... version=generic-4`、Hook 数与事件总数 |
| `MODULES` | 列出进程内 ARM64 模块基址、结束地址与路径 |
| `RESOLVE <lib> <sym>` | 解析模块导出符号地址 |
| `INTERCEPT <hex_addr> <label>` | 在函数入口安装 pre/intercept Hook |
| `INTERCEPT_SYM <lib> <sym> <label>` | 按库名+符号名安装 intercept |
| `PROXY_ADDR <hex_addr> <label>` | 安装通用 proxy Hook |
| `PROXY_SYM <lib> <sym> <label>` | 按符号安装通用 proxy Hook |
| `HOOKS` | 列出已安装槽位、类型、标签、命中次数 |
| `UNHOOK <id>` | 解除并释放槽位 |
| `CLEAR <id>` | 清零该槽位命中次数 |
| `EVENTS [since] [max]` | 取事件环；max 上限 192 |
| `RESET_EVENTS` | 作废旧事件环并递增序号 |
| `SELFTEST` | 对内部两参数函数安装 intercept，校验返回 42 |
| `SELFTEST_PROXY` | 用通用 8 参数 proxy 包装内部函数，校验转发返回 42 |

helper 侧的通用转发：

- `HOOK_INJECT <pkg|pid>`：同步注入并等待 PONG（供命令行脚本使用，失败时不会按 HOME 或重启目标 App）；
- `HOOK_INJECT_ASYNC <pkg|pid>`：在 helper 后台线程执行注入并立即返回 `OK inject-async`，邮箱保持可用；
- `HOOK_INJECT_STATUS`：查询后台注入状态 `state=0/1/2/3`（空闲/进行中/成功/失败）、PID 与诊断文本；
- `HOOK_REQ <target> <agent命令>`：转发到 agent 并返回文本响应；
- `HOOK_POLL <target> <since> [max]`：取 agent 原始事件，不再做任何业务字段解码。

注入器在原生 ARM64 与翻译 ARM 环境使用同一条路径：先给 Unity `nativePause` JNI 入口装一次性代码洞，再用标准 VIEW intent 让已在前台的启动 Activity 走一次单顶重入；该回调随触发执行代码洞并 `dlopen` agent，结束后原指令照常执行。全程不发送 HOME 键、不启动 launcher、不切换任务。若目标不是 Unity 或该入口不可用，再尝试数据 GOT 槽和冷入口候选。

## 通用 Hook ABI

### INTERCEPT

`shadowhook_intercept_func_addr` / `shadowhook_intercept_sym_name`。原函数照常执行，仅在入口读取当前 CPU 上下文。事件格式：

```
E kind=pre id=1 seq=... ts=... c=1 label=demo x=x0,x1,x2,x3,x4,x5,x6,x7 sp=... lr=...
```

x0-x7 为 ARM64 C ABI 调用入口的通用寄存器。该模式只观察，不修改寄存器/返回值。

### PROXY

`shadowhook_hook_func_addr` / `shadowhook_hook_sym_name` + 静态包装器。每个槽位对应唯一的包装函数地址，避免多个目标共用同一 replacement 时 ShadowHook 无法识别 previous 函数。

事件格式：

```
E kind=proxy id=1 seq=... ts=... c=1 label=demo a=x0,...,x7 r0=...
```

约束：包装器签名是 8 个 `uint64_t` 参数并返回 `uint64_t`，适用于整数/指针参数与整数/指针/void 返回的普通 C ABI 函数。浮点/向量参数、返回结构体、C++ 异常展开等复杂 ABI 不在当前通用 proxy 支持范围。

最多 16 个并发 proxy，另有最多 48 个 intercept 槽位。proxy 槽位固定为 1..16，intercept 使用 17..64。事件环 2048 条，时间戳为 `CLOCK_MONOTONIC` 纳秒。

## 实测（MuMu Houdini ARM64 guest）

- `HOOK_INJECT com.je.skgame`：ARM64 跳板 + helper 注入成功，PONG：
  `version=generic-4 hooks=0 events=0 calls=0 arming=shadowhook-upstream-2.0.1`
- `SELFTEST`：`OK result=42 calls=1`
- `SELFTEST_PROXY`：`OK result=42 calls=1`，并产生 `kind=proxy ... r0=2a` 事件
- `RESOLVE libc.so getpid`：返回 ARM64 地址
- `PROXY_SYM libc.so getpid test_getpid`：返回 stub/orig；连续调用返回原进程 PID `0x4bd6`，事件记录完整入参与 `r0=0x4bd6`；`UNHOOK 1` 成功
- `MODULES`：列出 arm64 libc/libdl/libm/liblog 等模块
- `EVENTS`：返回 `kind=pre` / `kind=proxy` 通用事件
- 二进制审计：`strings` 无游戏类/方法/字段名，`nm -D` 导出官方 `shadowhook_*` 符号与三个 agent 端点

未在实体 ARM64 手机实跑；使用同一份 AArch64 SO。真机需要 root 可读写目标进程内存并允许执行 app 私有 cache 中的 helper。

## 构建

```bash
python native/build_gghook.py --ndk "$ANDROID_NDK_HOME"
python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
```

输出：

- `native/dist/libgghook_agent.so`：唯一 Hook 核心 AArch64 ELF
- `build/ggx_helper_a64`：ARM64 helper（内嵌核心）
- `dist/lib/arm64-v8a/libggx.so`：RLGG/GG 调用的 ARM64 启动库
- `dist/lib/armeabi-v7a/libggx.so`：旧版 32 位启动兼容壳，不含 GGHook
