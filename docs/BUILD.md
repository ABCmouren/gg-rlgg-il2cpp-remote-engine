# 构建说明

## 1. 依赖

- Android NDK r23+（本项目在 r29 验证；clang wrappers 需包含 android24 target）
- Python 3.8+
- apktool（修改 smali / 回编译 DEX、资源）
- Android build-tools：`zipalign`、`apksigner`（或 `apksigner.jar` + Java 17）
- 你自己的 GG / RLGG base APK（版权原因仓库不包含）

## 2. 编译 native

```bash
python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
```

生成：

- `build/ggx_helper_a64` / `build/ggx_helper_v7`：PIE root helper
- `build/ggx_helper_bin.h`：内嵌数组
- `dist/lib/arm64-v8a/libggx.so`
- `dist/lib/armeabi-v7a/libggx.so`

`build_native.py` 只构建 `arm64-v8a` 与 `armeabi-v7a` 两个 ARM ABI；不构建也不打包 x86 / x86_64 SO。

`src/ggx_launch.c` 的 JNI_OnLoad 读取 `/proc/self/cmdline` 判断 role（gg/rlgg），从 `/proc/self/maps` 中已加载的 `libggx.so` 路径定位包私有 cache，把内嵌 helper 写到 `/data/user/0/<pkg>/cache/.ggx_server`，然后用 `su -c exec '<that helper>' <role> '<cacheDir>' '<helperPath>'` 启动。**不会向 `/data/local/tmp` 复制任何文件。**

## 3. 给 base APK 加 loadLibrary("ggx")

需要先把 base APK 用 apktool 反编译，在 Application 构造器里追加：

```smali
const-string v0, "ggx"
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
```

本项目 v84 / v55 对应的位置：

- GG 101.1：`com/tprmc/l/Application.smali` 的 `<init>()V`（位于 `invoke-direct {p0}, Landroid/ext/ae;-><init>()V` 之后）
- RLGG 2.0.9.2：`com/eec6e1e69aeee6f6/Application.smali` 的 `<init>()V`，在原有 `loadLibrary` 调用之后追加
- 不要在 `JNI_OnLoad` 中等待 UI；launcher 只 fork 子进程然后立即返回。

然后用 apktool 回编译得到只改过 DEX、未签名的 base：

```bash
apktool d base.apk -o base_dec
# 修改上述 smali
apktool b base_dec -o base-patched.apk
```

## 4. 打入 libggx.so 并签名

```bash
python tools/package_apk.py \
  --base base-patched.apk \
  --libs dist/lib \
  --out dist/GG_Bridge_v86_net.apk \
  --keystore your.keystore --ks-alias youralias \
  --ks-pass pass:YOUR_PASSWORD --key-pass pass:YOUR_PASSWORD \
  --zipalign "$ANDROID_HOME/build-tools/34.0.0/zipalign" \
  --apksigner "$ANDROID_HOME/build-tools/34.0.0/apksigner"
```

`tools/package_apk.py` 会：

1. 删掉旧签名文件 `META-INF/*.SF *.RSA *.DSA *.MF`
2. 跳过旧 `lib/*/libggbridge.so`
3. 替换/添加 `lib/<abi>/libggx.so`
4. zipalign -p 4
5. apksigner 签名

> 若你的 base 原包仍需要 libggbridge.so，请保留它或修改脚本的跳过逻辑；本项目 v84/v55 发布包按上面流程构建并已验证。

`v1.1.0` 的 `GG_Bridge_v86_net.apk` / `RLGG_Bridge_v57_net.apk` 使用已含 `loadLibrary("ggx")` 的 v84_clean / v55_clean 作为 base，只替换 `lib/arm64-v8a/libggx.so` 与 `lib/armeabi-v7a/libggx.so`。

## 5. 测试

把 `lua/GG_IL2CPP_RemoteEngine_Test.lua` 放到 /sdcard，在 GG 或 RLGG 中执行。期望：

```text
RESULT: PASS | PASS=9 FAIL=0 SKIP=0
```

并且 info 行显示 `role=GG|RLGG` 和 app 私有 cache 邮箱路径。检查设备：

```bash
adb shell su -c 'ls -la /data/local/tmp | grep .ggx_ || echo TMP_CLEAN'
adb shell su -c 'ls -la /sdcard | grep -E "ggx|il2cpp_engine" || echo SDCARD_CLEAN'
```

网络层附加检查：把 `lua/GG_RLGG_Net.lua` 推到 `/sdcard/GG_RLGG_Net.lua`，把 `lua/GG_RLGG_封包工具.lua` 推到 `/sdcard/net_tool.lua`，在 GG/RLGG 执行 `net_tool.lua`：

- “读取数据包”默认 `等待毫秒=0 / 最多=8`，应显示 `NETCAP n=8 helper_ms=1` 左右，并列出 UDP/TCP 载荷 hex。
- “查看目标 socket 列表”应看到游戏 UDP lport 与 TCP lport。
- 在 GG 与 RLGG 各运行一次工具，用“给另一个脚本发消息 / 读取另一个脚本发来的消息”应互传成功。
