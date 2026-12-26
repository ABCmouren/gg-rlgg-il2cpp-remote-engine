#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <pthread.h>
#include "ggx_helper_bin.h"
#include "ggx_lua_bridge_bin.h"
#define TAG "GGXLaunch"

static JavaVM* g_vm = NULL;
static int g_host_uid = 0;
static char g_status_path[300] = {0};

static void launch_status(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    __android_log_print(ANDROID_LOG_INFO, TAG, "status: %s", buf);
    if (!g_status_path[0]) return;
    int fd = open(g_status_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return;
    size_t len = strlen(buf), off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
}

/* GG's UI process embeds LuaJ (pure-Java Lua) and its DEX has no luajava
 * package and no dynamic loadlib.  libggx therefore injects one tiny
 * VarArgFunction into the active Lua Globals table.  The function calls the
 * already-declared Application.nativeModule(int, String) native slot, keeping
 * the exact original "HELPER <cmd>" argument convention.  The helper class is
 * loaded from a DEX blob embedded in this .so through an in-memory classloader;
 * the APK's classes.dex is never modified and no file/HTTP mailbox is used. */
static jclass g_script_cls = NULL;
static jclass g_sps_cls = NULL;
static jclass g_aj_cls = NULL;
static jfieldID g_fid_script_globals = NULL;
static jfieldID g_fid_sps_script = NULL;
static jfieldID g_fid_aj_b = NULL;
static jmethodID g_mid_lua_set_global = NULL;
static jobject g_lua_bridge_obj = NULL;
static jstring g_lua_bridge_name = NULL;

static void jni_clear_exception(JNIEnv* env, const char* where) {
    if ((*env)->ExceptionCheck(env)) {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "JNI exception at %s", where);
        (*env)->ExceptionClear(env);
    }
}

static int setup_lua_bridge(JNIEnv* env) {
    jclass script = (*env)->FindClass(env, "android/ext/Script");
    if (!script || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "find Script"); return -1; }
    g_script_cls = (jclass)(*env)->NewGlobalRef(env, script);
    jclass sps = (*env)->FindClass(env, "android/ext/Script$ScriptPrintStream");
    if (!sps || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "find ScriptPrintStream"); return -2; }
    g_sps_cls = (jclass)(*env)->NewGlobalRef(env, sps);
    jclass aj = (*env)->FindClass(env, "luaj/aj");
    if (!aj || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "find luaj.aj"); return -3; }
    g_aj_cls = (jclass)(*env)->NewGlobalRef(env, aj);
    jclass lv = (*env)->FindClass(env, "luaj/LuaValue");
    if (!lv || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "find LuaValue"); return -4; }

    g_fid_script_globals = (*env)->GetFieldID(env, g_script_cls, "a", "Lluaj/Globals;");
    g_fid_sps_script = (*env)->GetFieldID(env, g_sps_cls, "b", "Landroid/ext/Script;");
    g_fid_aj_b = (*env)->GetStaticFieldID(env, g_aj_cls, "b", "Ljava/io/PrintStream;");
    g_mid_lua_set_global = (*env)->GetMethodID(env, lv, "a", "(Ljava/lang/String;Lluaj/LuaValue;)V");
    if (!g_fid_script_globals || !g_fid_sps_script || !g_fid_aj_b || !g_mid_lua_set_global || (*env)->ExceptionCheck(env)) {
        jni_clear_exception(env, "resolve Lua fields");
        return -5;
    }

    jclass class_cls = (*env)->GetObjectClass(env, g_script_cls);
    jmethodID mid_get_loader = (*env)->GetMethodID(env, class_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jobject parent_loader = mid_get_loader ? (*env)->CallObjectMethod(env, g_script_cls, mid_get_loader) : NULL;
    if (!parent_loader || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "get classloader"); return -6; }

    jclass inmem = (*env)->FindClass(env, "dalvik/system/InMemoryDexClassLoader");
    if (!inmem || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "find InMemoryDexClassLoader"); return -7; }
    jmethodID inmem_ctor = (*env)->GetMethodID(env, inmem, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    if (!inmem_ctor || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "resolve InMemoryDexClassLoader ctor"); return -8; }

    /* Keep the DEX bytes alive for the lifetime of the process; the in-memory
     * loader is allowed to keep referencing the direct buffer. */
    void* dexmem = malloc(ggx_lua_bridge_dex_len);
    if (!dexmem) return -9;
    memcpy(dexmem, ggx_lua_bridge_dex, ggx_lua_bridge_dex_len);
    jobject dexbuf = (*env)->NewDirectByteBuffer(env, dexmem, (jlong)ggx_lua_bridge_dex_len);
    if (!dexbuf || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "new direct dex buffer"); return -10; }
    jobject loader = (*env)->NewObject(env, inmem, inmem_ctor, dexbuf, parent_loader);
    if (!loader || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "new InMemoryDexClassLoader"); return -11; }

    jclass loader_cls = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID mid_load_class = (*env)->GetMethodID(env, loader_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring name = (*env)->NewStringUTF(env, "com.ggx.LuaBridge");
    jclass bridge_cls = (jclass)(*env)->CallObjectMethod(env, loader, mid_load_class, name);
    if (!bridge_cls || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "load LuaBridge class"); return -12; }
    jmethodID bridge_ctor = (*env)->GetMethodID(env, bridge_cls, "<init>", "()V");
    jobject bridge = bridge_ctor ? (*env)->NewObject(env, bridge_cls, bridge_ctor) : NULL;
    if (!bridge || (*env)->ExceptionCheck(env)) { jni_clear_exception(env, "new LuaBridge"); return -13; }
    g_lua_bridge_obj = (*env)->NewGlobalRef(env, bridge);
    jstring jname = (*env)->NewStringUTF(env, "__ggx_native_rpc");
    if (!jname) { jni_clear_exception(env, "new bridge name"); return -14; }
    g_lua_bridge_name = (jstring)(*env)->NewGlobalRef(env, jname);
    __android_log_print(ANDROID_LOG_INFO, TAG, "Lua bridge ready: __ggx_native_rpc -> Application.nativeModule");
    return 0;
}

static void* lua_bridge_thread(void* unused) {
    (void)unused;
    JNIEnv* env = NULL;
    if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK || !env) {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "Lua bridge watcher AttachCurrentThread failed");
        return NULL;
    }
    jobject last_globals = NULL;
    for (;;) {
        jobject ps = (*env)->GetStaticObjectField(env, g_aj_cls, g_fid_aj_b);
        if (ps) {
            if ((*env)->IsInstanceOf(env, ps, g_sps_cls)) {
                jobject script = (*env)->GetObjectField(env, ps, g_fid_sps_script);
                if (script) {
                    jobject globals = (*env)->GetObjectField(env, script, g_fid_script_globals);
                    if (globals) {
                        if (!last_globals || !(*env)->IsSameObject(env, globals, last_globals)) {
                            (*env)->CallVoidMethod(env, globals, g_mid_lua_set_global, g_lua_bridge_name, g_lua_bridge_obj);
                            if ((*env)->ExceptionCheck(env)) {
                                jni_clear_exception(env, "set __ggx_native_rpc");
                            } else {
                                if (last_globals) (*env)->DeleteGlobalRef(env, last_globals);
                                last_globals = (*env)->NewGlobalRef(env, globals);
                            }
                        }
                        (*env)->DeleteLocalRef(env, globals);
                    }
                    (*env)->DeleteLocalRef(env, script);
                }
            }
            (*env)->DeleteLocalRef(env, ps);
        }
        if ((*env)->ExceptionCheck(env)) jni_clear_exception(env, "bridge polling");
        usleep(5000);
    }
    return NULL;
}

static void start_lua_bridge(JNIEnv* env) {
    int rc = setup_lua_bridge(env);
    if (rc != 0) {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "Lua bridge setup failed rc=%d", rc);
        return;
    }
    pthread_t th;
    int prc = pthread_create(&th, NULL, lua_bridge_thread, NULL);
    if (prc == 0) pthread_detach(th);
    else __android_log_print(ANDROID_LOG_ERROR, TAG, "Lua bridge watcher pthread_create failed rc=%d", prc);
}

static int ggx_sock_request_uid(int uid, const char* cmd, char* out, int outcap, int timeout_ms) {
    if (outcap <= 0) return -1;
    out[0] = 0;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    int nl = snprintf(su.sun_path + 1, sizeof(su.sun_path) - 1, "ggx_%d", uid);
    if (nl <= 0 || nl >= (int)sizeof(su.sun_path) - 1) return -1;
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)nl);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr*)&su, slen) != 0) { close(fd); return -1; }
    size_t cl = strlen(cmd);
    char* msg = (char*)malloc(cl + 2);
    if (!msg) { close(fd); return -1; }
    memcpy(msg, cmd, cl); msg[cl] = '\n'; msg[cl + 1] = 0;
    size_t total = cl + 1, off = 0;
    while (off < total) {
        ssize_t w = send(fd, msg + off, total - off, MSG_NOSIGNAL);
        if (w <= 0) { free(msg); close(fd); return -1; }
        off += (size_t)w;
    }
    free(msg);
    int used = 0, timed_out = 0;
    while (used < outcap - 1) {
        char ch;
        ssize_t n = recv(fd, &ch, 1, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) timed_out = 1;
            break;
        }
        if (ch == '\n') break;
        if (ch != '\r') out[used++] = ch;
    }
    out[used] = 0;
    close(fd);
    if (used == 0 && timed_out) return -2;
    return used;
}

/* Root-helper socket and app process may live in different SELinux domains on a
 * production phone: bind by root succeeds, connect from untrusted_app is denied.
 * The helper therefore also polls the host's own cache directory for nonce-named
 * request files and returns nonce-named replies.  No socket permission is involved;
 * the already-proven launch-status file shows both sides can access this dir. */
static unsigned long long g_file_rpc_seq = 0;

static int ggx_file_request_uid(int uid, const char* cmd, char* out, int outcap, int timeout_ms) {
    (void)uid;
    if (!g_status_path[0] || outcap <= 1) return -1;
    char dir[280];
    snprintf(dir, sizeof(dir), "%s", g_status_path);
    char* slash = strrchr(dir, '/');
    if (!slash) return -1;
    *slash = 0;
    unsigned long long seq = __sync_add_and_fetch(&g_file_rpc_seq, 1);
    char id[96];
    snprintf(id, sizeof(id), "%d_%llu", (int)getpid(), seq);
    char req[420], tmp[440], resp[420];
    snprintf(req, sizeof(req), "%s/.ggx_freq_%s", dir, id);
    snprintf(tmp, sizeof(tmp), "%s/.ggx_ftmp_%s", dir, id);
    snprintf(resp, sizeof(resp), "%s/.ggx_fresp_%s", dir, id);
    unlink(tmp); unlink(resp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return -1;
    size_t len = strlen(cmd), off = 0;
    while (off < len) { ssize_t w = write(fd, cmd + off, len - off); if (w <= 0) break; off += (size_t)w; }
    close(fd);
    if (off != len) { unlink(tmp); return -1; }
    chmod(tmp, 0666);
    if (rename(tmp, req) != 0) { unlink(tmp); return -1; }
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int got = -1;
    for (;;) {
        if (access(resp, F_OK) == 0) {
            int rf = open(resp, O_RDONLY);
            if (rf >= 0) {
                int usedn = 0;
                while (usedn < outcap - 1) {
                    ssize_t n = read(rf, out + usedn, (size_t)(outcap - 1 - usedn));
                    if (n <= 0) break;
                    usedn += (int)n;
                }
                out[usedn] = 0;
                close(rf);
                got = usedn;
            }
            unlink(resp);
            break;
        }
        struct timespec tn;
        clock_gettime(CLOCK_MONOTONIC, &tn);
        long elapsed = (tn.tv_sec - t0.tv_sec) * 1000L + (tn.tv_nsec - t0.tv_nsec) / 1000000L;
        if (elapsed >= timeout_ms) break;
        usleep(8000);
    }
    if (got < 0) unlink(req);
    return got;
}

/* Direct JNI/Java call surface.  This is the same in-process call path used by
 * the host's official Lua functions (no file mailbox and no HTTP server).
 *   RLGG Application.nativeAgentCommand(pid, cmd)
 *   GG   Application.nativeModule(pid, cmd)  (existing declared native slot)
 * cmd prefixed with "HELPER " goes to the root helper; any other command with
 * pid > 0 is forwarded as HOOK_REQ <pid> <cmd> to the in-game ARM64 agent. */
static jstring jni_rpc(JNIEnv* env, jint pid, jstring jcmd) {
    if (!jcmd) return NULL;
    const char* raw = (*env)->GetStringUTFChars(env, jcmd, NULL);
    if (!raw) return NULL;
    const char* s = raw;
    int timeout_ms = 120000;
    if (s[0] == '@') {
        char* ep = NULL;
        long tv = strtol(s + 1, &ep, 10);
        if (ep != s + 1 && *ep == ' ') {
            if (tv < 50) tv = 50;
            if (tv > 120000) tv = 120000;
            timeout_ms = (int)tv;
            s = ep + 1;
        }
    }
    char req[8192];
    if (strncmp(s, "HELPER ", 7) == 0) {
        snprintf(req, sizeof(req), "%s", s + 7);
    } else if (pid > 0) {
        snprintf(req, sizeof(req), "HOOK_REQ %d %s", (int)pid, s);
    } else {
        snprintf(req, sizeof(req), "%s", s);
    }
    char* out = (char*)malloc(131072);
    if (!out) { (*env)->ReleaseStringUTFChars(env, jcmd, s); return NULL; }
    int force_file = 0;
    if (g_status_path[0]) {
        char marker[360];
        snprintf(marker, sizeof(marker), "%s", g_status_path);
        char* mslash = strrchr(marker, '/');
        if (mslash) {
            strcpy(mslash + 1, ".ggx_force_file_rpc");
            if (access(marker, F_OK) == 0) force_file = 1;
        }
    }
    int n = force_file ? -1 : ggx_sock_request_uid(g_host_uid, req, out, 131072, timeout_ms);
    (*env)->ReleaseStringUTFChars(env, jcmd, raw);
    if ((force_file || n == -1) && g_status_path[0]) {
        /* Connect itself was denied/refused.  Root helper has bound the socket
         * successfully (status says started), so use the cross-domain file
         * mailbox in the host's own cache.  Do not fall back on an actual RPC
         * timeout (-2): the helper may still execute that request and a replay
         * over a second transport could duplicate it. */
        int fn = ggx_file_request_uid(g_host_uid, req, out, 131072, timeout_ms);
        if (fn >= 0) n = fn;
    }
    if (n == -2) snprintf(out, 131072, "ERR:rpc-timeout ms=%d", timeout_ms);
    else if (n < 0) {
        char st[420] = {0};
        if (g_status_path[0]) {
            int sf = open(g_status_path, O_RDONLY);
            if (sf >= 0) {
                ssize_t sn = read(sf, st, sizeof(st) - 1); close(sf);
                if (sn > 0) {
                    st[sn] = 0;
                    for (ssize_t i = 0; i < sn; ++i) if (st[i] == '\n' || st[i] == '\r') st[i] = ' ';
                }
            }
        }
        if (st[0]) snprintf(out, 131072, "ERR:helper-socket uid=%d state=[%s] file-fallback=failed", g_host_uid, st);
        else snprintf(out, 131072, "ERR:helper-socket uid=%d state=[no-launch-status] file-fallback=failed", g_host_uid);
    }
    jstring ret = (*env)->NewStringUTF(env, out);
    free(out);
    return ret;
}

JNIEXPORT jstring JNICALL
Java_com_eec6e1e69aeee6f6_Application_nativeAgentCommand(JNIEnv* env, jclass cls, jint pid, jstring cmd) {
    (void)cls;
    return jni_rpc(env, pid, cmd);
}

/* GG's stock DEX has no nativeAgentCommand slot.  Reuse the already-declared
 * two-argument native method on its Application class as the same generic RPC
 * surface instead of modifying DEX. */
JNIEXPORT jstring JNICALL
Java_com_tprmc_l_Application_nativeModule(JNIEnv* env, jclass cls, jint pid, jstring cmd) {
    (void)cls;
    return jni_rpc(env, pid, cmd);
}

/* Same generic RPC surface for the user's repackaged RLGG-style host
 * (com.ABCfuzhu.Application declares both nativeAgentCommand and nativeModule).
 * No APK DEX change is needed: these two names already exist in its DEX. */
JNIEXPORT jstring JNICALL
Java_com_ABCfuzhu_Application_nativeAgentCommand(JNIEnv* env, jclass cls, jint pid, jstring cmd) {
    (void)cls;
    return jni_rpc(env, pid, cmd);
}

JNIEXPORT jstring JNICALL
Java_com_ABCfuzhu_Application_nativeModule(JNIEnv* env, jclass cls, jint pid, jstring cmd) {
    (void)cls;
    return jni_rpc(env, pid, cmd);
}

/* Generic package-name support: JNI_OnLoad resolves the running host's own
 * Application class from /proc/self/cmdline and registers whichever of the two
 * existing native slots it declares.  No per-package Java_* symbols are needed
 * for new/repackaged hosts; the exported aliases below remain only as fallback. */
static jstring host_native_entry(JNIEnv* env, jclass cls, jint pid, jstring cmd) {
    (void)cls;
    return jni_rpc(env, pid, cmd);
}

static int g_lazy_host_load = 0;

static int register_on_application(JNIEnv* env, jclass app, const char* label) {
    if (!app) return 0;
    const char* sig = "(ILjava/lang/String;)Ljava/lang/String;";
    JNINativeMethod nms[2];
    int cnt = 0;
    if ((*env)->GetStaticMethodID(env, app, "nativeAgentCommand", sig)) {
        nms[cnt].name = "nativeAgentCommand"; nms[cnt].signature = sig; nms[cnt].fnPtr = (void*)host_native_entry; cnt++;
    } else if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if ((*env)->GetStaticMethodID(env, app, "nativeModule", sig)) {
        nms[cnt].name = "nativeModule"; nms[cnt].signature = sig; nms[cnt].fnPtr = (void*)host_native_entry; cnt++;
    } else if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (cnt > 0) {
        int rc = (*env)->RegisterNatives(env, app, nms, cnt);
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        __android_log_print(rc == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, TAG,
                            "JNI register class=%s methods=%d rc=%d", label ? label : "?", cnt, rc);
        return rc == 0 ? cnt : 0;
    } else {
        __android_log_print(ANDROID_LOG_WARN, TAG, "JNI register class=%s: no nativeAgentCommand/nativeModule", label ? label : "?");
    }
    return 0;
}

/* Runtime Application lookup for virtual-app containers and renamed hosts. */
static jclass find_runtime_application_class(JNIEnv* env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }
    jmethodID cur = (*env)->GetStaticMethodID(env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : NULL;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); th = NULL; }
    jmethodID ga = th ? (*env)->GetMethodID(env, at, "getApplication", "()Landroid/app/Application;") : NULL;
    jobject app = (ga && th) ? (*env)->CallObjectMethod(env, th, ga) : NULL;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); app = NULL; }
    jclass c2 = app ? (*env)->GetObjectClass(env, app) : NULL;
    if (app) (*env)->DeleteLocalRef(env, app);
    if (th) (*env)->DeleteLocalRef(env, th);
    (*env)->DeleteLocalRef(env, at);
    return c2;
}

static void register_host_natives(JNIEnv* env, const char* pkg) {
    /* Prefer the running host's own Application.  Only fall back to other
     * resolvable host classes when that class is absent or exposes no slot;
     * this keeps normal root/emulator startup on the legacy path while virtual
     * frameworks (child ClassLoader) and repackaged hosts still get bound. */
    if (g_lazy_host_load) {
        jclass app = find_runtime_application_class(env);
        if (app) {
            int ok = register_on_application(env, app, "runtime-application");
            (*env)->DeleteLocalRef(env, app);
            if (ok > 0) return;
        }
    }
    if (!g_lazy_host_load && pkg && *pkg) {
        char path[256];
        size_t n = strlen(pkg);
        if (n + 16 < sizeof(path)) {
            for (size_t i = 0; i < n; ++i) path[i] = (pkg[i] == '.') ? '/' : pkg[i];
            strcpy(path + n, "/Application");
            jclass c = (*env)->FindClass(env, path);
            if (!c && (*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            if (c) {
                int ok = register_on_application(env, c, path);
                (*env)->DeleteLocalRef(env, c);
                if (ok > 0) return;
            }
        }
    }
    static const char* known[] = {
        "com/ABCfuzhu/Application",
        "com/tprmc/l/Application",
        "com/eec6e1e69aeee6f6/Application",
        NULL
    };
    for (int i = 0; known[i]; ++i) {
        jclass c = (*env)->FindClass(env, known[i]);
        if (!c) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); continue; }
        int ok = register_on_application(env, c, known[i]);
        (*env)->DeleteLocalRef(env, c);
        if (ok > 0) return;
    }
    if (!g_lazy_host_load) {
        jclass app = find_runtime_application_class(env);
        if (app) {
            int ok = register_on_application(env, app, "runtime-application");
            (*env)->DeleteLocalRef(env, app);
            if (ok > 0) return;
        }
    }
    __android_log_print(ANDROID_LOG_WARN, TAG, "JNI register failed: no Application with nativeAgentCommand/nativeModule (pkg=%s)", pkg ? pkg : "");
}

static const char* find_su(void) {
    static const char* sus[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/data/adb/ksu/bin/su", "/data/adb/magisk/su",
        "/data/adb/apd/bin/su", "/debug_ramdisk/su", NULL
    };
    for (int i = 0; sus[i]; i++) if (access(sus[i], X_OK) == 0) return sus[i];
    /* Some root managers expose su only through a directory already on PATH. */
    static char found[256];
    const char* path = getenv("PATH");
    if (!path || !*path) return NULL;
    const char* p = path;
    while (*p) {
        const char* e = strchr(p, ':');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n > 0 && n + 4 < sizeof(found)) {
            memcpy(found, p, n);
            memcpy(found + n, "/su", 4);
            if (access(found, X_OK) == 0) return found;
        }
        if (!e) break;
        p = e + 1;
    }
    return NULL;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    g_vm = vm;
    JNIEnv* env = NULL;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_VERSION_1_6;
    g_host_uid = (int)getuid();
    char cmdbuf[256] = {0};
    FILE* cf = fopen("/proc/self/cmdline", "r");
    if (cf) { size_t n = fread(cmdbuf, 1, sizeof(cmdbuf) - 1, cf); (void)n; fclose(cf); }
    char* colon = strchr(cmdbuf, ':'); if (colon) *colon = 0;
    /* Package-name agnostic roles: only the stock GG host needs LuaJ bridge
     * injection; every other host uses the LuaJava/native JNI path. */
    const char* role = "rlgg";
    if (strcmp(cmdbuf, "com.tprmc.l") == 0) role = "gg";

    char dir[256], helper[320], tmphelper[360], cmd[1200];
    snprintf(dir, sizeof(dir), "/data/user/0/%s/cache", cmdbuf);
    mkdir(dir, 0700);
    snprintf(helper, sizeof(helper), "%s/.ggx_server", dir);
    /* Never open the old helper path with O_TRUNC: if a root helper from a previous
     * install is still executing that inode, Linux returns ETXTBSY and the old binary
     * keeps serving the old mailbox forever. Write a fresh inode, then rename over the
     * path; new helper's kill_older_helpers() terminates the previous process. */
    snprintf(tmphelper, sizeof(tmphelper), "%s/.ggx_server.%d.tmp", dir, (int)getpid());
    unlink(tmphelper);
    int hf = open(tmphelper, O_CREAT | O_EXCL | O_WRONLY, 0700);
    if (hf < 0) { __android_log_print(ANDROID_LOG_ERROR, TAG, "open cache helper tmp failed errno=%d", errno); return JNI_VERSION_1_6; }
    size_t off = 0;
    while (off < ggx_helper_elf_len) {
        ssize_t w = write(hf, ggx_helper_elf + off, ggx_helper_elf_len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    if (off == ggx_helper_elf_len) (void)fsync(hf);
    close(hf);
    if (chmod(tmphelper, 0700) != 0) { __android_log_print(ANDROID_LOG_ERROR, TAG, "chmod helper tmp errno=%d", errno); unlink(tmphelper); return JNI_VERSION_1_6; }
    if (off != ggx_helper_elf_len) { __android_log_print(ANDROID_LOG_ERROR, TAG, "write helper short %zu/%u", off, ggx_helper_elf_len); unlink(tmphelper); return JNI_VERSION_1_6; }
    if (rename(tmphelper, helper) != 0) { __android_log_print(ANDROID_LOG_ERROR, TAG, "replace helper failed errno=%d", errno); unlink(tmphelper); return JNI_VERSION_1_6; }

    /* Android 10+ commonly refuses to execute an app_data_file inode even for
     * root (neverexec / SELinux).  MuMu allowed the old private-cache exec, but
     * real phones returned ERR:helper-socket.  Stage the same embedded ELF to
     * /data/local/tmp as root via an atomic rename (ETXTBSY-safe), then exec it.
     * Every stage writes .ggx_launch_status in the app cache; on failure jni_rpc
     * embeds that status in ERR:helper-socket so the Lua log is actionable. */
    snprintf(g_status_path, sizeof(g_status_path), "%s/.ggx_launch_status", dir);
    char stage[260], tmpstage[320], rootcmd[1900];
    snprintf(stage, sizeof(stage), "/data/local/tmp/.ggx_srv_%s_%d", role, g_host_uid);
    snprintf(tmpstage, sizeof(tmpstage), "%s.tmp.%d", stage, (int)getpid());
    snprintf(rootcmd, sizeof(rootcmd),
        "/system/bin/cp '%s' '%s' && /system/bin/chmod 0700 '%s' && /system/bin/mv -f '%s' '%s' && exec '%s' '%s' '%d' '%s' '%s'",
        helper, tmpstage, tmpstage, tmpstage, stage, stage, role, g_host_uid, stage, g_status_path);
    snprintf(cmd, sizeof(cmd), "exec '%s' %s %d '%s' '%s'", helper, role, g_host_uid, helper, g_status_path);
    const char* su = find_su();
    char uidstr[24]; snprintf(uidstr, sizeof(uidstr), "%d", g_host_uid);
    launch_status("init pid=%d uid=%d su=%s stage=%s", (int)getpid(), g_host_uid, su ? su : "none", stage);
    pid_t ch = fork();
    if (ch == 0) {
        setsid();
        if (su) {
            launch_status("trying root pid=%d su=%s", (int)getpid(), su);
            /* Different root managers accept different su argv forms.  Try the
             * standard Magisk/APatch form, mount-namespace form, and KernelSU
             * uid-0 form before giving up.  Each attempt stages atomically. */
            const char* variants[3] = {"-c", "-mm-c", "0-sh-c"};
            for (int vi = 0; vi < 3; ++vi) {
                pid_t root_try = fork();
                if (root_try == 0) {
                    if (vi == 0) execl(su, "su", "-c", rootcmd, (char*)0);
                    else if (vi == 1) execl(su, "su", "-mm", "-c", rootcmd, (char*)0);
                    else execl(su, "su", "0", "sh", "-c", rootcmd, (char*)0);
                    _exit(127);
                }
                if (root_try > 0) {
                    int st = 0;
                    while (waitpid(root_try, &st, 0) < 0 && errno == EINTR) {}
                    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) _exit(0);
                    launch_status("root attempt failed variant=%s su=%s waitstatus=%d", variants[vi], su, st);
                }
            }
        } else {
            /* Last attempt to let a shell discover a root-manager-provided su. */
            pid_t sh_try = fork();
            if (sh_try == 0) {
                execl("/system/bin/sh", "sh", "-c", rootcmd, (char*)0);
                _exit(127);
            }
            if (sh_try > 0) {
                int st = 0;
                while (waitpid(sh_try, &st, 0) < 0 && errno == EINTR) {}
                if (WIFEXITED(st) && WEXITSTATUS(st) == 0) _exit(0);
                launch_status("root attempt via PATH shell failed waitstatus=%d", st);
            }
        }
        /* Rootless/denied-root fallback.  This can serve the helper mailbox and
         * return a precise operation error; it cannot ptrace/inject another app. */
        launch_status("falling back to direct private helper uid=%d path=%s", g_host_uid, helper);
        execl(helper, helper, role, uidstr, helper, g_status_path, (char*)0);
        int exerr = errno;
        launch_status("direct private helper exec failed errno=%d (%s)", exerr, strerror(exerr));
        _exit(127);
    }
    __android_log_print(ANDROID_LOG_INFO, TAG,
        "launch role=%s pkg=%s uid=%d helper_bytes=%u su=%s mode=staged-root-fallback-uid stage=%s fork=%d mailbox=@ggx_%d",
        role, cmdbuf, g_host_uid, ggx_helper_elf_len, su ? su : "none", stage, (int)ch, g_host_uid);
    /* Framework lazy-load marker: set by GG Lua only after an UnsatisfiedLinkError.
     * Normal root/emulator loads never set it, so their legacy binding path is untouched. */
    {
        jclass sys = (*env)->FindClass(env, "java/lang/System");
        if (sys) {
            jmethodID gp = (*env)->GetStaticMethodID(env, sys, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;");
            jstring key = (*env)->NewStringUTF(env, "ggx.lazy");
            jstring val = (gp && key) ? (jstring)(*env)->CallStaticObjectMethod(env, sys, gp, key) : NULL;
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            if (val) { const char* vv = (*env)->GetStringUTFChars(env, val, NULL); if (vv) { g_lazy_host_load = (vv[0] == '1'); (*env)->ReleaseStringUTFChars(env, val, vv); } }
            if (key) (*env)->DeleteLocalRef(env, key);
            if (val) (*env)->DeleteLocalRef(env, val);
            (*env)->DeleteLocalRef(env, sys);
        } else if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }
    register_host_natives(env, cmdbuf);
    if (strcmp(role, "gg") == 0) start_lua_bridge(env);
    return JNI_VERSION_1_6;
}
