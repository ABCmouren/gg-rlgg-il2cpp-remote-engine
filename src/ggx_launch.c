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
#include "ggx_helper_bin.h"
#define TAG "GGXLaunch"

static const char* find_su(void) {
    static const char* sus[] = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/data/adb/ksu/bin/su", "/data/adb/magisk/su", NULL};
    for (int i = 0; sus[i]; i++) if (access(sus[i], X_OK) == 0) return sus[i];
    return NULL;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)vm; (void)reserved;
    char cmdbuf[256] = {0};
    FILE* cf = fopen("/proc/self/cmdline", "r");
    if (cf) { size_t n = fread(cmdbuf, 1, sizeof(cmdbuf) - 1, cf); (void)n; fclose(cf); }
    char* colon = strchr(cmdbuf, ':'); if (colon) *colon = 0;
    const char* role = "app";
    if (strcmp(cmdbuf, "com.tprmc.l") == 0) role = "gg";
    else if (strcmp(cmdbuf, "com.eec6e1e69aeee6f6") == 0) role = "rlgg";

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

    /* Run the helper directly from our private cache.  Its mailbox also lives there;
     * nothing is copied to /data/local/tmp and no lock file is created. */
    snprintf(cmd, sizeof(cmd), "exec '%s' %s '%s' '%s'", helper, role, dir, helper);
    const char* su = find_su();
    pid_t ch = fork();
    if (ch == 0) {
        if (su) execl(su, "su", "-c", cmd, (char*)0);
        else execlp("su", "su", "-c", cmd, (char*)0);
        _exit(127);
    }
    __android_log_print(ANDROID_LOG_INFO, TAG, "launch role=%s helper_bytes=%u su=%s fork=%d", role, ggx_helper_elf_len, su ? su : "PATH", (int)ch);
    return JNI_VERSION_1_6;
}
