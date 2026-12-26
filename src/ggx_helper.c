#define _GNU_SOURCE
#include <android/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/file.h>
#include <dirent.h>
#include <ctype.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>
#include <poll.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <sys/time.h>
#include <dlfcn.h>
#if defined(GGX_HAVE_GGHOOK)
#include "gghook_agent_bin.h"
#include <elf.h>
#include <sys/xattr.h>
#endif

#define TAG "GGXEngine"
static char g_role[8] = "gg";
static int g_host_uid = 0;
static char g_mailbox_dir[256] = {0};
static char g_launch_status_path[300] = {0};
static int g_mailbox_fd = -1;
static char g_helper_dir[256] = "";
#define GGX_SOCK_PREFIX_HELPER "ggx_"
#define GGX_SOCK_PREFIX_AGENT  "gghook_"

/* Abstract AF_UNIX sockets: no filesystem entry, no cache path, no package name
 * and no polling.  The root helper binds ggx_<host_uid>; each injected agent
 * binds gghook_<target_pid>. */
static int ggx_sock_name(char* path, socklen_t* plen, const char* prefix, int id) {
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    int n = snprintf(su.sun_path + 1, sizeof(su.sun_path) - 1, "%s%d", prefix, id);
    if (n <= 0 || n >= (int)sizeof(su.sun_path) - 1) return -1;
    memcpy(path, &su, offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
    *plen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
    return 0;
}

static int ggx_sock_connect(const char* prefix, int id, int timeout_ms) {
    char sa_buf[sizeof(struct sockaddr_un)];
    socklen_t slen = 0;
    if (ggx_sock_name(sa_buf, &slen, prefix, id) != 0) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr*)sa_buf, slen) != 0) { close(fd); return -1; }
    return fd;
}

static int ggx_sock_request_id(const char* prefix, int id, const char* cmd, char* out, int outcap, int timeout_ms) {
    if (outcap <= 0) return -1;
    out[0] = 0;
    int fd = ggx_sock_connect(prefix, id, timeout_ms);
    if (fd < 0) return -1;
    size_t cl = strlen(cmd);
    char* msg = (char*)malloc(cl + 2);
    if (!msg) { close(fd); return -1; }
    memcpy(msg, cmd, cl); msg[cl] = '\n'; msg[cl + 1] = 0;
    size_t off = 0, total = cl + 1;
    while (off < total) {
        ssize_t w = send(fd, msg + off, total - off, MSG_NOSIGNAL);
        if (w <= 0) { free(msg); close(fd); return -1; }
        off += (size_t)w;
    }
    free(msg);
    int used = 0;
    while (used < outcap - 1) {
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n <= 0) break;
        if (c == '\n') break;
        if (c != '\r') out[used++] = c;
    }
    out[used] = 0;
    close(fd);
    return used;
}

static int ggx_sock_listen_id(const char* prefix, int id) {
    char sa_buf[sizeof(struct sockaddr_un)];
    socklen_t slen = 0;
    if (ggx_sock_name(sa_buf, &slen, prefix, id) != 0) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr*)sa_buf, slen) != 0) { close(fd); return -1; }
    if (listen(fd, 32) != 0) { close(fd); return -1; }
    return fd;
}
#define GA_CI_MAX 262144
#define GA_SEEN_SZ (1u << 20)

typedef struct { uint64_t s, e; unsigned char r, w, iscan; } grng_t;
static grng_t g_rng[16384];
static int g_nrng = 0;
static int g_pid = 0;
static int g_fd = -1;
static int g_idx_ready = 0;
/* 0: scudo secondary / jemalloc heap; 1: every allocator mapping; 2: every plausible rw anonymous mapping.
 * Some phones/kernels do not expose scudo VMA names, so level 0 can legitimately find zero candidates. */
static int g_index_level = 0;
static int g_force_level = 0; /* optional test argument: gg 1 | gg 2 */
static int g_has_alloc_more = 0, g_has_generic = 0;
static int g_plan_regions = 0;
static double g_plan_mb = 0;
static double g_idx_ms = 0, g_maps_ms = 0, g_scan_ms = 0;
static volatile unsigned long g_looks = 0; static uint64_t g_maps_su = 0;
static uint64_t* g_seen = NULL;
typedef struct { uint64_t k; uint64_t ns_ptr; char nm[96]; } ci_t;
static ci_t* g_ci = NULL;
static int g_ci_n = 0, g_ci_cap = 0;

#define GA_PLAN_MAX 8192
static uint64_t g_alist[GA_PLAN_MAX][2];
static unsigned char g_acls[GA_PLAN_MAX]; /* 1 = fast allocator, 2 = additional allocator */
static int g_nal = 0;
static uint64_t g_glist[GA_PLAN_MAX][2];
static int g_ng = 0;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}

static int proc_cmdline_has_token(pid_t pid, const char* want) {
    char p[64], buf[2048];
    snprintf(p, sizeof(p), "/proc/%d/cmdline", (int)pid);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    size_t off = 0;
    while (off < (size_t)n) {
        size_t l = strnlen(buf + off, (size_t)n - off);
        if (l && strcmp(buf + off, want) == 0) return 1;
        off += l + 1;
    }
    return 0;
}

/* Recognize helpers launched from either the current /data/local/tmp stage or
 * the legacy app-private cache path.  A staged root helper must evict a stale
 * helper of the same host UID even though their argv paths differ; otherwise
 * the old inode keeps the abstract socket or the flock and the new launcher
 * appears dead.  argv layout after exec is: helper_path role host_uid helper_path. */
static int proc_is_older_helper_of_uid(int pid, const char* role, int host_uid) {
    char p[64], buf[1024];
    snprintf(p, sizeof(p), "/proc/%d/cmdline", pid);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    /* Native argv: helper_path role uid helper_path.
     * Houdini-translated argv on MuMu: /system/bin/houdini64 helper_path
     * helper_path role uid helper_path.  Locate the role/uid pair anywhere and
     * require a helper-path token before it, rather than assuming fixed indices. */
    const char* toks[16];
    int nt = 0;
    size_t off = 0;
    while (off < (size_t)n && nt < 16) {
        const char* t = buf + off;
        size_t l = strnlen(t, (size_t)n - off);
        if (l == 0) break;
        toks[nt++] = t;
        off += l + 1;
    }
    for (int i = 0; i + 1 < nt; ++i) {
        if (strcmp(toks[i], role) != 0 || atoi(toks[i + 1]) != host_uid) continue;
        for (int j = 0; j < i; ++j) {
            if (strstr(toks[j], "/.ggx_srv_") != NULL || strstr(toks[j], "/.ggx_server") != NULL) return 1;
        }
    }
    return 0;
}

/* The launcher overwrites the executable on disk and starts a fresh helper.
 * A previous helper keeps its old mapping and the flock, so terminate the older
 * same-role process before taking the lock. Match exact argv tokens only: su/sh
 * command strings contain the path but not as a separate token. */
static void kill_older_helpers(const char* role, const char* selfpath) {
    char legacy[160];
    snprintf(legacy, sizeof(legacy), "/data/local/tmp/.ggx_srv_%s", role);
    int me = (int)getpid(), pa = (int)getppid();
    for (int pass = 0; pass < 2; pass++) {
        DIR* d = opendir("/proc");
        if (d) {
            struct dirent* de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
                int pid = atoi(de->d_name);
                if (pid <= 1 || pid == me || pid == pa) continue;
                if (proc_cmdline_has_token((pid_t)pid, selfpath) ||
                    proc_cmdline_has_token((pid_t)pid, legacy) ||
                    proc_is_older_helper_of_uid(pid, role, g_host_uid)) kill(pid, pass == 0 ? SIGTERM : SIGKILL);
            }
            closedir(d);
        }
        if (pass == 0) usleep(200000);
    }
}

/* Remove files left by older v82/v83 builds outside the app sandbox.  Never
 * delete a test helper that is currently being executed from /data/local/tmp. */
static void cleanup_legacy_files(const char* role, const char* selfpath) {
    char p[320];
    const char* sfx = strcmp(role, "gg") == 0 ? "_gg" : (strcmp(role, "rlgg") == 0 ? "_rlgg" : "");
    snprintf(p, sizeof(p), "/sdcard/.ggx_req%s", sfx); unlink(p);
    snprintf(p, sizeof(p), "/sdcard/.ggx_resp%s", sfx); unlink(p);
    snprintf(p, sizeof(p), "/sdcard/.ggx_resp%s.tmp", sfx); unlink(p);
    if (strcmp(role, "gg") == 0) unlink("/sdcard/il2cpp_engine_remote_result.txt");
    if (strncmp(selfpath, "/data/local/tmp/", 16) != 0) {
        DIR* d = opendir("/data/local/tmp");
        if (d) {
            struct dirent* de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, ".ggx_", 5) != 0) continue;
                snprintf(p, sizeof(p), "/data/local/tmp/%s", de->d_name);
                unlink(p);
            }
            closedir(d);
        }
    }
}

static int rm(uint64_t addr, void* buf, size_t len) {
    if (g_fd < 0 || !buf || len == 0) return -1;
    ssize_t n = pread(g_fd, buf, len, (off_t)addr);
    return n == (ssize_t)len ? 0 : -1;
}
static int wm(uint64_t addr, const void* buf, size_t len) {
    if (g_fd < 0 || !buf || len == 0) return -1;
    ssize_t n = pwrite(g_fd, buf, len, (off_t)addr);
    return n == (ssize_t)len ? 0 : -1;
}

static int ga_mapped(uint64_t addr, size_t len) {
    uint64_t en = addr + (uint64_t)len;
    if (en < addr) return 0;
    int lo = 0, hi = g_nrng - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (en <= g_rng[mid].s) hi = mid - 1;
        else if (addr >= g_rng[mid].e) lo = mid + 1;
        else return addr >= g_rng[mid].s && en <= g_rng[mid].e;
    }
    return 0;
}
static int range_ok(uint64_t addr, int len, int write) {
    if (addr < 0x10000ULL || len <= 0) return 0;
    uint64_t en = addr + (uint64_t)len;
    int lo = 0, hi = g_nrng - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (en <= g_rng[mid].s) hi = mid - 1;
        else if (addr >= g_rng[mid].e) lo = mid + 1;
        else return addr >= g_rng[mid].s && en <= g_rng[mid].e && g_rng[mid].r && (!write || g_rng[mid].w);
    }
    return 0;
}

#define BMAP_BITS 18
#define BMAP_CAP (1u << BMAP_BITS)
static uint64_t* g_bmap = NULL;
static int bmap_build(uint64_t (*ranges)[2], int nr) {
    if (!g_bmap) {
        g_bmap = (uint64_t*)mmap(NULL, BMAP_CAP * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_bmap == MAP_FAILED) { g_bmap = NULL; return -1; }
    } else memset(g_bmap, 0, BMAP_CAP * sizeof(uint64_t));
    for (int i = 0; i < nr; i++) {
        uint64_t p0 = ranges[i][0] >> 16;
        uint64_t p1 = (ranges[i][1] - 1) >> 16;
        for (uint64_t pg = p0; pg <= p1; pg++) {
            uint64_t key = pg + 1;
            unsigned h = (unsigned)(((key * 11400714819323198485ULL) >> (64 - BMAP_BITS)));
            while (g_bmap[h]) { if (g_bmap[h] == key) break; h = (h + 1) & (BMAP_CAP - 1); }
            if (!g_bmap[h]) g_bmap[h] = key;
            if (p1 == (uint64_t)-1) break;
        }
    }
    return 0;
}
static inline int block_mapped(uint64_t addr) {
    if (!g_bmap) return 0;
    uint64_t key = (addr >> 16) + 1;
    unsigned h = (unsigned)(((key * 11400714819323198485ULL) >> (64 - BMAP_BITS)));
    while (g_bmap[h]) { if (g_bmap[h] == key) return 1; h = (h + 1) & (BMAP_CAP - 1); }
    return 0;
}

static int rstr(uint64_t addr, char* out, size_t cap) {
    if (!out || cap < 2 || addr == 0) return -1;
    char tmp[256];
    size_t want = cap - 1;
    if (want > sizeof(tmp)) want = sizeof(tmp);
    ssize_t n = pread(g_fd, tmp, want, (off_t)addr);
    if (n <= 0) return -1;
    size_t k = 0;
    for (; k < (size_t)n; k++) {
        unsigned char c = (unsigned char)tmp[k];
        if (c == 0) { out[k] = 0; return (int)k; }
        if (c < 0x20 || c > 0x7e) return -1;
        if (k + 1 >= cap) return -1;
        out[k] = (char)c;
    }
    return -1;
}

/* 一次 pread 读完整 Il2CppClass 头，只读 name 不读 namespace；namespace 在 CLASS 查询时按需读。 */
static int inspect_class(uint64_t k, ci_t* out) {
    __sync_fetch_and_add(&g_looks, 1UL);
    unsigned char hdr[0xb0];
    if (pread(g_fd, hdr, 0xa8, (off_t)k) != 0xa8) return 0;
    uint64_t nm = 0, ns = 0, fp = 0;
    uint32_t bits = 0;
    memcpy(&nm, hdr + 0x10, 8);
    memcpy(&ns, hdr + 0x18, 8);
    memcpy(&bits, hdr + 0x28, 4);
    memcpy(&fp, hdr + 0x80, 8);
    if (!nm) return 0;
    int typ = (bits >> 16) & 0xff;
    if (typ < 1 || typ > 0x30) return 0;
    /* nm 用 pread 直接读：未映射会失败；ns/fp 在真正查询字段时再校验。 */
    (void)ns; (void)fp;
    char name[96];
    if (rstr(nm, name, sizeof(name)) <= 0) return 0;
    if (out) { out->k = k; out->ns_ptr = ns; strcpy(out->nm, name); }
    return 1;
}

static void ci_add_entry(const ci_t* e) {
    if (!g_seen || g_ci_n >= GA_CI_MAX) return;
    uint64_t k = e->k;
    uint64_t h = (k >> 4) * 11400714819323198485ULL;
    unsigned idx = (unsigned)(h >> (64 - 20));
    while (g_seen[idx]) {
        if (g_seen[idx] == k) return;
        idx = (idx + 1) & (GA_SEEN_SZ - 1);
    }
    if (g_ci_n >= g_ci_cap) {
        int nc = g_ci_cap ? g_ci_cap * 2 : 4096;
        if (nc > GA_CI_MAX) nc = GA_CI_MAX;
        ci_t* ne = (ci_t*)realloc(g_ci, (size_t)nc * sizeof(ci_t));
        if (!ne) return;
        g_ci = ne;
        g_ci_cap = nc;
    }
    g_seen[idx] = k;
    g_ci[g_ci_n++] = *e;
}

static int try_add(uint64_t k) {
    ci_t e;
    if (!inspect_class(k, &e)) return 0;
    ci_add_entry(&e);
    return 1;
}

static int add_run(uint64_t* q, int n) {
    if (n < 16) return 0;
    int ok = 0;
    for (int i = 0; i < 4 && i < n; i++) if (try_add(q[i])) ok++;
    if (!ok) return 0;
    for (int i = 4; i < n; i++) try_add(q[i]);
    return 1;
}

static int load_maps(int pid, uint64_t (*scan)[2], int* nscan, int maxscan) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    g_maps_su = 0;
    if (!f) return -1;
    g_nrng = 0;
    *nscan = 0;
    g_nal = 0;
    g_ng = 0;
    g_has_alloc_more = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        char pm[16] = {0};
        int offn = 0;
        if (sscanf(line, "%llx-%llx %15s %*s %*s %*s %n", &a, &b, pm, &offn) < 2) continue;
        if (pm[0] != 'r') continue;
        if (g_nrng >= (int)(sizeof(g_rng) / sizeof(g_rng[0]))) break;
        int rw = (pm[1] == 'w');
        int nox = rw && pm[2] != 'x' && (b > a);
        g_rng[g_nrng].s = a;
        g_rng[g_nrng].e = b;
        g_rng[g_nrng].r = 1;
        g_rng[g_nrng].w = (unsigned char)rw;
        g_rng[g_nrng].iscan = 0;
        g_nrng++;
        const char* mp = (offn > 0 && offn < (int)sizeof(line)) ? line + offn : "";
        char pbuf[256];
        size_t pl = strcspn(mp, "\r\n");
        if (pl >= sizeof(pbuf)) pl = sizeof(pbuf) - 1;
        memcpy(pbuf, mp, pl); pbuf[pl] = 0;
        int bad = strstr(pbuf, "dalvik") != NULL || strstr(pbuf, "cfi shadow") != NULL ||
                  strstr(pbuf, "[anon:Mem_") != NULL || strstr(pbuf, "thread signal stack") != NULL ||
                  strstr(pbuf, "[guard") != NULL || strstr(pbuf, "[anon:cfi") != NULL ||
                  strstr(pbuf, "[stack") != NULL;
        int anon = (pbuf[0] == 0 || pbuf[0] == '[');
        /* FINDINST: private, writable, non-executable anonymous memory only.  This drops
         * shared JIT/ashmem buffers, APK resource mappings and Houdini translation arenas. */
        g_rng[g_nrng - 1].iscan = (unsigned char)(nox && pm[3] == 'p' && anon && !bad);
        int issec = strstr(pbuf, "scudo:secondary") != NULL;
        int ismalloc = strstr(pbuf, "malloc") != NULL || strstr(pbuf, "jemalloc") != NULL;
        int isheap = strstr(pbuf, "[heap]") != NULL;
        int ispri = strstr(pbuf, "scudo:primary") != NULL;
        int issmall = strstr(pbuf, "bionic_alloc_small_objects") != NULL;
#ifdef GGX_TEST_NO_FAST
        /* Test-only build: pretend the kernel exposes no scudo/malloc VMA names. */
        int fast = 0;
        int more = 0;
#else
        int fast = nox && (issec || ismalloc || isheap);
        int more = nox && (ispri || issmall);
#endif
        if (fast || more) {
            if (g_nal < GA_PLAN_MAX) {
                g_alist[g_nal][0] = a; g_alist[g_nal][1] = b;
                g_acls[g_nal] = fast ? 1 : 2;
                g_nal++;
            }
            if (more) g_has_alloc_more = 1;
        } else if (nox && b > a) {
            /* Unknown allocator / kernel with no VMA names: keep all anonymous rw non-exec mappings.
             * Exclude known ART/Houdini/guard cages and very large reservations. */
            uint64_t sz = b - a;
            if (!bad && anon && sz >= 4096 && sz <= 512ULL * 1024 * 1024 && g_ng < GA_PLAN_MAX) {
                g_glist[g_ng][0] = a; g_glist[g_ng][1] = b;
                g_ng++;
            }
        }
    }
    fclose(f);
    g_has_generic = (g_ng > 0);
    uint64_t bytes = 0;
    for (int i = 0; i < g_nal && *nscan < maxscan; i++) {
        if (g_index_level == 0 && g_acls[i] != 1) continue;
        scan[*nscan][0] = g_alist[i][0]; scan[*nscan][1] = g_alist[i][1];
        bytes += g_alist[i][1] - g_alist[i][0];
        (*nscan)++;
    }
    if (g_index_level >= 2) {
        for (int i = 0; i < g_ng && *nscan < maxscan; i++) {
            scan[*nscan][0] = g_glist[i][0]; scan[*nscan][1] = g_glist[i][1];
            bytes += g_glist[i][1] - g_glist[i][0];
            (*nscan)++;
        }
    }
    g_plan_regions = *nscan;
    g_plan_mb = (double)bytes / 1048576.0;
    return g_nrng > 0 ? 0 : -1;
}

typedef struct { uint64_t* list; int start, end; ci_t* out; int out_n, out_cap; } vjob_t;
static void* validate_worker(void* arg) {
    vjob_t* j = (vjob_t*)arg;
    j->out_cap = j->end - j->start;
    if (j->out_cap < 1) j->out_cap = 1;
    j->out = (ci_t*)malloc((size_t)j->out_cap * sizeof(ci_t));
    j->out_n = 0;
    if (!j->out) return NULL;
    for (int i = j->start; i < j->end; i++) {
        ci_t e;
        if (inspect_class(j->list[i], &e)) j->out[j->out_n++] = e;
    }
    return NULL;
}

typedef struct { int start, len, active; } run_t;
typedef struct { run_t* runs; int start, end; } rjob_t;
static uint64_t* g_scan_pool = NULL;
static void* run_filter_worker(void* arg) {
    rjob_t* j = (rjob_t*)arg;
    for (int i = j->start; i < j->end; i++) {
        run_t* r = &j->runs[i];
        int ok = 0;
        for (int k = 0; k < 4 && k < r->len; k++) {
            ci_t e;
            if (inspect_class(g_scan_pool[r->start + k], &e)) { ok = 1; break; }
        }
        r->active = ok;
    }
    return NULL;
}

static int pool_push(uint64_t** pool, int* n, int* cap, uint64_t v) {
    if (*n >= *cap) {
        int nc = *cap ? *cap * 2 : 4096;
        uint64_t* np = (uint64_t*)realloc(*pool, (size_t)nc * sizeof(uint64_t));
        if (!np) return -1;
        *pool = np; *cap = nc;
    }
    (*pool)[(*n)++] = v;
    return 0;
}
static int run_push(run_t** runs, int* n, int* cap, run_t r) {
    if (*n >= *cap) {
        int nc = *cap ? *cap * 2 : 1024;
        run_t* nr = (run_t*)realloc(*runs, (size_t)nc * sizeof(run_t));
        if (!nr) return -1;
        *runs = nr; *cap = nc;
    }
    (*runs)[(*n)++] = r;
    return 0;
}

typedef struct {
    uint64_t (*scan)[2];
    int nscan;
    uint64_t* pool; int pool_n, pool_cap;
    run_t* runs; int nruns, run_cap;
} sjob_t;

static void scan_region(sjob_t* j, uint64_t s, uint64_t e) {
    const size_t CHUNK = 4 * 1024 * 1024;
    unsigned char* buf = (unsigned char*)malloc(CHUNK);
    if (!buf) return;
    uint64_t pending[64];
    int pn = 0, active = 0;
    uint64_t addr = s;
    while (addr + 8 <= e) {
        uint64_t want = e - addr;
        if (want > CHUNK) want = CHUNK;
        want &= ~7ULL;
        if (!want) break;
        ssize_t got = pread(g_fd, buf, (size_t)want, (off_t)addr);
        if (got <= 0) break;
        size_t nq = (size_t)got / 8;
        for (size_t i = 0; i < nq; i++) {
            uint64_t v;
            memcpy(&v, buf + i * 8, 8);
            int cand = (v >= 0x1000000000ULL && v < 0x800000000000ULL && !(v & 7));
            if (cand) {
                if (active) {
                    if (pool_push(&j->pool, &j->pool_n, &j->pool_cap, v) == 0) j->runs[j->nruns - 1].len++;
                    else { active = 0; pn = 0; }
                } else {
                    pending[pn++] = v;
                    int thresh = g_index_level ? 16 : 64;
                    if (pn == thresh) {
                        int st = j->pool_n;
                        for (int k = 0; k < thresh; k++) if (pool_push(&j->pool, &j->pool_n, &j->pool_cap, pending[k]) != 0) break;
                        run_t rr = { st, j->pool_n - st, 0 };
                        run_push(&j->runs, &j->nruns, &j->run_cap, rr);
                        pn = 0;
                        active = 1;
                    }
                }
            } else {
                active = 0;
                pn = 0;
            }
        }
        addr += (uint64_t)got;
        if ((size_t)got < (size_t)want) break;
    }
    free(buf);
}

static volatile int g_scan_next = 0;
static void* scan_worker(void* arg) {
    sjob_t* j = (sjob_t*)arg;
    for (;;) {
        int r = __sync_fetch_and_add(&g_scan_next, 1);
        if (r >= j->nscan) break;
        scan_region(j, j->scan[r][0], j->scan[r][1]);
    }
    return NULL;
}

static int build_index(void) {
    if (g_idx_ready) return 0;
    double t0 = now_ms();
    uint64_t (*scan)[2] = (uint64_t (*)[2])malloc(sizeof(uint64_t) * 2 * 2048);
    if (!scan) return -1;
    int nscan = 0;
    if (load_maps(g_pid, scan, &nscan, 2048) != 0) { free(scan); return -1; }
    double t_maps = now_ms();
    if (!g_seen) {
        g_seen = (uint64_t*)mmap(NULL, GA_SEEN_SZ * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_seen == MAP_FAILED) { g_seen = NULL; free(scan); return -1; }
    } else {
        memset(g_seen, 0, GA_SEEN_SZ * sizeof(uint64_t));
    }
    g_ci_n = 0;
    g_looks = 0;

    int nt = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (nt < 1) nt = 1;
    if (nt > 4) nt = 4;
    if (nscan < 8) nt = 1;

    sjob_t jobs[8];
    pthread_t sth[8];
    int made = 0;
    for (int j = 0; j < nt; j++) {
        memset(&jobs[j], 0, sizeof(sjob_t));
        jobs[j].scan = scan;
        jobs[j].nscan = nscan;
    }
    g_scan_next = 0;
    if (nt > 1) {
        for (int j = 0; j < nt; j++) if (pthread_create(&sth[j], NULL, scan_worker, &jobs[j]) == 0) made++;
        for (int j = 0; j < made; j++) pthread_join(sth[j], NULL);
    } else {
        made = 1;
        scan_worker(&jobs[0]);
    }
    /* 共享取任务保证每个 scudo 区域只扫一次。若创建线程数量不足，直接在主线程补取剩余区域。 */
    if (nt > 1 && g_scan_next < nscan) scan_worker(&jobs[0]);
    double t_loop = now_ms();

    int pool_n = 0, nruns = 0;
    for (int j = 0; j < nt; j++) { pool_n += jobs[j].pool_n; nruns += jobs[j].nruns; }
    uint64_t* pool = pool_n ? (uint64_t*)malloc((size_t)pool_n * sizeof(uint64_t)) : NULL;
    run_t* runs = nruns ? (run_t*)malloc((size_t)nruns * sizeof(run_t)) : NULL;
    int pool_off = 0, run_off = 0;
    for (int j = 0; j < nt; j++) {
        sjob_t* jb = &jobs[j];
        if (pool && jb->pool_n) memcpy(pool + pool_off, jb->pool, (size_t)jb->pool_n * sizeof(uint64_t));
        if (runs) for (int k = 0; k < jb->nruns; k++) {
            run_t rr = jb->runs[k]; rr.start += pool_off; runs[run_off++] = rr;
        }
        pool_off += jb->pool_n;
        if (jb->pool) free(jb->pool);
        if (jb->runs) free(jb->runs);
    }
    free(scan);

    int active_runs = 0, active_vals = 0;
    /* 阶段 A：并行检查每个 >=16 的连续指针段的前 4 个，判断它是否像类指针数组 */
    if (nruns > 0 && runs) {
        g_scan_pool = pool;
        if (nt <= 1 || nruns < 32) {
            rjob_t one = { runs, 0, nruns };
            run_filter_worker(&one);
        } else {
            rjob_t rjobs[8]; pthread_t ths[8]; int rmade = 0;
            for (int j = 0; j < nt; j++) {
                rjobs[j].runs = runs;
                rjobs[j].start = (int)((long long)nruns * j / nt);
                rjobs[j].end = (int)((long long)nruns * (j + 1) / nt);
                if (pthread_create(&ths[j], NULL, run_filter_worker, &rjobs[j]) == 0) rmade++;
            }
            for (int j = 0; j < rmade; j++) pthread_join(ths[j], NULL);
        }
        for (int i = 0; i < nruns; i++) if (runs[i].active) { active_runs++; active_vals += runs[i].len; }
    }
    double t_stageA = now_ms();

    /* 阶段 B：把 active 段的全部值并行做类名校验并加入索引 */
    if (active_vals > 0) {
        uint64_t* ap = (uint64_t*)malloc((size_t)active_vals * sizeof(uint64_t));
        if (ap) {
            int apn = 0;
            for (int i = 0; i < nruns; i++) if (runs[i].active) {
                memcpy(ap + apn, pool + runs[i].start, (size_t)runs[i].len * sizeof(uint64_t));
                apn += runs[i].len;
            }
            if (nt <= 1 || apn < 1024) {
                for (int i = 0; i < apn; i++) try_add(ap[i]);
            } else {
                vjob_t vjobs[8]; pthread_t vths[8]; int vmade = 0;
                for (int j = 0; j < nt; j++) {
                    vjobs[j].list = ap;
                    vjobs[j].start = (int)((long long)apn * j / nt);
                    vjobs[j].end = (int)((long long)apn * (j + 1) / nt);
                    vjobs[j].out = NULL; vjobs[j].out_n = vjobs[j].out_cap = 0;
                    if (pthread_create(&vths[j], NULL, validate_worker, &vjobs[j]) == 0) vmade++;
                    else vjobs[j].out_n = 0;
                }
                for (int j = 0; j < vmade; j++) pthread_join(vths[j], NULL);
                for (int j = 0; j < nt; j++) for (int i = 0; i < vjobs[j].out_n; i++) ci_add_entry(&vjobs[j].out[i]);
                for (int j = 0; j < nt; j++) if (vjobs[j].out) free(vjobs[j].out);
            }
            free(ap);
        }
    }
    if (pool) free(pool);
    if (runs) free(runs);
    double t1 = now_ms();
    g_maps_ms = t_maps - t0;
    g_scan_ms = t1 - t_maps;
    g_idx_ms = t1 - t0;
    g_idx_ready = 1;
    double loop_ms = t_loop - t_maps, stageA_ms = t_stageA - t_loop, stageB_ms = t1 - t_stageA;
    __android_log_print(ANDROID_LOG_INFO, TAG, "index pid=%d idx=%d ms=%.1f maps=%.1f scan=%.1f loop=%.1f stageA=%.1f stageB=%.1f su=%llu looks=%lu pool=%d runs=%d active_runs=%d active_vals=%d threads=%d made=%d lvl=%d regions=%d mb=%.1f allocMore=%d generic=%d", g_pid, g_ci_n, g_idx_ms, g_maps_ms, g_scan_ms, loop_ms, stageA_ms, stageB_ms, (unsigned long long)g_maps_su, (unsigned long)g_looks, pool_n, nruns, active_runs, active_vals, nt, made, g_index_level, g_plan_regions, g_plan_mb, g_has_alloc_more, g_has_generic);
    return 0;
}

static int ensure_target(int pid, char* err, size_t errcap) {
    if (pid <= 0) { snprintf(err, errcap, "ERR:bad-pid"); return -1; }
    if (g_pid != pid) {
        g_pid = pid;
        if (g_fd >= 0) close(g_fd);
        g_fd = -1;
        g_idx_ready = 0;
        g_index_level = g_force_level;
        g_has_alloc_more = 0;
        g_has_generic = 0;
        g_ci_n = 0;
        g_nrng = 0;
        if (g_ci) { free(g_ci); g_ci = NULL; g_ci_cap = 0; }
    }
    if (g_fd < 0) {
        char mp[64];
        snprintf(mp, sizeof(mp), "/proc/%d/mem", pid);
        int fd = open(mp, O_RDWR);
        if (fd < 0) { snprintf(err, errcap, "ERR:open-mem errno=%d", errno); return -1; }
        g_fd = fd;
    }
    if (!g_idx_ready) {
        if (build_index() != 0) { snprintf(err, errcap, "ERR:maps-or-index errno=%d", errno); return -1; }
    }
    return 0;
}

static int resolve_pid(const char* arg) {
    if (!arg || !*arg) return -1;
    int alldig = 1;
    for (const char* p = arg; *p; p++) if (*p < '0' || *p > '9') { alldig = 0; break; }
    if (alldig) return atoi(arg);
    DIR* d = opendir("/proc");
    if (!d) return -1;
    struct dirent* de;
    int found = -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        char cp[64], buf[256];
        snprintf(cp, sizeof(cp), "/proc/%s/cmdline", de->d_name);
        int fd = open(cp, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        if (strcmp(buf, arg) == 0) { found = atoi(de->d_name); break; }
    }
    closedir(d);
    return found;
}

static uint64_t find_class(const char* ns, const char* name) {
    int want_ns = (ns && *ns && strcmp(ns, "-") != 0);
    for (int i = 0; i < g_ci_n; i++) {
        if (strcmp(g_ci[i].nm, name) != 0) continue;
        if (!want_ns) return g_ci[i].k;
        if (g_ci[i].ns_ptr) {
            char nbuf[96];
            if (rstr(g_ci[i].ns_ptr, nbuf, sizeof(nbuf)) == 0 && strcmp(nbuf, ns) == 0) return g_ci[i].k;
        }
    }
    return 0;
}

static int get_fp(uint64_t k, uint64_t* fp) {
    uint64_t v = 0;
    if (rm(k + 0x80, &v, 8) != 0) return -1;
    *fp = v;
    return 0;
}
static int read_field(uint64_t k, uint64_t fp, int i, uint64_t* namep, uint64_t* typep, size_t* off) {
    if (!fp || i < 0 || i >= 8192) return 0;
    uint64_t e[4];
    if (rm(fp + (uint64_t)i * 32, e, 32) != 0) return 0;
    if (e[2] != k) return 0;
    if (namep) *namep = e[0];
    if (typep) *typep = e[1];
    if (off) *off = (size_t)(uint32_t)e[3];
    return 1;
}
static int find_field(uint64_t k, const char* name, uint64_t* desc, uint64_t* typep, size_t* off) {
    uint64_t fp = 0;
    if (get_fp(k, &fp) != 0 || !fp) return 0;
    for (int i = 0; i < 8192; i++) {
        uint64_t np = 0, tp = 0;
        size_t of = 0;
        if (!read_field(k, fp, i, &np, &tp, &of)) break;
        char nm[160];
        if (rstr(np, nm, sizeof(nm)) <= 0) continue;
        if (strcmp(nm, name) == 0) {
            if (desc) *desc = fp + (uint64_t)i * 32;
            if (typep) *typep = tp;
            if (off) *off = of;
            return 1;
        }
    }
    return 0;
}
static int ga_kind(uint64_t tp) {
    if (!tp) return -1;
    uint32_t bits = 0;
    if (rm(tp + 8, &bits, 4) != 0) return -1;
    return (int)((bits >> 16) & 0xff);
}
static int kind_size(int k) {
    switch (k) {
        case 2: case 4: case 5: return 1;
        case 3: case 6: case 7: return 2;
        case 8: case 9: case 12: return 4;
        case 10: case 11: case 13: case 14: case 15: case 18: case 20:
        case 21: case 24: case 25: case 27: case 28: case 29: case 30: return 8;
        default: return -1;
    }
}
static const char* kind_name(int k) {
    switch (k) {
        case 1: return "void"; case 2: return "bool"; case 3: return "char";
        case 4: return "sbyte"; case 5: return "byte"; case 6: return "short";
        case 7: return "ushort"; case 8: return "int"; case 9: return "uint";
        case 10: return "long"; case 11: return "ulong"; case 12: return "float";
        case 13: return "double"; case 14: return "string"; case 15: return "ptr";
        case 17: return "valuetype"; case 18: return "class"; case 19: return "var";
        case 20: return "array"; case 21: return "genericinst"; case 24: return "intptr";
        case 25: return "uintptr"; case 27: return "fnptr"; case 28: return "object";
        case 29: return "szarray"; case 30: return "mvar"; default: return "other";
    }
}
static void fmt_value(int k, const unsigned char* r, char* out, size_t cap) {
    if (k == 2) { snprintf(out, cap, "%s", r[0] ? "true" : "false"); return; }
    if (k == 3) { uint16_t v; memcpy(&v, r, 2); snprintf(out, cap, "%u", (unsigned)v); return; }
    if (k == 4 || k == 5) { snprintf(out, cap, "%d", (int)(signed char)r[0]); return; }
    if (k == 6 || k == 7) { int16_t v; memcpy(&v, r, 2); snprintf(out, cap, "%d", (int)v); return; }
    if (k == 8 || k == 9) { int32_t v; memcpy(&v, r, 4); if (k == 8) snprintf(out, cap, "%d", (int)v); else snprintf(out, cap, "%u", (unsigned)v); return; }
    if (k == 10 || k == 11) { int64_t v; memcpy(&v, r, 8); if (k == 10) snprintf(out, cap, "%lld", (long long)v); else snprintf(out, cap, "%llu", (unsigned long long)v); return; }
    if (k == 12) { float v; memcpy(&v, r, 4); snprintf(out, cap, "%.7g", (double)v); return; }
    if (k == 13) { double v; memcpy(&v, r, 8); snprintf(out, cap, "%.12g", v); return; }
    uint64_t v = 0; memcpy(&v, r, 8); snprintf(out, cap, "0x%llx", (unsigned long long)v);
}

static int fields_json(uint64_t k, char* out, size_t cap) {
    uint64_t fp = 0;
    if (get_fp(k, &fp) != 0 || !fp) return -1;
    size_t used = 0;
    if (cap < 4) return -1;
    out[used++] = '[';
    int n = 0;
    for (int i = 0; i < 8192; i++) {
        uint64_t np = 0, tp = 0;
        size_t of = 0;
        if (!read_field(k, fp, i, &np, &tp, &of)) break;
        char nm[160] = {0};
        if (rstr(np, nm, sizeof(nm)) < 0) nm[0] = 0;
        int kd = ga_kind(tp);
        const char* tn = kind_name(kd);
        char ent[512];
        uint64_t desc = fp + (uint64_t)i * 32;
        int w = snprintf(ent, sizeof(ent), "%s{\"name\":\"%s\",\"offset\":%zu,\"desc\":\"0x%llx\",\"type\":\"%s\"}",
                         n ? "," : "", nm, of, (unsigned long long)desc, tn ? tn : "");
        if (w < 0 || (size_t)w >= sizeof(ent) || used + (size_t)w + 2 >= cap) break;
        memcpy(out + used, ent, (size_t)w);
        used += (size_t)w;
        n++;
    }
    out[used++] = ']';
    out[used] = 0;
    return n;
}
static int search_json(uint64_t k, const char* needle, char* out, size_t cap) {
    uint64_t fp = 0;
    if (get_fp(k, &fp) != 0 || !fp) return -1;
    size_t used = 0;
    if (cap < 4) return -1;
    out[used++] = '[';
    int n = 0;
    for (int i = 0; i < 8192; i++) {
        uint64_t np = 0, tp = 0;
        size_t of = 0;
        if (!read_field(k, fp, i, &np, &tp, &of)) break;
        char nm[160] = {0};
        if (rstr(np, nm, sizeof(nm)) < 0) continue;
        if (strstr(nm, needle) == NULL) continue;
        int kd = ga_kind(tp);
        const char* tn = kind_name(kd);
        char ent[512];
        uint64_t desc = fp + (uint64_t)i * 32;
        int w = snprintf(ent, sizeof(ent), "%s{\"name\":\"%s\",\"offset\":%zu,\"desc\":\"0x%llx\",\"type\":\"%s\"}",
                         n ? "," : "", nm, of, (unsigned long long)desc, tn ? tn : "");
        if (w < 0 || (size_t)w >= sizeof(ent) || used + (size_t)w + 2 >= cap) break;
        memcpy(out + used, ent, (size_t)w);
        used += (size_t)w;
        n++;
    }
    out[used++] = ']';
    out[used] = 0;
    return n;
}

typedef struct {
    uint64_t klass;
    int max;
    int total, stop, next;
    int aligned, aligned_goal;
    unsigned long long bytes;
    int regions;
    uint64_t* hits;
} findctx_t;
static findctx_t g_find;
static double g_find_mb = 0;
static int g_find_regions = 0;

static inline void find_scan_buf(const unsigned char* buf, size_t got, uint64_t base) {
    size_t nq = got / 8;
    for (size_t i = 0; i < nq; i++) {
        if ((i & 255) == 0 && __atomic_load_n(&g_find.stop, __ATOMIC_RELAXED)) return;
        uint64_t v;
        memcpy(&v, buf + i * 8, 8);
        if (v == g_find.klass) {
            int pos = __atomic_fetch_add(&g_find.total, 1, __ATOMIC_RELAXED);
            uint64_t ha = base + (uint64_t)i * 8;
            if (pos < g_find.max) g_find.hits[pos] = ha;
            if (g_find.aligned_goal && (ha & 0xfffULL) == 0) {
                int af = __atomic_fetch_add(&g_find.aligned, 1, __ATOMIC_RELAXED) + 1;
                if (af >= g_find.aligned_goal) {
                    __atomic_store_n(&g_find.stop, 1, __ATOMIC_RELAXED);
                    return;
                }
            }
            if (pos + 1 >= g_find.max) {
                __atomic_store_n(&g_find.stop, 1, __ATOMIC_RELAXED);
                return;
            }
        }
    }
}

static void* find_worker(void* unused) {
    (void)unused;
    const size_t CHUNK = 4 * 1024 * 1024;
    unsigned char* buf = (unsigned char*)malloc(CHUNK);
    if (!buf) return NULL;
    for (;;) {
        if (__atomic_load_n(&g_find.stop, __ATOMIC_RELAXED)) break;
        int r = __atomic_fetch_add(&g_find.next, 1, __ATOMIC_RELAXED);
        if (r >= g_nrng) break;
        if (!g_rng[r].r || !g_rng[r].w || !g_rng[r].iscan) continue;
        uint64_t a = g_rng[r].s, b = g_rng[r].e;
        if (g_find.klass == a || (g_find.klass >= a && g_find.klass < b)) continue;
        uint64_t sz = b - a;
        if (sz < 8 || sz > 768ULL * 1024 * 1024) continue;
        __atomic_fetch_add(&g_find.regions, 1, __ATOMIC_RELAXED);
        uint64_t addr = a;
        while (addr + 8 <= b) {
            if (__atomic_load_n(&g_find.stop, __ATOMIC_RELAXED)) break;
            uint64_t want = b - addr;
            if (want > CHUNK) want = CHUNK;
            want &= ~7ULL;
            if (!want) break;
            ssize_t got = pread(g_fd, buf, (size_t)want, (off_t)addr);
            if (got <= 0) break;
            __atomic_fetch_add(&g_find.bytes, (unsigned long long)got, __ATOMIC_RELAXED);
            find_scan_buf(buf, (size_t)got, addr);
            addr += (uint64_t)got;
            if ((size_t)got < (size_t)want) break;
        }
    }
    free(buf);
    return NULL;
}

static int cmp_u64(const void* pa, const void* pb) {
    uint64_t a = *(const uint64_t*)pa, b = *(const uint64_t*)pb;
    return (a > b) - (a < b);
}

static int scan_instances(uint64_t klass, int max, uint64_t* hits, int aligned_goal) {
    if (klass < 0x1000 || max <= 0 || !hits) return -1;
    memset(&g_find, 0, sizeof(g_find));
    g_find.klass = klass;
    g_find.max = max;
    g_find.aligned_goal = aligned_goal;
    g_find.hits = hits;
    int nt = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (nt < 1) nt = 1;
    if (nt > 8) nt = 8;
    pthread_t th[8];
    int made = 0;
    if (nt > 1) {
        for (int i = 0; i < nt; i++) if (pthread_create(&th[i], NULL, find_worker, NULL) == 0) made++;
    }
    if (made < nt) find_worker(NULL);
    for (int i = 0; i < made; i++) pthread_join(th[i], NULL);
    int n = g_find.total;
    if (n > max) n = max;
    if (n > 1) qsort(hits, (size_t)n, sizeof(uint64_t), cmp_u64);
    g_find_mb = (double)g_find.bytes / 1048576.0;
    g_find_regions = g_find.regions;
    return n;
}

static int rebuild_index(int level) {
    if (g_index_level >= level) return 0;
    g_index_level = level;
    g_idx_ready = 0;
    g_ci_n = 0;
    if (g_seen) memset(g_seen, 0, GA_SEEN_SZ * sizeof(uint64_t));
    return build_index();
}

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
static int ggx_hex2buf(const char* s, unsigned char* out, int cap){
    int n = 0;
    while (*s) {
        while (*s==' '||*s=='\t'||*s=='\r'||*s=='\n') s++;
        if (!*s) break;
        int hi=-1, lo=-1; char c=*s++;
        if (c>='0'&&c<='9') hi=c-'0'; else if (c>='a'&&c<='f') hi=c-'a'+10; else if (c>='A'&&c<='F') hi=c-'A'+10; else return -2;
        c=*s++;
        if (c>='0'&&c<='9') lo=c-'0'; else if (c>='a'&&c<='f') lo=c-'a'+10; else if (c>='A'&&c<='F') lo=c-'A'+10; else return -2;
        if (n>=cap) return -3;
        out[n++]=(unsigned char)((hi<<4)|lo);
    }
    return n;
}
static unsigned long long ggx_scan_tcp(const char* path, int want_port, int* out_port){
    FILE* f=fopen(path,"r"); if(!f) return 0;
    char line[2048]; unsigned long long ino=0;
    while (fgets(line,sizeof line,f)) {
        char* save=NULL; char* tok=strtok_r(line," \t\r\n",&save); int idx=0;
        char *rem=NULL,*st=NULL,*ino_s=NULL;
        while(tok){ if(idx==2)rem=tok; else if(idx==3)st=tok; else if(idx==9)ino_s=tok; tok=strtok_r(NULL," \t\r\n",&save); idx++; }
        if(!rem||!st||!ino_s||strcmp(st,"01")!=0) continue;
        char* colon=strrchr(rem,':'); if(!colon) continue;
        int rp=(int)strtol(colon+1,NULL,16);
        if(want_port>0){ if(rp!=want_port) continue; } else { if(rp<8081||rp>8090) continue; }
        ino=strtoull(ino_s,NULL,10); if(out_port) *out_port=rp; break;
    }
    fclose(f); return ino;
}
static unsigned long long ggx_find_rpc_inode(int pid, int* out_port){
    char p[160]; int rp=0; unsigned long long ino=0;
    snprintf(p,sizeof p,"/proc/%d/net/tcp",pid); ino=ggx_scan_tcp(p,8087,&rp);
    if(!ino){ snprintf(p,sizeof p,"/proc/%d/net/tcp6",pid); ino=ggx_scan_tcp(p,8087,&rp); }
    if(!ino){ rp=0; snprintf(p,sizeof p,"/proc/%d/net/tcp",pid); ino=ggx_scan_tcp(p,0,&rp); }
    if(!ino){ snprintf(p,sizeof p,"/proc/%d/net/tcp6",pid); ino=ggx_scan_tcp(p,0,&rp); }
    if(out_port) *out_port=rp; return ino;
}
static int ggx_find_fd(int pid, unsigned long long ino){
    char p[128]; snprintf(p,sizeof p,"/proc/%d/fd",pid);
    DIR* d=opendir(p); if(!d) return -1;
    struct dirent* e; char want[64]; snprintf(want,sizeof want,"socket:[%llu]",ino);
    while((e=readdir(d))){
        if(e->d_name[0]<'0'||e->d_name[0]>'9') continue;
        char lp[256], tgt[256]; snprintf(lp,sizeof lp,"%s/%s",p,e->d_name);
        ssize_t n=readlink(lp,tgt,sizeof(tgt)-1); if(n<0) continue; tgt[n]=0;
        if(strcmp(tgt,want)==0){ int fd=atoi(e->d_name); closedir(d); return fd; }
    }
    closedir(d); return -1;
}
static void ggx_rpc_send(int pid, const char* hex, char* resp, size_t cap){
    static unsigned char buf[65536]; static unsigned char pk[262144];
    int n=ggx_hex2buf(hex,buf,sizeof(buf));
    if(n<12||n>4096){ snprintf(resp,cap,"ERR rpc-frame\n"); return; }
    int port=0; unsigned long long ino=ggx_find_rpc_inode(pid,&port);
    if(!ino){ snprintf(resp,cap,"ERR rpc-socket\n"); return; }
    int tfd=ggx_find_fd(pid,ino); if(tfd<0){ snprintf(resp,cap,"ERR rpc-fd\n"); return; }
    long pfd=syscall(SYS_pidfd_open,pid,0); if(pfd<0){ snprintf(resp,cap,"ERR rpc-pidfd=%d\n",errno); return; }
    int cfd=(int)syscall(SYS_pidfd_getfd,pfd,tfd,0); if(cfd<0){ snprintf(resp,cap,"ERR rpc-getfd=%d\n",errno); close(pfd); return; }
    unsigned int seq=((unsigned int)buf[8]<<24)|((unsigned int)buf[9]<<16)|((unsigned int)buf[10]<<8)|buf[11];
    kill(pid,SIGSTOP); usleep(15000);
    ssize_t sent=send(cfd,buf,(size_t)n,MSG_NOSIGNAL);
    if(sent!=(ssize_t)n){ kill(pid,SIGCONT); close(cfd); close(pfd); snprintf(resp,cap,"ERR rpc-send=%d\n",errno); return; }
    ssize_t got=0; int total=-1;
    for(int i=0;i<60;i++){
        got=recv(cfd,pk,sizeof(pk),MSG_PEEK|MSG_DONTWAIT);
        if(got>=4&&total<0) total=((int)pk[0]<<16)|((int)pk[1]<<8)|pk[2];
        if(got>0&&total>0&&got>=total) break;
        usleep(50000);
    }
    int found=0, flag=0, errcode=0;
    if(got>0){
        ssize_t o=0;
        while(o+8<=got){
            int fl=((int)pk[o]<<16)|((int)pk[o+1]<<8)|pk[o+2]; if(fl<8||o+fl>got) break;
            unsigned int k=((unsigned int)pk[o+4]<<24)|((unsigned int)pk[o+5]<<16)|((unsigned int)pk[o+6]<<8)|pk[o+7];
            if(k==seq){ found=1; flag=pk[o+3]; if((flag>>3)==1&&o+10<=got) errcode=((int)pk[o+8]<<8)|pk[o+9]; break; }
            o+=fl;
        }
    }
    kill(pid,SIGCONT); close(cfd); close(pfd);
    if(found && (flag>>3)==1) snprintf(resp,cap,"RPC err=%d flag=%d port=%d\n",errcode,flag,port);
    else if(found) snprintf(resp,cap,"RPC ok flag=%d port=%d\n",flag,port);
    else snprintf(resp,cap,"RPC timeout port=%d\n",port);
}

/* ------------------------------------------------------------------ */
/* Room scene UDP: capture the game's next valid data heartbeat with    */
/* AF_PACKET, stop the game briefly, clone its own UDP socket through   */
/* pidfd_getfd and send ReqRoomSetClothes/ReqRoomDress with ShareCloth. */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char tmpl[256];
    int tmpl_len;
    int lport, rport;
    unsigned char rip4[4];
    char rip[32];
    uint64_t epoch_ms;
} ggx_udp_cap_t;

static uint64_t ggx_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint64_t ggx_epoch_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL;
}

static int ggx_ino_in_list(uint64_t ino, const uint64_t* list, int n) {
    for (int i = 0; i < n; i++) if (list[i] == ino) return 1;
    return 0;
}

static int ggx_udp_ports_for_pid(int pid, int* ports, int maxp) {
    uint64_t inos[1024];
    int nino = 0;
    char p[128];
    snprintf(p, sizeof(p), "/proc/%d/fd", pid);
    DIR* d = opendir(p);
    if (!d) return 0;
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char lp[256], tgt[256];
        snprintf(lp, sizeof(lp), "%s/%s", p, e->d_name);
        ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
        if (n <= 0) continue;
        tgt[n] = 0;
        unsigned long long ino = 0;
        if (sscanf(tgt, "socket:[%llu]", &ino) == 1 && nino < 1024) inos[nino++] = (uint64_t)ino;
    }
    closedir(d);
    if (!nino) return 0;
    char up[160];
    snprintf(up, sizeof(up), "/proc/%d/net/udp", pid);
    FILE* f = fopen(up, "r");
    if (!f) return 0;
    char line[2048];
    int np = 0;
    while (fgets(line, sizeof(line), f)) {
        char* save = NULL;
        char* tok = strtok_r(line, " \t\r\n", &save);
        int idx = 0;
        char* local = NULL;
        unsigned long long ino = 0;
        while (tok) {
            if (idx == 1) local = tok;
            else if (idx == 9) ino = strtoull(tok, NULL, 10);
            tok = strtok_r(NULL, " \t\r\n", &save);
            idx++;
        }
        if (!local || !ino) continue;
        if (!ggx_ino_in_list((uint64_t)ino, inos, nino)) continue;
        char* colon = strrchr(local, ':');
        if (!colon) continue;
        int lp = (int)strtol(colon + 1, NULL, 16);
        int seen = 0;
        for (int i = 0; i < np; i++) if (ports[i] == lp) { seen = 1; break; }
        if (!seen && np < maxp) ports[np++] = lp;
    }
    fclose(f);
    return np;
}

/* Parse outgoing/incoming IPv4 UDP. AF_PACKET on this device delivers an
 * Ethernet header; accept the 16-byte Linux cooked header as a fallback. */
static int ggx_udp_parse(const unsigned char* b, int n, int* sport, int* dport,
                         unsigned char sip[4], unsigned char dip[4],
                         const unsigned char** pay, int* plen) {
    int off = -1;
    if (n >= 14 && (((unsigned)b[12] << 8) | b[13]) == 0x0800) off = 14;
    else if (n >= 16 && (((unsigned)b[14] << 8) | b[15]) == 0x0800) off = 16;
    else return 0;
    if (n < off + 20) return 0;
    const unsigned char* ip = b + off;
    if ((ip[0] >> 4) != 4) return 0;
    int ihl = (ip[0] & 15) * 4;
    if (ihl < 20 || n < off + ihl + 8 || ip[9] != 17) return 0;
    int tot = ((int)ip[2] << 8) | ip[3];
    if (tot < ihl + 8) return 0;
    if (off + tot > n) tot = n - off;
    const unsigned char* u = ip + ihl;
    int ulen = ((int)u[4] << 8) | u[5];
    if (ulen < 8) return 0;
    int l = ulen - 8;
    if (ihl + 8 + l > tot) l = tot - ihl - 8;
    if (l < 0) return 0;
    *sport = ((int)u[0] << 8) | u[1];
    *dport = ((int)u[2] << 8) | u[3];
    memcpy(sip, ip + 12, 4);
    memcpy(dip, ip + 16, 4);
    *pay = u + 8;
    *plen = l;
    return 1;
}

static int ggx_udp_take_candidate(const unsigned char* b, int n, const int* ports, int np,
                                  ggx_udp_cap_t* out) {
    int sport = 0, dport = 0, plen = 0;
    unsigned char sip[4], dip[4];
    const unsigned char* pay = NULL;
    if (!ggx_udp_parse(b, n, &sport, &dport, sip, dip, &pay, &plen)) return 0;
    int match = 0;
    for (int i = 0; i < np; i++) if (ports[i] == sport) { match = 1; break; }
    if (!match || plen < 18) return 0;
    if ((pay[1] & 0x0f) != 4) return 0;
    if (pay[14] != 0 || pay[15] != 3) return 0;
    out->tmpl_len = plen > (int)sizeof(out->tmpl) ? (int)sizeof(out->tmpl) : plen;
    memcpy(out->tmpl, pay, (size_t)out->tmpl_len);
    out->lport = sport;
    out->rport = dport;
    memcpy(out->rip4, dip, 4);
    if (!inet_ntop(AF_INET, dip, out->rip, sizeof(out->rip))) out->rip[0] = 0;
    out->epoch_ms = ggx_epoch_ms();
    return 1;
}

static int ggx_udp_cap_open(void) {
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0) return -1;
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
    int rb = 4 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
    return s;
}

static int ggx_udp_capture_and_stop(int s, int pid, ggx_udp_cap_t* out, int timeout_ms) {
    int ports[128];
    int np = ggx_udp_ports_for_pid(pid, ports, 128);
    if (np <= 0) return -2;
    memset(out, 0, sizeof(*out));
    unsigned char b[4096];
    int found = 0;
    uint64_t t0 = ggx_mono_ms();
    for (;;) {
        for (;;) {
            ssize_t n = recv(s, b, sizeof(b), MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n > 0 && ggx_udp_take_candidate(b, (int)n, ports, np, out)) found = 1;
        }
        if (found) break;
        if (ggx_mono_ms() - t0 >= (uint64_t)timeout_ms) return -3;
        usleep(2000);
    }
    if (kill(pid, SIGSTOP) != 0) return -4;
    /* Collect any last frame already queued before the stop landed. */
    uint64_t end = ggx_mono_ms() + 90;
    while (ggx_mono_ms() < end) {
        ssize_t n = recv(s, b, sizeof(b), MSG_DONTWAIT);
        if (n > 0) ggx_udp_take_candidate(b, (int)n, ports, np, out);
        else usleep(1000);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Background AF_PACKET sniffer + recent packet ring.                   */
/* This keeps the latest UDP/TCP payloads (read: NETCAP) and the latest */
/* room heartbeat header (send: UDPDRESS) in memory, so calls normally  */
/* return immediately instead of waiting for the next 6~7 s heartbeat.  */
/* ------------------------------------------------------------------ */

typedef struct {
    int proto;
    unsigned char sip[4], dip[4];
    int sport, dport;
    const unsigned char* pay;
    int plen;
} ggx_l4_t;

static int ggx_net_parse(const unsigned char* b, int n, ggx_l4_t* o) {
    int off = -1;
    if (n >= 14 && (((unsigned)b[12] << 8) | b[13]) == 0x0800) off = 14;
    else if (n >= 16 && (((unsigned)b[14] << 8) | b[15]) == 0x0800) off = 16;
    else return 0;
    if (n < off + 20) return 0;
    const unsigned char* ip = b + off;
    if ((ip[0] >> 4) != 4) return 0;
    int ihl = (ip[0] & 15) * 4;
    if (ihl < 20 || off + ihl + 8 > n) return 0;
    int proto = ip[9];
    if (proto != 6 && proto != 17) return 0;
    if ((((int)ip[6] & 0x1f) << 8 | ip[7]) != 0) return 0;
    int tot = ((int)ip[2] << 8) | ip[3];
    if (tot < ihl + 8) return 0;
    if (off + tot > n) tot = n - off;
    const unsigned char* l4 = ip + ihl;
    int l4len = tot - ihl;
    if (l4len < 8) return 0;
    int plen = 0;
    if (proto == 17) {
        int ulen = ((int)l4[4] << 8) | l4[5];
        if (ulen < 8) return 0;
        plen = ulen - 8;
        if (plen > l4len - 8) plen = l4len - 8;
    } else {
        int thl = (l4[12] >> 4) * 4;
        if (thl < 20 || l4len < thl) return 0;
        plen = l4len - thl;
    }
    if (plen < 0) return 0;
    o->proto = proto;
    memcpy(o->sip, ip + 12, 4);
    memcpy(o->dip, ip + 16, 4);
    o->sport = ((int)l4[0] << 8) | l4[1];
    o->dport = ((int)l4[2] << 8) | l4[3];
    o->pay = (proto == 17) ? (l4 + 8) : (l4 + (l4[12] >> 4) * 4);
    o->plen = plen;
    return 1;
}

#define GGX_PKT_RING 512
#define GGX_PKT_PAYLOAD 1024
typedef struct {
    uint64_t seq;
    uint64_t mono_ms;
    unsigned char proto;
    unsigned short sport, dport;
    unsigned char sip[4], dip[4];
    unsigned short plen;
    unsigned char pay[GGX_PKT_PAYLOAD];
} ggx_pkt_t;
static ggx_pkt_t g_pkt_ring[GGX_PKT_RING];
static int g_pkt_head = 0, g_pkt_count = 0;
static uint64_t g_pkt_seq = 0;
static pthread_mutex_t g_pkt_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    int used;
    int lport, rport;
    unsigned char rip4[4];
    uint64_t seq;
    uint64_t epoch_ms;
    int tmpl_len;
    unsigned char tmpl[64];
} ggx_flow_t;
#define GGX_FLOW_N 32
static ggx_flow_t g_flows[GGX_FLOW_N];
static uint64_t g_flow_seq = 0;
static pthread_mutex_t g_flow_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_sniffer_state = 0; /* 0 starting, 1 running, -1 failed */

static void ggx_sniffer_add(const ggx_l4_t* l4) {
    int len = l4->plen;
    if (len <= 0) return;
    if (len > GGX_PKT_PAYLOAD) len = GGX_PKT_PAYLOAD;
    pthread_mutex_lock(&g_pkt_mu);
    ggx_pkt_t* p = &g_pkt_ring[g_pkt_head];
    memset(p, 0, sizeof(*p));
    p->seq = ++g_pkt_seq;
    p->mono_ms = ggx_mono_ms();
    p->proto = (unsigned char)l4->proto;
    p->sport = (unsigned short)l4->sport;
    p->dport = (unsigned short)l4->dport;
    memcpy(p->sip, l4->sip, 4);
    memcpy(p->dip, l4->dip, 4);
    p->plen = (unsigned short)len;
    memcpy(p->pay, l4->pay, (size_t)len);
    g_pkt_head = (g_pkt_head + 1) % GGX_PKT_RING;
    if (g_pkt_count < GGX_PKT_RING) g_pkt_count++;
    pthread_mutex_unlock(&g_pkt_mu);
}

static void ggx_sniffer_flow(const ggx_l4_t* l4) {
    if (l4->proto != 17 || l4->plen < 18) return;
    const unsigned char* p = l4->pay;
    if ((p[1] & 0x0f) != 4) return;
    if (p[14] != 0 || p[15] != 3) return;
    pthread_mutex_lock(&g_flow_mu);
    int slot = -1, oldest = 0;
    for (int i = 0; i < GGX_FLOW_N; i++) {
        if (!g_flows[i].used) { slot = i; break; }
        if (g_flows[i].lport == l4->sport && g_flows[i].rport == l4->dport &&
            memcmp(g_flows[i].rip4, l4->dip, 4) == 0) { slot = i; break; }
        if (g_flows[i].seq < g_flows[oldest].seq) oldest = i;
    }
    if (slot < 0) slot = oldest;
    ggx_flow_t* f = &g_flows[slot];
    memset(f, 0, sizeof(*f));
    f->used = 1;
    f->lport = l4->sport; f->rport = l4->dport;
    memcpy(f->rip4, l4->dip, 4);
    f->seq = ++g_flow_seq;
    f->epoch_ms = ggx_epoch_ms();
    f->tmpl_len = l4->plen > (int)sizeof(f->tmpl) ? (int)sizeof(f->tmpl) : l4->plen;
    memcpy(f->tmpl, p, (size_t)f->tmpl_len);
    pthread_mutex_unlock(&g_flow_mu);
}

static void* ggx_sniffer_loop(void* unused) {
    (void)unused;
    int s = ggx_udp_cap_open();
    if (s < 0) { g_sniffer_state = -1; return NULL; }
    g_sniffer_state = 1;
    unsigned char b[4096];
    for (;;) {
        ssize_t n = recv(s, b, sizeof(b), MSG_DONTWAIT);
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) usleep(5000);
            else usleep(1000);
            continue;
        }
        ggx_l4_t l4;
        if (n > 0 && ggx_net_parse(b, (int)n, &l4)) {
            if (l4.plen > 0) ggx_sniffer_add(&l4);
            ggx_sniffer_flow(&l4);
        }
    }
    return NULL;
}

static void ggx_start_sniffer(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, ggx_sniffer_loop, NULL) == 0) pthread_detach(th);
    else g_sniffer_state = -1;
}

static int ggx_udp_find_flow(int pid, ggx_udp_cap_t* out, int wait_ms) {
    int ports[128];
    int np = ggx_udp_ports_for_pid(pid, ports, 128);
    if (np <= 0) return -2;
    uint64_t t0 = ggx_mono_ms();
    for (;;) {
        ggx_flow_t best;
        memset(&best, 0, sizeof(best));
        int found = 0;
        uint64_t now = ggx_epoch_ms();
        pthread_mutex_lock(&g_flow_mu);
        for (int i = 0; i < GGX_FLOW_N; i++) {
            ggx_flow_t* f = &g_flows[i];
            if (!f->used || !f->tmpl_len) continue;
            if (now < f->epoch_ms || now - f->epoch_ms > 30000) continue;
            int match = 0;
            for (int k = 0; k < np; k++) if (ports[k] == f->lport) { match = 1; break; }
            if (!match) continue;
            if (!found || f->seq > best.seq) { best = *f; found = 1; }
        }
        pthread_mutex_unlock(&g_flow_mu);
        if (found) {
            memset(out, 0, sizeof(*out));
            out->tmpl_len = best.tmpl_len;
            memcpy(out->tmpl, best.tmpl, (size_t)best.tmpl_len);
            out->lport = best.lport; out->rport = best.rport;
            memcpy(out->rip4, best.rip4, 4);
            inet_ntop(AF_INET, best.rip4, out->rip, sizeof(out->rip));
            out->epoch_ms = best.epoch_ms;
            return 0;
        }
        if (wait_ms <= 0 || ggx_mono_ms() - t0 >= (uint64_t)wait_ms) return -3;
        usleep(2000);
    }
}

static int ggx_pb_varint(unsigned char* p, uint64_t v) {
    int n = 0;
    do {
        unsigned char b = (unsigned char)(v & 0x7f);
        v >>= 7;
        if (v) b |= 0x80;
        p[n++] = b;
    } while (v);
    return n;
}

static int ggx_build_room_frame(const ggx_udp_cap_t* cap, int cmd, const uint32_t* ids, int nid,
                                int share, uint64_t now_epoch_ms, unsigned char* f, int capn) {
    if (cap->tmpl_len < 18 || capn < 1024) return -1;
    unsigned char idb[512];
    int ilen = 0;
    for (int i = 0; i < nid; i++) {
        if (ilen + 8 > (int)sizeof(idb)) return -1;
        ilen += ggx_pb_varint(idb + ilen, ids[i]);
    }
    memset(f, 0, 18);
    memcpy(f, cap->tmpl, 18);
    uint64_t dt = now_epoch_ms > cap->epoch_ms ? now_epoch_ms - cap->epoch_ms : 0;
    if (dt > 60000) dt = 60000;
    uint32_t ts = (uint32_t)(f[8] | ((uint32_t)f[9] << 8) | ((uint32_t)f[10] << 16) | ((uint32_t)f[11] << 24));
    ts += (uint32_t)dt;
    uint16_t sn = (uint16_t)((f[6] | ((uint16_t)f[7] << 8)) + 1);
    uint16_t idx = (uint16_t)((f[12] | ((uint16_t)f[13] << 8)) + 1);
    f[6] = sn & 0xff; f[7] = sn >> 8;
    f[8] = ts & 0xff; f[9] = (ts >> 8) & 0xff; f[10] = (ts >> 16) & 0xff; f[11] = (ts >> 24) & 0xff;
    f[12] = idx & 0xff; f[13] = idx >> 8;
    f[14] = 0; f[15] = 3;
    f[16] = (unsigned char)(cmd >> 8); f[17] = (unsigned char)(cmd & 0xff);
    int p = 18;
    if (cmd == 44) {
        f[p++] = 0x0a;
        p += ggx_pb_varint(f + p, (uint64_t)ilen);
        if (p + ilen + 8 > capn) return -1;
        memcpy(f + p, idb, (size_t)ilen); p += ilen;
        f[p++] = 0x20; f[p++] = 1;
        if (share) { f[p++] = 0x28; f[p++] = 1; }
    } else if (cmd == 24 && nid == 1) {
        f[p++] = 0x08; f[p++] = 1;
        f[p++] = 0x10; p += ggx_pb_varint(f + p, ids[0]);
        f[p++] = 0x18; f[p++] = 1;
        if (share) { f[p++] = 0x20; f[p++] = 1; }
    } else return -1;
    f[0] = (unsigned char)((f[1] + f[2] + f[3] + p) & 0xff);
    return p;
}

static unsigned long long ggx_udp_inode_for_port(int pid, int lport) {
    char path[160];
    snprintf(path, sizeof(path), "/proc/%d/net/udp", pid);
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    char line[2048];
    unsigned long long ino = 0;
    while (fgets(line, sizeof(line), f)) {
        char* save = NULL;
        char* tok = strtok_r(line, " \t\r\n", &save);
        int idx = 0;
        char* local = NULL;
        unsigned long long xino = 0;
        while (tok) {
            if (idx == 1) local = tok;
            else if (idx == 9) xino = strtoull(tok, NULL, 10);
            tok = strtok_r(NULL, " \t\r\n", &save);
            idx++;
        }
        if (!local || !xino) continue;
        char* colon = strrchr(local, ':');
        if (!colon) continue;
        int lp = (int)strtol(colon + 1, NULL, 16);
        if (lp == lport) { ino = xino; break; }
    }
    fclose(f);
    return ino;
}

static int ggx_send_dup_udp(int pid, int lport, const unsigned char rip4[4], int rport,
                            const unsigned char* data, int len, char* err, size_t errcap) {
    unsigned long long ino = ggx_udp_inode_for_port(pid, lport);
    if (!ino) { snprintf(err, errcap, "ERR udp-inode lport=%d", lport); return -1; }
    int tfd = ggx_find_fd(pid, ino);
    if (tfd < 0) { snprintf(err, errcap, "ERR udp-fd ino=%llu", ino); return -1; }
    long pfd = syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0) { snprintf(err, errcap, "ERR udp-pidfd=%d", errno); return -1; }
    int cfd = (int)syscall(SYS_pidfd_getfd, pfd, tfd, 0);
    if (cfd < 0) { snprintf(err, errcap, "ERR udp-getfd=%d tfd=%d", errno, tfd); close(pfd); return -1; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)rport);
    memcpy(&sa.sin_addr, rip4, 4);
    ssize_t sent = sendto(cfd, data, (size_t)len, 0, (struct sockaddr*)&sa, sizeof(sa));
    int e = errno;
    close(cfd); close(pfd);
    if (sent != (ssize_t)len) { snprintf(err, errcap, "ERR udp-send sent=%zd len=%d errno=%d", sent, len, e); return -1; }
    return 0;
}

static int ggx_udp_wait_reply(int s, int lport, int rport, int cmd, unsigned char* out, int outcap, int timeout_ms) {
    unsigned char b[4096];
    uint64_t t0 = ggx_mono_ms();
    for (;;) {
        for (;;) {
            ssize_t n = recv(s, b, sizeof(b), MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n <= 0) continue;
            int sport = 0, dport = 0, plen = 0;
            unsigned char sip[4], dip[4];
            const unsigned char* pay = NULL;
            if (!ggx_udp_parse(b, (int)n, &sport, &dport, sip, dip, &pay, &plen)) continue;
            if (dport != lport || sport != rport || plen < 14) continue;
            if (pay[10] != 0 || pay[11] != 3) continue;
            int rcmd = ((int)pay[12] << 8) | pay[13];
            if (rcmd != cmd && rcmd != 4) continue;
            int cp = plen > outcap ? outcap : plen;
            memcpy(out, pay, (size_t)cp);
            return cp;
        }
        if (ggx_mono_ms() - t0 >= (uint64_t)timeout_ms) return -1;
        usleep(2000);
    }
}

static void ggx_hex_encode(const unsigned char* b, int n, char* out) {
    static const char* H = "0123456789abcdef";
    for (int i = 0; i < n; i++) { out[i * 2] = H[b[i] >> 4]; out[i * 2 + 1] = H[b[i] & 15]; }
    out[n * 2] = 0;
}

static void ggx_fmt_ip4(const unsigned char ip[4], char* out, size_t cap) {
    snprintf(out, cap, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

static void ggx_proc_addr(const char* s, char* out, size_t cap) {
    char tmp[80];
    snprintf(tmp, sizeof(tmp), "%s", s);
    char* colon = strrchr(tmp, ':');
    if (!colon) { snprintf(out, cap, "%s", s); return; }
    *colon = 0;
    unsigned int a = (unsigned int)strtoul(tmp, NULL, 16);
    int p = (int)strtoul(colon + 1, NULL, 16);
    snprintf(out, cap, "%u.%u.%u.%u:%d", a & 255, (a >> 8) & 255, (a >> 16) & 255, (a >> 24) & 255, p);
}

static void ggx_netlist(int pid, char* resp, size_t cap) {
    int up[128], tp[128];
    int nu = ggx_udp_ports_for_pid(pid, up, 128);
    /* TCP local ports: same proc/net parser, separate file. */
    int nt = 0;
    {
        uint64_t inos[1024]; int nino = 0;
        char fdpath[128]; snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
        DIR* d = opendir(fdpath);
        if (d) {
            struct dirent* e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
                char lp[256], tgt[256]; snprintf(lp, sizeof(lp), "%s/%s", fdpath, e->d_name);
                ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
                if (n <= 0) continue; tgt[n] = 0;
                unsigned long long ino = 0;
                if (sscanf(tgt, "socket:[%llu]", &ino) == 1 && nino < 1024) inos[nino++] = (uint64_t)ino;
            }
            closedir(d);
        }
        char path[160]; snprintf(path, sizeof(path), "/proc/%d/net/tcp", pid);
        FILE* f = fopen(path, "r");
        if (f) {
            char line[2048];
            while (fgets(line, sizeof(line), f)) {
                char* save = NULL; char* tok = strtok_r(line, " \t\r\n", &save);
                int idx = 0; char* local = NULL; unsigned long long ino = 0;
                while (tok) {
                    if (idx == 1) local = tok;
                    else if (idx == 9) ino = strtoull(tok, NULL, 10);
                    tok = strtok_r(NULL, " \t\r\n", &save); idx++;
                }
                if (!local || !ino || !ggx_ino_in_list((uint64_t)ino, inos, nino)) continue;
                char* colon = strrchr(local, ':'); if (!colon) continue;
                int lp = (int)strtol(colon + 1, NULL, 16);
                int seen = 0;
                for (int i = 0; i < nt; i++) if (tp[i] == lp) { seen = 1; break; }
                if (!seen && nt < 128) tp[nt++] = lp;
            }
            fclose(f);
        }
    }
    char* items = (char*)malloc(24000);
    if (!items) { snprintf(resp, cap, "ERR netlist-oom\n"); return; }
    int o = 0, n = 0; items[0] = 0;
    const char* names[2] = { "udp", "tcp" };
    for (int pi = 0; pi < 2; pi++) {
        char path[160]; snprintf(path, sizeof(path), "/proc/%d/net/%s", pid, names[pi]);
        FILE* f = fopen(path, "r"); if (!f) continue;
        char line[2048];
        while (fgets(line, sizeof(line), f)) {
            char* save = NULL; char* tok = strtok_r(line, " \t\r\n", &save);
            int idx = 0; char *local = NULL, *rem = NULL, *st = NULL; unsigned long long ino = 0;
            while (tok) {
                if (idx == 1) local = tok;
                else if (idx == 2) rem = tok;
                else if (idx == 3) st = tok;
                else if (idx == 9) ino = strtoull(tok, NULL, 10);
                tok = strtok_r(NULL, " \t\r\n", &save); idx++;
            }
            if (!local || !rem || !st || !ino) continue;
            char* colon = strrchr(local, ':'); if (!colon) continue;
            int lp = (int)strtol(colon + 1, NULL, 16);
            int selfport = 0;
            const int* arr = pi ? tp : up; int an = pi ? nt : nu;
            for (int i = 0; i < an; i++) if (arr[i] == lp) { selfport = 1; break; }
            if (!selfport) continue;
            char la[32], ra[32]; ggx_proc_addr(local, la, sizeof(la)); ggx_proc_addr(rem, ra, sizeof(ra));
            char one[240];
            int m = snprintf(one, sizeof(one), " item=%s,%d,%s,%s,%s,%llu", names[pi], lp, la, ra, st, ino);
            if (m > 0 && o + m < 24000) { memcpy(items + o, one, (size_t)m + 1); o += m; n++; }
        }
        fclose(f);
    }
    snprintf(resp, cap, "NETLIST n=%d%s\n", n, items);
    free(items);
}

static int ggx_pkt_dir(const ggx_pkt_t* p, const int* up, int nu, const int* tp, int nt) {
    const int* arr = (p->proto == 17) ? up : tp;
    int n = (p->proto == 17) ? nu : nt;
    for (int i = 0; i < n; i++) if (arr[i] == (int)p->sport) return 0; /* out */
    for (int i = 0; i < n; i++) if (arr[i] == (int)p->dport) return 1; /* in */
    return -1;
}

static void ggx_netcap(int pid, int timeout_ms, int max, char* resp, size_t cap) {
    int up[128], tp[128];
    int nu = ggx_udp_ports_for_pid(pid, up, 128);
    int nt = 0;
    /* TCP local-port list is built through NETLIST's helper logic. To keep NETCAP independent and
     * simple, read /proc/<pid>/net/tcp and keep every TCP local port owned by the target process. */
    {
        char path[160]; snprintf(path, sizeof(path), "/proc/%d/net/tcp", pid);
        FILE* f = fopen(path, "r");
        if (f) {
            char line[2048];
            /* derive target uid to avoid counting unrelated TCP sockets */
            int target_uid = -1;
            char sp[64]; snprintf(sp, sizeof(sp), "/proc/%d/status", pid);
            FILE* sf = fopen(sp, "r");
            if (sf) { char sl[256]; while (fgets(sl, sizeof(sl), sf)) { if (sscanf(sl, "Uid:\t%d", &target_uid) == 1) break; } fclose(sf); }
            while (fgets(line, sizeof(line), f)) {
                char* save = NULL; char* tok = strtok_r(line, " \t\r\n", &save);
                int idx = 0; char* local = NULL; int uid = -1;
                while (tok) {
                    if (idx == 1) local = tok; else if (idx == 7) uid = atoi(tok);
                    tok = strtok_r(NULL, " \t\r\n", &save); idx++;
                }
                if (!local || uid != target_uid) continue;
                char* colon = strrchr(local, ':'); if (!colon) continue;
                int lp = (int)strtol(colon + 1, NULL, 16);
                int seen = 0; for (int i = 0; i < nt; i++) if (tp[i] == lp) { seen = 1; break; }
                if (!seen && nt < 128) tp[nt++] = lp;
            }
            fclose(f);
        }
    }
    if (max < 1) max = 1; if (max > 32) max = 32;
    if (timeout_ms < 0) timeout_ms = 0; if (timeout_ms > 30000) timeout_ms = 30000;
    ggx_pkt_t chosen[32];
    int n = 0;
    uint64_t t0 = ggx_mono_ms();
    uint64_t since;
    pthread_mutex_lock(&g_pkt_mu);
    since = (timeout_ms == 0) ? 0 : g_pkt_seq;
    pthread_mutex_unlock(&g_pkt_mu);
    for (;;) {
        int full = 0;
        pthread_mutex_lock(&g_pkt_mu);
        int cnt = g_pkt_count, head = g_pkt_head;
        for (int k = 0; k < cnt; k++) {
            int idx = (head - cnt + k + GGX_PKT_RING) % GGX_PKT_RING;
            ggx_pkt_t* p = &g_pkt_ring[idx];
            if (p->seq <= since) continue;
            since = p->seq;
            if (ggx_pkt_dir(p, up, nu, tp, nt) < 0) continue;
            if (n < max) chosen[n++] = *p;
            else { memmove(chosen, chosen + 1, (size_t)(max - 1) * sizeof(chosen[0])); chosen[max - 1] = *p; }
            if (timeout_ms > 0 && n >= max) { full = 1; break; }
        }
        pthread_mutex_unlock(&g_pkt_mu);
        if (full || timeout_ms == 0) break;
        if (ggx_mono_ms() - t0 >= (uint64_t)timeout_ms) break;
        usleep(2000);
    }
    char* items = (char*)malloc(120000);
    if (!items) { snprintf(resp, cap, "ERR netcap-oom\n"); return; }
    int o = 0; items[0] = 0;
    for (int i = 0; i < n; i++) {
        ggx_pkt_t* p = &chosen[i];
        int dir = ggx_pkt_dir(p, up, nu, tp, nt);
        char sip[24], dip[24], hex[GGX_PKT_PAYLOAD * 2 + 1];
        ggx_fmt_ip4(p->sip, sip, sizeof(sip)); ggx_fmt_ip4(p->dip, dip, sizeof(dip));
        ggx_hex_encode(p->pay, p->plen, hex);
        uint64_t rel = p->mono_ms >= t0 ? p->mono_ms - t0 : 0;
        char one[2600];
        int m = snprintf(one, sizeof(one), " item=%llu,%s,%s,%s,%d,%s,%d,%d,%s",
                         (unsigned long long)rel, dir ? "in" : "out", (p->proto == 17) ? "udp" : "tcp",
                         sip, (int)p->sport, dip, (int)p->dport, (int)p->plen, hex);
        if (m > 0 && o + m < 120000) { memcpy(items + o, one, (size_t)m + 1); o += m; }
    }
    snprintf(resp, cap, "NETCAP n=%d ms=%llu%s\n", n, (unsigned long long)(ggx_mono_ms() - t0), items);
    free(items);
}

static unsigned long long ggx_tcp_inode_for_port(int pid, int lport) {
    char path[160]; snprintf(path, sizeof(path), "/proc/%d/net/tcp", pid);
    FILE* f = fopen(path, "r"); if (!f) return 0;
    char line[2048]; unsigned long long ino = 0;
    while (fgets(line, sizeof(line), f)) {
        char* save = NULL; char* tok = strtok_r(line, " \t\r\n", &save);
        int idx = 0; char* local = NULL; unsigned long long xino = 0;
        while (tok) { if (idx == 1) local = tok; else if (idx == 9) xino = strtoull(tok, NULL, 10); tok = strtok_r(NULL, " \t\r\n", &save); idx++; }
        if (!local || !xino) continue;
        char* colon = strrchr(local, ':'); if (!colon) continue;
        if ((int)strtol(colon + 1, NULL, 16) == lport) { ino = xino; break; }
    }
    fclose(f); return ino;
}

static int ggx_send_dup_tcp(int pid, int lport, const unsigned char* data, int len, char* err, size_t errcap) {
    unsigned long long ino = ggx_tcp_inode_for_port(pid, lport);
    if (!ino) { snprintf(err, errcap, "ERR tcp-inode lport=%d", lport); return -1; }
    int tfd = ggx_find_fd(pid, ino);
    if (tfd < 0) { snprintf(err, errcap, "ERR tcp-fd ino=%llu", ino); return -1; }
    long pfd = syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0) { snprintf(err, errcap, "ERR tcp-pidfd=%d", errno); return -1; }
    int cfd = (int)syscall(SYS_pidfd_getfd, pfd, tfd, 0);
    if (cfd < 0) { snprintf(err, errcap, "ERR tcp-getfd=%d tfd=%d", errno, tfd); close(pfd); return -1; }
    ssize_t sent = send(cfd, data, (size_t)len, MSG_NOSIGNAL);
    int e = errno; close(cfd); close(pfd);
    if (sent != (ssize_t)len) { snprintf(err, errcap, "ERR tcp-send sent=%zd len=%d errno=%d", sent, len, e); return -1; }
    return 0;
}

#define GGX_PEER_Q 64
static char g_peer_q[GGX_PEER_Q][4096];
static int g_peer_head = 0, g_peer_tail = 0, g_peer_count = 0;

static void ggx_peer_push_local(const char* msg) {
    if (g_peer_count >= GGX_PEER_Q) { memmove(g_peer_q[g_peer_head], msg, 4096); g_peer_q[g_peer_head][4095] = 0; return; }
    snprintf(g_peer_q[g_peer_tail], sizeof(g_peer_q[g_peer_tail]), "%s", msg);
    g_peer_tail = (g_peer_tail + 1) % GGX_PEER_Q;
    g_peer_count++;
}

static void ggx_peer_send(const char* msg, char* resp, size_t cap) {
    if (!msg || !*msg) { snprintf(resp, cap, "ERR peer-empty\n"); return; }
    FILE* f = fopen("/proc/net/unix", "r");
    if (!f) { snprintf(resp, cap, "ERR peer-unix errno=%d\n", errno); return; }
    char line[1024], req[4300], out[256];
    int delivered = 0;
    while (fgets(line, sizeof(line), f)) {
        char* p = strstr(line, "@ggx_");
        if (!p) continue;
        int uid = atoi(p + 5);
        if (uid <= 0 || uid == g_host_uid) continue;
        snprintf(req, sizeof(req), "__PEER_PUSH %s", msg);
        if (ggx_sock_request_id(GGX_SOCK_PREFIX_HELPER, uid, req, out, sizeof(out), 2000) > 0) delivered++;
    }
    fclose(f);
    if (delivered == 0) ggx_peer_push_local(msg);
    snprintf(resp, cap, "PEERSEND ok delivered=%d bytes=%zu\n", delivered, strlen(msg));
}

static void ggx_peer_pop(char* resp, size_t cap) {
    if (g_peer_count <= 0) { snprintf(resp, cap, "PEERPOP none\n"); return; }
    char msg[4096];
    snprintf(msg, sizeof(msg), "%s", g_peer_q[g_peer_head]);
    g_peer_head = (g_peer_head + 1) % GGX_PEER_Q;
    g_peer_count--;
    snprintf(resp, cap, "PEERPOP msg=%s\n", msg);
}

static void ggx_udp_dress(int pid, int cmd, const uint32_t* ids, int nid, int share, char* resp, size_t cap) {
    uint64_t t0 = ggx_mono_ms();
    int s = -1, stopped = 0;
    unsigned char rbuf[2048];
    char rh[4200];
    rh[0] = 0;
    ggx_udp_cap_t cp;
    memset(&cp, 0, sizeof(cp));
    s = ggx_udp_cap_open();
    if (s < 0) { snprintf(resp, cap, "ERR udp-sniffer-open=%d\n", errno); return; }
    if (g_sniffer_state < 0) { close(s); snprintf(resp, cap, "ERR udp-sniffer-denied\n"); return; }
    /* Normal path: use the already-cached latest heartbeat; no 6~7 s wait. */
    int rc = ggx_udp_find_flow(pid, &cp, g_sniffer_state == 1 ? 800 : 1500);
    if (rc != 0) {
        close(s);
        if (rc == -2) snprintf(resp, cap, "ERR udp-no-room-socket\n");
        else snprintf(resp, cap, "ERR udp-no-fresh-flow\n");
        return;
    }
    if (kill(pid, SIGSTOP) != 0) { close(s); snprintf(resp, cap, "ERR udp-stop=%d\n", errno); return; }
    stopped = 1;
    usleep(15000);
    ggx_udp_cap_t cp2;
    if (ggx_udp_find_flow(pid, &cp2, 0) == 0) cp = cp2;
    unsigned char frame[1024];
    int flen = ggx_build_room_frame(&cp, cmd, ids, nid, share, ggx_epoch_ms(), frame, (int)sizeof(frame));
    if (flen < 0) { kill(pid, SIGCONT); close(s); snprintf(resp, cap, "ERR udp-frame\n"); return; }
    char err[160] = {0};
    if (ggx_send_dup_udp(pid, cp.lport, cp.rip4, cp.rport, frame, flen, err, sizeof(err)) != 0) {
        kill(pid, SIGCONT); close(s);
        snprintf(resp, cap, "%s\n", err);
        return;
    }
    uint64_t sentms = ggx_mono_ms() - t0;
    usleep(8000);
    if (stopped) { kill(pid, SIGCONT); stopped = 0; }
    int rn = ggx_udp_wait_reply(s, cp.lport, cp.rport, cmd, rbuf, (int)sizeof(rbuf), 1500);
    if (rn > 0) ggx_hex_encode(rbuf, rn, rh);
    if (rn > 0)
        snprintf(resp, cap, "UDP SENT=%d lport=%d rip=%s rport=%d cmd=%d ms=%llu reply=%s\n", flen, cp.lport, cp.rip, cp.rport, cmd, (unsigned long long)sentms, rh);
    else
        snprintf(resp, cap, "UDP SENT=%d lport=%d rip=%s rport=%d cmd=%d ms=%llu reply=-\n", flen, cp.lport, cp.rip, cp.rport, cmd, (unsigned long long)sentms);
    close(s);
}


#if defined(GGX_HAVE_GGHOOK)
/* ================= GGHook: pure ARM64 agent bootstrap =================
 * The agent is a single arm64-v8a .so embedded below.  It is loaded by a
 * temporary ARM64 GOT/code-cave trampoline inside the target process; no
 * x86_64 executable or host ptrace stub is used.
 */
typedef struct { uint64_t start, end, off; char perms[8]; char path[384]; } hk_map_t;
/* Native Android apps can have several thousand VMAs (ART/JIT/APEX/Unity/protector).
 * A too-small cap silently truncated /proc/<pid>/maps before reaching libc, which
 * made ARM64 phones fail with libc-base-not-found while MuMu happened to fit. */
#define HK_MAX_MAPS 32768
static hk_map_t g_hk_maps[HK_MAX_MAPS];
static int g_hk_nmaps = 0;
static int g_hk_maps_truncated = 0;
static int g_hk_arm_guest = 0;
static int g_hk_inject_pid = 0;
static uint64_t g_hk_cave_addr = 0;
/* One injection at a time. Async injection runs on its own thread so the
 * helper mailbox stays responsive while the target is scanned/armed. */
static volatile int g_inject_busy = 0;
static volatile int g_bg_inject_state = 0; /* 0 idle, 1 running, 2 ok, 3 failed */
static volatile int g_bg_inject_pid = 0;
static char g_bg_inject_msg[1024] = {0};
static pthread_mutex_t g_bg_inject_mu = PTHREAD_MUTEX_INITIALIZER;

static const char* hk_base_name(const char* p){ const char* b=p; for(const char* q=p;*q;q++) if(*q=='/') b=q+1; return b; }

/* Match a mapped file basename on both native Android and ARM-translated guests.
 * Native APEX/ASAN/OTA mappings may be reported as "libc.so (deleted)"; the old
 * strcmp("libc.so") rejected those even though the mapping is perfectly usable. */
static int hk_base_is(const char* path, const char* base){
    const char* b = hk_base_name(path); size_t n = strlen(base);
    if(strncmp(b,base,n)!=0) return 0;
    if(b[n]==0) return 1;
    return strcmp(b+n," (deleted)")==0;
}

static int hk_read_maps(int pid){
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/maps",pid); FILE* f=fopen(path,"r"); if(!f)return -1;
    g_hk_nmaps=0; g_hk_maps_truncated=0; char line[1024];
    while(fgets(line,sizeof(line),f)){
        unsigned long long a=0,b=0,off=0; char perms[8]={0}, p[384]={0};
        int n=sscanf(line,"%llx-%llx %7s %llx %*s %*s %383[^\n]",&a,&b,perms,&off,p);
        if(n<4)continue;
        if(g_hk_nmaps>=HK_MAX_MAPS){ g_hk_maps_truncated=1; continue; }
        char* q=p; while(*q==' '||*q=='\t')q++;
        hk_map_t* m=&g_hk_maps[g_hk_nmaps]; m->start=a; m->end=b; m->off=off; snprintf(m->perms,sizeof(m->perms),"%s",perms); snprintf(m->path,sizeof(m->path),"%s",q); g_hk_nmaps++;
    }
    fclose(f); return g_hk_nmaps;
}
static int hk_find_base(const char* base, int prefer_arm64, uint64_t* out_base, char* out_path, size_t pcap, uint64_t* out_end){
    const char* chosen=NULL; uint64_t chosen_base=0, chosen_end=0;
    for(int pass=0;pass<2&&!chosen;pass++){
        for(int i=0;i<g_hk_nmaps;i++){
            hk_map_t* m=&g_hk_maps[i]; if(m->off!=0||!hk_base_is(m->path,base))continue;
            int is_arm = strstr(m->path,"/arm64/")!=NULL;
            if(prefer_arm64){ if((pass==0)!=is_arm)continue; }
            chosen=m->path; chosen_base=m->start; chosen_end=m->end; break;
        }
    }
    if(!chosen)return -1; if(out_base)*out_base=chosen_base; if(out_path&&pcap)snprintf(out_path,pcap,"%s",chosen); if(out_end)*out_end=chosen_end; return 0;
}
static int hk_open_mapped_file(const char* path,int pid,uint64_t start,uint64_t end){
    int fd=open(path,O_RDONLY); if(fd>=0)return fd;
    if(pid>0&&start&&end){ char mp[128]; snprintf(mp,sizeof(mp),"/proc/%d/map_files/%llx-%llx",pid,(unsigned long long)start,(unsigned long long)end); fd=open(mp,O_RDONLY); if(fd>=0)return fd; }
    const size_t n=strlen(path); if(n>10&&strcmp(path+n-10," (deleted)")==0){ char tmp[384]; snprintf(tmp,sizeof(tmp),"%.*s",(int)(n-10),path); fd=open(tmp,O_RDONLY); }
    return fd;
}
static int hk_elf_sym(const char* path,int pid,uint64_t start,uint64_t end,const char* want,uint64_t* out){
    int fd=hk_open_mapped_file(path,pid,start,end); if(fd<0)return -1; off_t sz=lseek(fd,0,SEEK_END); if(sz<=0||sz>256*1024*1024){close(fd);return -1;} lseek(fd,0,SEEK_SET);
    unsigned char* b=(unsigned char*)malloc((size_t)sz); if(!b){close(fd);return -1;} size_t got=0; while(got<(size_t)sz){ssize_t n=read(fd,b+got,(size_t)sz-got); if(n<=0)break; got+=(size_t)n;} close(fd); int rc=-1; *out=0;
    if(got>=(size_t)sz&&b[0]==0x7f&&b[1]=='E'&&b[2]=='L'&&b[3]=='F'&&b[4]==2&&b[5]==1){ Elf64_Ehdr* e=(Elf64_Ehdr*)b;
        if(e->e_shoff&&e->e_shnum<1024&&e->e_shentsize==sizeof(Elf64_Shdr)&&e->e_shoff+(uint64_t)e->e_shnum*sizeof(Elf64_Shdr)<=got){
            Elf64_Shdr* sh=(Elf64_Shdr*)(b+e->e_shoff);
            for(int i=0;i<e->e_shnum&&rc!=0;i++){
                if(sh[i].sh_type!=SHT_DYNSYM||sh[i].sh_link>=e->e_shnum)continue;
                Elf64_Shdr* st=&sh[sh[i].sh_link]; if(sh[i].sh_offset+sh[i].sh_size>got||st->sh_offset+st->sh_size>got)continue;
                const char* str=(const char*)(b+st->sh_offset); Elf64_Sym* sym=(Elf64_Sym*)(b+sh[i].sh_offset); size_t n=sh[i].sh_size/sizeof(Elf64_Sym);
                for(size_t k=0;k<n;k++){ if(sym[k].st_name&&sym[k].st_name<st->sh_size&&!strcmp(str+sym[k].st_name,want)){ *out=sym[k].st_value; rc=0; break; } }
            }
        }
    }
    free(b); return rc;
}
static int hk_pread_full(int fd,void* buf,size_t len,uint64_t off){ unsigned char* p=(unsigned char*)buf; size_t o=0; while(o<len){ssize_t n=pread(fd,p+o,len-o,(off_t)(off+o)); if(n<=0)return -1; o+=(size_t)n;} return 0; }
static int hk_pwrite_full(int fd,const void* buf,size_t len,uint64_t off){ const unsigned char* p=(const unsigned char*)buf; size_t o=0; while(o<len){ssize_t n=pwrite(fd,p+o,len-o,(off_t)(off+o)); if(n<=0)return -1; o+=(size_t)n;} return 0; }

static uint64_t hk_scan_ptr(int memfd,int pid,uint64_t needle){
    (void)pid; unsigned char buf[32768];
    for(int i=0;i<g_hk_nmaps;i++){
        hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r')continue;
        uint64_t len=m->end-m->start; if(len<8||len>32ULL*1024*1024)continue;
        for(uint64_t off=0;off<len;off+=sizeof(buf)){
            size_t n=(size_t)((len-off)>sizeof(buf)?sizeof(buf):(len-off));
            if(hk_pread_full(memfd,buf,n,m->start+off)!=0)break;
            for(size_t k=0;k+8<=n;k+=8){
                uint64_t v=0; memcpy(&v,buf+k,8); if(v==needle){ uint64_t a=m->start+off+k; return a; }
            }
        }
    }
    return 0;
}
static uint64_t hk_find_code_cave(int memfd,size_t needed){
    if(g_hk_cave_addr){ for(int i=0;i<g_hk_nmaps;i++){ hk_map_t* m=&g_hk_maps[i]; if(hk_base_is(m->path,"libunity.so")&&g_hk_cave_addr>=m->start&&g_hk_cave_addr+needed<=m->end)return g_hk_cave_addr; } }
    for(int pass=0;pass<2;pass++){
        for(int i=0;i<g_hk_nmaps;i++){
            hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r'||m->perms[1]=='w'||m->off==0)continue;
            int isx=m->perms[2]=='x'; if(pass==0 && !isx)continue; if(pass==1 && isx)continue;
            uint64_t len=m->end-m->start; if(len<(pass?1048576ULL:65536ULL)||len>32ULL*1024*1024)continue;
            unsigned char* buf=(unsigned char*)malloc((size_t)len); if(!buf)continue;
            if(hk_pread_full(memfd,buf,(size_t)len,m->start)==0){
                size_t run=0; uint64_t run_start=0;
                for(uint64_t j=0;j<=len;j++){
                    if(j<len&&buf[j]==0){ if(!run)run_start=m->start+j; run++; continue; }
                    if(run>=needed+64){
                        uint64_t cand=(run_start+63ULL)&~63ULL;
                        if(cand+needed<=run_start+run){ free(buf); g_hk_cave_addr=cand; return cand; }
                    }
                    run=0;
                }
            }
            free(buf);
        }
        if(pass==0 && !g_hk_arm_guest) break;
    }
    return 0;
}
static int hk_pkg_of_pid(int pid,char* pkg,size_t cap){
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/cmdline",pid); int fd=open(path,O_RDONLY); if(fd<0)return -1; char b[512]={0}; ssize_t n=read(fd,b,sizeof(b)-1); close(fd); if(n<=0)return -1;
    char* c=strchr(b,':'); if(c)*c=0; if(!b[0]||strchr(b,'/')||strchr(b,' '))return -1; snprintf(pkg,cap,"%s",b); return 0;
}
static int hk_cache_of_pid(int pid,char* out,size_t cap){
    char pkg[160]; if(hk_pkg_of_pid(pid,pkg,sizeof(pkg))!=0)return -1;
    snprintf(out,cap,"/data/user/0/%s/cache",pkg); if(access(out,F_OK)==0)return 0;
    snprintf(out,cap,"/data/data/%s/cache",pkg); return access(out,F_OK)==0?0:-1;
}
static int hk_write_agent_file(int pid,char* path,size_t pcap){
    char cache[256]; int have_target_cache = (hk_cache_of_pid(pid,cache,sizeof(cache))==0);
    if(!have_target_cache && g_helper_dir[0]) snprintf(cache,sizeof(cache),"%s",g_helper_dir);
    if(!have_target_cache && !g_helper_dir[0]) return -1;
    /* Unique path per agent binary. Android bionic deduplicates dlopen by path/soname,
     * so a failed/stale agent mapped by an earlier build must not shadow this build. */
    snprintf(path,pcap,"%s/.gghook_agent_n%x_%d.so",cache,g_gghook_agent_elf_len,pid);
    struct stat st; int uid=0,gid=0;
    char procp[64]; snprintf(procp,sizeof(procp),"/proc/%d",pid); if(stat(procp,&st)==0){uid=st.st_uid;gid=st.st_gid;}
    char ctx[256]; ssize_t cl=getxattr(cache,"security.selinux",ctx,sizeof(ctx)-1); if(cl>0)ctx[cl]=0; else ctx[0]=0;
    int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,0755);
    if(fd<0 && have_target_cache && g_helper_dir[0] && strcmp(cache,g_helper_dir)!=0){
        /* Rootless framework: guest data dir may be virtualized. The helper's own
         * app-private cache is readable by the target when both share the host UID. */
        snprintf(cache,sizeof(cache),"%s",g_helper_dir);
        snprintf(path,pcap,"%s/.gghook_agent_n%x_%d.so",cache,g_gghook_agent_elf_len,pid);
        fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,0755);
    }
    if(fd<0)return -1;
    size_t off=0; while(off<g_gghook_agent_elf_len){ssize_t w=write(fd,g_gghook_agent_elf+off,g_gghook_agent_elf_len-off); if(w<=0){close(fd);unlink(path);return -1;} off+=(size_t)w;}
    if(uid>0)fchown(fd,uid,gid); fchmod(fd,0755);
    if(ctx[0]){ if(fsetxattr(fd,"security.selinux",ctx,strlen(ctx)+1,0)!=0){ /* best effort; helper also tries path */ } }
    close(fd);
    if(ctx[0])setxattr(path,"security.selinux",ctx,strlen(ctx)+1,0);
    if(uid>0)chown(path,uid,gid); chmod(path,0755);
    return 0;
}
static int hk_mail_send(int pid,const char* cmd,char* out,size_t outcap,int timeout_ms){
    int got=ggx_sock_request_id(GGX_SOCK_PREFIX_AGENT,pid,cmd,out,(int)outcap,timeout_ms);
    if(got<=0){ if(outcap)out[0]=0; return -2; }
    for(int i=0;i<got;i++){ if(out[i]=='\n'||out[i]=='\r')out[i]='|'; }
    while(got>0&&out[got-1]=='|')out[--got]=0;
    return got;
}
static int hk_ping_wait(int pid,char* out,size_t cap,int timeout_ms){
    uint64_t t0=ggx_mono_ms(); while((int)(ggx_mono_ms()-t0)<timeout_ms){ int n=hk_mail_send(pid,"PING",out,cap,350); if(n>0&&strstr(out,"PONG"))return 0; usleep(20000); } return -1;
}

static uint64_t hk_find_guard_word(int memfd){
    for(int i=0;i<g_hk_nmaps;i++){
        hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r'||m->perms[1]!='w')continue;
        uint64_t len=m->end-m->start; if(len<4096||len>4ULL*1024*1024)continue;
        uint64_t span=m->end-m->start; if(span>65536) span=65536;
        for(uint64_t k=0;k+8<=span;k+=8){
            uint64_t cand=m->end-8-k; unsigned char z[8];
            if(hk_pread_full(memfd,z,8,cand)!=0)continue;
            int all0=1; for(int x=0;x<8;x++)if(z[x])all0=0;
            if(all0)return cand;
        }
    }
    return 0;
}
static int hk_is_in_libunity(uint64_t a){
    for(int i=0;i<g_hk_nmaps;i++){ hk_map_t* m=&g_hk_maps[i]; if(hk_base_is(m->path,"libunity.so")&&a>=m->start&&a<m->end)return 1; }
    return 0;
}
/* Bring the already-top launcher activity through a fresh VIEW intent. Unity
 * dispatches nativeSetLaunchURL (and often a focus/pause/resume cycle) without
 * covering the game or visiting the home screen. Works on native ARM and
 * translated ARM guests because the entry is cold before injection. */
static void hk_trigger_foreground_reentry(int pid){
    char pkg[160]={0}; if(hk_pkg_of_pid(pid,pkg,sizeof(pkg))!=0) return;
    char pc[320]; snprintf(pc,sizeof(pc),"/system/bin/cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER %s",pkg);
    FILE* pp=popen(pc,"r"); if(!pp) return;
    char line[512], comp[256]={0};
    while(fgets(line,sizeof(line),pp)){
        char* s=line; while(*s==' '||*s=='\t')s++; char* e=s+strlen(s); while(e>s&&(e[-1]=='\n'||e[-1]=='\r'||e[-1]==' '||e[-1]=='\t'))*--e=0;
        if(strchr(s,'/')) snprintf(comp,sizeof(comp),"%s",s);
    }
    pclose(pp);
    if(!comp[0]) return;
    for(const char* q=comp;*q;q++) if(!((*q>='a'&&*q<='z')||(*q>='A'&&*q<='Z')||(*q>='0'&&*q<='9')||*q=='.'||*q=='_'||*q=='/'||*q=='$')) return;
    char cmd[900]; snprintf(cmd,sizeof(cmd),"/system/bin/am start -a android.intent.action.VIEW -d 'ggx://wake' -n '%s' --activity-single-top >/dev/null 2>&1",comp);
    system(cmd);
}
static uint64_t hk_find_jni_fn(int memfd,uint64_t unity_base,const char* name){
    char want[96]; size_t wl=strlen(name)+1; if(wl>sizeof(want))return 0; memcpy(want,name,wl);
    uint64_t saddr=0;
    /* fast path for the known Unity 2022.3 libunity layout; verify the string at runtime */
    { uint64_t probe=unity_base+0x2676c0; char b[32]={0}; if(hk_pread_full(memfd,b,sizeof(b),probe)==0&&!memcmp(b,want,wl))saddr=probe; }
    if(!saddr){
        for(int i=0;i<g_hk_nmaps&&!saddr;i++){
            hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r'||m->perms[1]=='w')continue;
            uint64_t len=m->end-m->start; if(len<4096||len>16ULL*1024*1024)continue;
            unsigned char* buf=(unsigned char*)malloc((size_t)len); if(!buf)continue;
            if(hk_pread_full(memfd,buf,(size_t)len,m->start)==0){ void* q=memmem(buf,(size_t)len,want,wl); if(q)saddr=m->start+(uint64_t)((unsigned char*)q-buf); }
            free(buf);
        }
    }
    if(!saddr)return 0;
    for(int i=0;i<g_hk_nmaps;i++){
        hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r')continue;
        uint64_t len=m->end-m->start; if(len<8||len>4ULL*1024*1024)continue;
        unsigned char buf[32768];
        for(uint64_t off=0;off+24<=len;off+=sizeof(buf)-24){
            size_t n=(size_t)((len-off)>sizeof(buf)?sizeof(buf):(len-off)); if(hk_pread_full(memfd,buf,n,m->start+off)!=0)break;
            for(size_t k=0;k+24<=n;k+=8){ uint64_t q0=0,q1=0,q2=0; memcpy(&q0,buf+k,8); if(q0!=saddr)continue; memcpy(&q1,buf+k+8,8); memcpy(&q2,buf+k+16,8); if(hk_is_in_libunity(q2))return q2; }
            if(n<sizeof(buf))break;
        }
    }
    return 0;
}
static int hk_sign_extend(unsigned v,unsigned bits){ unsigned sign=1u<<(bits-1); return (int)((v^sign)-sign); }
static uint64_t hk_find_plt_stub(int memfd,uint64_t got_slot){
    for(int i=0;i<g_hk_nmaps;i++){
        hk_map_t* m=&g_hk_maps[i]; if(!hk_base_is(m->path,"libunity.so")||m->perms[0]!='r'||m->perms[1]=='w'||m->off==0)continue;
        uint64_t len=m->end-m->start; if(len<4096||len>32ULL*1024*1024)continue;
        unsigned char* buf=(unsigned char*)malloc((size_t)len); if(!buf)continue; if(hk_pread_full(memfd,buf,(size_t)len,m->start)!=0){free(buf);continue;}
        for(uint64_t off=0;off+16<=len;off+=4){
            uint32_t a=0,b=0,c=0,d=0; memcpy(&a,buf+off,4); if((a&0x9F00001Fu)!=0x90000010u)continue;
            memcpy(&b,buf+off+4,4); if((b&0xFFC003FFu)!=0xF9400211u)continue;
            memcpy(&c,buf+off+8,4); if((c&0xFFC003FFu)!=0x91000210u)continue;
            memcpy(&d,buf+off+12,4); if(d!=0xD61F0220u)continue;
            uint64_t page=((m->start+off)&~0xfffULL); unsigned immlo=(a>>29)&3u,immhi=(a>>5)&0x7ffffu; int64_t imm=hk_sign_extend((immhi<<2)|immlo,21);
            uint64_t base=page+(uint64_t)(imm*4096); unsigned off12=(b>>10)&0xfffu;
            if(base+(off12<<3)==got_slot){ free(buf); return m->start+off; }
        }
        free(buf);
    }
    return 0;
}
/* GOT-hijack one-shot agent loader.  A temporary ARM64 cave restores all argument
 * registers around dlopen() and then tail-calls the original libc target. */
/* Post-failure state: distinguish a dead/crashed target from an alive target where
 * dlopen was never observed. Also checks whether the injected .so got mapped. */
static void hk_target_state(int pid, int* alive, int* mapped){
    *alive=0; *mapped=0; char path[64]; snprintf(path,sizeof(path),"/proc/%d/stat",pid);
    FILE* f=fopen(path,"r"); if(f){ char st[1024]={0}; if(fgets(st,sizeof(st),f)){ char* q=strrchr(st,')'); if(q&&q[1]==' '&&q[2]&&q[2]!='Z'&&q[2]!='X')*alive=1; } fclose(f); }
    snprintf(path,sizeof(path),"/proc/%d/maps",pid); f=fopen(path,"r"); if(f){ char line[1024]; while(fgets(line,sizeof(line),f)){ if(strstr(line,".gghook_agent_n")){*mapped=1;break;} } fclose(f); }
}
static int hk_inject_got(int pid,const char* agent_path,char* detail,size_t dcap){
    int rc=-1, memfd=-1; char libc_path[384]={0}, libdl_path[384]={0}, unity_path[384]={0}, il2cpp_path[384]={0}; uint64_t libc_base=0, libdl_base=0, unity_base=0, il2cpp_base=0, libc_end=0, libdl_end=0, unity_end=0;
    if(g_hk_inject_pid!=pid){ g_hk_inject_pid=pid; g_hk_cave_addr=0; }
    if(hk_read_maps(pid)<=0){snprintf(detail,dcap,"maps-read-fail errno=%d",errno);return -1;}
    int arm_guest=0; for(int i=0;i<g_hk_nmaps;i++) if(strstr(g_hk_maps[i].path,"/arm64/libc.so")){arm_guest=1;break;} g_hk_arm_guest=arm_guest;
    if(hk_find_base("libc.so",arm_guest,&libc_base,libc_path,sizeof(libc_path),&libc_end)!=0){snprintf(detail,dcap,"libc-base-not-found maps=%d truncated=%d arm_guest=%d",g_hk_nmaps,g_hk_maps_truncated,arm_guest);return -1;}
    if(hk_find_base("libdl.so",arm_guest,&libdl_base,libdl_path,sizeof(libdl_path),&libdl_end)!=0){snprintf(detail,dcap,"libdl-base-not-found maps=%d libc=%s",g_hk_nmaps,libc_path);return -1;}
    if(hk_find_base("libunity.so",0,&unity_base,unity_path,sizeof(unity_path),&unity_end)!=0){snprintf(detail,dcap,"libunity-base-not-found maps=%d libc=%s",g_hk_nmaps,libc_path);return -1;}
    hk_find_base("libil2cpp.so",0,&il2cpp_base,il2cpp_path,sizeof(il2cpp_path),NULL);
    uint64_t off_clock=0, off_gtod=0, off_pth=0, off_gettid=0, off_malloc=0, off_free=0, off_mtx=0, off_dlopen=0;
    hk_elf_sym(libc_path,pid,libc_base,libc_end,"clock_gettime",&off_clock); hk_elf_sym(libc_path,pid,libc_base,libc_end,"gettimeofday",&off_gtod); hk_elf_sym(libc_path,pid,libc_base,libc_end,"pthread_getspecific",&off_pth); hk_elf_sym(libc_path,pid,libc_base,libc_end,"gettid",&off_gettid); hk_elf_sym(libc_path,pid,libc_base,libc_end,"malloc",&off_malloc); hk_elf_sym(libc_path,pid,libc_base,libc_end,"free",&off_free); hk_elf_sym(libc_path,pid,libc_base,libc_end,"pthread_mutex_lock",&off_mtx);
    if(!off_dlopen&&hk_elf_sym(libdl_path,pid,libdl_base,libdl_end,"dlopen",&off_dlopen)!=0){snprintf(detail,dcap,"dlopen-symbol-not-found maps=%d path=%s",g_hk_nmaps,libdl_path);return -1;}
    if(!off_clock&&!off_gtod&&!off_pth&&!off_gettid&&!off_malloc&&!off_free&&!off_mtx){snprintf(detail,dcap,"libc-symbols-not-found maps=%d path=%s (target must be AArch64 ELF)",g_hk_nmaps,libc_path);return -1;}
    uint64_t dlopen_addr=libdl_base+off_dlopen;
    char mempath[64]; snprintf(mempath,sizeof(mempath),"/proc/%d/mem",pid); memfd=open(mempath,O_RDWR); if(memfd<0){snprintf(detail,dcap,"open-mem-errno=%d",errno);return -1;}
    struct { uint64_t off; uint64_t addr; uint64_t got; const char* name; } cand[8]={{off_malloc,libc_base+off_malloc,0,"malloc"},{off_free,libc_base+off_free,0,"free"},{off_mtx,libc_base+off_mtx,0,"pthread_mutex_lock"},{off_pth,libc_base+off_pth,0,"pthread_getspecific"},{off_clock,libc_base+off_clock,0,"clock_gettime"},{off_gtod,libc_base+off_gtod,0,"gettimeofday"},{off_gettid,libc_base+off_gettid,0,"gettid"},{0,0,0,NULL}};
    int have_any=0; for(int c=0;c<8;c++){ if(!cand[c].off)continue; if(!cand[c].off)continue; uint64_t g=hk_scan_ptr(memfd,pid,cand[c].addr); if(g){cand[c].got=g;have_any=1;} }
    if(!have_any){snprintf(detail,dcap,"libunity-got-not-found");close(memfd);return -1;}
    size_t plen=strlen(agent_path)+1; size_t needed=0x90+plen+32; uint64_t cave=hk_find_code_cave(memfd,needed); if(!cave){snprintf(detail,dcap,"code-cave-not-found need=%zu",needed);close(memfd);return -1;}
    /* Completion flag must be in writable memory (the injected ARM code stores 1).
     * Pick any zero 8-byte slot near the end of libunity's rw mapping; newer runs
     * set the old fixed end-8 slot to 1 during normal startup. */
    uint64_t guard=hk_find_guard_word(memfd);
    unsigned char* img=(unsigned char*)calloc(1,needed+32); if(!img){close(memfd);return -1;}
    char tried[256]={0};
    /* Unified foreground bootstrap for native ARM and translated ARM guests:
     * patch Unity's pause JNI entry, then deliver a normal VIEW intent to the
     * already-top launcher Activity. No HOME key, no task switch, no 5s wait. */
    if(guard){
        uint64_t jni_pause=hk_find_jni_fn(memfd,unity_base,"nativePause");
        struct { uint64_t addr; const char* name; } cold[1]={{jni_pause,"nativePause-jni"}};
        for(int e=0;e<1;e++){
            uint64_t F=cold[e].addr; if(!F)continue;
            int64_t d=(int64_t)(cave-F); if((d&3)||d/4<INT32_C(-33554432)||d/4>INT32_C(33554431))continue;
            uint32_t insn0=0; if(hk_pread_full(memfd,&insn0,4,F)!=0)continue;
            uint32_t zero=0; hk_pwrite_full(memfd,&zero,4,guard);
            memset(img,0,needed+32);
            uint32_t code2[27]={0xd503245fu,0xd10183ffu,0xa90007e0u,0xa9010fe2u,0xa90217e4u,0xa9031fe6u,0xf90023e8u,0xf90027feu,0x58000289u,0xb940012au,0x350000eau,0x5280002au,0xb900012au,0x580002a0u,0xd2800041u,0x58000230u,0xd63f0200u,0xf94023e8u,0xa9431fe6u,0xa94217e4u,0xa9410fe2u,0xa94007e0u,0xf94027feu,0x910183ffu,insn0,0x580000b0u,0xd61f0200u};
            memcpy(img,code2,sizeof(code2)); uint64_t f4=F+4,dl_addr=dlopen_addr,path_addr=cave+0x90;
            memcpy(img+0x70,&guard,8); memcpy(img+0x78,&f4,8); memcpy(img+0x80,&dl_addr,8); memcpy(img+0x88,&path_addr,8); memcpy(img+0x90,agent_path,plen);
            if(hk_pwrite_full(memfd,img,0x90+plen,cave)!=0)continue;
            unsigned char tmp[360]={0}; if(hk_pread_full(memfd,tmp,0x90+plen,cave)!=0||memcmp(tmp,img,0x90+plen)!=0)continue;
            uint32_t branch=0x14000000u|((uint32_t)(d/4)&0x03ffffffu);
            if(hk_pwrite_full(memfd,&branch,4,F)!=0)continue;
            uint32_t rb=0; hk_pread_full(memfd,&rb,4,F); if(rb!=branch){hk_pwrite_full(memfd,&insn0,4,F);continue;}
            hk_trigger_foreground_reentry(pid);
            char pong[512]={0}; rc=hk_ping_wait(pid,pong,sizeof(pong),3000);
            uint32_t gseen=0; hk_pread_full(memfd,&gseen,4,guard);
            hk_pwrite_full(memfd,&insn0,4,F); hk_pwrite_full(memfd,&zero,4,guard); usleep(20000);
            if(tried[0])strncat(tried,",",sizeof(tried)-strlen(tried)-1); strncat(tried,cold[e].name,sizeof(tried)-strlen(tried)-1); if(gseen)strncat(tried,"*",sizeof(tried)-strlen(tried)-1);
            if(rc==0){ snprintf(detail,dcap,"%s entry=0x%llx cave=0x%llx guard=0x%llx func=%s tried=%s",pong,(unsigned long long)F,(unsigned long long)cave,(unsigned long long)guard,cold[e].name,tried); free(img); close(memfd); return 0; }
        }
    }
    /* Foreground-safe GOT-pointer trampoline: redirect a data GOT slot used by
     * libunity's PLT to our one-shot cave. The PLT instruction itself stays
     * untouched, so this also works when guest code is already translated
     * (MuMu/Houdini) and never sends HOME or relaunches the target. */
    if(guard){
        for(int c=0;c<8;c++){
            if(!cand[c].got)continue;
            uint64_t got_addr=cand[c].got, orig_func=cand[c].addr;
            uint64_t stub=hk_find_plt_stub(memfd,got_addr); if(!stub)continue;
            uint64_t verify=0; if(hk_pread_full(memfd,&verify,8,got_addr)!=0||verify!=orig_func){continue;}
            memset(img,0,needed+32);
            uint32_t code2[27]={0xd503245fu,0xd10183ffu,0xa90007e0u,0xa9010fe2u,0xa90217e4u,0xa9031fe6u,0xf90023e8u,0xf90027feu,0x58000289u,0xb940012au,0x350000eau,0x5280002au,0xb900012au,0x580002a0u,0xd2800041u,0x58000230u,0xd63f0200u,0xf94023e8u,0xa9431fe6u,0xa94217e4u,0xa9410fe2u,0xa94007e0u,0xf94027feu,0x910183ffu,0xd503201fu,0x580000b0u,0xd61f0200u};
            memcpy(img,code2,sizeof(code2)); uint64_t enter=orig_func,dl_addr=dlopen_addr,path_addr=cave+0x90;
            memcpy(img+0x70,&guard,8); memcpy(img+0x78,&enter,8); memcpy(img+0x80,&dl_addr,8); memcpy(img+0x88,&path_addr,8); memcpy(img+0x90,agent_path,plen);
            if(hk_pwrite_full(memfd,img,0x90+plen,cave)!=0)continue;
            unsigned char tmp[400]={0}; if(hk_pread_full(memfd,tmp,0x90+plen,cave)!=0||memcmp(tmp,img,0x90+plen)!=0)continue;
            uint32_t zero=0; hk_pwrite_full(memfd,&zero,4,guard);
            uint64_t cave_ptr=cave;
            if(hk_pwrite_full(memfd,&cave_ptr,8,got_addr)!=0)continue;
            uint64_t rb=0; hk_pread_full(memfd,&rb,8,got_addr); if(rb!=cave_ptr){hk_pwrite_full(memfd,&orig_func,8,got_addr);continue;}
            char pong[512]={0}; rc=hk_ping_wait(pid,pong,sizeof(pong),1200);
            hk_pwrite_full(memfd,&orig_func,8,got_addr);
            hk_pwrite_full(memfd,&zero,4,guard);
            usleep(100000);
            if(tried[0])strncat(tried,",",sizeof(tried)-strlen(tried)-1); strncat(tried,cand[c].name,sizeof(tried)-strlen(tried)-1);
            if(rc==0){ snprintf(detail,dcap,"%s got=0x%llx plt=0x%llx cave=0x%llx func=%s tried=%s",pong,(unsigned long long)got_addr,(unsigned long long)stub,(unsigned long long)cave,cand[c].name,tried); free(img); close(memfd); return 0; }
        }
    }
    {
        uint64_t jni_pause=hk_find_jni_fn(memfd,unity_base,"nativePause");
        struct { uint64_t off; uint64_t addr; const char* name; } ec[9]={{0x15db6b4ULL,il2cpp_base?il2cpp_base+0x15db6b4ULL:0,"hybrid-interp-entry"},{off_mtx,libc_base+off_mtx,"pthread_mutex_lock-entry"},{off_pth,libc_base+off_pth,"pthread_getspecific-entry"},{off_clock,libc_base+off_clock,"clock_gettime-entry"},{off_malloc,libc_base+off_malloc,"malloc-entry"},{off_free,libc_base+off_free,"free-entry"},{off_gtod,libc_base+off_gtod,"gettimeofday-entry"},{off_gettid,libc_base+off_gettid,"gettid-entry"},{0,jni_pause,"nativePause-jni"}};
        if(guard){
            for(int e=0;e<9;e++){
                if(!ec[e].addr)continue;
                uint64_t F=ec[e].addr; int64_t d=(int64_t)(cave-F); if((d&3)||d/4<INT32_C(-33554432)||d/4>INT32_C(33554431))continue;
                uint32_t insn0=0; if(hk_pread_full(memfd,&insn0,4,F)!=0)continue;
                uint32_t zero=0; hk_pwrite_full(memfd,&zero,4,guard);
                memset(img,0,needed+32);
                uint32_t code2[27]={0xd503245fu,0xd10183ffu,0xa90007e0u,0xa9010fe2u,0xa90217e4u,0xa9031fe6u,0xf90023e8u,0xf90027feu,0x58000289u,0xb940012au,0x350000eau,0x5280002au,0xb900012au,0x580002a0u,0xd2800041u,0x58000230u,0xd63f0200u,0xf94023e8u,0xa9431fe6u,0xa94217e4u,0xa9410fe2u,0xa94007e0u,0xf94027feu,0x910183ffu,insn0,0x580000b0u,0xd61f0200u};
                memcpy(img,code2,sizeof(code2)); uint64_t f4=F+4,dl_addr=dlopen_addr,path_addr=cave+0x90;
                memcpy(img+0x70,&guard,8); memcpy(img+0x78,&f4,8); memcpy(img+0x80,&dl_addr,8); memcpy(img+0x88,&path_addr,8); memcpy(img+0x90,agent_path,plen);
                if(hk_pwrite_full(memfd,img,0x90+plen,cave)!=0)continue;
                unsigned char tmp[360]={0}; if(hk_pread_full(memfd,tmp,0x90+plen,cave)!=0||memcmp(tmp,img,0x90+plen)!=0)continue;
                uint32_t branch=0x14000000u|((uint32_t)(d/4)&0x03ffffffu);
                if(hk_pwrite_full(memfd,&branch,4,F)!=0)continue;
                uint32_t rb=0; hk_pread_full(memfd,&rb,4,F); if(rb!=branch){hk_pwrite_full(memfd,&insn0,4,F);continue;}
                char pong[512]={0};
                /* Foreground-safe bootstrap: never send HOME or relaunch the game. Hot
                 * interpreter/libc entries fire while the target keeps running; the
                 * nativePause entry is only a last-resort passive candidate. */
                rc=hk_ping_wait(pid,pong,sizeof(pong),900);
                uint32_t gseen=0; hk_pread_full(memfd,&gseen,4,guard);
                hk_pwrite_full(memfd,&insn0,4,F); hk_pwrite_full(memfd,&zero,4,guard); usleep(100000);
                if(tried[0])strncat(tried,",",sizeof(tried)-strlen(tried)-1); strncat(tried,ec[e].name,sizeof(tried)-strlen(tried)-1); if(gseen)strncat(tried,"*",sizeof(tried)-strlen(tried)-1);
                if(rc==0){ snprintf(detail,dcap,"%s entry=0x%llx cave=0x%llx guard=0x%llx func=%s",pong,(unsigned long long)F,(unsigned long long)cave,(unsigned long long)guard,ec[e].name); free(img); close(memfd); return 0; }
            }
        }
    }
    int t_alive=0,t_mapped=0; hk_target_state(pid,&t_alive,&t_mapped); snprintf(detail,dcap,"no-agent-pong cave=0x%llx tried-plt=%s alive=%d mapped=%d",(unsigned long long)cave,tried,t_alive,t_mapped);
    free(img); close(memfd); return -1;
}
static int hk_poll(const char* target,unsigned long long since,int maxn,char* resp,size_t cap){
    int pid=resolve_pid(target); if(pid<=0){snprintf(resp,cap,"ERR hook-pid-not-found %s\n",target);return -1;}
    if(maxn<=0||maxn>192)maxn=96;
    char cmd[96]; snprintf(cmd,sizeof(cmd),"EVENTS %llu %d",since,maxn);
    char* raw=(char*)malloc(65536); if(!raw){snprintf(resp,cap,"ERR oom\n");return -1;}
    int n=hk_mail_send(pid,cmd,raw,65536,4000);
    if(n<=0){snprintf(resp,cap,"ERR hook-no-response pid=%d\n",pid);free(raw);return -1;}
    snprintf(resp,cap,"%s\n",raw); free(raw); return 0;
}
struct HkInjectJob { int pid; char agent[360]; };
static void hk_bg_store_result(int state, int pid, const char* msg) {
    pthread_mutex_lock(&g_bg_inject_mu);
    g_bg_inject_pid = pid;
    snprintf(g_bg_inject_msg, sizeof(g_bg_inject_msg), "%s", msg ? msg : "");
    __atomic_store_n(&g_bg_inject_state, state, __ATOMIC_RELEASE);
    __atomic_store_n(&g_inject_busy, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_bg_inject_mu);
}
static void* hk_inject_worker(void* arg) {
    struct HkInjectJob* job = (struct HkInjectJob*)arg;
    char detail[768] = {0};
    uint64_t t_start = ggx_mono_ms();
    int rc = hk_inject_got(job->pid, job->agent, detail, sizeof(detail));
    uint64_t elapsed = ggx_mono_ms() - t_start;
    unlink(job->agent);
    char msg[1024] = {0};
    if (rc == 0) snprintf(msg, sizeof(msg), "OK injected pid=%d agent=arm64 ms=%llu %s", job->pid, (unsigned long long)elapsed, detail);
    else snprintf(msg, sizeof(msg), "ERR hook-inject pid=%d ms=%llu %s", job->pid, (unsigned long long)elapsed, detail);
    __android_log_print(rc == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, TAG, "async-inject %s", msg);
    hk_bg_store_result(rc == 0 ? 2 : 3, job->pid, msg);
    free(job);
    return NULL;
}
static int hk_hook_inject(const char* target,char* resp,size_t cap){
    int pid=resolve_pid(target); if(pid<=0){snprintf(resp,cap,"ERR hook-pid-not-found %s\n",target);return -1;}
    if(__atomic_exchange_n(&g_inject_busy,1,__ATOMIC_ACQ_REL)){snprintf(resp,cap,"ERR inject-busy pid=%d\n",pid);return -1;}
    char agent[360]={0}; if(hk_write_agent_file(pid,agent,sizeof(agent))!=0){__atomic_store_n(&g_inject_busy,0,__ATOMIC_RELEASE);snprintf(resp,cap,"ERR hook-agent-write-failed pid=%d errno=%d\n",pid,errno);return -1;}
    char detail[768]={0}; int rc=hk_inject_got(pid,agent,detail,sizeof(detail));
    unlink(agent);
    __atomic_store_n(&g_inject_busy,0,__ATOMIC_RELEASE);
    if(rc==0){ snprintf(resp,cap,"OK injected pid=%d agent=arm64 %s\n",pid,detail); return 0; }
    snprintf(resp,cap,"ERR hook-inject pid=%d %s\n",pid,detail); return -1;
}
static int hk_hook_inject_async(const char* target,char* resp,size_t cap){
    int pid=resolve_pid(target); if(pid<=0){snprintf(resp,cap,"ERR hook-pid-not-found %s\n",target);return -1;}
    if(__atomic_exchange_n(&g_inject_busy,1,__ATOMIC_ACQ_REL)){
        int st=__atomic_load_n(&g_bg_inject_state,__ATOMIC_ACQUIRE);
        int bp=__atomic_load_n(&g_bg_inject_pid,__ATOMIC_ACQUIRE);
        snprintf(resp,cap,"OK inject-async already-running state=%d pid=%d\n",st,bp>0?bp:pid);
        return 0;
    }
    char agent[360]={0};
    if(hk_write_agent_file(pid,agent,sizeof(agent))!=0){__atomic_store_n(&g_inject_busy,0,__ATOMIC_RELEASE);snprintf(resp,cap,"ERR hook-agent-write-failed pid=%d errno=%d\n",pid,errno);return -1;}
    struct HkInjectJob* job=(struct HkInjectJob*)calloc(1,sizeof(*job));
    if(!job){unlink(agent);__atomic_store_n(&g_inject_busy,0,__ATOMIC_RELEASE);snprintf(resp,cap,"ERR inject-oom\n");return -1;}
    job->pid=pid; snprintf(job->agent,sizeof(job->agent),"%s",agent);
    pthread_mutex_lock(&g_bg_inject_mu);
    g_bg_inject_pid=pid; g_bg_inject_msg[0]=0;
    __atomic_store_n(&g_bg_inject_state,1,__ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_bg_inject_mu);
    pthread_t th; int prc=pthread_create(&th,NULL,hk_inject_worker,job);
    if(prc!=0){ free(job); unlink(agent); hk_bg_store_result(3,pid,"ERR inject-thread-create"); snprintf(resp,cap,"ERR inject-thread-create\n"); return -1; }
    pthread_detach(th);
    snprintf(resp,cap,"OK inject-async started pid=%d\n",pid); return 0;
}
static void hk_hook_inject_status(char* resp,size_t cap){
    pthread_mutex_lock(&g_bg_inject_mu);
    int st=g_bg_inject_state, pid=g_bg_inject_pid;
    char msg[1024]={0}; snprintf(msg,sizeof(msg),"%s",g_bg_inject_msg);
    pthread_mutex_unlock(&g_bg_inject_mu);
    int busy=__atomic_load_n(&g_inject_busy,__ATOMIC_ACQUIRE);
    snprintf(resp,cap,"OK inject-status state=%d busy=%d pid=%d msg=%s\n",st,busy,pid,msg);
}
static void hk_hook_req(const char* target,const char* cmd,char* resp,size_t cap){
    int pid=resolve_pid(target); if(pid<=0){snprintf(resp,cap,"ERR hook-pid-not-found %s\n",target);return;}
    char out[32768]={0}; int n=hk_mail_send(pid,cmd,out,sizeof(out),8000);
    if(n<=0){snprintf(resp,cap,"ERR hook-no-response pid=%d\n",pid);return;}
    snprintf(resp,cap,"%s\n",out);
}
#endif

/* Generic zstd frame decompression for captured buffers.
 * ZSTD_DECOMP <pid> <mapped-library-substring> <hex>: finds the caller-specified
 * library in the target process and calls its exported ZSTD_decompress.
 * No implicit library name and no game-specific logic. */
static int ggx_find_mapped_lib(int pid, const char* needle, char* out, size_t cap) {
    char mp[64]; snprintf(mp, sizeof(mp), "/proc/%d/maps", pid);
    FILE* f = fopen(mp, "r"); if (!f) return -1;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char* save = NULL; char* tok = strtok_r(line, " \t\r\n", &save);
        int idx = 0;
        while (tok) {
            if (idx == 5) {
                if (strstr(tok, needle)) { snprintf(out, cap, "%s", tok); fclose(f); return 0; }
                break;
            }
            tok = strtok_r(NULL, " \t\r\n", &save); idx++;
        }
    }
    fclose(f); return -1;
}

static void ggx_zstd_decomp(const char* args, char* resp, size_t cap) {
    while (*args == ' ') args++;
    char* endp = NULL;
    long pid = strtol(args, &endp, 10);
    if (!endp || endp == args || pid <= 0) { snprintf(resp, cap, "ERR zstd-args\n"); return; }
    const char* libneedle = endp; while (*libneedle == ' ') libneedle++;
    const char* sp = strchr(libneedle, ' ');
    if (!sp || sp == libneedle) { snprintf(resp, cap, "ERR zstd-lib-required\n"); return; }
    char needle[128]; size_t nl = (size_t)(sp - libneedle);
    if (nl >= sizeof(needle)) { snprintf(resp, cap, "ERR zstd-lib-too-long\n"); return; }
    memcpy(needle, libneedle, nl); needle[nl] = 0;
    const char* hx = sp; while (*hx == ' ') hx++;
    size_t hl = strlen(hx);
    if ((hl & 1) || hl < 8 || hl > 16000) { snprintf(resp, cap, "ERR zstd-hex\n"); return; }
    size_t sl = hl / 2;
    unsigned char* src = (unsigned char*)malloc(sl);
    if (!src) { snprintf(resp, cap, "ERR zstd-oom\n"); return; }
    for (size_t i = 0; i < sl; ++i) {
        char bb[3] = { hx[i*2], hx[i*2+1], 0 };
        char* ep = NULL; long v = strtol(bb, &ep, 16);
        if (!ep || *ep) { free(src); snprintf(resp, cap, "ERR zstd-hex\n"); return; }
        src[i] = (unsigned char)v;
    }
    char libpath[768] = {0};
    if (ggx_find_mapped_lib((int)pid, needle, libpath, sizeof(libpath)) != 0) {
        free(src); snprintf(resp, cap, "ERR zstd-lib-not-mapped pid=%ld lib=%s\n", pid, needle); return;
    }
    void* h = dlopen(libpath, RTLD_NOW | RTLD_GLOBAL);
    if (!h) { const char* e = dlerror(); snprintf(resp, cap, "ERR zstd-dlopen %s\n", e ? e : "null"); free(src); return; }
    typedef size_t (*zstd_decompress_fn)(void*, size_t, const void*, size_t);
    typedef unsigned (*zstd_iserror_fn)(size_t);
    zstd_decompress_fn zd = (zstd_decompress_fn)dlsym(h, "ZSTD_decompress");
    zstd_iserror_fn zi = (zstd_iserror_fn)dlsym(h, "ZSTD_isError");
    if (!zd || !zi) { snprintf(resp, cap, "ERR zstd-symbol\n"); free(src); return; }
    size_t dcap = 16384;
    unsigned char* dst = (unsigned char*)malloc(dcap);
    if (!dst) { snprintf(resp, cap, "ERR zstd-oom\n"); free(src); return; }
    size_t r = zd(dst, dcap, src, sl);
    free(src);
    if (zi(r)) { snprintf(resp, cap, "ERR zstd-decompress %zu\n", r); free(dst); return; }
    size_t maxbytes = (cap > 128) ? (cap - 128) / 2 : 0;
    size_t outn = r > maxbytes ? maxbytes : r;
    int u = snprintf(resp, cap, "OK zstd n=%zu out=%zu hex=", r, outn);
    static const char hxchg[] = "0123456789abcdef";
    for (size_t i = 0; i < outn; ++i) { unsigned char c = dst[i]; resp[u++] = hxchg[c >> 4]; resp[u++] = hxchg[c & 15]; }
    resp[u] = 0;
    free(dst);
}

static void handle_cmd(const char* line, char* resp, size_t cap) {
    char a[256] = {0}, b[256] = {0}, s1[256] = {0}, s2[256] = {0};
    int pid = 0, n = 0;
    unsigned long long ua = 0, ub = 0;
    char err[128] = {0};
    resp[0] = 0;

#if defined(GGX_HAVE_GGHOOK)
    if (strncmp(line, "HOOK_INJECT_ASYNC ", 18) == 0) {
        char target[128] = {0};
        if (sscanf(line, "HOOK_INJECT_ASYNC %127s", target) == 1) hk_hook_inject_async(target, resp, cap);
        else snprintf(resp, cap, "ERR hook-args\n");
        return;
    }
    if (strcmp(line, "HOOK_INJECT_STATUS") == 0) {
        hk_hook_inject_status(resp, cap);
        return;
    }
    if (strncmp(line, "HOOK_INJECT ", 12) == 0) {
        char target[128] = {0};
        if (sscanf(line, "HOOK_INJECT %127s", target) == 1) hk_hook_inject(target, resp, cap);
        else snprintf(resp, cap, "ERR hook-args\n");
        return;
    }
    if (strncmp(line, "HOOK_REQ ", 9) == 0) {
        char target[128] = {0};
        if (sscanf(line, "HOOK_REQ %127s", target) == 1) {
            const char* cmd = line + 9;
            while (*cmd == ' ' || *cmd == '\t') cmd++;
            const char* sp = strchr(cmd, ' ');
            if (!sp) { snprintf(resp, cap, "ERR hook-cmd\n"); return; }
            hk_hook_req(target, sp + 1, resp, cap);
        } else snprintf(resp, cap, "ERR hook-args\n");
        return;
    }
    if (strncmp(line, "HOOK_POLL ", 10) == 0) {
        char target[128] = {0}; unsigned long long since = 0; int maxn = 96;
        int got = sscanf(line, "HOOK_POLL %127s %llu %d", target, &since, &maxn);
        if (got >= 1) hk_poll(target, since, maxn, resp, cap);
        else snprintf(resp, cap, "ERR hook-args\n");
        return;
    }
    if (strncmp(line, "HOOK_PING ", 10) == 0) {
        char target[128] = {0};
        if (sscanf(line, "HOOK_PING %127s", target) == 1) hk_hook_req(target, "PING", resp, cap);
        else snprintf(resp, cap, "ERR hook-args\n");
        return;
    }
#endif
    if (sscanf(line, "PING %255s", a) == 1) {
        pid = resolve_pid(a);
        if (pid <= 0) { snprintf(resp, cap, "ERR:pid-not-found %s\n", a); return; }
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s pid=%d\n", err, pid); return; }
        /* If the phone uses an allocator/kernel without the scudo VMA names, fast scan has
         * zero candidate regions. Escalate through allocator-wide and then generic anonymous
         * mappings inside the same PING, so the Lua contract stays unchanged. */
        if (g_ci_n < 256) {
            if (g_index_level < 1 && g_has_alloc_more) rebuild_index(1);
            if (g_ci_n < 256 && g_index_level < 2 && g_has_generic) rebuild_index(2);
        }
        int complete = (g_index_level >= 2) ||
                       (g_index_level == 0 && !g_has_alloc_more && !g_has_generic) ||
                       (g_index_level == 1 && !g_has_alloc_more && !g_has_generic);
        snprintf(resp, cap, "PONG pid=%d resolved=1 ver=3 idx=%d build_ms=%.2f maps_ms=%.2f scan_ms=%.2f looks=%llu su=%llu partial=%d mask=0x0 lvl=%d regions=%d mb=%.1f generic=%d\n", pid, g_ci_n, g_idx_ms, g_maps_ms, g_scan_ms, (unsigned long long)g_looks, (unsigned long long)g_maps_su, complete ? 0 : 1, g_index_level, g_plan_regions, g_plan_mb, g_has_generic);
        return;
    }
    if (sscanf(line, "CLASS %d %255s %255s", &pid, a, b) == 3) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        uint64_t k = find_class(a, b);
        if (!k && g_index_level < 1 && g_has_alloc_more) {
            if (rebuild_index(1) == 0) k = find_class(a, b);
        }
        if (!k && g_index_level < 2 && g_has_generic) {
            if (rebuild_index(2) == 0) k = find_class(a, b);
        }
        if (k) snprintf(resp, cap, "KLASS 0x%llx\n", (unsigned long long)k);
        else snprintf(resp, cap, "NONE\n");
        return;
    }
    if (sscanf(line, "FIELD %d %llx %255s", &pid, &ua, a) == 3) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        uint64_t desc = 0, tp = 0;
        size_t off = 0;
        if (find_field((uint64_t)ua, a, &desc, &tp, &off)) snprintf(resp, cap, "FIELD 0x%llx %zu\n", (unsigned long long)desc, off);
        else snprintf(resp, cap, "NONE\n");
        return;
    }
    if (sscanf(line, "FIELDS %d %llx", &pid, &ua) == 2) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        int cnt = fields_json((uint64_t)ua, resp + 7, cap - 12);
        if (cnt < 0) { snprintf(resp, cap, "ERR fields\n"); return; }
        memmove(resp + 7, resp + 7, strlen(resp + 7) + 1);
        char hdr[16];
        int hl = snprintf(hdr, sizeof(hdr), "FIELDS %d ", cnt);
        /* prefix was omitted; build out in-place: shift body by hl and write header */
        size_t blen = strlen(resp + 7);
        if (blen + (size_t)hl + 1 >= cap) { snprintf(resp, cap, "ERR too-big\n"); return; }
        memmove(resp + hl, resp + 7, blen + 1);
        memcpy(resp, hdr, (size_t)hl);
        size_t l = strlen(resp);
        resp[l] = '\n'; resp[l + 1] = 0;
        return;
    }
    if (sscanf(line, "SEARCH %d %llx %255s", &pid, &ua, a) == 3) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        char* body = (char*)malloc(cap > 4096 ? 4096 : cap);
        if (!body) { snprintf(resp, cap, "ERR oom\n"); return; }
        int cnt = search_json((uint64_t)ua, a, body, 4000);
        if (cnt < 0) { free(body); snprintf(resp, cap, "ERR search\n"); return; }
        snprintf(resp, cap, "SEARCH %d %s\n", cnt, body);
        free(body);
        return;
    }
    int eager = 0;
    if (sscanf(line, "FINDINST %d %llx %d %d", &pid, &ua, &n, &eager) >= 3) {
        if (n <= 0 || n > 256) { snprintf(resp, cap, "ERR max\n"); return; }
        if (eager < 0) eager = 0;
        if (eager > 8) eager = 8;
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        uint64_t hits[256];
        double f0 = now_ms();
        int cnt = scan_instances((uint64_t)ua, n, hits, eager);
        double f1 = now_ms();
        if (cnt < 0) { snprintf(resp, cap, "ERR maps\n"); return; }
        int u = snprintf(resp, cap, "INST %d", cnt);
        for (int i = 0; i < cnt && u < (int)cap - 96; i++) u += snprintf(resp + u, cap - (size_t)u, " 0x%llx", (unsigned long long)hits[i]);
        size_t l = strlen(resp);
        if (l + 96 < cap) l += (size_t)snprintf(resp + l, cap - l, " ms=%.1f mb=%.1f regions=%d", f1 - f0, g_find_mb, g_find_regions);
        resp[l] = '\n'; resp[l + 1] = 0;
        return;
    }
    if (sscanf(line, "GETFIELD %d %llx %llx %255s", &pid, &ua, &ub, a) == 4) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        uint64_t desc = 0, tp = 0;
        size_t off = 0;
        if (!find_field((uint64_t)ub, a, &desc, &tp, &off)) { snprintf(resp, cap, "ERR field-not-found\n"); return; }
        int kd = ga_kind(tp);
        int sz = kind_size(kd);
        if (sz <= 0 || sz > 8 || kd == 17) { snprintf(resp, cap, "ERR unsupported-type kind=%d\n", kd); return; }
        uint64_t addr = (uint64_t)ua + off;
        if (!range_ok(addr, sz, 0)) { snprintf(resp, cap, "ERR read-range\n"); return; }
        unsigned char raw[16] = {0};
        if (rm(addr, raw, (size_t)sz) != 0) { snprintf(resp, cap, "ERR read\n"); return; }
        char vb[128] = {0};
        fmt_value(kd, raw, vb, sizeof(vb));
        snprintf(resp, cap, "VALUE %s %s size=%d offset=%zu addr=0x%llx\n", kind_name(kd), vb, sz, off, (unsigned long long)addr);
        return;
    }
    if (sscanf(line, "SETFIELD %d %llx %llx %255s %255s", &pid, &ua, &ub, a, s1) == 5) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        uint64_t desc = 0, tp = 0;
        size_t off = 0;
        if (!find_field((uint64_t)ub, a, &desc, &tp, &off)) { snprintf(resp, cap, "ERR field-not-found\n"); return; }
        int kd = ga_kind(tp);
        int sz = kind_size(kd);
        unsigned char raw[16] = {0};
        int ok = 1;
        if (sz <= 0 || sz > 8 || kd == 17) ok = 0;
        else if (kd == 2) raw[0] = (s1[0] == '1' || strcmp(s1, "true") == 0) ? 1 : 0;
        else if (kd == 3 || kd == 6 || kd == 7) { uint16_t v = (uint16_t)strtoll(s1, 0, 0); memcpy(raw, &v, 2); }
        else if (kd == 4 || kd == 5) raw[0] = (unsigned char)strtoll(s1, 0, 0);
        else if (kd == 8 || kd == 9) { int32_t v = (int32_t)strtoll(s1, 0, 0); memcpy(raw, &v, 4); }
        else if (kd == 10 || kd == 11) { long long v = strtoll(s1, 0, 0); memcpy(raw, &v, 8); }
        else if (kd == 12) { float v = (float)strtod(s1, 0); memcpy(raw, &v, 4); }
        else if (kd == 13) { double v = strtod(s1, 0); memcpy(raw, &v, 8); }
        else if (kd == 14 || kd == 15 || kd == 18 || kd == 20 || kd == 21 || kd == 24 || kd == 25 || kd == 27 || kd == 28 || kd == 29 || kd == 30) { unsigned long long v = strtoull(s1, 0, 16); memcpy(raw, &v, 8); }
        else ok = 0;
        if (!ok) { snprintf(resp, cap, "ERR unsupported-type kind=%d\n", kd); return; }
        uint64_t addr = (uint64_t)ua + off;
        if (!range_ok(addr, sz, 1)) { snprintf(resp, cap, "ERR write-range\n"); return; }
        if (wm(addr, raw, (size_t)sz) != 0) { snprintf(resp, cap, "ERR write\n"); return; }
        char vb[128] = {0};
        fmt_value(kd, raw, vb, sizeof(vb));
        snprintf(resp, cap, "OK wrote=%d readback=%s addr=0x%llx\n", sz, vb, (unsigned long long)addr);
        return;
    }
    if (sscanf(line, "READ %d %llx %d", &pid, &ua, &n) == 3 && n > 0 && n <= 32768) {
        if (ensure_target(pid, err, sizeof(err)) != 0) { snprintf(resp, cap, "%s\n", err); return; }
        if (!range_ok((uint64_t)ua, n, 0)) { snprintf(resp, cap, "ERR read-range\n"); return; }
        unsigned char* buf = (unsigned char*)malloc((size_t)n);
        if (!buf) { snprintf(resp, cap, "ERR oom\n"); return; }
        if (rm((uint64_t)ua, buf, (size_t)n) != 0) { free(buf); snprintf(resp, cap, "ERR read\n"); return; }
        char* p = resp + 5;
        memcpy(resp, "READ ", 5);
        static const char* H = "0123456789abcdef";
        for (int i = 0; i < n; i++) { *p++ = H[buf[i] >> 4]; *p++ = H[buf[i] & 15]; }
        *p++ = '\n'; *p = 0;
        free(buf);
        return;
    }
    char rpc_hex[900] = {0};
    if (sscanf(line, "RPC %d %899s", &pid, rpc_hex) == 2) {
        ggx_rpc_send(pid, rpc_hex, resp, cap);
        return;
    }
    if (strncmp(line, "NETLIST ", 8) == 0) {
        char target[128] = {0};
        if (sscanf(line, "NETLIST %127s", target) != 1) { snprintf(resp, cap, "ERR netlist-args\n"); return; }
        pid = resolve_pid(target);
        if (pid <= 0) { snprintf(resp, cap, "ERR netlist-pid\n"); return; }
        ggx_netlist(pid, resp, cap);
        return;
    }
    if (strncmp(line, "NETCAP ", 7) == 0) {
        char target[128] = {0}; int timeout_ms = 0, maxn = 8;
        int got = sscanf(line, "NETCAP %127s %d %d", target, &timeout_ms, &maxn);
        if (got < 3) { snprintf(resp, cap, "ERR netcap-args\n"); return; }
        pid = resolve_pid(target);
        if (pid <= 0) { snprintf(resp, cap, "ERR netcap-pid\n"); return; }
        ggx_netcap(pid, timeout_ms, maxn, resp, cap);
        return;
    }
    if (strncmp(line, "NETSEND ", 8) == 0) {
        char proto[8] = {0}, ip[64] = {0}, hex[900] = {0};
        int lport = 0, rport = 0;
        static unsigned char nbuf[4096];
        char nerr[160] = {0};
        uint64_t t0 = ggx_mono_ms();
        if (sscanf(line, "NETSEND udp %d %d %63s %d %899s", &pid, &lport, ip, &rport, hex) == 5) {
            int n = ggx_hex2buf(hex, nbuf, (int)sizeof(nbuf));
            if (n <= 0) { snprintf(resp, cap, "ERR netsend-hex=%d\n", n); return; }
            unsigned char rip4[4];
            if (inet_pton(AF_INET, ip, rip4) != 1) { snprintf(resp, cap, "ERR netsend-ip\n"); return; }
            if (ggx_send_dup_udp(pid, lport, rip4, rport, nbuf, n, nerr, sizeof(nerr)) != 0) {
                snprintf(resp, cap, "%s\n", nerr); return;
            }
            snprintf(resp, cap, "NETSEND ok proto=udp sent=%d lport=%d rip=%s rport=%d ms=%llu\n", n, lport, ip, rport, (unsigned long long)(ggx_mono_ms() - t0));
            return;
        }
        if (sscanf(line, "NETSEND tcp %d %d %899s", &pid, &lport, hex) == 3) {
            int n = ggx_hex2buf(hex, nbuf, (int)sizeof(nbuf));
            if (n <= 0) { snprintf(resp, cap, "ERR netsend-hex=%d\n", n); return; }
            if (ggx_send_dup_tcp(pid, lport, nbuf, n, nerr, sizeof(nerr)) != 0) {
                snprintf(resp, cap, "%s\n", nerr); return;
            }
            snprintf(resp, cap, "NETSEND ok proto=tcp sent=%d lport=%d ms=%llu\n", n, lport, (unsigned long long)(ggx_mono_ms() - t0));
            return;
        }
        snprintf(resp, cap, "ERR netsend-args\n");
        return;
    }
    if (strncmp(line, "PEERSEND ", 9) == 0) {
        ggx_peer_send(line + 9, resp, cap);
        return;
    }
    if (strcmp(line, "PEERPOP") == 0) {
        ggx_peer_pop(resp, cap);
        return;
    }
    if (strncmp(line, "UDPDRESS ", 9) == 0) {
        char target[128] = {0}, mode[16] = {0}, list[700] = {0}, opt[16] = {0};
        int got = sscanf(line, "UDPDRESS %127s %15s %699s %15s", target, mode, list, opt);
        if (got < 3) { snprintf(resp, cap, "ERR udp-args\n"); return; }
        pid = resolve_pid(target);
        if (pid <= 0) { snprintf(resp, cap, "ERR udp-pid-not-found %s\n", target); return; }
        int ucmd = strcmp(mode, "c44") == 0 ? 44 : (strcmp(mode, "c24") == 0 ? 24 : -1);
        if (ucmd < 0) { snprintf(resp, cap, "ERR udp-mode\n"); return; }
        uint32_t ids[128];
        int nid = 0;
        char* p = list;
        while (*p) {
            if (nid >= 128) { snprintf(resp, cap, "ERR udp-too-many-ids\n"); return; }
            char* end = NULL;
            unsigned long long v = strtoull(p, &end, 10);
            if (end == p || v > 0xffffffffULL) { snprintf(resp, cap, "ERR udp-id\n"); return; }
            ids[nid++] = (uint32_t)v;
            p = end;
            if (*p == ',') p++;
            else if (*p) { snprintf(resp, cap, "ERR udp-id\n"); return; }
        }
        if (!nid || (ucmd == 24 && nid != 1)) { snprintf(resp, cap, "ERR udp-ids\n"); return; }
        int share = opt[0] ? atoi(opt) : 1;
        ggx_udp_dress(pid, ucmd, ids, nid, share != 0, resp, cap);
        return;
    }
    if (strncmp(line, "ZSTD_DECOMP ", 12) == 0) {
        ggx_zstd_decomp(line + 12, resp, cap);
        return;
    }
    snprintf(resp, cap, "ERR cmd\n");
}

/* ---------------- Native auto-attach / prewarm engine -------------
 * No game names, no device checks, no script input.  Any app process that
 * maps both libunity.so and libil2cpp.so is treated as an il2cpp game.
 * Field/class index is built in the root helper in C and the ARM64 hook agent
 * is pre-injected before the UI asks, so the first FIELD/HOOK request is warm.
 */
static pthread_mutex_t g_cmd_mu = PTHREAD_MUTEX_INITIALIZER;

/* ---- SELinux-safe file mailbox -------------------------------------------------
 * On several production phones the rooted helper can bind @ggx_<uid> and write to
 * the host's app-private cache, but untrusted_app cannot connect() to the socket
 * created by the su/root domain.  The socket then exists yet every host request
 * fails with helper-socket.  A one-file request/response mailbox in the host's
 * own cache directory crosses those two SELinux domains (the status file already
 * proved root can write there and the app can read it).  Transport is fallback
 * only and uses unique nonce filenames, so late replies can never leak to a newer
 * request and socket transport remains the fast path when allowed. */
static void* ggx_file_mailbox_loop(void* unused) {
    (void)unused;
    if (!g_mailbox_dir[0]) return NULL;
    char* resp = (char*)malloc(131072);
    if (!resp) return NULL;
    for (;;) {
        DIR* d = opendir(g_mailbox_dir);
        char name[192] = {0};
        if (d) {
            struct dirent* de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, ".ggx_freq_", 10) == 0) {
                    snprintf(name, sizeof(name), "%s", de->d_name);
                    break;
                }
            }
            closedir(d);
        }
        if (!name[0]) { usleep(15000); continue; }
        char reqpath[520], resppath[520], tmppath[540];
        snprintf(reqpath, sizeof(reqpath), "%s/%s", g_mailbox_dir, name);
        int fd = open(reqpath, O_RDONLY);
        if (fd < 0) { usleep(5000); continue; }
        char cmd[8192] = {0};
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        unlink(reqpath); /* request is single-consumer; timeout may already have removed it */
        if (n <= 0) continue;
        cmd[n] = 0;
        cmd[strcspn(cmd, "\r\n")] = 0;
        if (!cmd[0]) continue;
        resp[0] = 0;
        pthread_mutex_lock(&g_cmd_mu);
        handle_cmd(cmd, resp, 131072);
        pthread_mutex_unlock(&g_cmd_mu);
        size_t len = strlen(resp);
        while (len > 0 && (resp[len - 1] == '\n' || resp[len - 1] == '\r')) resp[--len] = 0;
        snprintf(resppath, sizeof(resppath), "%s/.ggx_fresp_%s", g_mailbox_dir, name + 10);
        snprintf(tmppath, sizeof(tmppath), "%s.tmp", resppath);
        fd = open(tmppath, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (fd >= 0) {
            size_t off = 0;
            while (off < len) { ssize_t w = write(fd, resp + off, len - off); if (w <= 0) break; off += (size_t)w; }
            close(fd);
            chmod(tmppath, 0666);
            rename(tmppath, resppath);
            chmod(resppath, 0666);
        }
    }
    free(resp);
    return NULL;
}

#if defined(GGX_HAVE_GGHOOK)
static int ggx_pid_is_il2cpp_game(int pid, char* pkg, size_t pkgcap) {
    char path[64]; snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r"); if (!f) return 0;
    int has_unity = 0, has_il2cpp = 0; char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libunity.so")) has_unity = 1;
        if (strstr(line, "libil2cpp.so")) has_il2cpp = 1;
        if (has_unity && has_il2cpp) break;
    }
    fclose(f);
    if (!has_unity || !has_il2cpp) return 0;
    if (pkg && pkgcap) {
        pkg[0] = 0; snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
        FILE* c = fopen(path, "rb");
        if (c) { size_t n = fread(pkg, 1, pkgcap - 1, c); pkg[n] = 0; fclose(c); }
        char* colon = strchr(pkg, ':'); if (colon) *colon = 0;
    }
    return 1;
}
static int ggx_scan_games(int* out, int max) {
    DIR* d = opendir("/proc"); if (!d) return 0;
    int n = 0; struct dirent* de;
    while ((de = readdir(d)) != NULL && n < max) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        int pid = atoi(de->d_name); if (pid <= 0 || pid == (int)getpid()) continue;
        char pkg[160]; if (ggx_pid_is_il2cpp_game(pid, pkg, sizeof(pkg))) out[n++] = pid;
    }
    closedir(d);
    for (int i = 0; i < n; ++i) for (int j = i + 1; j < n; ++j) if (out[j] > out[i]) { int t = out[i]; out[i] = out[j]; out[j] = t; }
    return n;
}
static void* ggx_autowarm_worker(void* unused) {
    (void)unused;
    int warmed_pid = 0;
    uint64_t last_inject_try = 0;
    for (;;) {
        usleep(250000);
        int pids[8]; int n = ggx_scan_games(pids, 8);
        if (n > 0) {
            int pid = pids[0];
            if (pid != warmed_pid) {
                pthread_mutex_lock(&g_cmd_mu);
                char err[128] = {0}; uint64_t t0 = ggx_mono_ms();
                int rc = ensure_target(pid, err, sizeof(err));
                uint64_t ms = ggx_mono_ms() - t0;
                pthread_mutex_unlock(&g_cmd_mu);
                if (rc == 0) {
                    if (g_ci_n >= 256) {
                        warmed_pid = pid;
                        __android_log_print(ANDROID_LOG_INFO, TAG, "autowarm field-index pid=%d classes=%d ms=%llu", pid, g_ci_n, (unsigned long long)ms);
                    } else {
                        /* Unity/il2cpp metadata may not be mapped yet in the first few
                         * hundred ms of app startup.  Keep retrying instead of caching 0. */
                        g_idx_ready = 0;
                        __android_log_print(ANDROID_LOG_INFO, TAG, "autowarm field-index pid=%d pending classes=%d ms=%llu", pid, g_ci_n, (unsigned long long)ms);
                    }
                } else {
                    __android_log_print(ANDROID_LOG_WARN, TAG, "autowarm field-index pid=%d failed ms=%llu %s", pid, (unsigned long long)ms, err);
                }
            }
            /* Only pre-inject after the process has mapped enough il2cpp metadata
             * to build the full index.  Hammering a still-booting Unity process
             * with pause-entry patches is both useless and harmful to Houdini's
             * translated-code cache. */
            if (warmed_pid == pid) {
                for (int i = 0; i < n; ++i) {
                    int gpid = pids[i]; char pong[192] = {0};
                    if (hk_mail_send(gpid, "PING", pong, sizeof(pong), 120) > 0 && strstr(pong, "PONG")) continue;
                    if (__atomic_load_n(&g_inject_busy, __ATOMIC_ACQUIRE)) break;
                    uint64_t now = ggx_mono_ms();
                    if (last_inject_try && now - last_inject_try < 3000) break;
                    last_inject_try = now;
                    char ts[24], resp[160] = {0}; snprintf(ts, sizeof(ts), "%d", gpid);
                    int rc = hk_hook_inject_async(ts, resp, sizeof(resp));
                    __android_log_print(ANDROID_LOG_INFO, TAG, "autowarm inject pid=%d rc=%d ms=%llu %s", gpid, rc, (unsigned long long)(ggx_mono_ms() - now), resp);
                    break;
                }
            }
        } else if (warmed_pid) {
            warmed_pid = 0;
        }
        usleep(1750000);
    }
    return NULL;
}
#endif

static void* mailbox_loop(void* unused) {
    (void)unused;
    char* resp = (char*)malloc(131072);
    if (!resp) return NULL;
    for (;;) {
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        int c = accept4(g_mailbox_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EINTR) continue; usleep(1000); continue; }
        if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            (cred.uid != (uid_t)g_host_uid && cred.uid != 0)) {
            close(c); continue;
        }
        struct timeval tv = { .tv_sec = 8, .tv_usec = 0 };
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char cmd[8192];
        int used = 0;
        while (used < (int)sizeof(cmd) - 1) {
            char ch;
            ssize_t n = recv(c, &ch, 1, 0);
            if (n <= 0) break;
            if (ch == '\n') break;
            if (ch != '\r') cmd[used++] = ch;
        }
        cmd[used] = 0;
        if (used > 0) {
            if (strncmp(cmd, "__PEER_PUSH ", 12) == 0) {
                ggx_peer_push_local(cmd + 12);
                snprintf(resp, 131072, "PEER_ACCEPT\n");
            } else {
                pthread_mutex_lock(&g_cmd_mu);
                handle_cmd(cmd, resp, 131072);
                pthread_mutex_unlock(&g_cmd_mu);
            }
            char* nl = strchr(resp, '\n');
            if (nl) *nl = 0;
            size_t len = strlen(resp);
            size_t off = 0;
            while (off < len) {
                ssize_t w = send(c, resp + off, len - off, MSG_NOSIGNAL);
                if (w <= 0) break;
                off += (size_t)w;
            }
            (void)send(c, "\n", 1, MSG_NOSIGNAL);
        }
        close(c);
    }
    free(resp);
    return NULL;
}

static void helper_launch_status(const char* path, const char* fmt, ...) {
    if (!path || !*path) return;
    char buf[640];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return;
    size_t len = strlen(buf), off = 0;
    while (off < len) { ssize_t w = write(fd, buf + off, len - off); if (w <= 0) break; off += (size_t)w; }
    close(fd);
}

int main(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s gg|rlgg <host_uid> <self_path> [status_path]\n", argv[0]); return 2; }
    const char* role = argv[1];
    g_host_uid = atoi(argv[2]);
    const char* selfpath = argv[3];
    const char* status_path = argc >= 5 ? argv[4] : NULL;
    if (status_path && status_path[0]) {
        snprintf(g_launch_status_path, sizeof(g_launch_status_path), "%s", status_path);
        const char* sslash = strrchr(status_path, '/');
        if (sslash && (size_t)(sslash - status_path) < sizeof(g_mailbox_dir)) {
            memcpy(g_mailbox_dir, status_path, (size_t)(sslash - status_path));
            g_mailbox_dir[sslash - status_path] = 0;
        }
    }
    {
        const char* slash = strrchr(selfpath, '/');
        if (slash && (size_t)(slash - selfpath) < sizeof(g_helper_dir)) {
            memcpy(g_helper_dir, selfpath, (size_t)(slash - selfpath));
            g_helper_dir[slash - selfpath] = 0;
        }
    }
    if (strcmp(role, "gg") != 0 && strcmp(role, "rlgg") != 0) role = "app";
    snprintf(g_role, sizeof(g_role), "%s", role);
    if (g_host_uid <= 0) { fprintf(stderr, "bad host_uid=%s\n", argv[2]); return 2; }
    helper_launch_status(status_path, "helper-main pid=%d euid=%d role=%s self=%s", (int)getpid(), (int)geteuid(), role, selfpath);
    pid_t p = fork();
    if (p < 0) { helper_launch_status(status_path, "fork failed errno=%d", errno); return 1; }
    if (p > 0) return 0;
    setsid();
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
    umask(0);
    helper_launch_status(status_path, "helper-child pid=%d euid=%d start cleanup", (int)getpid(), (int)geteuid());
    kill_older_helpers(role, selfpath);
    cleanup_legacy_files(role, selfpath);
    /* The helper ELF itself is the singleton lock; no lock file is created. */
    int lf = open(selfpath, O_RDONLY);
    if (lf < 0) { helper_launch_status(status_path, "open-self failed errno=%d self=%s", errno, selfpath); return 3; }
    if (flock(lf, LOCK_EX | LOCK_NB) != 0) { helper_launch_status(status_path, "flock-lost errno=%d (another helper already serves)", errno); return 0; }
    g_mailbox_fd = ggx_sock_listen_id(GGX_SOCK_PREFIX_HELPER, g_host_uid);
    if (g_mailbox_fd < 0) {
        int be = errno;
        __android_log_print(ANDROID_LOG_ERROR, TAG, "abstract mailbox bind failed uid=%d errno=%d", g_host_uid, be);
        helper_launch_status(status_path, "bind-failed uid=%d errno=%d (%s) euid=%d", g_host_uid, be, strerror(be), (int)geteuid());
        return 4;
    }
    ggx_start_sniffer();
    { pthread_t ftm; if (pthread_create(&ftm, NULL, ggx_file_mailbox_loop, NULL) == 0) pthread_detach(ftm); }
    helper_launch_status(status_path, "started pid=%d euid=%d uid=%d role=%s socket=@ggx_%d exe=%s", (int)getpid(), (int)geteuid(), g_host_uid, role, g_host_uid, selfpath);
    __android_log_print(ANDROID_LOG_INFO, TAG, "standalone helper started role=%s pid=%d exe=%s socket=@ggx_%d sniffer=%d", role, getpid(), selfpath, g_host_uid, g_sniffer_state);
#if defined(GGX_HAVE_GGHOOK)
    /* Auto-attach disabled for stability: never scan/read/inject a game merely
     * because the host launched.  Field index and injection are opt-in via RPC. */
    __android_log_print(ANDROID_LOG_INFO, TAG, "auto-injection disabled (stability hotfix)");
#endif
    mailbox_loop(NULL);
    return 0;
}
