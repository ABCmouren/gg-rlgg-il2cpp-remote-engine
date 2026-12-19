#define _GNU_SOURCE
#include <android/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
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

#define TAG "GGXEngine"
static char g_req[256] = "/sdcard/.ggx_req";
static char g_resp[256] = "/sdcard/.ggx_resp";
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
                    proc_cmdline_has_token((pid_t)pid, legacy)) kill(pid, pass == 0 ? SIGTERM : SIGKILL);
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

static void handle_cmd(const char* line, char* resp, size_t cap) {
    char a[256] = {0}, b[256] = {0}, s1[256] = {0}, s2[256] = {0};
    int pid = 0, n = 0;
    unsigned long long ua = 0, ub = 0;
    char err[128] = {0};
    resp[0] = 0;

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
    snprintf(resp, cap, "ERR cmd\n");
}

static void* mailbox_loop(void* unused) {
    (void)unused;
    char* resp = (char*)malloc(131072);
    if (!resp) return NULL;
    for (;;) {
        usleep(2000);
        FILE* f = fopen(g_req, "r");
        if (!f) continue;
        char cmd[1024];
        memset(cmd, 0, sizeof(cmd));
        if (!fgets(cmd, sizeof(cmd), f)) { fclose(f); continue; }
        fclose(f);
        remove(g_req);
        size_t l = strlen(cmd);
        while (l && (cmd[l - 1] == '\n' || cmd[l - 1] == '\r')) cmd[--l] = 0;
        if (!l) continue;
        handle_cmd(cmd, resp, 131072);
        char* nl = strchr(resp, '\n');
        if (nl) *nl = 0;
        char tmp[300]; snprintf(tmp, sizeof(tmp), "%s.tmp", g_resp);
        FILE* w = fopen(tmp, "w");
        if (w) {
            fputs(resp, w);
            fclose(w);
            rename(tmp, g_resp);
        }
    }
    free(resp);
    return NULL;
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s gg|rlgg [mailbox_dir] [self_path]\n", argv[0]); return 2; }
    const char* role = argv[1];
    const char* maildir = NULL;
    const char* selfpath = argv[0];
    if (argc >= 3) {
        if (argv[2][0] == '/') {
            maildir = argv[2];
            if (argc >= 4) selfpath = argv[3];
        } else {
            int lv = atoi(argv[2]);
            if (lv == 1 || lv == 2) g_force_level = lv;
        }
    }
    if (strcmp(role, "gg") != 0 && strcmp(role, "rlgg") != 0) role = "app";
    const char* sfx = strcmp(role, "gg") == 0 ? "_gg" : (strcmp(role, "rlgg") == 0 ? "_rlgg" : "");
    if (maildir && maildir[0]) {
        snprintf(g_req, sizeof(g_req), "%s/.ggx_req%s", maildir, sfx);
        snprintf(g_resp, sizeof(g_resp), "%s/.ggx_resp%s", maildir, sfx);
    } else {
        snprintf(g_req, sizeof(g_req), "/sdcard/.ggx_req%s", sfx);
        snprintf(g_resp, sizeof(g_resp), "/sdcard/.ggx_resp%s", sfx);
    }
    pid_t p = fork();
    if (p < 0) return 1;
    if (p > 0) return 0;
    setsid();
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
    umask(0);
    kill_older_helpers(role, selfpath);
    cleanup_legacy_files(role, selfpath);
    /* The helper ELF itself is the singleton lock; no lock file is created. */
    int lf = open(selfpath, O_RDONLY);
    if (lf < 0) return 3;
    if (flock(lf, LOCK_EX | LOCK_NB) != 0) return 0;
    unlink(g_resp);
    __android_log_print(ANDROID_LOG_INFO, TAG, "standalone helper started role=%s pid=%d exe=%s req=%s", role, getpid(), selfpath, g_req);
    mailbox_loop(NULL);
    return 0;
}
