// GGHook generic ARM64 dynamic hook agent.
// Core responsibilities only: load ShadowHook (official upstream), install/uninstall
// generic inline intercepts and integer/pointer proxy hooks, and publish register
// snapshots through a process-local mailbox. No game names, class layouts, script
// catalogs, or interpreter-specific logic live here.
#include "shadowhook.h"
#include <android/log.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <sys/stat.h>
#include <atomic>

#define TAG "GGHookCore"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)
#define MAX_HOOKS 64
#define MAX_PROXY_SLOTS 16
#define MAX_EVENTS 2048
#define RESP_CAP 49152
#define KIND_INTERCEPT 1
#define KIND_PROXY 2

struct HookSlot {
  std::atomic<bool> used;
  unsigned id;
  unsigned char kind;
  char label[48];
  void *target;
  void *stub;
  std::atomic<unsigned long long> calls;
};

struct Event {
  std::atomic<unsigned long long> seq;
  unsigned id;
  unsigned char kind;
  unsigned long long ts;
  unsigned long long args[8];
  unsigned long long ret;
  unsigned long long sp;
  unsigned long long lr;
  unsigned long long calls;
  char label[48];
};

static HookSlot g_hooks[MAX_HOOKS];
static Event g_events[MAX_EVENTS];
static std::atomic<unsigned long long> g_event_seq{0};
static std::atomic<unsigned long long> g_hook_calls{0};
static char g_req[256] = {0}, g_resp[256] = {0};
static std::atomic<bool> g_ready{false};
static std::atomic<int> g_sh_state{0}; // 0=initializing, 1=armed, 2=failed
static std::atomic<int> g_sh_errno{-1};
static char g_resp_buf[RESP_CAP];

static unsigned long long mono_ns() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void sanitize_label(char *dst, size_t cap, const char *src) {
  if (!cap) return;
  size_t n = 0;
  if (src) {
    for (; src[n] && n + 1 < cap; ++n) {
      unsigned char c = (unsigned char)src[n];
      dst[n] = (c > 0x20 && c < 0x7f) ? (char)c : '_';
    }
  }
  dst[n] = 0;
}

static void publish_pre(HookSlot *s, const shadowhook_cpu_context_t *c) {
  unsigned long long seq = g_event_seq.fetch_add(1, std::memory_order_relaxed) + 1;
  Event &e = g_events[(seq - 1) % MAX_EVENTS];
  e.seq.store(0, std::memory_order_relaxed);
  e.id = s->id;
  e.kind = KIND_INTERCEPT;
  e.ts = mono_ns();
  for (int i = 0; i < 8; ++i) e.args[i] = (unsigned long long)c->regs[i];
  e.ret = 0;
  e.sp = (unsigned long long)c->sp;
  e.lr = (unsigned long long)c->regs[30];
  e.calls = s->calls.fetch_add(1, std::memory_order_relaxed) + 1;
  memcpy(e.label, s->label, sizeof(e.label));
  g_hook_calls.fetch_add(1, std::memory_order_relaxed);
  e.seq.store(seq, std::memory_order_release);
}

static void publish_proxy(HookSlot *s, unsigned long long ts, const unsigned long long args[8], unsigned long long ret) {
  unsigned long long seq = g_event_seq.fetch_add(1, std::memory_order_relaxed) + 1;
  Event &e = g_events[(seq - 1) % MAX_EVENTS];
  e.seq.store(0, std::memory_order_relaxed);
  e.id = s->id;
  e.kind = KIND_PROXY;
  e.ts = ts;
  for (int i = 0; i < 8; ++i) e.args[i] = args[i];
  e.ret = ret;
  e.sp = 0;
  e.lr = 0;
  e.calls = s->calls.fetch_add(1, std::memory_order_relaxed) + 1;
  memcpy(e.label, s->label, sizeof(e.label));
  g_hook_calls.fetch_add(1, std::memory_order_relaxed);
  e.seq.store(seq, std::memory_order_release);
}

static void pre_interceptor(shadowhook_cpu_context_t *c, void *data) {
  HookSlot *s = (HookSlot *)data;
  if (s && s->used.load(std::memory_order_acquire)) publish_pre(s, c);
}

// Generic native proxy for integer/pointer-ABI functions up to 8 arguments.
// Returning unsigned long long also covers void and smaller integer returns (low bits).
#define DEFINE_PROXY(N) \
  static unsigned long long __attribute__((noinline, used)) proxy_##N( \
      unsigned long long a0, unsigned long long a1, unsigned long long a2, unsigned long long a3, \
      unsigned long long a4, unsigned long long a5, unsigned long long a6, unsigned long long a7) { \
    SHADOWHOOK_STACK_SCOPE(); \
    HookSlot *s = &g_hooks[N]; \
    if (!s->used.load(std::memory_order_acquire)) \
      return (unsigned long long)SHADOWHOOK_CALL_PREV(proxy_##N, a0, a1, a2, a3, a4, a5, a6, a7); \
    unsigned long long ts = mono_ns(); \
    unsigned long long args[8] = {a0, a1, a2, a3, a4, a5, a6, a7}; \
    unsigned long long ret = (unsigned long long)SHADOWHOOK_CALL_PREV(proxy_##N, a0, a1, a2, a3, a4, a5, a6, a7); \
    publish_proxy(s, ts, args, ret); \
    return ret; \
  }

#define PROXY_LIST(X) \
  X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)
PROXY_LIST(DEFINE_PROXY)
#undef DEFINE_PROXY
#define PROXY_ENTRY(N) reinterpret_cast<void *>(proxy_##N),
static void *g_proxy_fns[MAX_PROXY_SLOTS] = { PROXY_LIST(PROXY_ENTRY) };
#undef PROXY_ENTRY

static HookSlot *alloc_slot(int proxy) {
  int lo = proxy ? 0 : MAX_PROXY_SLOTS;
  int hi = proxy ? MAX_PROXY_SLOTS : MAX_HOOKS;
  for (int i = lo; i < hi; ++i) {
    bool expected = false;
    if (g_hooks[i].used.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
      g_hooks[i].calls.store(0, std::memory_order_relaxed);
      g_hooks[i].id = (unsigned)i + 1;
      g_hooks[i].kind = proxy ? KIND_PROXY : KIND_INTERCEPT;
      g_hooks[i].target = nullptr;
      g_hooks[i].stub = nullptr;
      g_hooks[i].label[0] = 0;
      return &g_hooks[i];
    }
  }
  return nullptr;
}

static void release_slot(HookSlot *s) {
  if (!s) return;
  s->stub = nullptr;
  s->target = nullptr;
  s->label[0] = 0;
  s->kind = 0;
  s->used.store(false, std::memory_order_release);
}

static int install_intercept(void *target, const char *label, int use_sym, const char *lib, const char *sym, char *resp, size_t cap) {
  HookSlot *s = alloc_slot(0);
  if (!s) { snprintf(resp, cap, "ERR no-slot\n"); return -1; }
  sanitize_label(s->label, sizeof(s->label), label);
  s->target = target;
  if (use_sym) s->stub = shadowhook_intercept_sym_name(lib, sym, pre_interceptor, s, 0);
  else s->stub = shadowhook_intercept_func_addr(target, pre_interceptor, s, 0);
  int err = shadowhook_get_errno();
  if (!s->stub) {
    release_slot(s);
    snprintf(resp, cap, "ERR intercept code=%d msg=%s\n", err, shadowhook_to_errmsg(err));
    return -1;
  }
  if (use_sym) snprintf(resp, cap, "OK id=%u kind=intercept lib=%s sym=%s stub=%p\n", s->id, lib, sym, s->stub);
  else snprintf(resp, cap, "OK id=%u kind=intercept target=%p stub=%p\n", s->id, target, s->stub);
  return 0;
}

static int install_proxy(void *target, const char *label, int use_sym, const char *lib, const char *sym, char *resp, size_t cap) {
  int idx = -1;
  for (int i = 0; i < MAX_PROXY_SLOTS; ++i) {
    bool expected = false;
    if (g_hooks[i].used.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
      idx = i; break;
    }
  }
  if (idx < 0) { snprintf(resp, cap, "ERR no-proxy-slot\n"); return -1; }
  HookSlot *s = &g_hooks[idx];
  memset((void *)&s->calls, 0, sizeof(s->calls));
  s->id = (unsigned)idx + 1;
  s->kind = KIND_PROXY;
  s->target = target;
  s->stub = nullptr;
  sanitize_label(s->label, sizeof(s->label), label);
  void *orig = nullptr;
  if (use_sym) s->stub = shadowhook_hook_sym_name(lib, sym, g_proxy_fns[idx], &orig);
  else s->stub = shadowhook_hook_func_addr(target, g_proxy_fns[idx], &orig);
  int err = shadowhook_get_errno();
  if (!s->stub || !orig) {
    if (s->stub) shadowhook_unhook(s->stub);
    release_slot(s);
    snprintf(resp, cap, "ERR proxy code=%d msg=%s\n", err, shadowhook_to_errmsg(err));
    return -1;
  }
  if (use_sym) snprintf(resp, cap, "OK id=%u kind=proxy lib=%s sym=%s stub=%p orig=%p args=8 abi=integer-pointer\n", s->id, lib, sym, s->stub, orig);
  else snprintf(resp, cap, "OK id=%u kind=proxy target=%p stub=%p orig=%p args=8 abi=integer-pointer\n", s->id, target, s->stub, orig);
  return 0;
}

static void write_resp(const char *s) {
  char tmp[288];
  snprintf(tmp, sizeof(tmp), "%s.tmp", g_resp);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) return;
  size_t n = strlen(s), o = 0;
  while (o < n) { ssize_t w = write(fd, s + o, n - o); if (w <= 0) break; o += (size_t)w; }
  close(fd);
  chmod(tmp, 0666);
  rename(tmp, g_resp);
  chmod(g_resp, 0666);
}

static const char *lib_from_proc(char *out, size_t cap) {
  FILE *f = fopen("/proc/self/cmdline", "rb");
  if (!f) return "unknown";
  size_t n = fread(out, 1, cap - 1, f);
  fclose(f);
  out[n] = 0;
  char *c = strchr(out, ':');
  if (c) *c = 0;
  return out;
}

extern "C" __attribute__((noinline, visibility("default"))) unsigned long long gghook_selftest_fn(unsigned long long a, unsigned long long b) {
  asm volatile("" ::: "memory");
  return a + b;
}
extern "C" __attribute__((noinline, visibility("default"))) unsigned long long gghook_selftest_proxy_fn(unsigned long long a, unsigned long long b) {
  asm volatile("" ::: "memory");
  return a + b;
}
extern "C" __attribute__((visibility("default"))) int gghook_agent_ping() { return g_ready.load() ? 1 : 0; }

struct ModuleList { char *buf; int used; int cap; int count; };
static int module_cb(struct dl_phdr_info *info, size_t, void *data) {
  ModuleList *m = (ModuleList *)data;
  if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
  if (strstr(info->dlpi_name, "/arm64/") == nullptr && strstr(info->dlpi_name, "libunity.so") == nullptr && strstr(info->dlpi_name, "libil2cpp.so") == nullptr) return 0;
  if (!strstr(info->dlpi_name, "/arm64/")) return 0;
  unsigned long long lo = ~0ULL, hi = 0;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) &ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD) continue;
    unsigned long long a = (unsigned long long)info->dlpi_addr + ph.p_vaddr;
    unsigned long long b = a + ph.p_memsz;
    if (a < lo) lo = a;
    if (b > hi) hi = b;
  }
  if (hi <= lo) return 0;
  int n = snprintf(m->buf + m->used, (size_t)(m->cap - m->used), " M base=0x%llx end=0x%llx path=%s", lo, hi, info->dlpi_name);
  if (n > 0 && m->used + n < m->cap) { m->used += n; m->count++; }
  return 0;
}

static void handle_cmd(char *line) {
  while (*line == ' ' || *line == '\t') line++;
  line[strcspn(line, "\r\n")] = 0;
  if (!*line) return;
  char a[160] = {0}, b[160] = {0}, c[160] = {0};
  unsigned uid = 0;
  char *resp = g_resp_buf;
  resp[0] = 0;

  if (!strcmp(line, "PING")) {
    int used = 0;
    for (int i = 0; i < MAX_HOOKS; ++i) if (g_hooks[i].used.load(std::memory_order_acquire)) used++;
    /* Agent worker initializes ShadowHook after dlopen returns. Let early PINGs wait
     * briefly so helper injection returns only when arming is final. If it fails, PING
     * still works and exposes the exact ShadowHook errno for diagnostics. */
    int shst = g_sh_state.load(std::memory_order_acquire);
    for (int i = 0; i < 1600 && shst == 0; ++i) { usleep(5000); shst = g_sh_state.load(std::memory_order_acquire); }
    char arming[96];
    if (shst == 1) snprintf(arming, sizeof(arming), "shadowhook-upstream-2.0.1");
    else if (shst == 2) snprintf(arming, sizeof(arming), "shadowhook-init-failed-%d", g_sh_errno.load(std::memory_order_acquire));
    else snprintf(arming, sizeof(arming), "initializing");
    snprintf(resp, RESP_CAP, "PONG pid=%d version=generic-4 hooks=%d events=%llu calls=%llu arming=%s\n", getpid(), used,
             (unsigned long long)g_event_seq.load(), (unsigned long long)g_hook_calls.load(), arming);
  } else if (sscanf(line, "INTERCEPT_SYM %159s %159s %159s", a, b, c) == 3) {
    install_intercept(nullptr, c, 1, a, b, resp, RESP_CAP);
  } else if (sscanf(line, "INTERCEPT %159s %159s", a, b) == 2) {
    unsigned long long addr = strtoull(a, 0, 16);
    if (addr < 0x1000) snprintf(resp, RESP_CAP, "ERR bad-address\n");
    else install_intercept((void *)(uintptr_t)addr, b, 0, nullptr, nullptr, resp, RESP_CAP);
  } else if (sscanf(line, "PROXY_ADDR %159s %159s", a, b) == 2) {
    unsigned long long addr = strtoull(a, 0, 16);
    if (addr < 0x1000) snprintf(resp, RESP_CAP, "ERR bad-address\n");
    else install_proxy((void *)(uintptr_t)addr, b, 0, nullptr, nullptr, resp, RESP_CAP);
  } else if (sscanf(line, "PROXY_SYM %159s %159s %159s", a, b, c) == 3) {
    install_proxy(nullptr, c, 1, a, b, resp, RESP_CAP);
  } else if (sscanf(line, "RESOLVE %159s %159s", a, b) == 2) {
    void *h = shadowhook_dlopen(a);
    void *p = h ? shadowhook_dlsym(h, b) : nullptr;
    if (p) snprintf(resp, RESP_CAP, "OK lib=%s sym=%s addr=%p\n", a, b, p);
    else snprintf(resp, RESP_CAP, "ERR unresolved lib=%s sym=%s errno=%d\n", a, b, errno);
  } else if (!strcmp(line, "MODULES")) {
    ModuleList m = {resp, 0, RESP_CAP, 0};
    m.used = snprintf(resp, RESP_CAP, "OK modules");
    dl_iterate_phdr(module_cb, &m);
    if (m.used < RESP_CAP - 2) { resp[m.used++] = '\n'; resp[m.used] = 0; }
  } else if (!strcmp(line, "HOOKS")) {
    int u = snprintf(resp, RESP_CAP, "OK hooks");
    for (int i = 0; i < MAX_HOOKS; ++i) {
      if (!g_hooks[i].used.load(std::memory_order_acquire)) continue;
      const char *k = g_hooks[i].kind == KIND_PROXY ? "proxy" : "intercept";
      u += snprintf(resp + u, RESP_CAP - u, " #%u:%s:%s=%llu", g_hooks[i].id, k, g_hooks[i].label, (unsigned long long)g_hooks[i].calls.load());
    }
    snprintf(resp + u, RESP_CAP - u, "\n");
  } else if (sscanf(line, "UNHOOK %u", &uid) == 1) {
    int id = (int)uid;
    if (id > 0 && id <= MAX_HOOKS && g_hooks[id - 1].used.load(std::memory_order_acquire)) {
      HookSlot *s = &g_hooks[id - 1];
      int rc = s->kind == KIND_PROXY ? shadowhook_unhook(s->stub) : shadowhook_unintercept(s->stub);
      if (rc == 0) { release_slot(s); snprintf(resp, RESP_CAP, "OK unhook id=%d\n", id); }
      else snprintf(resp, RESP_CAP, "ERR unhook code=%d\n", rc);
    } else snprintf(resp, RESP_CAP, "ERR not-found\n");
  } else if (sscanf(line, "CLEAR %u", &uid) == 1) {
    int id = (int)uid;
    if (id > 0 && id <= MAX_HOOKS && g_hooks[id - 1].used.load(std::memory_order_acquire)) {
      g_hooks[id - 1].calls.store(0);
      snprintf(resp, RESP_CAP, "OK clear id=%d\n", id);
    } else snprintf(resp, RESP_CAP, "ERR not-found\n");
  } else if (!strcmp(line, "RESET_EVENTS")) {
    for (int i = 0; i < MAX_EVENTS; ++i) g_events[i].seq.store(0, std::memory_order_release);
    g_event_seq.fetch_add(MAX_EVENTS, std::memory_order_relaxed);
    snprintf(resp, RESP_CAP, "OK reset-events events=%llu\n", (unsigned long long)g_event_seq.load());
  } else if (!strncmp(line, "EVENTS", 6)) {
    unsigned long long since = 0; int maxn = 96;
    char *q = line + 6; while (*q == ' ') q++;
    if (*q && sscanf(q, "%llu %d", &since, &maxn) < 1) since = 0;
    if (maxn <= 0 || maxn > 192) maxn = 96;
    unsigned long long total = g_event_seq.load(std::memory_order_acquire);
    unsigned long long from = since ? since + 1 : (total > MAX_EVENTS ? total - MAX_EVENTS + 1 : 1);
    unsigned long long ring_lo = total > MAX_EVENTS ? total - MAX_EVENTS + 1 : 1;
    if (from < ring_lo) from = ring_lo;
    int u = snprintf(resp, RESP_CAP, "OK events=%llu from=%llu", total, from);
    int emitted = 0; unsigned long long last = since;
    for (unsigned long long qn = from; qn <= total && emitted < maxn; ++qn) {
      Event &e = g_events[(qn - 1) % MAX_EVENTS];
      if (e.seq.load(std::memory_order_acquire) != qn) continue;
      if (e.kind == KIND_PROXY) {
        u += snprintf(resp + u, RESP_CAP - u, "\nE kind=proxy id=%u seq=%llu ts=%llu c=%llu label=%s a=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx r0=%llx",
                      e.id, qn, e.ts, e.calls, e.label, e.args[0], e.args[1], e.args[2], e.args[3], e.args[4], e.args[5], e.args[6], e.args[7], e.ret);
      } else {
        u += snprintf(resp + u, RESP_CAP - u, "\nE kind=pre id=%u seq=%llu ts=%llu c=%llu label=%s x=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx sp=%llx lr=%llx",
                      e.id, qn, e.ts, e.calls, e.label, e.args[0], e.args[1], e.args[2], e.args[3], e.args[4], e.args[5], e.args[6], e.args[7], e.sp, e.lr);
      }
      if (u > RESP_CAP - 512) break;
      emitted++; last = qn;
    }
    if (u < RESP_CAP - 80) u += snprintf(resp + u, RESP_CAP - u, "\nEND emitted=%d last=%llu more=%d", emitted, last, total > last ? 1 : 0);
  } else if (!strcmp(line, "SELFTEST")) {
    int slot = -1;
    for (int i = MAX_PROXY_SLOTS; i < MAX_HOOKS; ++i) if (!g_hooks[i].used.load(std::memory_order_acquire)) { slot = i; break; }
    if (slot < 0) snprintf(resp, RESP_CAP, "ERR no-slot\n");
    else {
      HookSlot *s = &g_hooks[slot];
      s->used.store(true, std::memory_order_release); s->id = (unsigned)slot + 1; s->kind = KIND_INTERCEPT; s->target = (void *)gghook_selftest_fn;
      sanitize_label(s->label, sizeof(s->label), "self-test-intercept"); s->calls.store(0);
      s->stub = shadowhook_intercept_func_addr((void *)gghook_selftest_fn, pre_interceptor, s, 0);
      if (!s->stub) { int err = shadowhook_get_errno(); release_slot(s); snprintf(resp, RESP_CAP, "ERR selftest code=%d msg=%s\n", err, shadowhook_to_errmsg(err)); }
      else { unsigned long long v = gghook_selftest_fn(40, 2); unsigned long long calls = s->calls.load(); shadowhook_unintercept(s->stub); release_slot(s); snprintf(resp, RESP_CAP, "OK result=%llu calls=%llu\n", v, calls); }
    }
  } else if (!strcmp(line, "SELFTEST_PROXY")) {
    bool expected = false;
    if (!g_hooks[0].used.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) snprintf(resp, RESP_CAP, "ERR no-proxy-slot\n");
    else {
      HookSlot *s = &g_hooks[0]; s->id = 1; s->kind = KIND_PROXY; s->target = (void *)gghook_selftest_proxy_fn; s->calls.store(0);
      sanitize_label(s->label, sizeof(s->label), "self-test-proxy");
      void *orig = nullptr;
      s->stub = shadowhook_hook_func_addr((void *)gghook_selftest_proxy_fn, g_proxy_fns[0], &orig);
      if (!s->stub || !orig) { int err = shadowhook_get_errno(); if (s->stub) shadowhook_unhook(s->stub); release_slot(s); snprintf(resp, RESP_CAP, "ERR selftest-proxy code=%d msg=%s\n", err, shadowhook_to_errmsg(err)); }
      else { unsigned long long v = gghook_selftest_proxy_fn(40, 2); unsigned long long calls = s->calls.load(); shadowhook_unhook(s->stub); release_slot(s); snprintf(resp, RESP_CAP, "OK result=%llu calls=%llu\n", v, calls); }
    }
  } else {
    snprintf(resp, RESP_CAP, "ERR cmd\n");
  }
  write_resp(resp);
}

static void *server(void *) {
  LOGI("generic mailbox loop req=%s", g_req);
  for (;;) {
    usleep(1500);
    int fd = open(g_req, O_RDONLY);
    if (fd < 0) continue;
    char line[8192] = {0};
    ssize_t n = read(fd, line, sizeof(line) - 1);
    close(fd);
    if (n <= 0) { unlink(g_req); continue; }
    unlink(g_req);
    handle_cmd(line);
  }
  return nullptr;
}

static void* shadowhook_worker(void*) {
  /* The constructor runs under the target's dynamic-loader lock. Return from dlopen
   * first, then arm ShadowHook on our own thread. */
  usleep(20000);
  int r = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
  int e = shadowhook_get_errno();
  LOGI("init pid=%d shadowhook=%d err=%d %s", getpid(), r, e, shadowhook_to_errmsg(e));
  g_sh_errno.store(e, std::memory_order_release);
  if (r == 0) { g_sh_state.store(1, std::memory_order_release); g_ready.store(true, std::memory_order_release); }
  else g_sh_state.store(2, std::memory_order_release);
  return nullptr;
}
__attribute__((constructor)) static void init() {
  char pkg[128]; lib_from_proc(pkg, sizeof(pkg));
  char dir[256]; snprintf(dir, sizeof(dir), "/data/user/0/%s/cache", pkg);
  snprintf(g_req, sizeof(g_req), "%s/.gghook_req", dir);
  snprintf(g_resp, sizeof(g_resp), "%s/.gghook_resp", dir);
  int fd = open(g_req, O_WRONLY | O_CREAT, 0666); if (fd >= 0) close(fd);
  fd = open(g_resp, O_WRONLY | O_CREAT, 0666); if (fd >= 0) close(fd);
  chmod(g_req, 0666); chmod(g_resp, 0666);
  pthread_t th;
  if (pthread_create(&th, nullptr, server, nullptr) == 0) pthread_detach(th);
  pthread_t ih;
  if (pthread_create(&ih, nullptr, shadowhook_worker, nullptr) == 0) pthread_detach(ih);
  else { g_sh_errno.store(SHADOWHOOK_ERRNO_INIT_TASK, std::memory_order_release); g_sh_state.store(2, std::memory_order_release); }
}
