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
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <stddef.h>
#include <atomic>
#include <elf.h>
#include <string>
#include <vector>

#define TAG "GGHookCore"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)
#define MAX_HOOKS 64
#define MAX_PROXY_SLOTS 16
#define MAX_RX_RULES 8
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
  std::atomic<int> drop_on;
  std::atomic<int> drop_arg;
  std::atomic<unsigned long long> drop_val;
  std::atomic<unsigned long long> drop_mask;
  std::atomic<unsigned long long> drop_ret;
  std::atomic<unsigned long long> drop_hits;
  /* Generic post-call packet rules. All semantics (argument indices, header
   * match, protobuf varint fields, filter values) are supplied at runtime by
   * the caller; the agent embeds no game protocol definitions. */
  struct RxRule {
    std::atomic<int> on;
    std::atomic<unsigned long long> ret_val;
    std::atomic<int> buf_arg;
    std::atomic<int> len_arg;
    std::atomic<int> hdr_off;
    std::atomic<int> hdr_len;
    std::atomic<unsigned long long> hdr_val;
    std::atomic<int> action;      /* 0=drop whole datagram, 1=strip matching records */
    std::atomic<unsigned> rec_field;
    std::atomic<unsigned> eq_field;
    std::atomic<unsigned long long> eq_value;
    std::atomic<unsigned> nz_field;
  } rx_rules[MAX_RX_RULES];
  std::atomic<unsigned long long> rx_dropped;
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
static int g_listen_fd = -1;
static int g_client_fd = -1;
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

/* Minimal protobuf wire helpers for inbound movement packet filtering. */
static int pb_read_varint(const unsigned char *b, size_t len, size_t *pos, uint64_t *out) {
  uint64_t v = 0; unsigned shift = 0;
  while (*pos < len && shift <= 63) {
    unsigned char c = b[(*pos)++];
    v |= (uint64_t)(c & 0x7f) << shift;
    if (c < 0x80) { *out = v; return 1; }
    shift += 7;
  }
  return 0;
}
static int pb_skip_value(const unsigned char *b, size_t len, size_t *pos, int wire) {
  uint64_t v = 0;
  if (wire == 0) return pb_read_varint(b, len, pos, &v);
  if (wire == 1) { if (*pos + 8 > len) return 0; *pos += 8; return 1; }
  if (wire == 2) { if (!pb_read_varint(b, len, pos, &v) || v > len - *pos) return 0; *pos += (size_t)v; return 1; }
  if (wire == 5) { if (*pos + 4 > len) return 0; *pos += 4; return 1; }
  return 0;
}
/* Generic protobuf-wire helpers for caller-defined packet rules. The agent does
 * not assign meaning to any field number or packet header; all selectors below
 * are supplied at runtime through PROXY_RX_RULE. */
static int pb_match_conditions(const unsigned char *b, size_t len, unsigned eq_field, uint64_t eq_value, unsigned nz_field) {
  size_t pos = 0;
  int eq_ok = (eq_field == 0), nz_ok = (nz_field == 0);
  while (pos < len) {
    uint64_t tag = 0;
    if (!pb_read_varint(b, len, &pos, &tag)) return 0;
    unsigned field = (unsigned)(tag >> 3), wire = (unsigned)(tag & 7);
    if (wire == 0) {
      uint64_t v = 0;
      if (!pb_read_varint(b, len, &pos, &v)) return 0;
      if (eq_field && field == eq_field) { if (v != eq_value) return 0; eq_ok = 1; }
      else if (nz_field && field == nz_field && v != 0) nz_ok = 1;
    } else if (!pb_skip_value(b, len, &pos, wire)) return 0;
  }
  return eq_ok && nz_ok;
}

/* Returns 2=drop whole datagram, 1=rewritten in place, 0=no change, -1=header/format mismatch. */
static int pb_apply_rule(unsigned char *buf, size_t total, uint64_t hdr_val, int hdr_off, int hdr_len,
                         int action, unsigned rec_field, unsigned eq_field, uint64_t eq_value, unsigned nz_field,
                         size_t *new_len) {
  if (!buf || hdr_off < 0 || hdr_len < 1 || hdr_len > 8) return -1;
  size_t off = (size_t)hdr_off, hl = (size_t)hdr_len;
  if (off > total || hl > total - off) return -1;
  uint64_t got = 0;
  for (size_t i = 0; i < hl; ++i) got = (got << 8) | buf[off + i];
  uint64_t mask = (hl == 8) ? ~0ULL : ((1ULL << (hl * 8)) - 1ULL);
  if ((got & mask) != (hdr_val & mask)) return -1;
  size_t data_start = off + hl;
  if (action == 0) {
    if (pb_match_conditions(buf + data_start, total - data_start, eq_field, eq_value, nz_field)) return 2;
    return 0;
  }
  if (action != 1 || rec_field == 0) return -1;
  /* Pass 1: validate and count without mutating a malformed packet. */
  size_t r = data_start, kept = data_start; int removed = 0;
  while (r < total) {
    size_t start = r; uint64_t tag = 0;
    if (!pb_read_varint(buf, total, &r, &tag)) return -1;
    unsigned field = (unsigned)(tag >> 3), wire = (unsigned)(tag & 7);
    int strip = 0;
    if (wire == 2) {
      uint64_t flen = 0;
      if (!pb_read_varint(buf, total, &r, &flen) || flen > total - r) return -1;
      size_t ds = r; r += (size_t)flen;
      if (field == rec_field && pb_match_conditions(buf + ds, (size_t)flen, eq_field, eq_value, nz_field)) strip = 1;
    } else if (!pb_skip_value(buf, total, &r, (int)wire)) return -1;
    if (strip) removed = 1; else kept += r - start;
  }
  if (!removed) return 0;
  if (kept <= data_start) return 2;
  /* Pass 2: compact only after the full structure validated. */
  r = data_start; size_t w = data_start;
  while (r < total) {
    size_t start = r; uint64_t tag = 0;
    if (!pb_read_varint(buf, total, &r, &tag)) return -1;
    unsigned field = (unsigned)(tag >> 3), wire = (unsigned)(tag & 7);
    int strip = 0;
    if (wire == 2) {
      uint64_t flen = 0;
      if (!pb_read_varint(buf, total, &r, &flen) || flen > total - r) return -1;
      size_t ds = r; r += (size_t)flen;
      if (field == rec_field && pb_match_conditions(buf + ds, (size_t)flen, eq_field, eq_value, nz_field)) strip = 1;
    } else if (!pb_skip_value(buf, total, &r, (int)wire)) return -1;
    if (!strip) { size_t n = r - start; if (w != start) memmove(buf + w, buf + start, n); w += n; }
  }
  *new_len = w;
  return 1;
}
static int rx_post_filter(HookSlot *s, unsigned long long ret, const unsigned long long args[8]) {
  if (!s) return 0;
  for (int i = 0; i < MAX_RX_RULES; ++i) {
    HookSlot::RxRule &r = s->rx_rules[i];
    if (!r.on.load(std::memory_order_acquire)) continue;
    if (ret != r.ret_val.load(std::memory_order_relaxed)) continue;
    int ba = r.buf_arg.load(std::memory_order_relaxed), la = r.len_arg.load(std::memory_order_relaxed);
    if (ba < 0 || ba >= 8 || la < 0 || la >= 8 || ba == la) continue;
    if (args[ba] < 0x10000ULL || args[la] < 0x10000ULL) continue;
    unsigned char *buf = (unsigned char *)(uintptr_t)args[ba];
    unsigned *plen = (unsigned *)(uintptr_t)args[la];
    if (!buf || !plen) continue;
    unsigned len = *plen;
    if (len == 0 || len > 262144) continue;
    size_t nl = len;
    int rc = pb_apply_rule(buf, (size_t)len, r.hdr_val.load(std::memory_order_relaxed),
                           r.hdr_off.load(std::memory_order_relaxed), r.hdr_len.load(std::memory_order_relaxed),
                           r.action.load(std::memory_order_relaxed), r.rec_field.load(std::memory_order_relaxed),
                           r.eq_field.load(std::memory_order_relaxed), r.eq_value.load(std::memory_order_relaxed),
                           r.nz_field.load(std::memory_order_relaxed), &nl);
    if (rc < 0) continue; /* header or packet did not match this rule */
    if (rc == 2) { s->rx_dropped.fetch_add(1, std::memory_order_relaxed); return 1; }
    if (rc == 1 && nl > 0 && nl <= len) { s->rx_dropped.fetch_add(1, std::memory_order_relaxed); *plen = (unsigned)nl; }
    return 0;
  }
  return 0;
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
    if (s->drop_on.load(std::memory_order_acquire)) { \
      int di = s->drop_arg.load(std::memory_order_relaxed); \
      if (di >= 0 && di < 8) { \
        unsigned long long dv = args[di] & s->drop_mask.load(std::memory_order_relaxed); \
        if (dv == s->drop_val.load(std::memory_order_relaxed)) { \
          unsigned long long dr = s->drop_ret.load(std::memory_order_relaxed); \
          s->drop_hits.fetch_add(1, std::memory_order_relaxed); \
          publish_proxy(s, ts, args, dr); \
          return dr; \
        } \
      } \
    } \
    unsigned long long ret = 0; \
    for (int pass_ = 0; pass_ < 64; ++pass_) { \
      ret = (unsigned long long)SHADOWHOOK_CALL_PREV(proxy_##N, a0, a1, a2, a3, a4, a5, a6, a7); \
      if (!rx_post_filter(s, ret, args)) break; \
    } \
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
      g_hooks[i].drop_on.store(0, std::memory_order_relaxed);
      g_hooks[i].drop_hits.store(0, std::memory_order_relaxed);
      for (int r = 0; r < MAX_RX_RULES; ++r) {
        g_hooks[i].rx_rules[r].on.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].ret_val.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].buf_arg.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].len_arg.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].hdr_off.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].hdr_len.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].hdr_val.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].action.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].rec_field.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].eq_field.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].eq_value.store(0, std::memory_order_relaxed);
        g_hooks[i].rx_rules[r].nz_field.store(0, std::memory_order_relaxed);
      }
      g_hooks[i].rx_dropped.store(0, std::memory_order_relaxed);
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
  s->drop_on.store(0, std::memory_order_release);
  for (int r = 0; r < MAX_RX_RULES; ++r) s->rx_rules[r].on.store(0, std::memory_order_release);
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
  if (g_client_fd < 0) return;
  /* The helper reads one logical response up to the first newline.  Encode
   * embedded record separators as '|' so multiline replies such as EVENTS,
   * MODULES and METHODS arrive intact instead of being cut at the header.
   * Lua consumers already translate '|' back to '\n'. */
  static char wire[RESP_CAP + 2];
  size_t n = 0;
  for (const char *p = s; p && *p && n < RESP_CAP; ++p) {
    char c = *p;
    if (c == '\r' || c == '\n') c = '|';
    wire[n++] = c;
  }
  while (n > 0 && wire[n - 1] == '|') --n;
  wire[n++] = '\n';
  size_t o = 0;
  while (o < n) {
    ssize_t w = send(g_client_fd, wire + o, n - o, MSG_NOSIGNAL);
    if (w <= 0) break;
    o += (size_t)w;
  }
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

// ---------------- IL2CPP runtime invoke bridge ----------------
struct I2Api {
  void* handle = nullptr; bool ready = false; uintptr_t unity_base = 0; std::string build_id; void* domain = nullptr;
  void* (*domain_get)() = nullptr;
  const void** (*domain_get_assemblies)(void*, size_t*) = nullptr;
  void* (*assembly_get_image)(const void*) = nullptr;
  const char* (*image_get_name)(void*) = nullptr;
  void* (*class_from_name)(void*, const char*, const char*) = nullptr;
  const void* (*class_get_method_from_name)(void*, const char*, int) = nullptr;
  void* (*thread_current)() = nullptr;
  void* (*thread_attach)(void*) = nullptr;
  void* (*object_unbox)(void*) = nullptr;
  void* (*runtime_invoke)(const void*, void*, void**, void**) = nullptr;
  std::vector<void*> images;
};
struct I2CfgSlot { std::string name; uintptr_t rva; };
static I2Api g_i2;
/* Optional caller-supplied mapping for stripped IL2CPP builds. The agent ships
 * with no build ids and no RVAs; game-specific layouts are configured from Lua
 * through IL2CPP_RVA. If no mapping is supplied, exported symbols are used. */
static std::string g_i2_cfg_build;
static std::vector<I2CfgSlot> g_i2_cfg;
static void i2_find_unity() {
  g_i2.build_id.clear();
  dl_iterate_phdr([](dl_phdr_info* info, size_t, void*) -> int {
    if (!info->dlpi_name) return 0;
    std::string n = info->dlpi_name;
    if (n.size() < 11 || n.substr(n.size() - 11) != "libunity.so") return 0;
    g_i2.unity_base = (uintptr_t)info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
      auto& ph = info->dlpi_phdr[i];
      if (ph.p_type != PT_NOTE || ph.p_memsz > 65536) continue;
      auto* s = (const uint8_t*)(info->dlpi_addr + ph.p_vaddr); size_t c = 0;
      while (c + sizeof(Elf64_Nhdr) <= ph.p_memsz) {
        Elf64_Nhdr no; memcpy(&no, s + c, sizeof(no)); c += sizeof(no);
        size_t names = (no.n_namesz + 3) & ~3u, desc = (no.n_descsz + 3) & ~3u;
        if (names > ph.p_memsz - c || desc > ph.p_memsz - c - names) break;
        if (no.n_type == NT_GNU_BUILD_ID && no.n_namesz == 4 && !memcmp(s + c, "GNU", 4)) {
          for (unsigned j = 0; j < no.n_descsz; j++) { char b[3]; snprintf(b, 3, "%02x", s[c + names + j]); g_i2.build_id += b; }
          return 1;
        }
        c += names + desc;
      }
    }
    return 1;
  }, nullptr);
}
static bool i2_is_exec(uintptr_t a) {
  FILE* f = fopen("/proc/self/maps", "r"); if (!f) return false;
  char line[512]; bool ok = false;
  while (fgets(line, sizeof(line), f)) {
    unsigned long long s = 0, e = 0; char perms[8] = {0};
    if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) != 3) continue;
    if (a < s || a >= e) continue;
    if (perms[2] == 'x') { ok = true; break; }
    if (perms[0] == 'r' && (strstr(line, "/arm64/") || strstr(line, "/arm/") || strstr(line, "libil2cpp.so") || strstr(line, "libunity.so"))) { ok = true; break; }
  }
  fclose(f); return ok;
}
static void* i2_api_sym(const char* name) {
  if (g_i2.unity_base && !g_i2_cfg_build.empty() && g_i2.build_id == g_i2_cfg_build) {
    for (auto& s : g_i2_cfg) if (s.name == name) {
      if (s.rva < 0x1000 || s.rva > 0x40000000ULL) return nullptr;
      void* p = nullptr; memcpy(&p, (void*)(g_i2.unity_base + s.rva), 8);
      return (p && i2_is_exec((uintptr_t)p)) ? p : nullptr;
    }
  }
  return g_i2.handle ? shadowhook_dlsym(g_i2.handle, name) : nullptr;
}
template<class T> static T i2_bind(T& out, const char* name) { out = (T)i2_api_sym(name); return out; }
#define I2BIND(field,name) i2_bind(g_i2.field,"il2cpp_" name)
static void i2_refresh_images() {
  g_i2.images.clear();
  if (!g_i2.domain || !g_i2.domain_get_assemblies || !g_i2.assembly_get_image) return;
  size_t n = 0; const void** arr = g_i2.domain_get_assemblies(g_i2.domain, &n);
  if (!arr || n > 1024) n = n > 1024 ? 1024 : n;
  for (size_t i = 0; i < n; i++) {
    void* img = g_i2.assembly_get_image(arr[i]); if (img) g_i2.images.push_back(img);
  }
}
static bool i2_ensure() {
  if (g_i2.ready) return true;
  i2_find_unity();
  if (!g_i2.handle) g_i2.handle = shadowhook_dlopen("libil2cpp.so");
  if (!g_i2.handle) return false;
  I2BIND(domain_get,"domain_get"); I2BIND(domain_get_assemblies,"domain_get_assemblies"); I2BIND(assembly_get_image,"assembly_get_image");
  I2BIND(image_get_name,"image_get_name"); I2BIND(class_from_name,"class_from_name"); I2BIND(class_get_method_from_name,"class_get_method_from_name");
  I2BIND(thread_current,"thread_current"); I2BIND(thread_attach,"thread_attach"); I2BIND(object_unbox,"object_unbox");
  I2BIND(runtime_invoke,"runtime_invoke");
  if (!g_i2.domain_get || !g_i2.domain_get_assemblies || !g_i2.assembly_get_image || !g_i2.image_get_name || !g_i2.class_from_name || !g_i2.class_get_method_from_name || !g_i2.runtime_invoke) return false;
  g_i2.domain = g_i2.domain_get(); if (!g_i2.domain) return false;
  if (g_i2.thread_current && !g_i2.thread_current() && g_i2.thread_attach) g_i2.thread_attach(g_i2.domain);
  i2_refresh_images(); g_i2.ready = true;
  LOGI("il2cpp invoke api ready build=%s images=%zu runtime_invoke=%p", g_i2.build_id.c_str(), g_i2.images.size(), g_i2.runtime_invoke);
  return true;
}
static void* i2_find_class(const char* fullname) {
  if (!i2_ensure()) return nullptr;
  char nsbuf[160] = {0};
  const char* name = fullname ? fullname : "";
  const char* dot = strrchr(name, '.');
  if (dot) {
    size_t nl = (size_t)(dot - name);
    if (nl >= sizeof(nsbuf)) return nullptr;
    memcpy(nsbuf, name, nl); nsbuf[nl] = 0;
    name = dot + 1;
  }
  const char* ns = nsbuf;
  i2_refresh_images();
  /* Prefer most recently loaded images (hot-update assemblies are loaded last), then older ones. */
  for (size_t i = g_i2.images.size(); i > 0; --i) { void* im = g_i2.images[i - 1]; void* k = g_i2.class_from_name(im, ns, name); if (k) return k; }
  return nullptr;
}
#undef I2BIND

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
    snprintf(resp, RESP_CAP, "PONG pid=%d version=generic-11 hooks=%d events=%llu calls=%llu arming=%s\n", getpid(), used,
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
  } else if (strncmp(line, "PROXY_DROP ", 11) == 0) {
    unsigned id = 0; char arg[32] = {0}, val[32] = {0}, mask[32] = {0}, ret[32] = {0};
    int n = sscanf(line, "PROXY_DROP %u %31s %31s %31s %31s", &id, arg, val, mask, ret);
    if (id < 1 || id > MAX_PROXY_SLOTS) snprintf(resp, RESP_CAP, "ERR proxy-drop-id\n");
    else {
      HookSlot *s = &g_hooks[id - 1];
      if (!s->used.load(std::memory_order_acquire) || s->kind != KIND_PROXY) snprintf(resp, RESP_CAP, "ERR not-proxy\n");
      else if (n == 2 && !strcmp(arg, "OFF")) {
        s->drop_on.store(0, std::memory_order_release);
        snprintf(resp, RESP_CAP, "OK proxy-drop id=%u OFF hits=%llu\n", id, (unsigned long long)s->drop_hits.load());
      } else if (n >= 3) {
        int ai = atoi(arg);
        if (ai < 0 || ai >= 8) snprintf(resp, RESP_CAP, "ERR proxy-drop-arg\n");
        else {
          unsigned long long mv = strtoull(val, nullptr, 0);
          unsigned long long mm = mask[0] ? strtoull(mask, nullptr, 0) : ~0ULL;
          unsigned long long mr = ret[0] ? strtoull(ret, nullptr, 0) : 0ULL;
          s->drop_arg.store(ai, std::memory_order_relaxed);
          s->drop_mask.store(mm, std::memory_order_relaxed);
          s->drop_val.store(mv, std::memory_order_relaxed);
          s->drop_ret.store(mr, std::memory_order_relaxed);
          s->drop_hits.store(0, std::memory_order_relaxed);
          s->drop_on.store(1, std::memory_order_release);
          snprintf(resp, RESP_CAP, "OK proxy-drop id=%u arg=%d value=0x%llx mask=0x%llx ret=0x%llx\n",
                   id, ai, mv, mm, mr);
        }
      } else snprintf(resp, RESP_CAP, "ERR proxy-drop-args\n");
    }
  } else if (strncmp(line, "PROXY_RX_RULE ", 14) == 0) {
    unsigned id = 0, idx = 0; char t1[32] = {0}, t2[32] = {0};
    int n1 = sscanf(line, "PROXY_RX_RULE %u %31s", &id, t1);
    if (id < 1 || id > MAX_PROXY_SLOTS) snprintf(resp, RESP_CAP, "ERR rx-rule-id\n");
    else {
      HookSlot *s = &g_hooks[id - 1];
      if (!s->used.load(std::memory_order_acquire) || s->kind != KIND_PROXY) snprintf(resp, RESP_CAP, "ERR not-proxy\n");
      else if (n1 == 2 && !strcmp(t1, "OFF")) {
        for (int i = 0; i < MAX_RX_RULES; ++i) s->rx_rules[i].on.store(0, std::memory_order_release);
        snprintf(resp, RESP_CAP, "OK rx-rule id=%u OFF dropped=%llu\n", id, (unsigned long long)s->rx_dropped.load(std::memory_order_relaxed));
      } else {
        int n2 = sscanf(line, "PROXY_RX_RULE %u %u %31s", &id, &idx, t2);
        if (n2 == 3 && idx < MAX_RX_RULES && !strcmp(t2, "OFF")) {
          s->rx_rules[idx].on.store(0, std::memory_order_release);
          snprintf(resp, RESP_CAP, "OK rx-rule id=%u idx=%u OFF\n", id, idx);
        } else {
          unsigned long long rv = 0, hv = 0, eqv = 0; unsigned ba = 0, la = 0, ho = 0, hl = 0, act = 0, rf = 0, ef = 0, nf = 0; char hvhex[32] = {0}, state[16] = {0};
          int got = sscanf(line, "PROXY_RX_RULE %u %u %15s %llu %u %u %u %u %31s %u %u %u %llu %u", &id, &idx, state, &rv, &ba, &la, &ho, &hl, hvhex, &act, &rf, &ef, &eqv, &nf);
          if (got != 14 || strcmp(state, "ON") || idx >= MAX_RX_RULES || ba >= 8 || la >= 8 || ba == la || ho > 256 || hl < 1 || hl > 8 || act > 1 || (act == 1 && rf == 0) || ef > 0x1fffffffU || nf > 0x1fffffffU || rf > 0x1fffffffU) {
            snprintf(resp, RESP_CAP, "ERR rx-rule-args got=%d\n", got);
          } else {
            char *ep = nullptr; hv = strtoull(hvhex, &ep, 16);
            if (!ep || *ep) snprintf(resp, RESP_CAP, "ERR rx-rule-header\n");
            else {
              bool any = false; for (int i = 0; i < MAX_RX_RULES; ++i) any = any || s->rx_rules[i].on.load(std::memory_order_relaxed);
              if (!any) s->rx_dropped.store(0, std::memory_order_relaxed);
              HookSlot::RxRule &r = s->rx_rules[idx];
              r.ret_val.store(rv, std::memory_order_relaxed); r.buf_arg.store((int)ba, std::memory_order_relaxed); r.len_arg.store((int)la, std::memory_order_relaxed);
              r.hdr_off.store((int)ho, std::memory_order_relaxed); r.hdr_len.store((int)hl, std::memory_order_relaxed); r.hdr_val.store(hv, std::memory_order_relaxed);
              r.action.store((int)act, std::memory_order_relaxed); r.rec_field.store(rf, std::memory_order_relaxed); r.eq_field.store(ef, std::memory_order_relaxed);
              r.eq_value.store(eqv, std::memory_order_relaxed); r.nz_field.store(nf, std::memory_order_relaxed);
              r.on.store(1, std::memory_order_release);
              snprintf(resp, RESP_CAP, "OK rx-rule id=%u idx=%u action=%u hdr=%llx\n", id, idx, act, hv);
            }
          }
        }
      }
    }
  } else if (strncmp(line, "PROXY_RX_STATS ", 15) == 0) {
    unsigned id = 0;
    if (sscanf(line, "PROXY_RX_STATS %u", &id) == 1 && id >= 1 && id <= MAX_PROXY_SLOTS) {
      HookSlot *s = &g_hooks[id - 1];
      if (s->used.load(std::memory_order_acquire) && s->kind == KIND_PROXY) {
        int active = 0; for (int i = 0; i < MAX_RX_RULES; ++i) if (s->rx_rules[i].on.load(std::memory_order_relaxed)) active++;
        snprintf(resp, RESP_CAP, "OK rx-stats id=%u rules=%d dropped=%llu calls=%llu\n", id, active, (unsigned long long)s->rx_dropped.load(std::memory_order_relaxed), (unsigned long long)s->calls.load(std::memory_order_relaxed));
      } else snprintf(resp, RESP_CAP, "ERR not-proxy\n");
    } else snprintf(resp, RESP_CAP, "ERR rx-stats-args\n");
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
  } else if (!strcmp(line, "IL2CPP_STATUS")) {
    if (!i2_ensure()) snprintf(resp, RESP_CAP, "ERR il2cpp-api build=%s handle=%p domain=%p get=%p asm=%p image_name=%p class=%p method=%p thr_cur=%p thr_att=%p rinvoke=%p unbox=%p\n", g_i2.build_id.c_str(), g_i2.handle, g_i2.domain, g_i2.domain_get, g_i2.domain_get_assemblies, g_i2.assembly_get_image, g_i2.image_get_name, g_i2.class_from_name, g_i2.class_get_method_from_name, g_i2.thread_current, g_i2.thread_attach, g_i2.runtime_invoke, g_i2.object_unbox);
    else {
      int match = (!g_i2_cfg_build.empty() && g_i2_cfg_build == g_i2.build_id) ? 1 : 0;
      snprintf(resp, RESP_CAP, "OK il2cpp=1 build=%s images=%zu runtime_invoke=%p configured=%zu build_match=%d\n",
               g_i2.build_id.c_str(), g_i2.images.size(), g_i2.runtime_invoke, g_i2_cfg.size(), match);
    }
  } else if (strncmp(line, "IL2CPP_RVA ", 11) == 0) {
    char build[128] = {0}; int used = 0;
    if (sscanf(line, "IL2CPP_RVA %127s%n", build, &used) != 1 || !build[0]) snprintf(resp, RESP_CAP, "ERR il2cpp-rva-args\n");
    else {
      i2_find_unity();
      if (g_i2.build_id.empty()) snprintf(resp, RESP_CAP, "ERR unity-build-id-unavailable\n");
      else if (g_i2.build_id != build) snprintf(resp, RESP_CAP, "ERR il2cpp-build-mismatch got=%s want=%s\n", g_i2.build_id.c_str(), build);
      else {
        std::vector<I2CfgSlot> cfg; const char* p = line + used; int pairs = 0, bad = 0;
        for (;;) {
          while (*p == ' ' || *p == '\t') ++p; if (!*p) break;
          char nm[128] = {0}, rv[40] = {0}; int k = 0;
          if (sscanf(p, "%127s %39s%n", nm, rv, &k) != 2) { bad = 1; break; }
          char* ep = nullptr; unsigned long long val = strtoull(rv, &ep, 16);
          if (!ep || *ep || val < 0x1000ULL || val > 0x40000000ULL || cfg.size() >= 128) { bad = 1; break; }
          cfg.push_back({std::string(nm), (uintptr_t)val}); p += k; pairs++;
        }
        if (bad || pairs == 0) snprintf(resp, RESP_CAP, "ERR il2cpp-rva-args\n");
        else {
          g_i2_cfg_build = build; g_i2_cfg = cfg; g_i2.ready = false;
          snprintf(resp, RESP_CAP, "OK il2cpp-rva build=%s count=%d\n", build, pairs);
        }
      }
    }
  } else if (strncmp(line, "IL2CPP_CALL ", 12) == 0) {
    /* Generic IL2CPP runtime_invoke helper: no game class/method names are
     * embedded here. Callers pass class/method/argc and up to four raw argument
     * blobs in hex. This is used for read-only engine queries such as Unity Physics. */
    char clsname[128] = {0}, mname[128] = {0}, objhex[40] = {0}, h[4][129] = {{0}};
    int argc = 0;
    int nf = sscanf(line, "IL2CPP_CALL %127s %127s %d %39s %128s %128s %128s %128s", clsname, mname, &argc, objhex, h[0], h[1], h[2], h[3]);
    if (nf < 4 + argc || argc < 0 || argc > 4 || !i2_ensure()) {
      snprintf(resp, RESP_CAP, "ERR il2cpp-call parse/init argc=%d nf=%d\n", argc, nf);
    } else {
      uint64_t obj = strtoull(objhex, nullptr, 16);
      void* cls = nullptr;
      if (!strcmp(clsname, "@obj")) {
        /* 通用对象分派：从对象头取实际 Il2CppClass，不写死地址/类名。 */
        if (obj > 0x10000) memcpy(&cls, (void*)(uintptr_t)obj, 8);
      } else cls = i2_find_class(clsname);
      const void* method = cls ? g_i2.class_get_method_from_name(cls, mname, argc) : nullptr;
      if (!cls || !method) {
        snprintf(resp, RESP_CAP, "ERR il2cpp-call method cls=%p method=%p argc=%d\n", cls, method, argc);
      } else {
        unsigned char abuf[4][64];
        int alen[4] = {0, 0, 0, 0};
        int bad = 0;
        for (int ai = 0; ai < argc; ++ai) {
          if (!strcmp(h[ai], "-") || !h[ai][0]) { bad = 1; break; }
          size_t hl = strlen(h[ai]);
          if ((hl & 1) || hl > sizeof(abuf[ai]) * 2) { bad = 1; break; }
          alen[ai] = (int)(hl / 2);
          for (int j = 0; j < alen[ai]; ++j) {
            char bb[3] = {h[ai][j * 2], h[ai][j * 2 + 1], 0};
            char* ep = nullptr; long v = strtol(bb, &ep, 16);
            if (!ep || *ep) { bad = 1; break; }
            abuf[ai][j] = (unsigned char)v;
          }
          if (bad) break;
        }
        if (bad) snprintf(resp, RESP_CAP, "ERR il2cpp-call arg-hex argc=%d\n", argc);
        else {
          void* params[4] = {nullptr, nullptr, nullptr, nullptr};
          for (int pi = 0; pi < argc; ++pi) params[pi] = abuf[pi];
          void* exc = nullptr;
          void* ret = g_i2.runtime_invoke(method, (void*)(uintptr_t)obj, argc ? params : nullptr, &exc);
          char unboxhex[65] = "-";
          if (ret && g_i2.object_unbox) {
            void* up = g_i2.object_unbox(ret);
            if (up) {
              const unsigned char* ub = (const unsigned char*)up;
              for (int j = 0; j < 8; ++j) snprintf(unboxhex + j * 2, 3, "%02x", ub[j]);
            }
          }
          snprintf(resp, RESP_CAP, "OK il2cpp-call ret=%p exc=%p unbox=%s\n", ret, exc, unboxhex);
        }
      }
    }
  } else if (sscanf(line, "IL2CPP_METHOD %159s %159s %d", a, b, &uid) == 3) {
    if (!i2_ensure()) snprintf(resp, RESP_CAP, "ERR il2cpp-api\n");
    else {
      void* cls = i2_find_class(a);
      const void* method = cls ? g_i2.class_get_method_from_name(cls, b, (int)uid) : nullptr;
      snprintf(resp, RESP_CAP, "OK il2cpp-method cls=%p method=%p argc=%d\n", cls, method, (int)uid);
    }
  } else if (strncmp(line, "ZSTD_DECOMP ", 12) == 0) {
    /* Generic zstd frame decompression helper: ZSTD_DECOMP <lib> <hex>.
     * The caller supplies the already-loaded library name; no implicit fallback. */
    char lib[96] = {0};
    const char* p = line + 12; while (*p == ' ') ++p;
    const char* sp = strchr(p, ' ');
    const char* hx = nullptr;
    if (sp) { size_t n = (size_t)(sp - p); if (n >= sizeof(lib)) n = sizeof(lib) - 1; memcpy(lib, p, n); hx = sp + 1; while (*hx == ' ') ++hx; }
    size_t hl = hx ? strlen(hx) : 0;
    if (!lib[0] || !hx || !*hx || (hl & 1) || hl > 16000) {
      snprintf(resp, RESP_CAP, "ERR zstd-args\n");
    } else {
      size_t sl = hl / 2;
      unsigned char* src = (unsigned char*)malloc(sl ? sl : 1);
      int bad = src ? 0 : 1;
      if (src) {
        for (size_t i = 0; i < sl; ++i) {
          char bb[3] = { hx[i * 2], hx[i * 2 + 1], 0 };
          char* ep = nullptr; long v = strtol(bb, &ep, 16);
          if (!ep || *ep) { bad = 1; break; }
          src[i] = (unsigned char)v;
        }
      }
      if (bad) { free(src); snprintf(resp, RESP_CAP, "ERR zstd-hex\n"); }
      else {
        static char cached_lib[96] = {0};
        static void* cached_h = nullptr;
        void* h = nullptr;
        if (cached_h && strcmp(cached_lib, lib) == 0) h = cached_h;
        else {
          h = dlopen(lib, RTLD_NOW | RTLD_GLOBAL);
          if (h) { snprintf(cached_lib, sizeof(cached_lib), "%s", lib); cached_h = h; }
        }
        if (!h) snprintf(resp, RESP_CAP, "ERR zstd-dlopen %s\n", dlerror() ? dlerror() : "null");
        else {
          typedef size_t (*zstd_decompress_fn)(void*, size_t, const void*, size_t);
          typedef unsigned (*zstd_iserror_fn)(size_t);
          zstd_decompress_fn zd = (zstd_decompress_fn)dlsym(h, "ZSTD_decompress");
          zstd_iserror_fn zi = (zstd_iserror_fn)dlsym(h, "ZSTD_isError");
          if (!zd || !zi) snprintf(resp, RESP_CAP, "ERR zstd-symbol\n");
          else {
            size_t cap = 16384;
            unsigned char* dst = (unsigned char*)malloc(cap);
            if (!dst) snprintf(resp, RESP_CAP, "ERR zstd-oom\n");
            else {
              size_t r = zd(dst, cap, src, sl);
              if (zi(r)) snprintf(resp, RESP_CAP, "ERR zstd-decompress %zu\n", r);
              else {
                size_t maxbytes = (RESP_CAP - 96) / 2;
                size_t outn = r > maxbytes ? maxbytes : r;
                int u = snprintf(resp, RESP_CAP, "OK zstd n=%zu out=%zu hex=", r, outn);
                static const char hxchg[] = "0123456789abcdef";
                for (size_t i = 0; i < outn; ++i) { unsigned char c = dst[i]; resp[u++] = hxchg[c >> 4]; resp[u++] = hxchg[c & 15]; }
                resp[u] = 0;
              }
              free(dst);
            }
          }
        }
        free(src);
      }
    }
  } else {
    snprintf(resp, RESP_CAP, "ERR cmd\n");
  }
  write_resp(resp);
}

static void *server(void *) {
  LOGI("generic mailbox listening on abstract socket @gghook_%d", getpid());
  for (;;) {
    int c = accept4(g_listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (c < 0) { if (errno == EINTR) continue; usleep(1000); continue; }
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 || cred.uid != 0) {
      close(c);
      continue;
    }
    g_client_fd = c;
    struct timeval tv = { .tv_sec = 12, .tv_usec = 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    for (;;) {
      char line[8192];
      int used = 0;
      while (used < (int)sizeof(line) - 1) {
        char ch;
        ssize_t n = recv(c, &ch, 1, 0);
        if (n <= 0) break;
        if (ch == '\n') break;
        if (ch != '\r') line[used++] = ch;
      }
      line[used] = 0;
      if (used <= 0) break;
      handle_cmd(line);
    }
    g_client_fd = -1;
    close(c);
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
  struct sockaddr_un su;
  memset(&su, 0, sizeof(su));
  su.sun_family = AF_UNIX;
  int nl = snprintf(su.sun_path + 1, sizeof(su.sun_path) - 1, "gghook_%d", getpid());
  socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)nl);
  g_listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (g_listen_fd >= 0 && bind(g_listen_fd, (struct sockaddr*)&su, slen) == 0 && listen(g_listen_fd, 16) == 0) {
    /* bound: no filesystem path and no package-name dependency */
  } else if (g_listen_fd >= 0) {
    close(g_listen_fd);
    g_listen_fd = -1;
  }
  pthread_t th;
  if (g_listen_fd >= 0 && pthread_create(&th, nullptr, server, nullptr) == 0) pthread_detach(th);
  pthread_t ih;
  if (pthread_create(&ih, nullptr, shadowhook_worker, nullptr) == 0) pthread_detach(ih);
  else { g_sh_errno.store(SHADOWHOOK_ERRNO_INIT_TASK, std::memory_order_release); g_sh_state.store(2, std::memory_order_release); }
}
