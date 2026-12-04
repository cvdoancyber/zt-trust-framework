/* SPDX-License-Identifier: GPL-2.0 */
/*
 * zt_native.h - lớp tương thích để biên dịch sensors.bpf.c KHÔNG cần BCC.
 *
 * Biên dịch:  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -DZT_NATIVE \
 *                   -I ztagent/bpf -c sensors.bpf.c -o sensors.bpf.o
 * Nạp:        ztagent/bpfload.py (thuần Python: ELF + BTF + relocation CO-RE).
 *
 * Header này cung cấp:
 *   - kiểu cơ bản, khai báo helper theo số hiệu (ổn định trong UAPI);
 *   - các macro map kiểu BCC (BPF_RINGBUF_OUTPUT, BPF_HASH, ...) và cú pháp
 *     phương thức `map.lookup(&k)` (clang -O2 gập con trỏ hàm hằng thành lời gọi trực tiếp);
 *   - TRACEPOINT_PROBE, ZT_KPROBE, ZT_FENTRY, ZT_LSM;
 *   - cấu trúc đối số tracepoint system call (bố cục ABI cố định) và kiểu nhân tối thiểu
 *     (vmlinux_zt.h, có preserve_access_index để bộ nạp sửa offset theo BTF nhân đích).
 */
#ifndef __ZT_NATIVE_H__
#define __ZT_NATIVE_H__

typedef unsigned char u8;
typedef signed char s8;
typedef unsigned short u16;
typedef short s16;
typedef unsigned int u32;
typedef int s32;
typedef unsigned long long u64;
typedef long long s64;
typedef u32 __u32;
typedef u64 __u64;
typedef _Bool bool;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void *)0)
#endif

#define SEC(name) __attribute__((section(name), used))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* native: biên dịch mọi probe; bộ nạp chỉ nạp những probe mà nhân đích hỗ trợ. */
#define HAVE_EXEC 1
#define HAVE_EXIT 1
#define HAVE_EXECVE_SC 1
#define HAVE_EXECVEAT_SC 1
#define HAVE_OPENAT 1
#define HAVE_OPENAT2 1
#define HAVE_OPEN 1
#define HAVE_CREAT 1
#define HAVE_UNLINKAT 1
#define HAVE_UNLINK 1
#define HAVE_RENAMEAT2 1
#define HAVE_RENAMEAT 1
#define HAVE_RENAME 1
#define HAVE_FCHMODAT 1
#define HAVE_FCHMODAT2 1
#define HAVE_CHMOD 1
#define HAVE_FCHMOD 1
#define HAVE_SOCKSTATE 1
#define HAVE_BIND 1
#define HAVE_MODULE_TP 1
#define HAVE_PTRACE 1
#define HAVE_MEMFD 1
#define HAVE_BPF_SC 1
#define HAVE_KILL 1
#define HAVE_IOURING 1
#define HAVE_IOURING_SUBMIT_REQ 1
#define HAVE_IOURING_SUBMIT_SQE 1

/* Nhân phổ biến (Ubuntu/Debian/RHEL) đều bật audit; CO-RE kiểm tra trường lúc nạp. */
#define CONFIG_AUDIT 1

/* ------------------------------------------------------------------ helper */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, u32 size) = (void *)16;
static u64 (*bpf_get_current_task)(void) = (void *)35;
static u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_user)(void *dst, u32 size, const void *src) = (void *)112;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *src) = (void *)113;
static long (*bpf_probe_read_user_str)(void *dst, u32 size, const void *src) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *dst, u32 size, const void *src) = (void *)115;
static long (*bpf_ringbuf_output)(void *rb, void *data, u64 size, u64 flags) = (void *)130;
static void *(*bpf_ringbuf_reserve)(void *rb, u64 size, u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, u64 flags) = (void *)133;
static long (*bpf_d_path)(void *path, char *buf, u32 sz) = (void *)147;

/* ------------------------------------------------------------------ map */
#define ZT_MAP_HASH          1
#define ZT_MAP_ARRAY         2
#define ZT_MAP_PERCPU_ARRAY  6
#define ZT_MAP_LRU_HASH      9
#define ZT_MAP_LPM_TRIE      11
#define ZT_MAP_RINGBUF       27
#define ZT_F_NO_PREALLOC     1

/* Định nghĩa map kiểu cũ (section "maps"): bộ nạp tự tạo map và vá lệnh ld_imm64. */
struct zt_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

struct zt_map_ops {
    void *(*lookup)(const void *key);
    long (*update)(const void *key, const void *val);
    long (*delete)(const void *key);
    void *(*ringbuf_reserve)(u64 size);
    void (*ringbuf_submit)(void *data, u64 flags);
    void (*ringbuf_discard)(void *data, u64 flags);
    long (*ringbuf_output)(void *data, u64 size, u64 flags);
};

#define ZT_DEFINE_MAP(name, mtype, ksz, vsz, maxe, flags)                                     \
    struct zt_map_def SEC("maps") name##__def = { mtype, ksz, vsz, maxe, flags };              \
    static __always_inline void *name##__lookup(const void *k)                                 \
    { return bpf_map_lookup_elem(&name##__def, k); }                                           \
    static __always_inline long name##__update(const void *k, const void *v)                   \
    { return bpf_map_update_elem(&name##__def, k, v, 0); }                                     \
    static __always_inline long name##__delete(const void *k)                                  \
    { return bpf_map_delete_elem(&name##__def, k); }                                           \
    static __always_inline void *name##__rb_reserve(u64 sz)                                    \
    { return bpf_ringbuf_reserve(&name##__def, sz, 0); }                                       \
    static __always_inline void name##__rb_submit(void *d, u64 f) { bpf_ringbuf_submit(d, f); }  \
    static __always_inline void name##__rb_discard(void *d, u64 f) { bpf_ringbuf_discard(d, f); }\
    static __always_inline long name##__rb_output(void *d, u64 sz, u64 f)                       \
    { return bpf_ringbuf_output(&name##__def, d, sz, f); }                                     \
    static const struct zt_map_ops name = {                                                    \
        name##__lookup, name##__update, name##__delete, name##__rb_reserve,                    \
        name##__rb_submit, name##__rb_discard, name##__rb_output }

#define BPF_RINGBUF_OUTPUT(name, pages) \
    ZT_DEFINE_MAP(name, ZT_MAP_RINGBUF, 0, 0, (pages) * 4096, 0)
#define BPF_PERCPU_ARRAY(name, vtype, n) \
    ZT_DEFINE_MAP(name, ZT_MAP_PERCPU_ARRAY, sizeof(u32), sizeof(vtype), n, 0)
#define BPF_ARRAY(name, vtype, n) \
    ZT_DEFINE_MAP(name, ZT_MAP_ARRAY, sizeof(u32), sizeof(vtype), n, 0)
#define BPF_HASH(name, ktype, vtype, n) \
    ZT_DEFINE_MAP(name, ZT_MAP_HASH, sizeof(ktype), sizeof(vtype), n, 0)
#define BPF_LPM_TRIE(name, ktype, vtype, n) \
    ZT_DEFINE_MAP(name, ZT_MAP_LPM_TRIE, sizeof(ktype), sizeof(vtype), n, ZT_F_NO_PREALLOC)
#define ZT_LRU_HASH(name, ktype, vtype, n) \
    ZT_DEFINE_MAP(name, ZT_MAP_LRU_HASH, sizeof(ktype), sizeof(vtype), n, 0)

/* ------------------------------------------------------------------ ngữ cảnh */
struct pt_regs {                     /* x86_64, ổn định (UAPI) */
    unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
    unsigned long ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define PT_REGS_PARM1(x) ((x)->di)
#define PT_REGS_PARM2(x) ((x)->si)

#include "vmlinux_zt.h"

/* Tracepoint có kiểu trong BTF: dùng trace_event_raw_* (CO-RE theo tên). */
#define tracepoint__sched__sched_process_exec      trace_event_raw_sched_process_exec
#define tracepoint__sched__sched_process_exit      trace_event_raw_sched_process_exit_zt
#define tracepoint__sock__inet_sock_set_state      trace_event_raw_inet_sock_set_state
#define tracepoint__module__module_load            trace_event_raw_module_load
#define tracepoint__io_uring__io_uring_create      trace_event_raw_io_uring_create
#define tracepoint__io_uring__io_uring_submit_req  trace_event_raw_io_uring_submit_req
#define tracepoint__io_uring__io_uring_submit_sqe  trace_event_raw_io_uring_submit_sqe
struct trace_event_raw_sched_process_exit_zt { char __pad_ent[8]; };

#define TP_DATA_LOC(a, f) ((a)->__data_loc_##f)

/* Tracepoint system call: 8 byte trường chung + int __syscall_nr + đối số 8 byte/slot. */
#define ZT_SC_HDR  unsigned long long __common; int __syscall_nr; int __pad_nr
struct tracepoint__syscalls__sys_enter_execve    { ZT_SC_HDR; const char *filename; const char *const *argv; const char *const *envp; };
struct tracepoint__syscalls__sys_exit_execve     { ZT_SC_HDR; long ret; };
struct tracepoint__syscalls__sys_enter_execveat  { ZT_SC_HDR; long fd; const char *filename; const char *const *argv; const char *const *envp; long flags; };
struct tracepoint__syscalls__sys_exit_execveat   { ZT_SC_HDR; long ret; };
struct tracepoint__syscalls__sys_enter_openat    { ZT_SC_HDR; long dfd; const char *filename; long flags; long mode; };
struct tracepoint__syscalls__sys_enter_openat2   { ZT_SC_HDR; long dfd; const char *filename; void *how; long usize; };
struct tracepoint__syscalls__sys_enter_open      { ZT_SC_HDR; const char *filename; long flags; long mode; };
struct tracepoint__syscalls__sys_enter_creat     { ZT_SC_HDR; const char *pathname; long mode; };
struct tracepoint__syscalls__sys_enter_unlinkat  { ZT_SC_HDR; long dfd; const char *pathname; long flag; };
struct tracepoint__syscalls__sys_enter_unlink    { ZT_SC_HDR; const char *pathname; };
struct tracepoint__syscalls__sys_enter_renameat2 { ZT_SC_HDR; long olddfd; const char *oldname; long newdfd; const char *newname; long flags; };
struct tracepoint__syscalls__sys_enter_renameat  { ZT_SC_HDR; long olddfd; const char *oldname; long newdfd; const char *newname; };
struct tracepoint__syscalls__sys_enter_rename    { ZT_SC_HDR; const char *oldname; const char *newname; };
struct tracepoint__syscalls__sys_enter_fchmodat  { ZT_SC_HDR; long dfd; const char *filename; long mode; };
struct tracepoint__syscalls__sys_enter_fchmodat2 { ZT_SC_HDR; long dfd; const char *filename; long mode; long flags; };
struct tracepoint__syscalls__sys_enter_chmod     { ZT_SC_HDR; const char *filename; long mode; };
struct tracepoint__syscalls__sys_enter_fchmod    { ZT_SC_HDR; long fd; long mode; };
struct tracepoint__syscalls__sys_enter_bind      { ZT_SC_HDR; long fd; void *umyaddr; long addrlen; };
struct tracepoint__syscalls__sys_enter_ptrace    { ZT_SC_HDR; long request; long pid; long addr; long data; };
struct tracepoint__syscalls__sys_enter_memfd_create { ZT_SC_HDR; const char *uname; long flags; };
struct tracepoint__syscalls__sys_enter_bpf       { ZT_SC_HDR; long cmd; void *uattr; long size; };
struct tracepoint__syscalls__sys_enter_kill      { ZT_SC_HDR; long pid; long sig; };

/* ------------------------------------------------------------------ chương trình */
#define ZT_TP_T(cat, ev) struct tracepoint__##cat##__##ev
#define TRACEPOINT_PROBE(cat, ev)                                                              \
    ZT_TP_T(cat, ev);                                                                          \
    static __always_inline int ____tp_##ev(ZT_TP_T(cat, ev) *args);                            \
    SEC("tracepoint/" #cat "/" #ev) int tp__##ev(void *ctx)                                    \
    { return ____tp_##ev((ZT_TP_T(cat, ev) *)ctx); }                                           \
    static __always_inline int ____tp_##ev(ZT_TP_T(cat, ev) *args)

/* kprobe với một đối số; bộ nạp ưu tiên bản fentry (cùng thân hàm) khi nhân hỗ trợ. */
#define ZT_KPROBE1(fn, t1, a1, body_fn)                                                         \
    SEC("kprobe/" #fn) int kprobe__##fn(struct pt_regs *ctx)                                    \
    { return body_fn((t1)PT_REGS_PARM1(ctx)); }                                                 \
    SEC("fentry/" #fn) int fentry__##fn(unsigned long long *ctx)                                \
    { return body_fn((t1)ctx[0]); }

/* fentry / LSM: ctx là mảng đối số 64 bit theo nguyên mẫu hàm trong BTF. */
#define ZT_FENTRY(fn) SEC("fentry/" #fn) int fentry__##fn(unsigned long long *ctx)
#define ZT_LSM(hook)  SEC("lsm/" #hook) int lsm__##hook(unsigned long long *ctx)

char _license[] SEC("license") = "GPL";

#endif /* __ZT_NATIVE_H__ */
