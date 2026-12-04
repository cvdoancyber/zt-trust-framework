// SPDX-License-Identifier: GPL-2.0
/*
 * ztagent - cảm biến eBPF cho framework đánh giá độ tin cậy liên tục.
 *
 * Một mã nguồn, hai cách biên dịch:
 *   - BCC (mặc định): python3-bpfcc biên dịch lúc chạy với kernel headers. Các macro
 *     HAVE_* do agent định nghĩa khi tracepoint/hàm tương ứng tồn tại.
 *   - native (-DZT_NATIVE): clang biên dịch MỘT LẦN thành tệp .o có BTF; bộ nạp thuần
 *     Python ztagent/bpfload.py áp relocation CO-RE theo /sys/kernel/btf/vmlinux của nhân
 *     đích. Không cần BCC, libbpf hay kernel headers trên máy giám sát.
 *
 * Nguyên tắc thiết kế:
 *   1. Lọc sớm trong nhân: sự kiện tệp chỉ lên user space khi đường dẫn khớp tiền tố trong
 *      LPM trie `watch_paths` VÀ loại truy cập khớp mặt nạ. Đường dẫn tương đối được đối
 *      chiếu theo TÊN tệp (`watch_names`) rồi user space phân giải qua /proc/<pid>/cwd|fd.
 *   2. Giám sát tệp không phụ thuộc system call khi nhân cho phép: fentry trên
 *      security_file_open + bpf_d_path cho đường dẫn tuyệt đối, bắt cả thao tác qua io_uring.
 *      Opcode io_uring nhạy cảm được ghi nhận thêm qua tracepoint io_uring_submit_req.
 *   3. Chống quá tải: lọc trùng trong nhân (LRU) cho sự kiện tệp, kết nối, io_uring.
 *   4. Mọi truy cập cấu trúc nhân dùng bpf_probe_read_kernel() tường minh.
 */
#ifdef ZT_NATIVE
#include "zt_native.h"
#else
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm_types.h>
#ifdef HAVE_FENTRY_FILE_OPEN
#include <linux/fs.h>
#endif
#define TP_DATA_LOC(a, f) ((a)->data_loc_##f)
#define ZT_LRU_HASH(name, k, v, n) BPF_TABLE("lru_hash", k, v, name, n)
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef RINGBUF_PAGES
#define RINGBUF_PAGES 256          /* 256 trang x 4 KiB = 1 MiB, phải là lũy thừa 2 */
#endif

#define ZT_COMM_LEN   16
#define FNAME_LEN     256
#define ARGS_LEN      256
#define PATH_KEY_LEN  64
#define NAME_KEY_LEN  32

/* ---- loại sự kiện (đồng bộ với ztagent/events.py) ---- */
#define EVT_EXEC       1
#define EVT_EXIT       2
#define EVT_OPEN       3
#define EVT_UNLINK     4
#define EVT_RENAME     5
#define EVT_CHMOD      6
#define EVT_CONNECT    7
#define EVT_BIND       8
#define EVT_PRIV       9
#define EVT_MODULE     10
#define EVT_PTRACE     11
#define EVT_MEMFD      12
#define EVT_BPF        13
#define EVT_KILL       14
#define EVT_IOURING    15
#define EVT_IOURING_OP 16

/* ---- lớp truy cập tệp (mặt nạ giá trị trong watch_paths) ---- */
#define ACC_READ    0x01
#define ACC_WRITE   0x02
#define ACC_TRUNC   0x04
#define ACC_CREAT   0x08
#define ACC_UNLINK  0x10
#define ACC_RENAME  0x20
#define ZT_F_REL    0x100          /* aux: đường dẫn tương đối, user space phải phân giải */
#define ZT_F_LSM    0x200          /* aux: sự kiện từ fentry security_file_open (đường dẫn tuyệt đối) */

#define ZT_O_ACCMODE  00000003
#define ZT_O_RDONLY   00000000
#define ZT_O_CREAT    00000100
#define ZT_O_TRUNC    00001000
#define ZT_FMODE_WRITE 0x2
#define ZT_AT_FDCWD   ((u32)-100)

#define ZT_AF_INET      2
#define ZT_AF_INET6     10
#define ZT_IPPROTO_TCP  6
#define ZT_TCP_SYN_SENT 2

#define ZT_S_ISUID  04000
#define ZT_S_ISGID  02000

#define ZT_PTRACE_ATTACH  16
#define ZT_PTRACE_SEIZE   0x4206
#define ZT_BPF_PROG_LOAD  5

/* ---- chỉ số trong zt_cfg (user space ghi) ---- */
#define CFG_SELF_TGID      0
#define CFG_DEDUP_FILE_S   1       /* cửa sổ lọc trùng sự kiện tệp (giây, 0 = tắt) */
#define CFG_DEDUP_CONN_S   2       /* cửa sổ lọc trùng kết nối */
#define CFG_FLAGS          3       /* bit0: đối chiếu tên tệp cho đường dẫn tương đối */
#define CFG_IOU_MASK_LO    4       /* mặt nạ opcode io_uring cần ghi nhận */
#define CFG_IOU_MASK_HI    5
#define CFG_DEDUP_IOU_S    6
#define CFG_FLAG_RELNAMES  0x1

/* ---- chỉ số thống kê (per-CPU) ---- */
#define ST_DROPPED   0
#define ST_SUBMITTED 1
#define ST_DEDUP     2
#define ST_REL       3
#define ST_IOU_OPS   4

/* Bản ghi chung cho mọi sự kiện (640 byte, căn 8). `type` luôn ở offset 0. */
struct event_t {
    u32 type;
    u32 pid;          /* tgid */
    u64 ts_ns;        /* CLOCK_MONOTONIC */
    u64 cgroup_id;    /* cgroup v2 id */
    u32 tid;
    u32 ppid;
    u32 uid;          /* uid thực */
    u32 euid;         /* uid hiệu dụng */
    u32 gid;
    u32 auid;         /* loginuid (audit) */
    u32 sessionid;    /* audit session id */
    u32 flags;        /* open flags / mode / ptrace request / signal / opcode ... */
    u32 aux;          /* lớp truy cập khớp (+ cờ ZT_F_*) / in_exec ... */
    u32 aux2;         /* dirfd thứ hai (rename) */
    u32 target;       /* pid đích / euid mới / fd / dirfd */
    u32 extra;        /* uid mới ... */
    u16 family;
    u16 sport;
    u16 dport;
    u16 args_len;
    u8  addr[16];
    char comm[ZT_COMM_LEN];
    char pcomm[ZT_COMM_LEN];
    char fname[FNAME_LEN];
    char args[ARGS_LEN];
};

/* Bản ghi rút gọn cho sự kiện kết thúc tiến trình (24 byte). */
struct exit_t {
    u32 type;
    u32 pid;
    u64 ts_ns;
    u32 tid;
    s32 exit_code;
};

struct path_key_t {
    u32 prefixlen;               /* số bit */
    char data[PATH_KEY_LEN];
};

struct name_key_t {
    char name[NAME_KEY_LEN];
};

struct dedup_key_t {
    u32 tgid;
    u32 kind;
    u64 hash;
};

BPF_RINGBUF_OUTPUT(events, RINGBUF_PAGES);
BPF_PERCPU_ARRAY(scratch, struct event_t, 1);          /* vùng đệm cho sự kiện tệp */
BPF_LPM_TRIE(watch_paths, struct path_key_t, u32, 1024);
BPF_HASH(watch_names, struct name_key_t, u32, 256);    /* tên tệp nhạy cảm -> mặt nạ */
BPF_ARRAY(zt_cfg, u32, 8);
BPF_HASH(protected_pids, u32, u8, 256);               /* tiến trình bảo mật cần bảo vệ */
ZT_LRU_HASH(inexec, u32, u8, 16384);                  /* tid đang ở giữa execve */
ZT_LRU_HASH(dedup, struct dedup_key_t, u64, 16384);   /* (tgid, loại, băm) -> lần gửi gần nhất */
BPF_PERCPU_ARRAY(zt_stats, u64, 8);

/* ------------------------------------------------------------------ */
/* Hàm hỗ trợ                                                          */
/* ------------------------------------------------------------------ */

static __always_inline u16 zt_ntohs(u16 x)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap16(x);
#else
    return x;
#endif
}

static __always_inline void count_stat(u32 idx)
{
    u32 k = idx;
    u64 *v = zt_stats.lookup(&k);
    if (v)
        (*v)++;
}

static __always_inline u32 cfg_get(u32 idx)
{
    u32 k = idx;
    u32 *v = zt_cfg.lookup(&k);
    return v ? *v : 0;
}

static __always_inline int is_self(void)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return cfg_get(CFG_SELF_TGID) == tgid;
}

/* FNV-1a 64 bit trên tối đa 64 byte đầu của chuỗi. */
static __always_inline u64 hash_str64(const char *s)
{
    u64 h = 14695981039346656037ULL;
#pragma unroll
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (c == 0)
            break;
        h ^= (u8)c;
        h *= 1099511628211ULL;
    }
    return h;
}

/* Lọc trùng: trả 1 nếu cùng (tiến trình, loại, khóa) đã gửi trong cửa sổ cfg[widx] giây. */
static __always_inline int dedup_hit(u32 kind, u64 hash, u32 widx)
{
    u32 w = cfg_get(widx);
    if (w == 0)
        return 0;
    struct dedup_key_t k = {};
    k.tgid = bpf_get_current_pid_tgid() >> 32;
    k.kind = kind;
    k.hash = hash;
    u64 now = bpf_ktime_get_ns();
    u64 *last = dedup.lookup(&k);
    if (last && now - *last < (u64)w * 1000000000ULL) {
        count_stat(ST_DEDUP);
        return 1;
    }
    dedup.update(&k, &now);
    return 0;
}

static __always_inline void clear_strings(struct event_t *e)
{
    e->fname[0] = 0;
    e->args[0] = 0;
    e->args_len = 0;
}

/* Điền các trường chung: định danh tiến trình, tài khoản, cgroup, phiên audit. */
static __always_inline void fill_common(struct event_t *e, u32 type)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 ug = bpf_get_current_uid_gid();

    e->type = type;
    e->pid = id >> 32;
    e->tid = (u32)id;
    e->ts_ns = bpf_ktime_get_ns();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->uid = (u32)ug;
    e->gid = ug >> 32;
    e->flags = 0;
    e->aux = 0;
    e->aux2 = 0;
    e->target = 0;
    e->extra = 0;
    e->family = 0;
    e->sport = 0;
    e->dport = 0;
    __builtin_memset(e->addr, 0, sizeof(e->addr));
    e->pcomm[0] = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    u32 ppid = 0;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent)
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    e->ppid = ppid;

    const struct cred *cred = NULL;
    u32 euid = (u32)ug;
    bpf_probe_read_kernel(&cred, sizeof(cred), &task->cred);
    if (cred)
        bpf_probe_read_kernel(&euid, sizeof(euid), &cred->euid.val);
    e->euid = euid;

#ifdef CONFIG_AUDIT
    u32 auid = 0xFFFFFFFF, ses = 0xFFFFFFFF;
    bpf_probe_read_kernel(&auid, sizeof(auid), &task->loginuid.val);
    bpf_probe_read_kernel(&ses, sizeof(ses), &task->sessionid);
    e->auid = auid;
    e->sessionid = ses;
#else
    e->auid = 0xFFFFFFFF;
    e->sessionid = 0xFFFFFFFF;
#endif
}

/* Tra LPM trie theo đường dẫn tuyệt đối: trả về các lớp truy cập vừa yêu cầu vừa được giám sát. */
static __always_inline u32 match_abs(const char *path, u32 need)
{
    struct path_key_t key = {};
    key.prefixlen = PATH_KEY_LEN * 8;
    __builtin_memcpy(key.data, path, PATH_KEY_LEN);
    u32 *mask = watch_paths.lookup(&key);
    if (!mask)
        return 0;
    return (*mask) & need;
}

/* Đường dẫn tương đối: đối chiếu phần tên cuối (sau '/' cuối cùng) với watch_names. */
static __always_inline u32 match_rel(const char *path, u32 need)
{
    if (!(cfg_get(CFG_FLAGS) & CFG_FLAG_RELNAMES))
        return 0;
    u32 start = 0;
#pragma unroll
    for (int i = 0; i < 64; i++) {
        char c = path[i];
        if (c == 0)
            break;
        if (c == '/')
            start = i + 1;
    }
    struct name_key_t k = {};
    start &= 63;
#pragma unroll
    for (int j = 0; j < NAME_KEY_LEN - 1; j++) {
        char c = path[start + j];
        if (c == 0)
            break;
        k.name[j] = c;
    }
    u32 *mask = watch_names.lookup(&k);
    if (!mask)
        return 0;
    u32 hit = (*mask) & need;
    if (hit)
        count_stat(ST_REL);
    return hit ? (hit | ZT_F_REL) : 0;
}

static __always_inline u32 match_path(const char *path, u32 need)
{
    if (path[0] == '/')
        return match_abs(path, need);
    return match_rel(path, need);
}

/* Sự kiện tệp qua system call: đọc đường dẫn vào vùng đệm per-CPU, chỉ gửi nếu khớp. */
static __always_inline int submit_path_event(u32 type, const char *upath, const char *upath2,
                                             u32 need, u32 flags, u32 dfd, u32 dfd2)
{
    if (is_self())
        return 0;
    u32 z = 0;
    struct event_t *e = scratch.lookup(&z);
    if (!e)
        return 0;

    int n = bpf_probe_read_user_str(e->fname, sizeof(e->fname), upath);
    if (n <= 1)
        return 0;
    u32 hit = match_path(e->fname, need);

    e->args[0] = 0;
    if (upath2) {
        int n2 = bpf_probe_read_user_str(e->args, sizeof(e->args), upath2);
        if (!hit && n2 > 1)
            hit = match_path(e->args, need);
    }
    if (!hit)
        return 0;
    if (dedup_hit(type, hash_str64(e->fname) ^ (u64)need, CFG_DEDUP_FILE_S))
        return 0;

    fill_common(e, type);
    e->flags = flags;
    e->aux = hit;
    e->target = dfd;
    e->aux2 = dfd2;
    e->args_len = 0;
    if (events.ringbuf_output(e, sizeof(*e), 0) != 0)
        count_stat(ST_DROPPED);
    else
        count_stat(ST_SUBMITTED);
    return 0;
}

static __always_inline u32 open_need(u32 flags)
{
    u32 need = ((flags & ZT_O_ACCMODE) == ZT_O_RDONLY) ? ACC_READ : ACC_WRITE;
    if (flags & ZT_O_TRUNC)
        need |= ACC_TRUNC;
    if (flags & ZT_O_CREAT)
        need |= ACC_CREAT | ACC_WRITE;
    return need;
}

static __always_inline int handle_open(const char *upath, u32 flags, u32 dfd)
{
    return submit_path_event(EVT_OPEN, upath, 0, open_need(flags), flags, dfd, 0);
}

static __always_inline int handle_chmod(const char *upath, u32 mode, u32 fd)
{
    if (!(mode & (ZT_S_ISUID | ZT_S_ISGID)))
        return 0;
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_CHMOD);
    clear_strings(e);
    if (upath)
        bpf_probe_read_user_str(e->fname, sizeof(e->fname), upath);
    e->flags = mode;
    e->target = fd;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 1. Tiến trình: exec / exit                                          */
/* ------------------------------------------------------------------ */
#ifdef HAVE_EXEC
TRACEPOINT_PROBE(sched, sched_process_exec)
{
    u32 oldpid = args->old_pid;
    inexec.delete(&oldpid);
    if (is_self())
        return 0;

    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_EXEC);
    clear_strings(e);

    unsigned int loc = TP_DATA_LOC(args, filename);
    unsigned short off = loc & 0xFFFF;
    bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), (char *)args + off);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent)
        bpf_probe_read_kernel_str(e->pcomm, sizeof(e->pcomm), &parent->comm);

    /* argv nằm trong vùng [mm->arg_start, mm->arg_end) của tiến trình mới */
    struct mm_struct *mm = NULL;
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
    if (mm) {
        unsigned long as = 0, ae = 0;
        bpf_probe_read_kernel(&as, sizeof(as), &mm->arg_start);
        bpf_probe_read_kernel(&ae, sizeof(ae), &mm->arg_end);
        if (ae > as) {
            unsigned long len = ae - as;
            if (len > ARGS_LEN - 1)
                len = ARGS_LEN - 1;
            len &= (ARGS_LEN - 1);
            if (bpf_probe_read_user(e->args, len, (void *)as) == 0)
                e->args_len = (u16)len;
        }
    }
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

#ifdef HAVE_EXIT
TRACEPOINT_PROBE(sched, sched_process_exit)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    u32 tid = (u32)id;
    if (tgid != tid)
        return 0;                   /* chỉ quan tâm luồng chính */
    struct exit_t *x = events.ringbuf_reserve(sizeof(struct exit_t));
    if (!x) {
        count_stat(ST_DROPPED);
        return 0;
    }
    x->type = EVT_EXIT;
    x->pid = tgid;
    x->tid = tid;
    x->ts_ns = bpf_ktime_get_ns();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    int code = 0;
    bpf_probe_read_kernel(&code, sizeof(code), &task->exit_code);
    x->exit_code = code;
    events.ringbuf_submit(x, 0);
    return 0;
}
#endif

/* Đánh dấu luồng đang execve: phân biệt leo thang đặc quyền lúc exec (SUID hợp lệ)
 * với leo thang lúc chạy (dấu hiệu khai thác nhân). */
#ifdef HAVE_EXECVE_SC
TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u8 one = 1;
    inexec.update(&tid, &one);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_execve)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    inexec.delete(&tid);
    return 0;
}
#endif

#ifdef HAVE_EXECVEAT_SC
TRACEPOINT_PROBE(syscalls, sys_enter_execveat)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u8 one = 1;
    inexec.update(&tid, &one);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_execveat)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    inexec.delete(&tid);
    return 0;
}
#endif

/* ------------------------------------------------------------------ */
/* 2. Hệ thống tệp                                                     */
/* ------------------------------------------------------------------ */

/* 2a. Không phụ thuộc system call: fentry security_file_open + bpf_d_path.
 * Bắt mọi đường mở tệp (syscall, io_uring IORING_OP_OPENAT, đường dẫn tương đối),
 * đường dẫn trả về luôn tuyệt đối. Khi bật, user space không gắn tracepoint open*. */
#if defined(ZT_NATIVE) || defined(HAVE_FENTRY_FILE_OPEN)
static __always_inline int on_file_open(struct file *file)
{
    if (is_self())
        return 0;
    u32 z = 0;
    struct event_t *e = scratch.lookup(&z);
    if (!e)
        return 0;
    long n = bpf_d_path(&file->f_path, e->fname, sizeof(e->fname));
    if (n <= 1)
        return 0;
    u32 fmode = 0, fflags = 0;
    bpf_probe_read_kernel(&fmode, sizeof(fmode), &file->f_mode);
    bpf_probe_read_kernel(&fflags, sizeof(fflags), &file->f_flags);
    u32 need = (fmode & ZT_FMODE_WRITE) ? ACC_WRITE : ACC_READ;
    if (fflags & ZT_O_TRUNC)
        need |= ACC_TRUNC;
    if (fflags & ZT_O_CREAT)
        need |= ACC_CREAT | ACC_WRITE;
    u32 hit = match_abs(e->fname, need);
    if (!hit)
        return 0;
    if (dedup_hit(EVT_OPEN, hash_str64(e->fname) ^ (u64)need, CFG_DEDUP_FILE_S))
        return 0;
    fill_common(e, EVT_OPEN);
    e->flags = fflags;
    e->aux = hit | ZT_F_LSM;
    e->args[0] = 0;
    e->args_len = 0;
    if (events.ringbuf_output(e, sizeof(*e), 0) != 0)
        count_stat(ST_DROPPED);
    else
        count_stat(ST_SUBMITTED);
    return 0;
}

#ifdef ZT_NATIVE
ZT_FENTRY(security_file_open)
{
    return on_file_open((struct file *)ctx[0]);
}
#else
KFUNC_PROBE(security_file_open, struct file *file)
{
    return on_file_open(file);
}
#endif
#endif /* ZT_NATIVE || HAVE_FENTRY_FILE_OPEN */

/* 2b. Qua tracepoint system call (luôn có; dùng khi không có fentry). */
#ifdef HAVE_OPENAT
TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    return handle_open((const char *)args->filename, (u32)args->flags, (u32)args->dfd);
}
#endif

#ifdef HAVE_OPENAT2
TRACEPOINT_PROBE(syscalls, sys_enter_openat2)
{
    u64 fl = 0;
    bpf_probe_read_user(&fl, sizeof(fl), (void *)args->how);   /* open_how.flags là trường đầu */
    return handle_open((const char *)args->filename, (u32)fl, (u32)args->dfd);
}
#endif

#ifdef HAVE_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_open)
{
    return handle_open((const char *)args->filename, (u32)args->flags, ZT_AT_FDCWD);
}
#endif

#ifdef HAVE_CREAT
TRACEPOINT_PROBE(syscalls, sys_enter_creat)
{
    return submit_path_event(EVT_OPEN, (const char *)args->pathname, 0,
                             ACC_WRITE | ACC_TRUNC | ACC_CREAT, 01101, ZT_AT_FDCWD, 0);
}
#endif

#ifdef HAVE_UNLINKAT
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat)
{
    return submit_path_event(EVT_UNLINK, (const char *)args->pathname, 0,
                             ACC_UNLINK, (u32)args->flag, (u32)args->dfd, 0);
}
#endif

#ifdef HAVE_UNLINK
TRACEPOINT_PROBE(syscalls, sys_enter_unlink)
{
    return submit_path_event(EVT_UNLINK, (const char *)args->pathname, 0, ACC_UNLINK, 0,
                             ZT_AT_FDCWD, 0);
}
#endif

/* rename: fname = đường dẫn đích (newname), args = đường dẫn nguồn (oldname) */
#ifdef HAVE_RENAMEAT2
TRACEPOINT_PROBE(syscalls, sys_enter_renameat2)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname, (const char *)args->oldname,
                             ACC_RENAME, (u32)args->flags, (u32)args->newdfd, (u32)args->olddfd);
}
#endif

#ifdef HAVE_RENAMEAT
TRACEPOINT_PROBE(syscalls, sys_enter_renameat)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname, (const char *)args->oldname,
                             ACC_RENAME, 0, (u32)args->newdfd, (u32)args->olddfd);
}
#endif

#ifdef HAVE_RENAME
TRACEPOINT_PROBE(syscalls, sys_enter_rename)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname, (const char *)args->oldname,
                             ACC_RENAME, 0, ZT_AT_FDCWD, ZT_AT_FDCWD);
}
#endif

#ifdef HAVE_FCHMODAT
TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat)
{
    return handle_chmod((const char *)args->filename, (u32)args->mode, 0);
}
#endif

#ifdef HAVE_FCHMODAT2
TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat2)
{
    return handle_chmod((const char *)args->filename, (u32)args->mode, 0);
}
#endif

#ifdef HAVE_CHMOD
TRACEPOINT_PROBE(syscalls, sys_enter_chmod)
{
    return handle_chmod((const char *)args->filename, (u32)args->mode, 0);
}
#endif

#ifdef HAVE_FCHMOD
TRACEPOINT_PROBE(syscalls, sys_enter_fchmod)
{
    /* không có đường dẫn: user space phân giải /proc/<pid>/fd/<fd> */
    return handle_chmod(0, (u32)args->mode, (u32)args->fd);
}
#endif

/* ------------------------------------------------------------------ */
/* 3. Mạng: kết nối TCP đi ra, bind cổng                               */
/* ------------------------------------------------------------------ */
#ifdef HAVE_SOCKSTATE
TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != ZT_IPPROTO_TCP)
        return 0;
    if (args->newstate != ZT_TCP_SYN_SENT)
        return 0;                   /* SYN_SENT xảy ra trong ngữ cảnh connect() của tiến trình */
    if (is_self())
        return 0;
    u16 fam = args->family;
    u8 daddr[16] = {};
    /* đọc mảng qua helper: con trỏ ctx bị cộng offset (CO-RE) không được dereference trực tiếp */
    if (fam == ZT_AF_INET)
        bpf_probe_read_kernel(daddr, 4, args->daddr);
    else if (fam == ZT_AF_INET6)
        bpf_probe_read_kernel(daddr, 16, args->daddr_v6);
    u64 h1 = 0, h2 = 0;
    __builtin_memcpy(&h1, daddr, 8);
    __builtin_memcpy(&h2, daddr + 8, 8);
    u64 key = (h1 * 1099511628211ULL) ^ h2 ^ ((u64)args->dport << 48);
    if (dedup_hit(EVT_CONNECT, key, CFG_DEDUP_CONN_S))
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_CONNECT);
    clear_strings(e);
    e->family = fam;
    e->sport = args->sport;          /* tracepoint đã đổi sang thứ tự byte của máy */
    e->dport = args->dport;
    __builtin_memcpy(e->addr, daddr, 16);
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

#ifdef HAVE_BIND
TRACEPOINT_PROBE(syscalls, sys_enter_bind)
{
    if (is_self())
        return 0;
    char *ua = (char *)args->umyaddr;
    u16 fam = 0;
    if (bpf_probe_read_user(&fam, sizeof(fam), ua) != 0)
        return 0;
    if (fam != ZT_AF_INET && fam != ZT_AF_INET6)
        return 0;
    u16 pbe = 0;
    bpf_probe_read_user(&pbe, sizeof(pbe), ua + 2);
    u16 port = zt_ntohs(pbe);
    if (port == 0)
        return 0;                   /* bind cổng tạm: bỏ qua */
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_BIND);
    clear_strings(e);
    e->family = fam;
    e->sport = port;
    if (fam == ZT_AF_INET)
        bpf_probe_read_user(e->addr, 4, ua + 4);
    else
        bpf_probe_read_user(e->addr, 16, ua + 8);
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

/* ------------------------------------------------------------------ */
/* 4. Đặc quyền: commit_creds (euid != 0 -> euid == 0)                 */
/*    native: ưu tiên fentry, dự phòng kprobe; nhân không có cả hai thì  */
/*    agent phát hiện chuyển euid ở user space (DET-PRV).               */
/* ------------------------------------------------------------------ */
static __always_inline int on_commit_creds(struct cred *ncred)
{
    if (ncred == NULL)
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *old = NULL;
    bpf_probe_read_kernel(&old, sizeof(old), &task->real_cred);
    if (old == NULL)
        return 0;
    u32 old_uid = 0, old_euid = 0, new_uid = 0, new_euid = 0;
    bpf_probe_read_kernel(&old_uid, sizeof(old_uid), &old->uid.val);
    bpf_probe_read_kernel(&old_euid, sizeof(old_euid), &old->euid.val);
    bpf_probe_read_kernel(&new_uid, sizeof(new_uid), &ncred->uid.val);
    bpf_probe_read_kernel(&new_euid, sizeof(new_euid), &ncred->euid.val);
    int esc = (old_euid != 0 && new_euid == 0) || (old_uid != 0 && new_uid == 0);
    if (!esc)
        return 0;
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_PRIV);
    clear_strings(e);
    u32 tid = (u32)bpf_get_current_pid_tgid();
    u8 *ie = inexec.lookup(&tid);
    e->flags = old_euid;
    e->target = new_euid;
    e->extra = new_uid;
    e->aux = ie ? 1 : 0;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}

#ifdef ZT_NATIVE
ZT_KPROBE1(commit_creds, struct cred *, ncred, on_commit_creds)
#elif defined(HAVE_COMMIT_CREDS)
int kprobe__commit_creds(struct pt_regs *ctx, struct cred *ncred)
{
    return on_commit_creds(ncred);
}
#endif

/* ------------------------------------------------------------------ */
/* 5. Nhân và chống phân tích: module, ptrace, memfd, bpf, kill        */
/* ------------------------------------------------------------------ */
#ifdef HAVE_MODULE_TP
TRACEPOINT_PROBE(module, module_load)
{
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_MODULE);
    clear_strings(e);
    unsigned int loc = TP_DATA_LOC(args, name);
    unsigned short off = loc & 0xFFFF;
    bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), (char *)args + off);
    e->flags = args->taints;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

#ifdef HAVE_PTRACE
TRACEPOINT_PROBE(syscalls, sys_enter_ptrace)
{
    long req = args->request;
    if (req != ZT_PTRACE_ATTACH && req != ZT_PTRACE_SEIZE)
        return 0;
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_PTRACE);
    clear_strings(e);
    e->flags = (u32)req;
    e->target = (u32)args->pid;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

#ifdef HAVE_MEMFD
TRACEPOINT_PROBE(syscalls, sys_enter_memfd_create)
{
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_MEMFD);
    clear_strings(e);
    bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)args->uname);
    e->flags = (u32)args->flags;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

#ifdef HAVE_BPF_SC
TRACEPOINT_PROBE(syscalls, sys_enter_bpf)
{
    if (args->cmd != ZT_BPF_PROG_LOAD)
        return 0;
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_BPF);
    clear_strings(e);
    e->flags = (u32)args->cmd;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

/* io_uring cho phép thao tác tệp/mạng không qua system call (né giám sát syscall, ví dụ
 * rootkit "Curing"): ghi nhận việc tạo ring và từng opcode nhạy cảm được nộp. */
#ifdef HAVE_IOURING
TRACEPOINT_PROBE(io_uring, io_uring_create)
{
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_IOURING);
    clear_strings(e);
    e->flags = args->flags;
    e->target = args->sq_entries;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif

static __always_inline int on_iouring_op(u32 opcode)
{
    if (opcode >= 64)
        return 0;
    u64 mask = (u64)cfg_get(CFG_IOU_MASK_LO) | ((u64)cfg_get(CFG_IOU_MASK_HI) << 32);
    if (!(mask & (1ULL << opcode)))
        return 0;
    if (is_self())
        return 0;
    if (dedup_hit(EVT_IOURING_OP, opcode, CFG_DEDUP_IOU_S))
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_IOURING_OP);
    clear_strings(e);
    e->flags = opcode;
    events.ringbuf_submit(e, 0);
    count_stat(ST_IOU_OPS);
    count_stat(ST_SUBMITTED);
    return 0;
}

#ifdef HAVE_IOURING_SUBMIT_REQ
TRACEPOINT_PROBE(io_uring, io_uring_submit_req)
{
    return on_iouring_op(args->opcode);
}
#endif

#ifdef HAVE_IOURING_SUBMIT_SQE
TRACEPOINT_PROBE(io_uring, io_uring_submit_sqe)
{
    return on_iouring_op(args->opcode);
}
#endif

#ifdef HAVE_KILL
TRACEPOINT_PROBE(syscalls, sys_enter_kill)
{
    int sig = args->sig;
    if (sig == 0)
        return 0;                   /* kill -0: chỉ kiểm tra tồn tại */
    u32 target = (u32)args->pid;
    u8 *prot = protected_pids.lookup(&target);
    if (!prot)
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(ST_DROPPED);
        return 0;
    }
    fill_common(e, EVT_KILL);
    clear_strings(e);
    e->flags = (u32)sig;
    e->target = target;
    events.ringbuf_submit(e, 0);
    count_stat(ST_SUBMITTED);
    return 0;
}
#endif
