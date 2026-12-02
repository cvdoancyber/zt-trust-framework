// SPDX-License-Identifier: GPL-2.0
/*
 * ztagent - cảm biến eBPF (BCC) cho framework đánh giá độ tin cậy liên tục.
 *
 * Mã này được BCC (python3-bpfcc) biên dịch lúc chạy. Yêu cầu:
 *   - nhân Linux >= 5.8 (BPF ring buffer), x86_64;
 *   - gói linux-headers khớp với `uname -r`.
 * Các macro HAVE_* được agent định nghĩa (cflags) khi tracepoint tương ứng
 * tồn tại, nhờ đó cùng một mã chạy được trên nhiều phiên bản nhân.
 *
 * Nguyên tắc thiết kế:
 *   1. Lọc sớm trong nhân: sự kiện tệp chỉ được gửi lên user space khi đường
 *      dẫn khớp một tiền tố trong LPM trie `watch_paths` (do user space nạp)
 *      VÀ loại truy cập khớp mặt nạ của tiền tố đó.
 *   2. Không include <net/sock.h>, <linux/bpf.h>, <linux/security.h> để tránh
 *      lỗi biên dịch đã biết của BCC cũ với nhân mới (struct bpf_timer/bpf_wq).
 *   3. Mọi truy cập cấu trúc nhân dùng bpf_probe_read_kernel() tường minh.
 */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm_types.h>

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

/* ---- loại sự kiện (đồng bộ với ztagent/events.py) ---- */
#define EVT_EXEC     1
#define EVT_EXIT     2
#define EVT_OPEN     3
#define EVT_UNLINK   4
#define EVT_RENAME   5
#define EVT_CHMOD    6
#define EVT_CONNECT  7
#define EVT_BIND     8
#define EVT_PRIV     9
#define EVT_MODULE   10
#define EVT_PTRACE   11
#define EVT_MEMFD    12
#define EVT_BPF      13
#define EVT_KILL     14
#define EVT_IOURING  15

/* ---- lớp truy cập tệp (mặt nạ giá trị trong watch_paths) ---- */
#define ACC_READ    0x01
#define ACC_WRITE   0x02
#define ACC_TRUNC   0x04
#define ACC_CREAT   0x08
#define ACC_UNLINK  0x10
#define ACC_RENAME  0x20

#define ZT_O_ACCMODE  00000003
#define ZT_O_RDONLY   00000000
#define ZT_O_CREAT    00000100
#define ZT_O_TRUNC    00001000

#define ZT_AF_INET      2
#define ZT_AF_INET6     10
#define ZT_IPPROTO_TCP  6
#define ZT_TCP_SYN_SENT 2

#define ZT_S_ISUID  04000
#define ZT_S_ISGID  02000

#define ZT_PTRACE_ATTACH  16
#define ZT_PTRACE_SEIZE   0x4206
#define ZT_BPF_PROG_LOAD  5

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
    u32 flags;        /* open flags / mode / ptrace request / signal / old euid ... */
    u32 aux;          /* lớp truy cập khớp / in_exec ... */
    u32 aux2;
    u32 target;       /* pid đích / euid mới / fd */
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

BPF_RINGBUF_OUTPUT(events, RINGBUF_PAGES);
BPF_PERCPU_ARRAY(scratch, struct event_t, 1);          /* vùng đệm cho sự kiện tệp */
BPF_LPM_TRIE(watch_paths, struct path_key_t, u32, 1024);
BPF_ARRAY(zt_cfg, u32, 4);                            /* [0] = tgid của agent */
BPF_HASH(protected_pids, u32, u8, 256);               /* tiến trình bảo mật cần bảo vệ */
BPF_TABLE("lru_hash", u32, u8, inexec, 16384);        /* tid đang ở giữa execve */
BPF_PERCPU_ARRAY(zt_stats, u64, 4);                   /* [0] mất sự kiện, [1] đã gửi */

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

static __always_inline int is_self(void)
{
    u32 k = 0;
    u32 *self = zt_cfg.lookup(&k);
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (self && *self == tgid)
        return 1;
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

/* Tra LPM trie: trả về các lớp truy cập (bitmask) vừa được yêu cầu vừa được giám sát. */
static __always_inline u32 match_path(const char *path, u32 need)
{
    if (path[0] != '/')
        return 0;               /* đường dẫn tương đối: hạn chế đã biết (xem tài liệu) */
    struct path_key_t key = {};
    key.prefixlen = PATH_KEY_LEN * 8;
    __builtin_memcpy(key.data, path, PATH_KEY_LEN);
    u32 *mask = watch_paths.lookup(&key);
    if (!mask)
        return 0;
    return (*mask) & need;
}

/* Sự kiện tệp: đọc đường dẫn vào vùng đệm per-CPU, chỉ gửi nếu khớp watch_paths. */
static __always_inline int submit_path_event(u32 type, const char *upath,
                                             const char *upath2, u32 need, u32 flags)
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

    fill_common(e, type);
    e->flags = flags;
    e->aux = hit;
    e->args_len = 0;
    if (events.ringbuf_output(e, sizeof(*e), 0) != 0)
        count_stat(0);
    else
        count_stat(1);
    return 0;
}

static __always_inline int handle_open(const char *upath, u32 flags)
{
    u32 need = ((flags & ZT_O_ACCMODE) == ZT_O_RDONLY) ? ACC_READ : ACC_WRITE;
    if (flags & ZT_O_TRUNC)
        need |= ACC_TRUNC;
    if (flags & ZT_O_CREAT)
        need |= ACC_CREAT | ACC_WRITE;
    return submit_path_event(EVT_OPEN, upath, 0, need, flags);
}

static __always_inline int handle_chmod(const char *upath, u32 mode, u32 fd)
{
    if (!(mode & (ZT_S_ISUID | ZT_S_ISGID)))
        return 0;
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_CHMOD);
    clear_strings(e);
    if (upath)
        bpf_probe_read_user_str(e->fname, sizeof(e->fname), upath);
    e->flags = mode;
    e->target = fd;
    events.ringbuf_submit(e, 0);
    count_stat(1);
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_EXEC);
    clear_strings(e);

    unsigned int loc = args->data_loc_filename;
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
    count_stat(1);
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
        count_stat(0);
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

/* Đánh dấu luồng đang execve: dùng để phân biệt leo thang đặc quyền lúc exec
 * (SUID hợp lệ) với leo thang lúc chạy (dấu hiệu khai thác nhân). */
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
/* 2. Hệ thống tệp: open / unlink / rename / chmod(SUID)               */
/* ------------------------------------------------------------------ */
#ifdef HAVE_OPENAT
TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    return handle_open((const char *)args->filename, (u32)args->flags);
}
#endif

#ifdef HAVE_OPENAT2
TRACEPOINT_PROBE(syscalls, sys_enter_openat2)
{
    u64 fl = 0;
    bpf_probe_read_user(&fl, sizeof(fl), (void *)args->how);   /* open_how.flags là trường đầu */
    return handle_open((const char *)args->filename, (u32)fl);
}
#endif

#ifdef HAVE_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_open)
{
    return handle_open((const char *)args->filename, (u32)args->flags);
}
#endif

#ifdef HAVE_CREAT
TRACEPOINT_PROBE(syscalls, sys_enter_creat)
{
    return submit_path_event(EVT_OPEN, (const char *)args->pathname, 0,
                             ACC_WRITE | ACC_TRUNC | ACC_CREAT, 01101);
}
#endif

#ifdef HAVE_UNLINKAT
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat)
{
    return submit_path_event(EVT_UNLINK, (const char *)args->pathname, 0,
                             ACC_UNLINK, (u32)args->flag);
}
#endif

#ifdef HAVE_UNLINK
TRACEPOINT_PROBE(syscalls, sys_enter_unlink)
{
    return submit_path_event(EVT_UNLINK, (const char *)args->pathname, 0, ACC_UNLINK, 0);
}
#endif

/* rename: fname = đường dẫn đích (newname), args = đường dẫn nguồn (oldname) */
#ifdef HAVE_RENAMEAT2
TRACEPOINT_PROBE(syscalls, sys_enter_renameat2)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname,
                             (const char *)args->oldname, ACC_RENAME, (u32)args->flags);
}
#endif

#ifdef HAVE_RENAMEAT
TRACEPOINT_PROBE(syscalls, sys_enter_renameat)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname,
                             (const char *)args->oldname, ACC_RENAME, 0);
}
#endif

#ifdef HAVE_RENAME
TRACEPOINT_PROBE(syscalls, sys_enter_rename)
{
    return submit_path_event(EVT_RENAME, (const char *)args->newname,
                             (const char *)args->oldname, ACC_RENAME, 0);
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
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_CONNECT);
    clear_strings(e);
    u16 fam = args->family;
    e->family = fam;
    e->sport = args->sport;          /* tracepoint đã đổi sang thứ tự byte của máy */
    e->dport = args->dport;
    if (fam == ZT_AF_INET)
        __builtin_memcpy(e->addr, args->daddr, 4);
    else if (fam == ZT_AF_INET6)
        __builtin_memcpy(e->addr, args->daddr_v6, 16);
    events.ringbuf_submit(e, 0);
    count_stat(1);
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
        count_stat(0);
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
    count_stat(1);
    return 0;
}
#endif

/* ------------------------------------------------------------------ */
/* 4. Đặc quyền: commit_creds (euid != 0 -> euid == 0)                 */
/* ------------------------------------------------------------------ */
#ifdef HAVE_COMMIT_CREDS
int kprobe__commit_creds(struct pt_regs *ctx, struct cred *ncred)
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
        count_stat(0);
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
    count_stat(1);
    return 0;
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_MODULE);
    clear_strings(e);
    unsigned int loc = args->data_loc_name;
    unsigned short off = loc & 0xFFFF;
    bpf_probe_read_kernel_str(e->fname, sizeof(e->fname), (char *)args + off);
    e->flags = args->taints;
    events.ringbuf_submit(e, 0);
    count_stat(1);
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_PTRACE);
    clear_strings(e);
    e->flags = (u32)req;
    e->target = (u32)args->pid;
    events.ringbuf_submit(e, 0);
    count_stat(1);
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_MEMFD);
    clear_strings(e);
    bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)args->uname);
    e->flags = (u32)args->flags;
    events.ringbuf_submit(e, 0);
    count_stat(1);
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_BPF);
    clear_strings(e);
    e->flags = (u32)args->cmd;
    events.ringbuf_submit(e, 0);
    count_stat(1);
    return 0;
}
#endif

/* io_uring cho phép thao tác tệp/mạng không qua system call (né giám sát syscall, ví dụ
 * rootkit "Curing"): ghi nhận việc tạo ring để đánh giá theo ngữ cảnh tiến trình. */
#ifdef HAVE_IOURING
TRACEPOINT_PROBE(io_uring, io_uring_create)
{
    if (is_self())
        return 0;
    struct event_t *e = events.ringbuf_reserve(sizeof(struct event_t));
    if (!e) {
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_IOURING);
    clear_strings(e);
    e->flags = args->flags;
    e->target = args->sq_entries;
    events.ringbuf_submit(e, 0);
    count_stat(1);
    return 0;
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
        count_stat(0);
        return 0;
    }
    fill_common(e, EVT_KILL);
    clear_strings(e);
    e->flags = (u32)sig;
    e->target = target;
    events.ringbuf_submit(e, 0);
    count_stat(1);
    return 0;
}
#endif
