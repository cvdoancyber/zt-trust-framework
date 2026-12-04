/* Môi trường BCC giả lập tối thiểu: chỉ để clang kiểm tra cú pháp/kiểu của sensors.bpf.c (không thay BCC thật). */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef int s32;
typedef unsigned long long u64; typedef long long s64; typedef unsigned short umode_t; typedef int pid_t;
#define NULL ((void*)0)
#define bool _Bool
typedef struct { u32 val; } kuid_t;
struct cred { kuid_t uid; kuid_t euid; };
struct mm_struct { unsigned long arg_start, arg_end; };
struct task_struct { struct task_struct *real_parent; u32 tgid; const struct cred *cred;
    const struct cred *real_cred; kuid_t loginuid; unsigned int sessionid; char comm[16];
    struct mm_struct *mm; int exit_code; };
struct pt_regs { unsigned long di; };
struct open_how { u64 flags; };
struct sockaddr { u16 sa_family; };
union bpf_attr;
u64 bpf_get_current_pid_tgid(void); u64 bpf_get_current_uid_gid(void); u64 bpf_ktime_get_ns(void);
u64 bpf_get_current_cgroup_id(void); u64 bpf_get_current_task(void);
int bpf_get_current_comm(void *buf, u32 size);
long bpf_probe_read_kernel(void *dst, u32 size, const void *src);
long bpf_probe_read_kernel_str(void *dst, u32 size, const void *src);
long bpf_probe_read_user(void *dst, u32 size, const void *src);
long bpf_probe_read_user_str(void *dst, u32 size, const void *src);
#define BPF_RINGBUF_OUTPUT(name, pages) struct { void *(*ringbuf_reserve)(u64); void (*ringbuf_submit)(void*, u64); \
    void (*ringbuf_discard)(void*, u64); int (*ringbuf_output)(void*, u64, u64); } name
#define BPF_PERCPU_ARRAY(name, type, n) struct { type *(*lookup)(void*); } name
#define BPF_ARRAY(name, type, n) struct { type *(*lookup)(void*); } name
#define BPF_HASH(name, kt, vt, n) struct { vt *(*lookup)(void*); int (*update)(void*, void*); int (*delete)(void*); } name
#define BPF_TABLE(kind, kt, vt, name, n) struct { vt *(*lookup)(void*); int (*update)(void*, void*); int (*delete)(void*); } name
#define BPF_LPM_TRIE(name, kt, vt, n) struct { vt *(*lookup)(void*); } name
#define TRACEPOINT_PROBE(cat, evt) int tracepoint__##cat##__##evt(struct tracepoint__##cat##__##evt *args)
struct tracepoint__sched__sched_process_exec { int data_loc_filename; pid_t pid; pid_t old_pid; };
struct tracepoint__sched__sched_process_exit { char comm[16]; pid_t pid; int prio; };
struct tracepoint__syscalls__sys_enter_execve { int __syscall_nr; const char *filename; };
struct tracepoint__syscalls__sys_exit_execve { int __syscall_nr; long ret; };
struct tracepoint__syscalls__sys_enter_execveat { int __syscall_nr; int fd; };
struct tracepoint__syscalls__sys_exit_execveat { int __syscall_nr; long ret; };
struct tracepoint__syscalls__sys_enter_openat { int __syscall_nr; int dfd; const char *filename; int flags; umode_t mode; };
struct tracepoint__syscalls__sys_enter_openat2 { int __syscall_nr; int dfd; const char *filename; struct open_how *how; unsigned long usize; };
struct tracepoint__syscalls__sys_enter_open { int __syscall_nr; const char *filename; int flags; umode_t mode; };
struct tracepoint__syscalls__sys_enter_creat { int __syscall_nr; const char *pathname; umode_t mode; };
struct tracepoint__syscalls__sys_enter_unlinkat { int __syscall_nr; int dfd; const char *pathname; int flag; };
struct tracepoint__syscalls__sys_enter_unlink { int __syscall_nr; const char *pathname; };
struct tracepoint__syscalls__sys_enter_renameat2 { int __syscall_nr; int olddfd; const char *oldname; int newdfd; const char *newname; unsigned int flags; };
struct tracepoint__syscalls__sys_enter_renameat { int __syscall_nr; int olddfd; const char *oldname; int newdfd; const char *newname; };
struct tracepoint__syscalls__sys_enter_rename { int __syscall_nr; const char *oldname; const char *newname; };
struct tracepoint__syscalls__sys_enter_fchmodat { int __syscall_nr; int dfd; const char *filename; umode_t mode; };
struct tracepoint__syscalls__sys_enter_fchmodat2 { int __syscall_nr; int dfd; const char *filename; umode_t mode; unsigned int flags; };
struct tracepoint__syscalls__sys_enter_chmod { int __syscall_nr; const char *filename; umode_t mode; };
struct tracepoint__syscalls__sys_enter_fchmod { int __syscall_nr; unsigned int fd; umode_t mode; };
struct tracepoint__sock__inet_sock_set_state { const void *skaddr; int oldstate; int newstate; u16 sport; u16 dport; u16 family; u16 protocol; u8 saddr[4]; u8 daddr[4]; u8 saddr_v6[16]; u8 daddr_v6[16]; };
struct tracepoint__syscalls__sys_enter_bind { int __syscall_nr; int fd; struct sockaddr *umyaddr; int addrlen; };
struct tracepoint__module__module_load { unsigned int taints; int data_loc_name; };
struct tracepoint__syscalls__sys_enter_ptrace { int __syscall_nr; long request; long pid; unsigned long addr; unsigned long data; };
struct tracepoint__syscalls__sys_enter_memfd_create { int __syscall_nr; const char *uname; unsigned int flags; };
struct tracepoint__syscalls__sys_enter_bpf { int __syscall_nr; int cmd; union bpf_attr *uattr; unsigned int size; };
struct tracepoint__syscalls__sys_enter_kill { int __syscall_nr; pid_t pid; int sig; };
struct tracepoint__io_uring__io_uring_create { int fd; void *ctx; u32 sq_entries; u32 cq_entries; u32 flags; };
/* bổ sung cho các probe mới (fentry security_file_open, io_uring submit) */
struct vfsmount;
struct dentry;
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { unsigned int f_mode; unsigned int f_flags; struct path f_path; };
long bpf_d_path(struct path *path, char *buf, u32 sz);
#define KFUNC_PROBE(fn, ...) int kfunc__##fn(__VA_ARGS__)
struct tracepoint__io_uring__io_uring_submit_req { void *ctx; void *req; u64 user_data; u8 opcode; u64 flags; bool sq_thread; };
struct tracepoint__io_uring__io_uring_submit_sqe { void *ctx; void *req; u8 opcode; u64 user_data; u32 flags; };
