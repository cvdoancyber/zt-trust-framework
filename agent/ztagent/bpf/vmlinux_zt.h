/* SINH TỰ ĐỘNG bởi tools/gen_vmlinux_zt.py - không sửa tay. */
/* Kiểu nhân tối thiểu cho ztagent (CO-RE): offset được bộ nạp tính lại theo BTF của nhân đích. */
#ifndef __VMLINUX_ZT_H__
#define __VMLINUX_ZT_H__

typedef struct { unsigned int val; } kuid_t;
typedef struct { unsigned int val; } kgid_t;

#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)

struct qstr {
	char __pad_0[8];
	char * name;
};

struct path {
	void * mnt;
	struct dentry * dentry;
};

struct dentry {
	char __pad_0[24];
	struct dentry * d_parent;
	struct qstr d_name;
};

struct file {
	char __pad_0[4];
	unsigned int f_mode;
	char __pad_8[32];
	unsigned int f_flags;
	char __pad_44[20];
	struct path f_path;
};

struct cred {
	char __pad_0[8];
	kuid_t uid;
	kgid_t gid;
	char __pad_16[8];
	kuid_t euid;
};

struct mm_struct {
	char __pad_0[488];
	unsigned long long arg_start;
	unsigned long long arg_end;
};

struct task_struct {
	char __pad_0[1136];
	struct mm_struct * mm;
	char __pad_1144[20];
	int exit_code;
	char __pad_1168[96];
	int pid;
	int tgid;
	char __pad_1272[8];
	struct task_struct * real_parent;
	char __pad_1288[440];
	struct cred * real_cred;
	struct cred * cred;
	char __pad_1744[8];
	char comm[16];
	char __pad_1768[184];
	kuid_t loginuid;
	unsigned int sessionid;
};

struct linux_binprm {
	char __pad_0[64];
	struct file * file;
	char __pad_72[24];
	char * filename;
};

struct trace_event_raw_sched_process_exec {
	char __pad_0[8];
	unsigned int __data_loc_filename;
	int pid;
	int old_pid;
};

struct trace_event_raw_inet_sock_set_state {
	char __pad_0[8];
	void * skaddr;
	int oldstate;
	int newstate;
	unsigned short sport;
	unsigned short dport;
	unsigned short family;
	unsigned short protocol;
	char saddr[4];
	char daddr[4];
	char saddr_v6[16];
	char daddr_v6[16];
};

struct trace_event_raw_io_uring_create {
	char __pad_0[8];
	int fd;
	char __pad_12[4];
	void * ctx;
	unsigned int sq_entries;
	unsigned int cq_entries;
	unsigned int flags;
};

struct trace_event_raw_io_uring_submit_req {
	char __pad_0[8];
	void * ctx;
	void * req;
	unsigned long long user_data;
	unsigned char opcode;
	char __pad_33[7];
	unsigned long long flags;
	_Bool sq_thread;
};

struct trace_event_raw_module_load {
	char __pad_ent[8];
	unsigned int taints;
	unsigned int __data_loc_name;
};

struct trace_event_raw_io_uring_submit_sqe {
	char __pad_ent[8];
	void *ctx;
	void *req;
	unsigned char opcode;
	unsigned long long user_data;
	unsigned int flags;
};

#pragma clang attribute pop

#endif /* __VMLINUX_ZT_H__ */
