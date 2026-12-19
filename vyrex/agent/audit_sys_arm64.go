package main

var hostSyscalls = auditSyscalls{arch: 0xC00000B7, number: map[string]int{
	"execve": 221, "execveat": 281, "connect": 203, "bind": 200, "ptrace": 117, "socket": 198, "bpf": 280,
	"init_module": 105, "delete_module": 106, "finit_module": 273, "process_vm_writev": 271,
	"memfd_create": 279, "kexec_load": 104, "kexec_file_load": 294, "settimeofday": 170,
	"clock_settime": 112, "sethostname": 161, "mount": 40, "unshare": 97, "setns": 268,
	"fchmod": 52, "fchmodat": 53, "fchownat": 54, "fchown": 55, "setxattr": 5, "lsetxattr": 6,
	"fsetxattr": 7, "removexattr": 14, "unlinkat": 35, "renameat": 38, "renameat2": 276,
	"utimensat": 88, "truncate": 45, "ftruncate": 46, "openat": 56, "openat2": 437,
	"mknodat": 33, "symlinkat": 36, "linkat": 37, "mkdirat": 34,
}}
