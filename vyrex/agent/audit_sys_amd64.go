package main

var hostSyscalls = auditSyscalls{arch: 0xC000003E, number: map[string]int{
	"execve": 59, "execveat": 322, "connect": 42, "bind": 49, "ptrace": 101, "socket": 41, "bpf": 321,
	"init_module": 175, "delete_module": 176, "finit_module": 313, "process_vm_writev": 311,
	"memfd_create": 319, "kexec_load": 246, "kexec_file_load": 320, "settimeofday": 164,
	"clock_settime": 227, "sethostname": 170, "mount": 165, "unshare": 272, "setns": 308,
	"chmod": 90, "fchmod": 91, "fchmodat": 268, "chown": 92, "fchown": 93, "lchown": 94,
	"fchownat": 260, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197,
	"unlink": 87, "unlinkat": 263, "rename": 82, "renameat": 264, "renameat2": 316,
	"utime": 132, "utimes": 235, "futimesat": 261, "utimensat": 280, "truncate": 76,
	"ftruncate": 77, "open": 2, "creat": 85, "openat": 257, "openat2": 437, "mknod": 133,
	"mknodat": 259, "symlink": 88, "symlinkat": 266, "link": 86, "linkat": 265,
	"mkdir": 83, "mkdirat": 258,
}}
