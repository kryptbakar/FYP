//go:build !arm64 && !amd64

package main

// No syscall table for this architecture: the audit source is not used (procmon falls back).
var hostSyscalls = auditSyscalls{}
