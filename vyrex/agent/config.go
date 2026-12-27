package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the agent's full runtime configuration, sourced from environment
// variables so it works cleanly under Docker/K3s. Sensible defaults let it run
// against the local stack with no config at all.
type Config struct {
	AgentID  string
	HostID   string
	Hostname string
	OS       string

	// Shipping to ingest-edge over mTLS.
	IngestURL  string
	AgentToken string
	// APIToken authenticates the command and hunt channel (API). It is this agent's own
	// credential (python -m app.agent_auth enroll <agent-id>); when unset the agent falls
	// back to the fleet-wide AgentToken, which the API accepts only for unenrolled agents
	// and never in production.
	APIToken   string
	CACert     string
	ClientCert string
	ClientKey  string
	BatchSize  int
	FlushEvery time.Duration

	// Collector toggles.
	EnableSysinfo bool
	EnableNetwork bool
	EnableOsquery bool
	EnableFIM     bool
	EnableRuntime bool // A1/A2: /proc maps -> packages in use + ghost (replaced) libraries
	EnableEBPF    bool // legacy name for EnableProcmon (either turns it on)
	EnableProcmon bool // process starts: netlink process connector, /proc poll fallback
	EnableAudit   bool // procmon's first choice: the kernel audit stream (audit_linux.go)
	EnableYARA    bool // stage-in (off by default in the MVP)
	EnableDevice  bool // FR-DET-02: USB storage / keyboards + keystroke-injection timing

	// Collector intervals.
	SysinfoEvery time.Duration
	NetworkEvery time.Duration
	OsqueryEvery time.Duration
	// Package/OS inventory cadence (osquery). Hourly by default; see col_osquery.go.
	InventoryEvery time.Duration
	FIMEvery       time.Duration
	ProcmonEvery   time.Duration // netlink drain interval
	ProcmonPoll    time.Duration // poll-fallback interval
	DeviceEvery    time.Duration
	DeviceWindow   time.Duration // how long a new keyboard's key timing is observed

	// Kernel audit: files whose reads are reported, and places whose changes are.
	AuditRead  []string
	AuditWrite []string

	// Decoy files to plant and watch (decoy.go): path=kind. None unless the administrator asks.
	DecoyFiles []string
	DecoyEvery time.Duration

	// FIM watch paths.
	FIMPaths      []string
	FIMSetidPaths []string
	FIMMaxFiles   int

	// YARA IOC scanning (col_yara.go): rule file + paths to scan.
	YARARulesPath string
	YARAPaths     []string
	YARAMaxFiles  int

	// Resource caps (the agent must be a polite guest on monitored hosts).
	MaxProcs   int
	MemLimitMB int

	// Active response (Phase 6): the signed command channel.
	ResponseEnabled bool
	APIURL          string
	ServerPubKey    string // base64 raw Ed25519 public key the agent verifies against
	ResponsePoll    time.Duration
	QuarantineDir   string
	ResponseWait    time.Duration // the server may hold an empty poll open this long
	RestartAllowed  []string      // service_restart allow-list (A1: clear ghost vulnerabilities)
	// This host's own limits on automatic defense. They are local on purpose: a signed command
	// cannot override them.
	NeverBlock []string // addresses and networks ip_block refuses
	NeverPause []string // accounts whose sessions session_pause refuses
	MendPaths  []string // configuration kept in a known-good copy for file_rollback
	// Replay protection (review fix D1.3). A signed command is only honoured while fresh
	// (issued within CommandTTL, and no more than CommandSkew in the future), and its
	// nonce is persisted under StateDir so it can never run twice — not even across a
	// restart. A genuine signature alone proved who sent a command, not that it was new.
	CommandTTL  time.Duration
	CommandSkew time.Duration
	StateDir    string
	// Disk spool for telemetry the server could not take (review fix D2). The agent used to
	// drop a batch after ~15 s of retries; now it parks it here (bounded) and resends later.
	SpoolMaxMB int

	// Live hunting (Velociraptor pattern): the read-only fleet-collection channel.
	HuntEnabled bool
	HuntPoll    time.Duration
}

func loadConfig() Config {
	host, _ := os.Hostname()
	return Config{
		AgentID:  env("AGENT_ID", "agent-001"),
		HostID:   env("AGENT_HOST_ID", host),
		Hostname: env("HOSTNAME_LABEL", host),
		OS:       env("AGENT_OS", "linux"),

		IngestURL:  env("INGEST_URL", "https://ingest-edge:8443/v1/telemetry"),
		AgentToken: env("INGEST_AGENT_TOKEN", ""),
		APIToken:   env("AGENT_API_TOKEN", env("INGEST_AGENT_TOKEN", "")),
		CACert:     env("CA_CERT", "/certs/ca.crt"),
		ClientCert: env("CLIENT_CERT", "/certs/agent-001.crt"),
		ClientKey:  env("CLIENT_KEY", "/certs/agent-001.key"),
		BatchSize:  envInt("AGENT_BATCH_SIZE", 50),
		FlushEvery: envSec("AGENT_FLUSH_SEC", 3),

		EnableSysinfo: envBool("ENABLE_SYSINFO", true),
		EnableNetwork: envBool("ENABLE_NETWORK", true),
		EnableOsquery: envBool("ENABLE_OSQUERY", true),
		EnableFIM:     envBool("ENABLE_FIM", true),
		EnableRuntime: envBool("ENABLE_RUNTIME", true),
		EnableEBPF:    envBool("ENABLE_EBPF", false),
		EnableProcmon: envBool("ENABLE_PROCMON", true),
		EnableAudit:   envBool("ENABLE_AUDIT", true),
		EnableYARA:    envBool("ENABLE_YARA", false),
		EnableDevice:  envBool("ENABLE_DEVICE", true),

		SysinfoEvery:   envSec("SYSINFO_INTERVAL_SEC", 10),
		NetworkEvery:   envSec("NETWORK_INTERVAL_SEC", 15),
		OsqueryEvery:   envSec("OSQUERY_INTERVAL_SEC", 30),
		InventoryEvery: envSec("OSQUERY_INVENTORY_INTERVAL_SEC", 3600),
		FIMEvery:       envSec("FIM_INTERVAL_SEC", 20),
		ProcmonEvery:   envSec("PROCMON_INTERVAL_SEC", 1),
		ProcmonPoll:    envSec("PROCMON_POLL_SEC", 5),
		DeviceEvery:    envSec("DEVICE_INTERVAL_SEC", 2),
		DeviceWindow:   envSec("DEVICE_KEY_WINDOW_SEC", 30),

		AuditRead:  splitCSV(env("AUDIT_READ_PATHS", strings.Join(defaultAuditRead, ","))),
		AuditWrite: splitCSV(env("AUDIT_WRITE_PATHS", strings.Join(defaultAuditWrite, ","))),

		DecoyFiles: splitCSV(env("DECOY_FILES", "")),
		DecoyEvery: envSec("DECOY_INTERVAL_SEC", 300),

		// Persistence and credential locations first (each path has its own budget).
		FIMPaths: splitCSV(env("FIM_PATHS", "/etc,/root/.ssh,/root/.bashrc,/root/.profile,"+
			"/home/*/.ssh,/home/*/.bashrc,/home/*/.profile,/var/spool/cron,/usr/local/bin,/usr/bin,/usr/sbin")),
		FIMMaxFiles: envInt("FIM_MAX_FILES", 2000),
		// Busy temporary directories: stat only, report files that carry setuid/setgid.
		FIMSetidPaths: splitCSV(env("FIM_SETID_PATHS", "/tmp,/var/tmp,/dev/shm")),

		YARARulesPath: env("YARA_RULES_PATH", "/etc/soc-agent/yara-rules.json"),
		YARAPaths:     splitCSV(env("YARA_PATHS", "/tmp,/var/tmp,/dev/shm")),
		YARAMaxFiles:  envInt("YARA_MAX_FILES", 1000),

		MaxProcs:   envInt("AGENT_MAX_PROCS", 1),
		MemLimitMB: envInt("AGENT_MEM_LIMIT_MB", 128),

		ResponseEnabled: envBool("RESPONSE_ENABLED", false),
		APIURL:          env("API_URL", "http://api:8000"),
		ServerPubKey:    env("SERVER_PUBKEY", "/certs/command_signing.pub.b64"),
		ResponsePoll:    envSec("RESPONSE_POLL_SEC", 10),
		ResponseWait:    envSec("RESPONSE_WAIT_SEC", 10),
		NeverBlock:      splitCSV(env("DEFENSE_NEVER_BLOCK", "")),
		NeverPause:      splitCSV(env("DEFENSE_NEVER_PAUSE", "")),
		MendPaths: splitCSV(env("MEND_PATHS", "/etc/sudoers,/etc/sudoers.d,/etc/crontab,/etc/cron.d,/etc/cron.hourly,"+
			"/etc/cron.daily,/etc/pam.d,/etc/ssh/sshd_config,/etc/ssh/sshd_config.d,/etc/ld.so.preload,/etc/systemd/system,"+
			"/etc/profile.d,/root/.ssh/authorized_keys")),
		QuarantineDir:  env("QUARANTINE_DIR", "/quarantine"),
		RestartAllowed: splitCSV(env("RESTART_ALLOWED_SERVICES", "nginx,ssh,sshd,apache2,cron,rsyslog")),
		CommandTTL:     envSec("COMMAND_TTL_SEC", 900),
		CommandSkew:    envSec("COMMAND_SKEW_SEC", 120),
		StateDir:       env("AGENT_STATE_DIR", "/var/lib/vyrex-agent"),
		SpoolMaxMB:     envInt("AGENT_SPOOL_MAX_MB", 64),

		// Hunts only read (processes, ports, file names, an allow-listed osquery table), so an agent
		// that was given its own credential answers them unless its owner says no. This was off
		// unless set, and nothing set it: no installation could answer a hunt.
		HuntEnabled: envBool("HUNT_ENABLED", env("AGENT_API_TOKEN", "") != ""),
		HuntPoll:    envSec("HUNT_POLL_SEC", 15),
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(k string, def bool) bool {
	if v := os.Getenv(k); v != "" {
		return v == "1" || strings.EqualFold(v, "true")
	}
	return def
}

func envSec(k string, def int) time.Duration {
	return time.Duration(envInt(k, def)) * time.Second
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
