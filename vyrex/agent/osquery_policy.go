package main

// Agent-side osquery policy (review fix D1.4) — defence in depth.
//
// The API refuses out-of-policy osquery hunts at creation (services/api/app/
// osquery_policy.py), but hunts reach the agent over a channel authenticated only by
// a token shared by every agent, so the agent re-checks before running anything.
// osquery is not only an inventory: `curl` makes outbound HTTP requests, `augeas`
// and `yara` read or scan file contents, `shadow` holds password hashes, `carves`
// exfiltrates files.
//
// MUST stay identical to the Python module: same table list, same parsing rules
// (one SELECT, no comments / `;` / quoted identifiers / FROM subqueries, every
// FROM/JOIN table on the allow-list, string literals stripped first).

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var osqueryAllowedTables = map[string]bool{
	// processes & network
	"processes": true, "process_open_sockets": true, "listening_ports": true, "interface_addresses": true,
	"interface_details": true, "routes": true, "arp_cache": true, "etc_hosts": true, "etc_services": true, "iptables": true,
	// identity (no secrets: `shadow` is deliberately absent)
	"users": true, "groups": true, "user_groups": true, "logged_in_users": true, "last": true, "authorized_keys": true,
	// system & software inventory
	"os_version": true, "system_info": true, "kernel_info": true, "kernel_modules": true, "uptime": true, "mounts": true,
	"deb_packages": true, "rpm_packages": true, "python_packages": true, "docker_containers": true,
	// persistence locations (metadata, not file contents)
	"crontab": true, "systemd_units": true, "startup_items": true, "suid_bin": true,
	// file metadata and hashes (never contents)
	"file": true, "hash": true,
}

var osqueryKeywords = map[string]bool{
	"where": true, "group": true, "order": true, "limit": true, "having": true, "union": true, "join": true,
	"inner": true, "left": true, "right": true, "cross": true, "on": true, "as": true, "using": true,
	"natural": true, "outer": true, "full": true, "intersect": true, "except": true, "offset": true,
	"window": true, "select": true, "from": true, "all": true, "distinct": true,
}

var (
	osqTokenRe   = regexp.MustCompile(`[a-z_][a-z0-9_]*|[0-9]+(?:\.[0-9]+)?|\S`)
	osqIdentRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	osqLiteralRe = regexp.MustCompile(`'(?:[^']|'')*'`)
)

const osqueryMaxLen = 2000

func osqIdent(t string) bool { return osqIdentRe.MatchString(t) && !osqueryKeywords[t] }

// osqueryTables returns every table a FROM/JOIN names, or an error if out of policy.
func osqueryTables(sql string) ([]string, error) {
	s := strings.TrimSpace(sql)
	s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	if s == "" {
		return nil, errors.New("empty query")
	}
	if len(s) > osqueryMaxLen {
		return nil, fmt.Errorf("query longer than %d characters", osqueryMaxLen)
	}
	for _, b := range []struct{ bad, why string }{
		{";", "multiple statements"}, {"--", "comments"}, {"/*", "comments"},
		{`"`, "double-quoted identifiers"}, {"`", "quoted identifiers"}, {"[", "quoted identifiers"},
	} {
		if strings.Contains(s, b.bad) {
			return nil, fmt.Errorf("%s are not allowed", b.why)
		}
	}
	stripped := osqLiteralRe.ReplaceAllString(s, "''")
	if strings.Contains(strings.ReplaceAll(stripped, "''", ""), "'") {
		return nil, errors.New("unbalanced string literal")
	}
	toks := osqTokenRe.FindAllString(strings.ToLower(stripped), -1)
	if len(toks) == 0 || toks[0] != "select" {
		return nil, errors.New("only a single SELECT statement is allowed")
	}
	var tables []string
	n := len(toks)
	takeTable := func(j int) (int, error) {
		if j >= n || toks[j] == "(" {
			return j, errors.New("subqueries in FROM/JOIN are not allowed")
		}
		if !osqIdent(toks[j]) {
			return j, fmt.Errorf("cannot read a table name at %q", toks[j])
		}
		tables = append(tables, toks[j])
		j++
		if j < n && toks[j] == "(" {
			return j, errors.New("table-valued functions are not allowed")
		}
		if j < n && toks[j] == "as" {
			if j+1 >= n || !osqIdent(toks[j+1]) {
				return j, errors.New("malformed alias")
			}
			j += 2
		} else if j < n && osqIdent(toks[j]) {
			j++ // bare alias
		}
		return j, nil
	}
	for i := 0; i < n; {
		switch toks[i] {
		case "from":
			j, err := takeTable(i + 1)
			if err != nil {
				return nil, err
			}
			for j < n && toks[j] == "," {
				if j, err = takeTable(j + 1); err != nil {
					return nil, err
				}
			}
			i = j
		case "join":
			j, err := takeTable(i + 1)
			if err != nil {
				return nil, err
			}
			i = j
		default:
			i++
		}
	}
	if len(tables) == 0 {
		return nil, errors.New("no table found in the query")
	}
	return tables, nil
}

// checkOsquery returns nil only for a single SELECT over allow-listed tables.
func checkOsquery(sql string) error {
	tables, err := osqueryTables(sql)
	if err != nil {
		return err
	}
	denied := map[string]bool{}
	for _, t := range tables {
		if !osqueryAllowedTables[t] {
			denied[t] = true
		}
	}
	if len(denied) > 0 {
		names := make([]string, 0, len(denied))
		for t := range denied {
			names = append(names, t)
		}
		sort.Strings(names)
		return fmt.Errorf("table(s) not on the read-only allow-list: %s", strings.Join(names, ", "))
	}
	return nil
}
