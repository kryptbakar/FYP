# FR-DET-03: looser rules against equivalent rewrites (2026-12-20)

`before/` is `d2-20261218/verified.rules`; `report.json` and `summary.md` here are the same rules after
`tolerant.py` (`d2-20261220/verified.rules`), replayed against requests built from the same plan.

| | before | after |
|---|---:|---:|
| robust (fires on every rewrite) | 75 | 152 |
| partial | 101 | 34 |
| unproven (fires on none) | 10 | 0 |
| fewer than 3 rewrites | 0 | 0 |
| rewrites caught | 842 / 1,109 | 1,018 / 1,084 |

The second total is smaller because a rewrite that no longer changes anything the looser rule matches
is dropped, not counted as caught.

**Read "at least 3 rewrites" with care.** Three of the families are percent-encoding in different
forms (one character, all characters, lower-case hex). Counted as one kind, 31 of the 186 rules have
fewer than 3 kinds (28 before). The rewrites are also ours, not independent exploit traffic.

**False alarms.** All 108 loosened rules stay silent on the recorded benign corpus (1.15 GB), but that
corpus has only 133 POSTs in 9,616 requests, so it barely tests rules that match a body. So
`ordinary-before.json` and `ordinary-after.json` send six everyday bodies (login and contact forms,
JSON, SOAP, XML-RPC, file upload) to the endpoint of each of the 81 body rules: 1 of 486 requests
alerts, before and after alike. It is sid 9102801, whose body literal is the opening of any SOAP
message. An approver should not deploy that rule as it is.

**Still missed:** single-quoted XML attributes (0 of 12), `+` for a space in a URI (3 of 9), an extra
or swapped parameter in a query that is matched whole (0 of 14), `;v=1` in a longer Java path (0 of 2),
and dot segments or doubled slashes inside a path-traversal literal.

The earlier generator had two mistakes, fixed before this run: it percent-encoded XML and multipart
bodies, and it edited characters inside an existing `%xx`. Both produced different requests, not
equivalent ones.
