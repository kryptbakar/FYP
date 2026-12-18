qwen2.5:3b corpus run with the second verifier (a0ab659). Committed 64/67, 3 withheld,
145 claims proven, rejected 51 contradicted / 69 unsupported / 1 malformed. Superseded
because that verifier counted a valued check given a wrong-shape value (`cvss_at_least true`,
`severity_is true`, an expression) as CONTRADICTED; it is now MALFORMED. Committed counts
do not depend on the kind (every rejected claim is removed either way), only the breakdown.
The negative-control run that followed was cut short when Docker Desktop and the session
stopped at ~04:17 (memory pressure on the 8 GB laptop); its partial log is kept here.
