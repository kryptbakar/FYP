# Task cards (NFR-VAL-04)

Print each card on its own sheet. `<host>`, `<CVE>` and `<finding>` come from
`session-P<n>.json`, written by `usability.py prepare`. Hand a card over, say "start", and
record the time.

---

## Task 1: Triage

> You are the analyst on shift, signed in as **analyst**. The riskiest open problem on host
> **`<host>`** is a vulnerability listed in CISA's Known Exploited Vulnerabilities catalogue.
> Find it and mark it as **triaged**, so colleagues know someone is on it.

- **Success (server):** finding `<finding>` has `triage_status` other than `open`,
  `triaged_by = analyst`, and `triaged_at` after the session start.
- **Observer:** note whether the participant used the queue, search or a filter.

---

## Task 2: Investigate

> The AI investigator has already looked at that same vulnerability. Open its report, read
> its verdict and the evidence behind it, and record whether you **accept** or **reject** the
> verdict.

- **Success (server):** the report of investigation `<investigation>` has
  `reviewed_by = analyst` and `reviewed_at` after the session start.
- **Observer:** ask "what did the AI conclude, and why?" and record the answer. This is
  reported, not scored.

---

## Task 3: Request containment

> Suppose the host shows signs of compromise. Ask for **`<host>`** to be **isolated from the
> network**. Give a short reason.

- **Success (server):** a `network_isolate` action for `<host>` with `requested_by = analyst`,
  created after the session start.

---

## Task 4: Approve

> Sign out, then sign in as **approver** (password on the card). Find the isolation request
> for **`<host>`** and **approve** it.

- **Success (server):** that action's approvals include `approver`.
- **Then the facilitator**, as `approver2`, gives the second approval, out of the
  participant's sight. The action becomes signed (`approved`).

---

## Task 5: Verify

> Sign in as **analyst** again. Show me evidence that the isolation of **`<host>`** was
> approved by two different people, and that the record of it has not been tampered with.

- **Success (observer):** the participant shows both of these:
  - the action's trail with `requested`, two `approved` records by different people, and
    `signed`;
  - the chain-verification result ("audit chain verified").

  `usability.py check` prints the server's view of both, so the observer can confirm the screen
  matched it.
