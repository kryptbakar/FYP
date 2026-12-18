# Key compromise: revoke, re-key, re-anchor, re-enrol (FR-SEC-07 c)

This is the written procedure for when a VYREX key is stolen, or suspected stolen.

- **Who it is for:** the platform administrator on call, the second approver, and the auditor.
- **Rehearsed by:** `make key-compromise-drill` on throwaway state.
- **Final evidence for FR-SEC-07 (c):** the same drill run on the lab cluster (section 6).

## 1. The keys, and what a thief can do with each

| Key | Where it lives | A thief can | Scheduled rotation | After a compromise |
|---|---|---|---|---|
| Audit HMAC key (`AUDIT_HMAC_KEY`) | Vault `soc/audit`, API and enrichment environment | Rewrite either audit chain so it still verifies, *if* they also have database write access | `python -m app.audit_keys rotate`, yearly | Section 3, step 3 |
| Command-signing key (Ed25519) | Vault `soc/command-signing`, API only. Agents hold the public key. | Sign containment commands to every agent, **add keys of their own** (`key_trust`), and retire yours (`key_retire`) | In-band rollover (`key_trust`, then switch, then `key_retire`), THREAT-MODEL TB5 | Section 3, steps 4 and 6. **The in-band rollover is not enough.** |
| Agent credential (`AGENT_API_TOKEN`) | One per agent, in `/etc/vyrex/agent.env`; the API stores only its SHA-256 | Poll that agent's commands and file results as that agent | `python -m app.agent_auth enroll <id>` | Step 5 (revoke), then step 6 (new one in the kit) |
| Agent mTLS certificate | `/certs/agent-*.{crt,key}` on the host | Ship telemetry as that agent | Re-issue before expiry | Step 5 (CRL), then step 6 (new certificate in the kit) |
| Agent CA | Offline (`scripts/gen-certs.sh`, Vault PKI in K3s) | Mint agent identities | Rarely | New CA, a new certificate for every agent (step 6) |
| Auditor anchor key | The auditor's own machine. VYREX holds only the public key. | Sign false checkpoints | The auditor's choice | The auditor makes a new key, and the site re-pins `AUDIT_ANCHOR_PUBKEY`. Old checkpoints stay as history. |
| Release and bundle keys | `sign-agent.sh`, cosign | Sign agent binaries and offline bundles | Per release policy | New key, new pin on hosts (`agent-release.pub`) and at sites (`VYREX_BUNDLE_PUBKEY`) |

### Why a stolen command key needs the host-side re-key

The in-band rollover is correct for a scheduled change. With the old key K1 in hand, though,
an attacker can:
- send `key_trust(K3)` for a key of their own. Agents store K3 and keep trusting it through
  any later rollover, because the defenders never saw K3 and so never retire it;
- send `key_retire(K2)` and kill your new key on every agent.

`agent/keyset_test.go` (`TestAStolenKeySurvivesInBandRolloverButNotTheRekey`) shows the
first attack on the real agent code. Only someone on the host can reset what the agent trusts.
`agent/packaging/rekey-agent.sh` does that:
- it pins only the new key;
- it clears every key added in-band;
- it retires, permanently, everything the agent trusted or knew before.

## 2. Before anything else

1. **Declare the incident and write down the time.** Two people run the procedure: one acts,
   one checks. Containment approvals already need two people.
2. **Preserve evidence. Do not rotate first.** Run both verifiers:
   - `GET /response/audit/verify`
   - `GET /compliance/evidence/verify`

   Record each `anchor.records_after_latest_anchor`. Those records, from the latest signed
   checkpoint until now, are protected only by the stolen key: that is the exposure window.
   Copy both chain tables (`pg_dump -t action_audit -t compliance_evidence`) to the incident
   folder.
3. **If a chain does not verify**, or disagrees with an anchor, the history was already
   rewritten. Stop and investigate from the anchors (`app/anchors.py`): the last good anchor
   bounds what is still trustworthy. `audit_keys rotate` refuses in this state on purpose. Use
   `--force` only to record the boundary, with the investigation noted.

## 3. The procedure

### Step 1: contain

- Revoke the stolen credentials at once. Use `python -m app.agent_auth revoke <agent-id>`
  for each affected agent. The command channel refuses a revoked credential on its next
  request.
- If the command key is stolen, stop dispatching. Every pending action has to be re-approved
  after re-keying anyway: commands signed with the old key will not verify on a re-keyed host.

### Step 2: stop the chain writers

- Compose: `docker compose stop api enrichment`.
- K3s: scale the API to 0 and suspend the enrichment CronJob.

No record may land under the old key after its boundary is read.

### Step 3: re-key the audit chains

```bash
docker compose run --rm --no-deps -v "$PWD/incident:/out" --entrypoint python api \
  -m app.audit_keys rotate --kid k1 --out /out/rotation.env
```

This does the following:
- verifies both chains (and refuses if either fails);
- reads each chain's head;
- retires the current key at that head;
- writes the new `AUDIT_HMAC_KEY`, `AUDIT_HMAC_KEY_ID` and `AUDIT_HMAC_RETIRED_KEYS` to a new
  0600 file.

Nothing secret is printed. A key id is never reused.

Store the three values:
- **K3s:** in Vault `soc/audit` as `hmac-key`, `key-id` and `retired-keys`. Both
  ExternalSecrets pick them up.
- **Compose:** in `.env`.

Then delete the file.

What this buys, and what it does not:
- **Records after the boundary:** a record signed with the stolen key after the boundary is
  refused ("record under retired key k0 beyond its pinned boundary").
- **Records at or before the boundary:** rewriting one breaks the chain at the first new-key
  record, which commits to the boundary record's hash.
- **Records within the exposure window:** the anchors catch rewrites up to the latest
  checkpoint. Records inside the window are as trustworthy as your evidence from step 2 says
  they are.

### Step 4: new command key (if it was stolen)

Generate K2 offline (`openssl genpkey -algorithm ed25519`). Update both places:
- the server: Vault `soc/command-signing`, or `certs/command_signing.key` in compose;
- each host's re-enrolment kit, as `command_keys.pub`.

Do **not** send `key_trust` / `key_retire` for this.

### Step 5: revoke agent identities

- **Credentials:** done in step 1.
- **Certificates:**

  ```bash
  openssl ca -config ca.cnf -revoke agent-001.crt
  openssl ca -config ca.cnf -gencrl -out agents.crl
  ```

  Then publish `agents.crl`:
  - **K3s:** `kubectl create configmap soc-agent-crl --from-file=agents.crl -o yaml --dry-run=client | kubectl apply -f -`
  - **Compose:** the file `INGEST_CRL_FILE` points at.

  ingest-edge refuses a revoked certificate on its next request, with no restart.
- **If the CA itself is stolen,** make a new CA and give every agent a new certificate in its
  kit.

### Step 6: re-enrol every affected agent, out of band

For each host, prepare a kit on the admin workstation:

| File | Content |
|---|---|
| `command_keys.pub` | K2 (base64 Ed25519) |
| `retire.pub` | K1 |
| `ca.crt`, `agent.crt`, `agent.key` | new certificate (and CA if replaced) |
| `agent_api_token` | output of `python -m app.agent_auth enroll <agent-id> <host>` |

Carry the kit to the host and run:

```bash
sudo ./rekey-agent.sh /path/to/kit
```

The script does the following:
- refuses a bad kit and changes nothing;
- backs up the old files;
- pins only K2 and clears in-band keys;
- retires K1, any attacker key (K3), and everything else the agent knew;
- installs the new identity and credential;
- restarts and checks the agent. If the check fails, it restores every file.

### Step 7: restart the writers with the new settings

Then run:
- `python -m app.audit_keys status`: both chains `ok`, and `records_by_key` shows the new key
  in use;
- both verify endpoints.

### Step 8: re-anchor

1. Write a checkpoint (`make audit-checkpoint`).
2. The auditor checks the heads against the verify output and signs on their own machine.
3. The signed pair goes to the write-once media.

Both verifiers should then show `records_after_latest_anchor: 0`.

### Step 9: prove it

Each check, with its expected result:

| Check | Expected |
|---|---|
| Old agent credential | HTTP 401 |
| Old agent certificate at ingest-edge | refused |
| A command signed with K1 | `verify_failed` on a re-keyed host |
| A re-keyed agent | polls and reports with its new credential |
| `status` | both chains `ok` |

Write the incident record:
- the time line;
- the exposure window from step 2;
- the boundaries (`AUDIT_HMAC_RETIRED_KEYS`);
- which hosts were re-enrolled.

## 4. Scheduled audit-key rotation (no compromise)

Run steps 2, 3, 7 and 8 only, for example yearly. The old key stays as a retired key so that
history verifies. Keep it in Vault like the current one: it is still a secret, because whoever
holds it can rewrite the records it signed.

## 4b. Scheduled site-CA rollover (no compromise)

Both CAs are trusted for a while, and each has its own revocation list.

1. Make the new CA. Put **both** CAs in:
   - ingest-edge's client-CA file;
   - each agent's `CA_CERT`.

   Agents read `CA_CERT` as a bundle.
2. Publish **one CRL per CA** in the same file (concatenated PEM), for example
   `cat old.crl new.crl > agents.crl`.
   - ingest-edge keeps revocations per issuer, so the same serial under the two CAs cannot
     collide.
   - A certificate whose CA has no CRL in the file is refused. Publish the new CA's CRL
     **before** issuing from it.
3. Re-issue each agent's certificate from the new CA with `rekey-agent.sh`, using an
   identity-only kit. Its `command_keys.pub` must list **every key the agent trusts today**.
   The script retires whatever is not re-pinned, including keys added in-band by a
   rollover. Re-issue the server certificates too.
4. When no certificate from the old CA is left, remove the old CA from both bundles and its
   CRL from the file.

`TestCARolloverKeepsRevocationPerIssuer` (`services/ingest-edge/crl_test.go`) covers steps 2
and 4.

## 5. The laptop drill

`make key-compromise-drill` (`deploy/smoke/key-compromise-drill.sh`) runs sections 2 and 3 on a
throwaway network and Postgres, with the current repo code:
1. both chains are written under k0 and anchored by an auditor key made for the drill;
2. k0 is declared stolen;
3. the chains are checked against the anchors;
4. the key is rotated;
5. writing continues under k1;
6. the chains are re-anchored;
7. the agent credential is replaced, and the old one is refused;
8. a record correctly signed with the stolen k0 is appended and refused;
9. the host-side re-key (`agent/packaging/test-rekey.sh`) and the agent Go test run.

Results are in `eval/results/key-compromise-drill-*/`.

## 6. The lab-cluster run (FR-SEC-07 c, to do)

Same steps, on the lab K3s cluster with real agents on the lab VMs:
- [ ] Vault `soc/audit` rotated, and both ExternalSecrets synced (`kubectl get secret soc-audit -o yaml` shows three keys).
- [ ] The API and the enrichment CronJob restarted. Both verify endpoints `ok` with `records_by_key` showing the new key.
- [ ] The auditor signed a checkpoint after the rotation, and `records_after_latest_anchor` is 0.
- [ ] CRL ConfigMap updated. A revoked agent's telemetry refused on its next request.
- [ ] Every lab agent re-enrolled with `rekey-agent.sh`, then checks in with its new credential and refuses a K1-signed command.
- [ ] Time from declaration to the last agent re-enrolled, recorded.
