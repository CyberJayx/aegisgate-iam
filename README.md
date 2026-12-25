# AegisGate — IAM Risk & Access Governance

Part of the **Aegis Finance Suite** by **Cyberjay** (alongside CleanTrail — AML,
SentinelPay — fraud, ChainSentinel — blockchain analytics).

AegisGate answers the question every fintech access review eventually asks:
*who can actually do what, who should not be able to, and how did they get there?*
It evaluates RBAC/ABAC policies with a human-readable explanation trace, detects
separation-of-duties conflicts and toxic permission combinations, traces the
shortest privilege-escalation path to admin-tier access for every identity, runs
access-review campaigns over stale/orphan/dormant access, checks
joiner/mover/leaver hygiene, and scores identity posture with every point explained.

**Defensive and read-only.** AegisGate analyses an exported snapshot of an
organisation's identity data. It contacts no identity provider, changes nothing,
and runs entirely locally. All bundled data is **synthetic** — the sample
organisation ("Northbridge Pay") and every person in it are invented, with
misconfigurations planted on purpose so the detectors have something to find.

## Run it

No build step, no dependencies, no external assets. Either:

- open `index.html` directly in a browser (the synthetic sample org is embedded), or
- serve the folder with any static server, e.g. `python3 -m http.server`.

Run the engine tests (Node 18+):

```bash
node --test tests/engine.test.mjs   # 37 tests
```

## Architecture

```
index.html            Responsive dark fintech-SOC UI (mobile + desktop)
assets/style.css      All styling; system fonts only, no CDN
assets/app.js         UI wiring; renders data with textContent only (no innerHTML)
src/engine.js         Pure logic, zero dependencies; browser + Node export guard
tests/engine.test.mjs node:test suite (37 tests)
samples/sample-org.json  Synthetic demo organisation (12 identities)
examples/demo.mjs        CLI demo printing real engine output on the sample org
```

The engine is deliberately separated from the UI: every detector is a pure
function over a plain JSON org snapshot, so the same code is unit-tested in Node
and shipped to the browser unchanged. Inputs are never mutated (tested).

### Data model

An org snapshot is one JSON object: `users` (department, employment status,
manager, MFA methods, last-login age, direct roles), `groups` (members, roles),
`roles` (permissions, inherited roles, owning department), `permissions`
(resource, action, tier: `standard` / `sensitive` / `admin`), `policies`
(allow/deny, subjects, actions, resource patterns, ABAC conditions), `sodRules`,
and `accessGrants` (entitlement, tier, last-used age). `validateOrg` rejects
malformed snapshots and warns on dangling references and on data that is not
labelled synthetic.

## How decisions are made

`evaluatePolicy` is deny-by-default and defence-in-depth, in this order:

1. **Identity & account state** — unknown, disabled and leaver accounts are denied outright.
2. **Explicit deny policies** — evaluated first; a match wins over everything (deny-overrides, as in AWS IAM).
3. **RBAC layer** — the identity must effectively hold a permission covering the
   action + resource, resolving direct roles, group roles and role inheritance.
4. **Admin step-up** — admin-tier permissions always require MFA verification,
   even if a policy forgets to ask for it.
5. **ABAC allow policies** — at least one allow must apply with *all* conditions
   satisfied (MFA, managed device, business hours, allowed departments, max context risk).

Every step appends to an explanation trace, so a denial says exactly which layer
stopped the request and why.

## Demo walkthrough (real output from the sample org)

The sample org has 12 identities, 92% MFA coverage, 3 identities able to reach
admin tier, 2 SoD conflicts, 4 toxic combinations, 4 joiner/mover/leaver
findings and a 7-item access-review queue.

**1. The mover who kept his old access.** Eli moved from Payments to Support but
retained the Payments Operator role. RBAC says yes; the ABAC department condition
says no:

```
u-eli create payments/transfer => DENY
 [identity] pass — Eli R. (u-eli), department Support, status active.
 [account-state] pass — Account is enabled and employment status permits access.
 [rbac] pass — Permission payments:create (sensitive tier) granted via role(s): role-payments-operator.
 [policy:pol-payments-create] skip — Allow "Payments operators may create payments
   in-hours with MFA on a managed device" matched but conditions failed:
   department Support not in allowed list.
 [decision] deny — Deny-by-default: permission exists but no allow policy applies
   with conditions satisfied.
```

**2. The helpdesk lead who is secretly an IAM admin.** `role-support-lead`
inherits `role-iam-operator` (planted misconfiguration). BFS over the
user → group → role → inherited role → permission graph finds the shortest chain:

```
u-kofi  4 hops -> iam:assign-role
  user:u-kofi > group:grp-helpdesk-leads > role:role-support-lead
              > role:role-iam-operator > permission:iam:assign-role
```

With MFA verified the request is allowed — the path is real. Without it, the
admin step-up guardrail stops it:

```
u-kofi assign-role iam/roles => DENY
 [rbac] pass — Permission iam:assign-role (admin tier) granted via role(s): role-iam-operator.
 [step-up] deny — Admin-tier permission iam:assign-role always requires MFA
   step-up, regardless of policy wording.
```

**3. Maker-checker collapse.** Ivan (Treasury) holds both `payments:create` and
`payments:approve` — flagged as a critical SoD conflict *and* a toxic
combination, with the granting roles named so the fix is obvious.

**4. Posture scoring that shows its working** (0–100, higher is worse):

```
Hana S. 58 (high):   +30 MFA not enabled; +3 1 sensitive permission(s) held;
                     +15 Dormant enabled account (no login for 130 days);
                     +10 Unmanaged device posture
Femi A. 50 (high):   +15 SMS-only MFA; +25 Leaver account still enabled;
                     +10 Unmanaged device posture
Lena V. 34 (medium): +5 No phishing-resistant factor; +9 3 sensitive
                     permission(s); +10 1 SoD conflict; +10 1 toxic combination
```

**5. Access review.** The campaign queues 4 stale grants (unused > 90 days,
including Kofi's helpdesk membership at 95 days, critical because it reaches
admin), 2 orphan accounts (leaver still enabled; auditor with no manager) and 1
dormant account. Certify/revoke decisions are applied immutably, progress is
derived, and the whole report exports as JSON.

Other planted findings: a contractor whose contract ended 21 days ago with the
account still enabled and no MFA; a joiner who received IAM Operator 5 days
after starting; an engineer holding production secrets + production deploy; a
ledger accountant who both posts and reconciles.

## Detection / rule catalogue

| Detector | Logic | Severity drivers |
|---|---|---|
| Policy evaluator | Deny-overrides → RBAC → admin MFA step-up → ABAC allow; full trace | — |
| SoD conflicts | Identity effectively holds permissions from both sides of a rule | Rule-defined |
| Toxic combinations | 6-combo catalogue (maker-checker, self-provisioning, secrets+deploy, ledger post+reconcile, IAM+audit-delete, vendor+pay) matched against effective permissions | Catalogue-defined |
| Privilege paths | BFS shortest path user→group→role→inherited role→admin permission; direct (2 hops) vs indirect | Indirect = investigate |
| Access review | Stale grants (>90d unused, configurable, boundary-exact), orphan accounts (no/unknown manager, leaver enabled, no department), dormant enabled accounts | Admin tier / leaver = critical |
| Joiner/mover/leaver | Leaver still enabled; mover retaining old-department roles; joiner (≤14d) with admin; expired contractor still enabled | Leaver/contractor = critical |
| Standing-admin review | Enabled identities reaching admin tier with a weakening factor (indirect path, no/SMS-only/non-phishing-resistant MFA, dormant >90d, leaver/contractor, unmanaged device); clean direct admins spared | Dormant/leaver/no-MFA = critical, indirect = high |
| Posture score | MFA strength, admin/sensitive permission counts, dormancy, leaver state, device posture, SoD/toxic counts — every point a named factor | ≥70 critical, ≥45 high, ≥25 medium |

**6. Standing-admin review.** December 2026 CISA KEV identity entries
(PingIDM CVE-2026-80325/80326, added 2026-12-04) showed a lower-privileged
account reaching identity control, so AegisGate flags enabled identities that
can reach admin tier *and* carry a weakening factor. On the sample org that is
Kofi (indirect helpdesk path, app-only MFA, high) and Grace (direct IAM
operator, app-only MFA, medium); Dana, a direct admin with a security key and
recent login, is not flagged. Run `node examples/demo.mjs` for live output.

## Security notes

- Imported JSON is rendered exclusively via `textContent`/`createElement` —
  there is no `innerHTML` anywhere in the UI code, so a hostile export cannot
  inject markup.
- No network calls, no external assets, no storage. Imported data lives only in
  the tab; the export is a local file download.
- The sample org is embedded in `assets/app.js` (so `file://` works) and kept
  byte-identical in meaning to `samples/sample-org.json`; the test suite
  validates the JSON copy.

## Limitations (honest)

- **Snapshot analysis, not live enforcement.** AegisGate reviews exported state;
  it is not a policy decision point and does not sit in the request path.
- **No IdP integration yet** — input is a JSON snapshot in AegisGate's schema,
  not a native Okta/Entra/Google export. Mapping real exports is roadmap work.
- **Policy language is intentionally small**: subject selectors, action/resource
  patterns and five condition types. No nested boolean logic, no obligations
  (e.g. "allow but log/step-up"), no time-bound grants.
- **Posture weights are judgement calls**, documented in code and shown per
  factor; they are not calibrated against breach data and should be tuned per org.
- **Nested groups** are not modelled (groups contain users, not groups); role
  inheritance covers the common escalation shape instead.
- Last-used/last-login ages are inputs, not measured; garbage ages in,
  garbage staleness out.

## Roadmap

1. **SCIM / IdP importers** — map Okta, Microsoft Entra ID and Google Workspace
   exports (and SCIM 2.0 `/Users` + `/Groups`) into the org snapshot schema.
2. **Just-in-time elevation modelling** — time-bound role activation with
   approval, so standing admin can be measured against eligible-but-inactive admin.
3. **Policy obligations & richer ABAC** — step-up, logging and approval
   obligations; nested conditions; IP/network-zone conditions.
4. **Review campaign workflow** — reviewer assignment by manager chain,
   escalation on overdue items, evidence pack export (PDF) for auditors.
5. **Diff mode** — compare two snapshots to show access drift between reviews.
6. **Suite integration** — feed AegisGate findings into SentinelPay (fraud) and
   CleanTrail (AML) case views inside the Aegis Finance Suite.

## Interview talking points

- **Why deny-overrides + deny-by-default?** It mirrors AWS IAM evaluation and
  makes the safe outcome the default when policies are incomplete; the trace
  shows which layer decided, which is what auditors actually ask for.
- **Why BFS for privilege paths?** Reviewers don't need *a* path, they need the
  *shortest* one — it names the minimum set of links to cut and separates
  expected direct admins from indirect escalation routes through groups and
  inheritance.
- **Effective vs assigned access:** every detector runs on effective permissions
  (direct + group + inherited), because conflicts and toxic combos hide in the
  union, not in any single assignment.
- **Explainability as a feature:** policy traces and per-factor posture scores
  exist so a reviewer can challenge the tool line by line instead of trusting a
  black-box score.
- **Immutability:** review decisions return a new campaign; progress is derived,
  never stored — no drift between state and reported completion.
- **Testing:** 37 `node:test` cases cover the decision layers, boundary
  conditions (stale = strictly greater than threshold), cycle-safe inheritance,
  immutability, and that fixing a misconfiguration actually clears the finding.

## Licence / status

MIT (see `LICENSE`). Portfolio project by Cyberjay, part of the Aegis Finance
Suite. Synthetic data only; no real organisation, customer or production
data is included or claimed. Hub: https://cyberjay-blue-team-lab.vercel.app
