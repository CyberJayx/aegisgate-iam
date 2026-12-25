import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const require = createRequire(import.meta.url);
const E = require('../src/engine.js');
const org = JSON.parse(readFileSync(new URL('../samples/sample-org.json', import.meta.url), 'utf8'));

const goodCtx = { mfaVerified: true, deviceManaged: true, hour: 10, riskScore: 10 };
const ask = (userId, action, resource, context = goodCtx) =>
  E.evaluatePolicy(org, { userId, action, resource, context });

/* ------------------------------ validation ------------------------------ */

test('sample org is valid, labelled synthetic, and warning-free', () => {
  const v = E.validateOrg(org);
  assert.equal(v.valid, true);
  assert.deepEqual(v.errors, []);
  assert.deepEqual(v.warnings, []);
  assert.equal(org.meta.synthetic, true);
});

test('validateOrg rejects non-objects and missing collections', () => {
  assert.equal(E.validateOrg(null).valid, false);
  assert.equal(E.validateOrg({ users: [] }).valid, false);
});

test('validateOrg flags duplicate ids and dangling references', () => {
  const broken = structuredClone(org);
  broken.users.push({ ...broken.users[0] });
  broken.users[1].roleIds = ['role-does-not-exist'];
  const v = E.validateOrg(broken);
  assert.equal(v.valid, false);
  assert.ok(v.errors.some((e) => e.includes('Duplicate id')));
  assert.ok(v.warnings.some((w) => w.includes('unknown role')));
});

/* --------------------------- effective access --------------------------- */

test('effective permissions resolve direct, group and inherited roles', () => {
  // Kofi: support-agent direct; helpdesk group -> support-lead -> inherits iam-operator.
  const ids = E.effectivePermissionIds(org, 'u-kofi');
  assert.ok(ids.includes('customers:read'));
  assert.ok(ids.includes('tickets:assign'));
  assert.ok(ids.includes('iam:assign-role'), 'inherited admin permission must be visible');
  const roles = E.effectiveRoles(org, 'u-kofi');
  assert.equal(roles.find((r) => r.roleId === 'role-support-lead').via, 'group');
  assert.equal(roles.find((r) => r.roleId === 'role-iam-operator').via, 'inherited');
});

test('role inheritance cycles do not hang the engine', () => {
  const cyclic = structuredClone(org);
  cyclic.roles.find((r) => r.id === 'role-iam-operator').inheritsRoleIds = ['role-iam-admin'];
  assert.ok(E.effectivePermissionIds(cyclic, 'u-grace').includes('iam:create-user'));
});

test('unknown user has no effective permissions', () => {
  assert.deepEqual(E.effectivePermissions(org, 'u-nobody'), []);
  assert.equal(E.postureScore(org, 'u-nobody'), null);
});

/* ------------------------------ policy engine --------------------------- */

test('allow: payments operator creates a payment in-hours with MFA on managed device', () => {
  const v = ask('u-amara', 'create', 'payments/transfer');
  assert.equal(v.verdict, 'allow');
  assert.deepEqual(v.matchedAllowPolicyIds, ['pol-payments-create']);
  assert.equal(v.permissionId, 'payments:create');
  assert.ok(v.trace.every((t) => t.detail.length > 0));
});

test('deny-by-default: permission without a matching allow policy is denied', () => {
  // Eli retained the payments role after moving to Support; the allow
  // policy restricts departments to Payments/Treasury.
  const v = ask('u-eli', 'create', 'payments/transfer');
  assert.equal(v.verdict, 'deny');
  assert.ok(v.trace.some((t) => t.step === 'rbac' && t.outcome === 'pass'));
  assert.ok(v.trace.some((t) => t.detail.includes('department Support not in allowed list')));
});

test('ABAC conditions: outside business hours is denied with explanation', () => {
  const v = ask('u-amara', 'create', 'payments/transfer', { ...goodCtx, hour: 23 });
  assert.equal(v.verdict, 'deny');
  assert.ok(v.trace.some((t) => t.detail.includes('outside business hours')));
});

test('ABAC conditions: context risk above policy maximum is denied', () => {
  const v = ask('u-ben', 'approve', 'payments/transfer', { ...goodCtx, riskScore: 90 });
  assert.equal(v.verdict, 'deny');
  assert.ok(v.trace.some((t) => t.detail.includes('context risk 90 exceeds maximum 60')));
});

test('explicit deny overrides everything: nobody deletes audit logs', () => {
  const v = ask('u-dana', 'delete', 'audit/logs');
  assert.equal(v.verdict, 'deny');
  assert.deepEqual(v.matchedDenyPolicyIds, ['pol-deny-audit-delete']);
});

test('explicit deny beats an otherwise-valid allow (contractor + secrets)', () => {
  const v = ask('u-hana', 'read', 'secrets/prod-db', goodCtx);
  assert.equal(v.verdict, 'deny');
  assert.deepEqual(v.matchedDenyPolicyIds, ['pol-deny-contractor-sensitive']);
});

test('admin-tier permission always requires MFA step-up', () => {
  const noMfa = ask('u-kofi', 'assign-role', 'iam/roles', { ...goodCtx, mfaVerified: false });
  assert.equal(noMfa.verdict, 'deny');
  assert.ok(noMfa.trace.some((t) => t.step === 'step-up' && t.outcome === 'deny'));
  const withMfa = ask('u-kofi', 'assign-role', 'iam/roles');
  assert.equal(withMfa.verdict, 'allow', 'the planted helpdesk path really does reach admin');
});

test('leaver and disabled accounts are denied before policy evaluation', () => {
  assert.equal(ask('u-femi', 'read', 'ledger/entries').verdict, 'deny');
  const disabled = structuredClone(org);
  disabled.users.find((u) => u.id === 'u-amara').accountEnabled = false;
  assert.equal(
    E.evaluatePolicy(disabled, { userId: 'u-amara', action: 'create', resource: 'payments/transfer', context: goodCtx }).verdict,
    'deny'
  );
});

test('no permission at all is denied at the RBAC layer', () => {
  const v = ask('u-jade', 'create', 'payments/transfer');
  assert.equal(v.verdict, 'deny');
  assert.ok(v.trace.some((t) => t.step === 'rbac' && t.outcome === 'deny'));
});

test('unknown user is denied', () => {
  assert.equal(ask('u-nobody', 'read', 'payments/transfer').verdict, 'deny');
});

test('resource pattern matching: wildcards and exact paths', () => {
  assert.equal(E.matchesPattern('payments/*', 'payments/transfer'), true);
  assert.equal(E.matchesPattern('payments/*', 'payments'), false);
  assert.equal(E.matchesPattern('payments/*', 'ledger/entries'), false);
  assert.equal(E.matchesPattern('*', 'anything/at/all'), true);
  assert.equal(E.matchesPattern('audit/logs', 'audit/logs'), true);
});

/* --------------------------------- SoD ---------------------------------- */

test('SoD finds maker-checker and ledger conflicts, with granting roles', () => {
  const conflicts = E.findSoDConflicts(org);
  assert.equal(conflicts.length, 2);
  const ivan = conflicts.find((c) => c.userId === 'u-ivan');
  assert.equal(ivan.ruleId, 'sod-maker-checker');
  assert.equal(ivan.severity, 'critical');
  assert.ok(ivan.grantedByRoleIds.includes('role-payments-operator'));
  assert.ok(ivan.grantedByRoleIds.includes('role-payments-approver'));
  assert.ok(conflicts.some((c) => c.userId === 'u-lena' && c.ruleId === 'sod-ledger'));
});

test('SoD is clean when the conflicting role is removed', () => {
  const fixed = structuredClone(org);
  const ivan = fixed.users.find((u) => u.id === 'u-ivan');
  ivan.roleIds = ivan.roleIds.filter((r) => r !== 'role-payments-approver');
  fixed.groups.find((g) => g.id === 'grp-payments-ops').memberUserIds = ['u-amara'];
  assert.ok(!E.findSoDConflicts(fixed).some((c) => c.userId === 'u-ivan'));
});

/* ------------------------------ toxic combos ---------------------------- */

test('toxic combo catalogue fires on planted combinations only', () => {
  const findings = E.detectToxicCombos(org);
  const keys = findings.map((f) => `${f.userId}:${f.comboId}`).sort();
  assert.deepEqual(keys, [
    'u-chidi:toxic-secrets-deploy',
    'u-dana:toxic-iam-self-provision',
    'u-ivan:toxic-payments-maker-checker',
    'u-lena:toxic-ledger-post-reconcile'
  ]);
  assert.ok(E.TOXIC_COMBOS.length >= 6);
  assert.ok(E.TOXIC_COMBOS.every((c) => c.rationale.length > 20));
});

/* ------------------------- privilege-escalation paths ------------------- */

test('BFS finds the indirect helpdesk-to-admin path with every link named', () => {
  const path = E.shortestPathToAdmin(org, 'u-kofi');
  assert.equal(path.targetPermissionId, 'iam:assign-role');
  assert.equal(path.hops, 4);
  assert.equal(path.direct, false);
  assert.deepEqual(path.path.map((n) => `${n.kind}:${n.id}`), [
    'user:u-kofi', 'group:grp-helpdesk-leads', 'role:role-support-lead',
    'role:role-iam-operator', 'permission:iam:assign-role'
  ]);
  assert.deepEqual(path.edges, [
    'group membership', 'group role grant', 'role inheritance', 'role permission'
  ]);
});

test('direct admins have 2-hop paths; ordinary users have none', () => {
  assert.equal(E.shortestPathToAdmin(org, 'u-dana').hops, 2);
  assert.equal(E.shortestPathToAdmin(org, 'u-dana').direct, true);
  assert.equal(E.shortestPathToAdmin(org, 'u-amara'), null);
  assert.equal(E.allPrivilegePaths(org).length, 3);
});

test('cutting the inheritance link removes the escalation path', () => {
  const fixed = structuredClone(org);
  fixed.roles.find((r) => r.id === 'role-support-lead').inheritsRoleIds = [];
  assert.equal(E.shortestPathToAdmin(fixed, 'u-kofi'), null);
  assert.equal(E.allPrivilegePaths(fixed).length, 2);
});

test('path finder can target a specific permission', () => {
  assert.equal(E.shortestPathToAdmin(org, 'u-dana', 'iam:create-user').hops, 2);
  assert.equal(E.shortestPathToAdmin(org, 'u-grace', 'iam:create-user'), null);
});

/* ---------------------------- access reviews ---------------------------- */

test('review campaign queues stale, orphan and dormant items by severity', () => {
  const campaign = E.createReviewCampaign(org);
  assert.equal(campaign.items.length, 7);
  assert.equal(campaign.items.filter((i) => i.type === 'stale-access').length, 4);
  assert.equal(campaign.items.filter((i) => i.type === 'orphan-account').length, 2);
  assert.equal(campaign.items.filter((i) => i.type === 'dormant-account').length, 1);
  assert.equal(campaign.items[0].severity, 'critical');
  assert.ok(campaign.items.every((i) => i.decision === 'pending'));
});

test('stale threshold is configurable and boundary-exact (>90, not >=90)', () => {
  const at95 = E.createReviewCampaign(org, { staleDays: 95 });
  assert.ok(!at95.items.some((i) => i.id === 'review-grant-kofi-helpdesk'),
    'grant unused exactly 95 days is not stale at a 95-day threshold');
  const at94 = E.createReviewCampaign(org, { staleDays: 94 });
  assert.ok(at94.items.some((i) => i.id === 'review-grant-kofi-helpdesk'));
});

test('certify/revoke decisions are immutable and progress is derived', () => {
  const campaign = E.createReviewCampaign(org);
  const first = campaign.items[0];
  const after = E.applyReviewDecision(campaign, first.id, 'revoke', 'reviewer-1', 'leaver');
  assert.equal(campaign.items[0].decision, 'pending', 'original campaign untouched');
  assert.equal(after.items[0].decision, 'revoked');
  assert.equal(after.items[0].reviewer, 'reviewer-1');
  assert.deepEqual(E.reviewProgress(after), {
    total: 7, certified: 0, revoked: 1, pending: 6, percentComplete: 14
  });
  assert.throws(() => E.applyReviewDecision(campaign, first.id, 'maybe'), /certify.*revoke/);
  assert.throws(() => E.applyReviewDecision(campaign, 'nope', 'certify'), /Unknown review item/);
});

test('empty campaign reports 100% complete', () => {
  assert.equal(E.reviewProgress({ items: [] }).percentComplete, 100);
});

/* ------------------------- joiner / mover / leaver ---------------------- */

test('JML checks catch leaver, expired contractor, mover and new-joiner admin', () => {
  const findings = E.joinerMoverLeaverChecks(org);
  const keys = findings.map((f) => `${f.userId}:${f.type}`).sort();
  assert.deepEqual(keys, [
    'u-eli:mover-retained-access',
    'u-femi:leaver-still-active',
    'u-grace:joiner-admin-too-soon',
    'u-hana:contractor-expired-active'
  ]);
  assert.ok(findings.find((f) => f.userId === 'u-eli').detail.includes('role-payments-operator'));
});

/* ------------------------------ posture --------------------------------- */

test('posture scoring explains every point and ranks the worst first', () => {
  const scores = E.allPostureScores(org);
  assert.equal(scores[0].userId, 'u-hana');
  assert.equal(scores[0].riskScore, 58);
  assert.equal(scores[0].grade, 'high');
  assert.ok(scores[0].factors.some((f) => f.label.includes('MFA not enabled')));
  const jade = scores.find((s) => s.userId === 'u-jade');
  assert.equal(jade.riskScore, 0);
  assert.equal(jade.grade, 'low');
  for (const s of scores) {
    const sum = s.factors.reduce((a, f) => a + f.points, 0);
    assert.equal(s.riskScore, Math.min(100, sum), `score for ${s.userId} must equal its factors`);
  }
});

test('SMS-only MFA scores worse than app MFA, better than none', () => {
  const femi = E.postureScore(org, 'u-femi');
  assert.ok(femi.factors.some((f) => f.label.includes('SMS-only')));
  const amara = E.postureScore(org, 'u-amara');
  assert.ok(!amara.factors.some((f) => f.label.includes('MFA')));
});

/* --------------------------- dashboard / export ------------------------- */

test('dashboard aggregates match the underlying detectors', () => {
  const d = E.orgRiskDashboard(org);
  assert.equal(d.totalUsers, 12);
  assert.equal(d.mfaCoveragePercent, 92);
  assert.equal(d.adminUsers, 3);
  assert.equal(d.sodConflicts, E.findSoDConflicts(org).length);
  assert.equal(d.toxicCombos, E.detectToxicCombos(org).length);
  assert.equal(d.reviewQueueSize, 7);
  assert.equal(d.byDepartment.Support.adminUsers, 1, 'helpdesk lead counts as Support admin');
  const bucketTotal = Object.values(d.riskBuckets).reduce((a, b) => a + b, 0);
  assert.equal(bucketTotal, 12);
});

test('exported report is JSON-serialisable and carries decisions + synthetic flag', () => {
  let campaign = E.createReviewCampaign(org);
  campaign = E.applyReviewDecision(campaign, campaign.items[0].id, 'revoke', 'reviewer-1');
  const report = E.exportReviewReport(org, campaign);
  const roundTripped = JSON.parse(JSON.stringify(report));
  assert.equal(roundTripped.syntheticData, true);
  assert.equal(roundTripped.review.progress.revoked, 1);
  assert.equal(roundTripped.privilegePathsToAdmin.length, 3);
  assert.ok(roundTripped.privilegePathsToAdmin.some((p) => p.userId === 'u-kofi' && p.hops === 4));
});

test('engine never mutates the organisation input', () => {
  const snapshot = JSON.stringify(org);
  E.orgRiskDashboard(org);
  E.evaluatePolicy(org, { userId: 'u-amara', action: 'create', resource: 'payments/transfer', context: goodCtx });
  E.createReviewCampaign(org);
  assert.equal(JSON.stringify(org), snapshot);
});


/* ------------------------- standing-admin review ------------------------ */

test('standing-admin review flags indirect and non-phishing-resistant admins, spares clean direct admin', () => {
  const findings = E.standingAdminReview(org);
  const byUser = Object.fromEntries(findings.map((f) => [f.userId, f]));
  // Kofi reaches admin indirectly via helpdesk inheritance, app-only MFA.
  assert.equal(byUser['u-kofi'].severity, 'high');
  assert.ok(byUser['u-kofi'].reasons.some((r) => r.includes('indirect path')));
  // Grace is a direct IAM operator but app-only MFA: medium, still flagged.
  assert.equal(byUser['u-grace'].severity, 'medium');
  // Dana is direct with a security key and recent login: not flagged.
  assert.equal(byUser['u-dana'], undefined);
  assert.equal(findings.length, 2);
});

test('standing-admin review escalates dormant, leaver and no-MFA admins to critical', () => {
  const broken = structuredClone(org);
  const dana = broken.users.find((u) => u.id === 'u-dana');
  dana.lastLoginDaysAgo = 200;
  dana.mfa = { enabled: false, methods: [] };
  const finding = E.standingAdminReview(broken).find((f) => f.userId === 'u-dana');
  assert.equal(finding.severity, 'critical');
  assert.ok(finding.reasons.some((r) => r.includes('dormant')));
  assert.ok(finding.reasons.some((r) => r.includes('MFA not enabled')));
  // Boundary: exactly at the dormant threshold is not dormant.
  const edge = structuredClone(org);
  edge.users.find((u) => u.id === 'u-dana').lastLoginDaysAgo = 90;
  assert.equal(E.standingAdminReview(edge).find((f) => f.userId === 'u-dana'), undefined);
});

test('standing-admin review is in the exported report and does not mutate input', () => {
  const before = JSON.stringify(org);
  const report = E.exportReviewReport(org, E.createReviewCampaign(org));
  assert.equal(report.standingAdminReview.length, 2);
  assert.equal(JSON.stringify(org), before);
});
