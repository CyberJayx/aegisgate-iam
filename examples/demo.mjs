// AegisGate CLI demo: real engine output on the synthetic sample org.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
const require = createRequire(import.meta.url);
const E = require('../src/engine.js');
const org = JSON.parse(readFileSync(new URL('../samples/sample-org.json', import.meta.url), 'utf8'));
const d = E.orgRiskDashboard(org);
console.log(`AegisGate demo (synthetic sample org: ${org.meta.name})`);
console.log(`users=${d.totalUsers} mfaCoverage=${d.mfaCoveragePercent}% adminUsers=${d.adminUsers} sod=${d.sodConflicts} toxic=${d.toxicCombos} reviewQueue=${d.reviewQueueSize}`);
console.log('\nStanding-admin review:');
for (const f of E.standingAdminReview(org)) {
  console.log(`- [${f.severity}] ${f.displayName} (${f.userId}) -> ${f.targetPermissionId}: ${f.reasons.join('; ')}`);
  console.log(`  path: ${f.path.join(' > ')}`);
}
console.log('\nPrivilege paths to admin:');
for (const p of E.allPrivilegePaths(org)) {
  console.log(`- ${p.userId} ${p.hops} hops -> ${p.targetPermissionId} (${p.direct ? 'direct' : 'indirect'})`);
}
