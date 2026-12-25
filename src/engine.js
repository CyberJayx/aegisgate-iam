/*
 * AegisGate engine — IAM risk & access governance (defensive, read-only analysis).
 * Pure logic, zero dependencies. Works in the browser (window.AegisGate)
 * and in Node (module.exports) via the export guard at the bottom.
 * All functions are pure: inputs are never mutated.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.AegisGate = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  var ADMIN_TIER = 'admin';
  var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

  /* ------------------------------------------------------------------ *
   * Toxic permission combination catalogue.
   * A combo fires when one identity effectively holds every listed
   * permission, regardless of which role/group granted each piece.
   * ------------------------------------------------------------------ */
  var TOXIC_COMBOS = [
    {
      id: 'toxic-payments-maker-checker',
      name: 'Create + approve payments (maker-checker collapse)',
      permissionIds: ['payments:create', 'payments:approve'],
      severity: 'critical',
      rationale: 'One person can originate and release a payment, defeating dual control over money movement.'
    },
    {
      id: 'toxic-iam-self-provision',
      name: 'Create users + assign roles (self-provisioning)',
      permissionIds: ['iam:create-user', 'iam:assign-role'],
      severity: 'critical',
      rationale: 'One person can mint a fresh identity and grant it any role, bypassing joiner approval.'
    },
    {
      id: 'toxic-secrets-deploy',
      name: 'Read production secrets + deploy to production',
      permissionIds: ['secrets:read', 'deploy:production'],
      severity: 'high',
      rationale: 'Secret exfiltration plus a code path to production removes the separation between build and credential custody.'
    },
    {
      id: 'toxic-ledger-post-reconcile',
      name: 'Post ledger entries + reconcile ledger',
      permissionIds: ['ledger:post', 'ledger:reconcile'],
      severity: 'high',
      rationale: 'The same person can book entries and sign off the reconciliation that should catch them.'
    },
    {
      id: 'toxic-audit-tamper',
      name: 'Administer IAM + delete audit logs',
      permissionIds: ['iam:assign-role', 'audit:delete'],
      severity: 'critical',
      rationale: 'Privilege changes can be made and the evidence trail destroyed by the same identity.'
    },
    {
      id: 'toxic-vendor-pay',
      name: 'Manage vendors + approve payments',
      permissionIds: ['vendors:manage', 'payments:approve'],
      severity: 'high',
      rationale: 'A fictitious vendor can be created and then paid without a second pair of eyes.'
    }
  ];

  /* ----------------------------- helpers ----------------------------- */

  function byId(list) {
    var map = {};
    (list || []).forEach(function (item) { if (item && item.id) map[item.id] = item; });
    return map;
  }

  function asArray(v) { return Array.isArray(v) ? v : []; }

  /* Glob-style match: "*" matches everything, "payments/*" matches any
   * resource under payments/, "payments/transfer" matches exactly. */
  function matchesPattern(pattern, value) {
    if (pattern === '*' || pattern === value) return true;
    if (typeof pattern !== 'string' || typeof value !== 'string') return false;
    if (pattern.slice(-2) === '/*') {
      var prefix = pattern.slice(0, -1); // keep trailing slash
      return value.indexOf(prefix) === 0 && value.length > prefix.length;
    }
    if (pattern.slice(-1) === '*') return value.indexOf(pattern.slice(0, -1)) === 0;
    return false;
  }

  function anyPattern(patterns, value) {
    return asArray(patterns).some(function (p) { return matchesPattern(p, value); });
  }

  function userGroups(org, userId) {
    return asArray(org.groups).filter(function (g) {
      return asArray(g.memberUserIds).indexOf(userId) !== -1;
    });
  }

  /* Resolve a role plus everything it inherits (cycle-safe).
   * Returns [{role, depth}] starting with the role itself at depth 0. */
  function expandRole(org, roleId) {
    var roles = byId(org.roles);
    var seen = {};
    var out = [];
    var queue = [{ id: roleId, depth: 0 }];
    while (queue.length) {
      var cur = queue.shift();
      if (seen[cur.id] || !roles[cur.id]) continue;
      seen[cur.id] = true;
      out.push({ role: roles[cur.id], depth: cur.depth });
      asArray(roles[cur.id].inheritsRoleIds).forEach(function (childId) {
        queue.push({ id: childId, depth: cur.depth + 1 });
      });
    }
    return out;
  }

  /* Every role a user effectively holds, with how they got it.
   * Returns [{roleId, via: 'direct'|'group'|'inherited', sourceId}] */
  function effectiveRoles(org, userId) {
    var users = byId(org.users);
    var user = users[userId];
    if (!user) return [];
    var found = {};
    var out = [];
    function add(roleId, via, sourceId) {
      if (found[roleId]) return;
      found[roleId] = true;
      out.push({ roleId: roleId, via: via, sourceId: sourceId });
    }
    function addWithInheritance(roleId, via, sourceId) {
      expandRole(org, roleId).forEach(function (entry, i) {
        add(entry.role.id, i === 0 ? via : 'inherited', i === 0 ? sourceId : roleId);
      });
    }
    asArray(user.roleIds).forEach(function (rid) { addWithInheritance(rid, 'direct', userId); });
    userGroups(org, userId).forEach(function (g) {
      asArray(g.roleIds).forEach(function (rid) { addWithInheritance(rid, 'group', g.id); });
    });
    return out;
  }

  /* Effective permissions with provenance.
   * Returns [{permission, grantedByRoleIds: [...]}] sorted by permission id. */
  function effectivePermissions(org, userId) {
    var roles = byId(org.roles);
    var permissions = byId(org.permissions);
    var acc = {};
    effectiveRoles(org, userId).forEach(function (er) {
      var role = roles[er.roleId];
      if (!role) return;
      asArray(role.permissionIds).forEach(function (pid) {
        if (!permissions[pid]) return;
        if (!acc[pid]) acc[pid] = { permission: permissions[pid], grantedByRoleIds: [] };
        if (acc[pid].grantedByRoleIds.indexOf(er.roleId) === -1) {
          acc[pid].grantedByRoleIds.push(er.roleId);
        }
      });
    });
    return Object.keys(acc).sort().map(function (pid) { return acc[pid]; });
  }

  function effectivePermissionIds(org, userId) {
    return effectivePermissions(org, userId).map(function (e) { return e.permission.id; });
  }

  function hasAdminPermission(org, userId) {
    return effectivePermissions(org, userId).some(function (e) {
      return e.permission.tier === ADMIN_TIER;
    });
  }

  /* --------------------------- validation ---------------------------- */

  function validateOrg(org) {
    var errors = [];
    var warnings = [];
    if (!org || typeof org !== 'object') {
      return { valid: false, errors: ['Organisation data must be a JSON object.'], warnings: [] };
    }
    ['users', 'groups', 'roles', 'permissions', 'policies'].forEach(function (key) {
      if (!Array.isArray(org[key])) errors.push('Missing or non-array field: ' + key);
    });
    if (errors.length) return { valid: false, errors: errors, warnings: warnings };

    var seen = {};
    ['users', 'groups', 'roles', 'permissions', 'policies'].forEach(function (key) {
      org[key].forEach(function (item, i) {
        if (!item || !item.id) errors.push(key + '[' + i + '] has no id.');
        else if (seen[key + ':' + item.id]) errors.push('Duplicate id in ' + key + ': ' + item.id);
        else seen[key + ':' + item.id] = true;
      });
    });

    var userIds = byId(org.users), roleIds = byId(org.roles), permIds = byId(org.permissions);
    org.users.forEach(function (u) {
      asArray(u.roleIds).forEach(function (rid) {
        if (!roleIds[rid]) warnings.push('User ' + u.id + ' references unknown role ' + rid + '.');
      });
      if (u.managerId && !userIds[u.managerId]) {
        warnings.push('User ' + u.id + ' references unknown manager ' + u.managerId + '.');
      }
    });
    org.roles.forEach(function (r) {
      asArray(r.permissionIds).forEach(function (pid) {
        if (!permIds[pid]) warnings.push('Role ' + r.id + ' references unknown permission ' + pid + '.');
      });
      asArray(r.inheritsRoleIds).forEach(function (rid) {
        if (!roleIds[rid]) warnings.push('Role ' + r.id + ' inherits unknown role ' + rid + '.');
      });
    });
    org.groups.forEach(function (g) {
      asArray(g.memberUserIds).forEach(function (uid) {
        if (!userIds[uid]) warnings.push('Group ' + g.id + ' references unknown user ' + uid + '.');
      });
    });
    if (!org.meta || org.meta.synthetic !== true) {
      warnings.push('Data is not labelled synthetic (meta.synthetic !== true). Treat imported data as sensitive.');
    }
    return { valid: errors.length === 0, errors: errors, warnings: warnings };
  }

  /* ---------------------- RBAC/ABAC policy engine --------------------- */

  function subjectMatches(org, policy, user) {
    var s = policy.subjects || {};
    var reasons = [];
    if (asArray(s.userIds).indexOf(user.id) !== -1) reasons.push('user listed directly');
    var groupIds = userGroups(org, user.id).map(function (g) { return g.id; });
    asArray(s.groupIds).forEach(function (gid) {
      if (groupIds.indexOf(gid) !== -1) reasons.push('member of group ' + gid);
    });
    var roleIds = effectiveRoles(org, user.id).map(function (r) { return r.roleId; });
    asArray(s.roleIds).forEach(function (rid) {
      if (roleIds.indexOf(rid) !== -1) reasons.push('holds role ' + rid);
    });
    if (user.department && asArray(s.departments).indexOf(user.department) !== -1) {
      reasons.push('department is ' + user.department);
    }
    if (user.employmentStatus && asArray(s.employmentStatuses).indexOf(user.employmentStatus) !== -1) {
      reasons.push('employment status is ' + user.employmentStatus);
    }
    if (s.everyone === true) reasons.push('policy applies to everyone');
    return reasons;
  }

  /* Evaluate ABAC conditions. Returns list of failed condition strings;
   * empty list means every condition passed. */
  function failedConditions(policy, user, context) {
    var c = policy.conditions || {};
    var failed = [];
    if (c.mfaRequired && context.mfaVerified !== true) failed.push('MFA verification required');
    if (c.managedDeviceRequired && context.deviceManaged !== true) {
      failed.push('managed device required');
    }
    if (c.businessHoursOnly) {
      var hour = typeof context.hour === 'number' ? context.hour : null;
      if (hour === null || hour < 8 || hour >= 18) {
        failed.push('outside business hours (08:00-18:00)');
      }
    }
    if (Array.isArray(c.allowedDepartments) && c.allowedDepartments.length &&
        c.allowedDepartments.indexOf(user.department) === -1) {
      failed.push('department ' + (user.department || '(none)') + ' not in allowed list');
    }
    if (typeof c.maxContextRisk === 'number') {
      var risk = typeof context.riskScore === 'number' ? context.riskScore : 0;
      if (risk > c.maxContextRisk) {
        failed.push('context risk ' + risk + ' exceeds maximum ' + c.maxContextRisk);
      }
    }
    return failed;
  }

  /*
   * evaluatePolicy(org, {userId, action, resource, context})
   * context: {mfaVerified, deviceManaged, hour (0-23), riskScore (0-100)}
   *
   * Decision model (defence in depth, deny-by-default):
   *   1. Unknown / disabled / leaver identities are denied outright.
   *   2. Explicit deny policies are evaluated first and win over
   *      everything else (deny-overrides, as in AWS IAM).
   *   3. The identity must effectively hold a permission whose action and
   *      resource pattern cover the request (RBAC layer).
   *   4. Admin-tier permissions always require MFA step-up, even if a
   *      policy forgets to ask for it.
   *   5. At least one applicable allow policy whose ABAC conditions all
   *      pass is required. No allow => deny.
   * Returns {verdict: 'allow'|'deny', trace: [{step, outcome, detail}],
   *          matchedAllowPolicyIds, matchedDenyPolicyIds, permissionId}
   */
  function evaluatePolicy(org, request) {
    var trace = [];
    function step(name, outcome, detail) {
      trace.push({ step: name, outcome: outcome, detail: detail });
    }
    var users = byId(org.users);
    var user = users[request.userId];
    var context = request.context || {};

    if (!user) {
      step('identity', 'deny', 'Unknown user id: ' + request.userId);
      return { verdict: 'deny', trace: trace, matchedAllowPolicyIds: [], matchedDenyPolicyIds: [], permissionId: null };
    }
    step('identity', 'pass', user.displayName + ' (' + user.id + '), department ' +
      (user.department || '(none)') + ', status ' + (user.employmentStatus || 'active') + '.');

    if (user.accountEnabled === false) {
      step('account-state', 'deny', 'Account is disabled.');
      return denyResult(trace);
    }
    if (user.employmentStatus === 'leaver') {
      step('account-state', 'deny', 'Leaver account must not authenticate; disable and revoke all access.');
      return denyResult(trace);
    }
    step('account-state', 'pass', 'Account is enabled and employment status permits access.');

    /* Explicit deny policies first: deny-overrides. */
    var matchedDeny = [];
    asArray(org.policies).forEach(function (policy) {
      if (policy.effect !== 'deny') return;
      var subjects = subjectMatches(org, policy, user);
      if (!subjects.length) return;
      if (!anyPattern(policy.actions, request.action) && asArray(policy.actions).indexOf('*') === -1) return;
      if (!anyPattern(policy.resources, request.resource)) return;
      var failed = failedConditions(policy, user, context);
      if (failed.length === 0) {
        matchedDeny.push(policy.id);
        step('policy:' + policy.id, 'deny', 'Explicit deny "' + policy.name +
          '" applies (' + subjects.join('; ') + '). Deny overrides any allow or permission.');
      } else {
        step('policy:' + policy.id, 'skip', 'Deny policy "' + policy.name +
          '" matched subject/action/resource but its conditions were not met: ' + failed.join('; ') + '.');
      }
    });
    if (matchedDeny.length) {
      step('decision', 'deny', 'Explicit deny policy applies; request stops here.');
      return { verdict: 'deny', trace: trace, matchedAllowPolicyIds: [], matchedDenyPolicyIds: matchedDeny, permissionId: null };
    }

    /* RBAC layer: effective permission covering action + resource. */
    var covering = effectivePermissions(org, user.id).filter(function (e) {
      var actionOk = e.permission.action === request.action || e.permission.action === '*';
      var resourceOk = matchesPattern(e.permission.resource, request.resource) ||
        matchesPattern(e.permission.resource + '/*', request.resource);
      return actionOk && resourceOk;
    });
    if (!covering.length) {
      step('rbac', 'deny', 'No effective permission covers ' + request.action +
        ' on ' + request.resource + ' (checked direct roles, groups and inherited roles).');
      return denyResult(trace);
    }
    var perm = covering[0].permission;
    step('rbac', 'pass', 'Permission ' + perm.id + ' (' + perm.tier + ' tier) granted via role(s): ' +
      covering[0].grantedByRoleIds.join(', ') + '.');

    if (perm.tier === ADMIN_TIER && context.mfaVerified !== true) {
      step('step-up', 'deny', 'Admin-tier permission ' + perm.id +
        ' always requires MFA step-up, regardless of policy wording.');
      return denyResult(trace, perm.id);
    }
    if (perm.tier === ADMIN_TIER) step('step-up', 'pass', 'MFA step-up satisfied for admin-tier permission.');

    /* ABAC layer: allow policies (denies already handled above). */
    var matchedAllow = [];
    asArray(org.policies).forEach(function (policy) {
      if (policy.effect === 'deny') return;
      var subjects = subjectMatches(org, policy, user);
      if (!subjects.length) return;
      if (!anyPattern(policy.actions, request.action) && asArray(policy.actions).indexOf('*') === -1) return;
      if (!anyPattern(policy.resources, request.resource)) return;
      var failed = failedConditions(policy, user, context);
      if (failed.length === 0) {
        matchedAllow.push(policy.id);
        step('policy:' + policy.id, 'allow', 'Allow "' + policy.name + '" applies (' +
          subjects.join('; ') + ') and all conditions pass.');
      } else {
        step('policy:' + policy.id, 'skip', 'Allow "' + policy.name +
          '" matched but conditions failed: ' + failed.join('; ') + '.');
      }
    });

    if (!matchedAllow.length) {
      step('decision', 'deny', 'Deny-by-default: permission exists but no allow policy applies with conditions satisfied.');
      return { verdict: 'deny', trace: trace, matchedAllowPolicyIds: matchedAllow, matchedDenyPolicyIds: matchedDeny, permissionId: perm.id };
    }
    step('decision', 'allow', 'RBAC permission present, no explicit deny, allow policy satisfied.');
    return { verdict: 'allow', trace: trace, matchedAllowPolicyIds: matchedAllow, matchedDenyPolicyIds: matchedDeny, permissionId: perm.id };

    function denyResult(t, permissionId) {
      return { verdict: 'deny', trace: t, matchedAllowPolicyIds: [], matchedDenyPolicyIds: [], permissionId: permissionId || null };
    }
  }

  /* --------------------- separation of duties ------------------------ */

  function findSoDConflicts(org) {
    var conflicts = [];
    asArray(org.users).forEach(function (user) {
      var eff = effectivePermissions(org, user.id);
      var held = {};
      eff.forEach(function (e) { held[e.permission.id] = e; });
      asArray(org.sodRules).forEach(function (rule) {
        var leftHeld = asArray(rule.leftPermissionIds).filter(function (pid) { return held[pid]; });
        var rightHeld = asArray(rule.rightPermissionIds).filter(function (pid) { return held[pid]; });
        if (leftHeld.length && rightHeld.length) {
          conflicts.push({
            userId: user.id,
            displayName: user.displayName,
            ruleId: rule.id,
            ruleName: rule.name,
            severity: rule.severity || 'high',
            rationale: rule.rationale || '',
            leftPermissionIds: leftHeld,
            rightPermissionIds: rightHeld,
            grantedByRoleIds: leftHeld.concat(rightHeld).reduce(function (acc, pid) {
              held[pid].grantedByRoleIds.forEach(function (rid) {
                if (acc.indexOf(rid) === -1) acc.push(rid);
              });
              return acc;
            }, [])
          });
        }
      });
    });
    return conflicts.sort(function (a, b) {
      return (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
        a.userId.localeCompare(b.userId);
    });
  }

  function detectToxicCombos(org, catalogue) {
    var combos = catalogue || TOXIC_COMBOS;
    var findings = [];
    asArray(org.users).forEach(function (user) {
      var held = effectivePermissionIds(org, user.id);
      combos.forEach(function (combo) {
        var missing = combo.permissionIds.filter(function (pid) { return held.indexOf(pid) === -1; });
        if (missing.length === 0) {
          findings.push({
            userId: user.id,
            displayName: user.displayName,
            comboId: combo.id,
            comboName: combo.name,
            severity: combo.severity,
            rationale: combo.rationale,
            permissionIds: combo.permissionIds.slice()
          });
        }
      });
    });
    return findings.sort(function (a, b) {
      return (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
        a.userId.localeCompare(b.userId);
    });
  }

  /* ---------------- privilege-escalation path finder ------------------ */
  /*
   * Builds a directed graph:
   *   user -> group -> role -> inherited role -> permission
   *   user -> role (direct assignment)
   * BFS from a user yields the shortest chain to any admin-tier
   * permission (or to a specific target permission). This is the
   * defensive view: it shows reviewers exactly which link to cut.
   */
  function buildAccessGraph(org) {
    var adjacency = {};
    function edge(from, to, kind) {
      if (!adjacency[from]) adjacency[from] = [];
      adjacency[from].push({ to: to, kind: kind });
    }
    asArray(org.users).forEach(function (u) {
      asArray(u.roleIds).forEach(function (rid) { edge('user:' + u.id, 'role:' + rid, 'direct role assignment'); });
    });
    asArray(org.groups).forEach(function (g) {
      asArray(g.memberUserIds).forEach(function (uid) { edge('user:' + uid, 'group:' + g.id, 'group membership'); });
      asArray(g.roleIds).forEach(function (rid) { edge('group:' + g.id, 'role:' + rid, 'group role grant'); });
    });
    asArray(org.roles).forEach(function (r) {
      asArray(r.inheritsRoleIds).forEach(function (rid) { edge('role:' + r.id, 'role:' + rid, 'role inheritance'); });
      asArray(r.permissionIds).forEach(function (pid) { edge('role:' + r.id, 'permission:' + pid, 'role permission'); });
    });
    return adjacency;
  }

  function nodeLabel(org, node) {
    var parts = node.split(':');
    var kind = parts[0];
    var id = parts.slice(1).join(':');
    var pools = { user: org.users, group: org.groups, role: org.roles, permission: org.permissions };
    var item = byId(pools[kind] || [])[id];
    var name = item ? (item.displayName || item.name || id) : id;
    return { node: node, kind: kind, id: id, label: name };
  }

  function shortestPathToAdmin(org, userId, targetPermissionId) {
    var permissions = byId(org.permissions);
    var adjacency = buildAccessGraph(org);
    var start = 'user:' + userId;
    var visited = {};
    visited[start] = true;
    var queue = [{ node: start, path: [start], edges: [] }];
    while (queue.length) {
      var cur = queue.shift();
      var neighbours = adjacency[cur.node] || [];
      for (var i = 0; i < neighbours.length; i++) {
        var next = neighbours[i].to;
        if (visited[next]) continue;
        var path = cur.path.concat([next]);
        var edges = cur.edges.concat([neighbours[i].kind]);
        if (next.indexOf('permission:') === 0) {
          var pid = next.slice('permission:'.length);
          var perm = permissions[pid];
          var isTarget = targetPermissionId ? pid === targetPermissionId
            : perm && perm.tier === ADMIN_TIER;
          if (isTarget) {
            return {
              userId: userId,
              targetPermissionId: pid,
              hops: path.length - 1,
              path: path.map(function (n) { return nodeLabel(org, n); }),
              edges: edges,
              direct: path.length <= 3 // user -> role -> permission
            };
          }
          continue; // permissions are leaves; never traverse through them
        }
        visited[next] = true;
        queue.push({ node: next, path: path, edges: edges });
      }
    }
    return null;
  }

  function allPrivilegePaths(org, targetPermissionId) {
    return asArray(org.users)
      .map(function (u) { return shortestPathToAdmin(org, u.id, targetPermissionId); })
      .filter(Boolean)
      .sort(function (a, b) { return a.hops - b.hops || a.userId.localeCompare(b.userId); });
  }

  /* --------------------- access-review campaigns ---------------------- */
  /*
   * Queue items are generated from three signals:
   *   stale-access    grant unused for > staleDays (default 90)
   *   orphan-account  no manager, unknown manager, or leaver still enabled
   *   dormant-account enabled account with no login for > staleDays
   * Decisions are applied immutably; progress is derived, never stored.
   */
  function createReviewCampaign(org, options) {
    var opts = options || {};
    var staleDays = typeof opts.staleDays === 'number' ? opts.staleDays : 90;
    var users = byId(org.users);
    var items = [];

    asArray(org.accessGrants).forEach(function (grant) {
      var user = users[grant.userId];
      if (!user) return;
      if (typeof grant.lastUsedDaysAgo === 'number' && grant.lastUsedDaysAgo > staleDays) {
        items.push({
          id: 'review-' + grant.id,
          type: 'stale-access',
          userId: grant.userId,
          displayName: user.displayName,
          grantId: grant.id,
          entitlement: grant.entitlement || grant.permissionId || grant.roleId || grant.id,
          severity: grant.tier === ADMIN_TIER ? 'critical' : (grant.tier === 'sensitive' ? 'high' : 'medium'),
          reason: 'Unused for ' + grant.lastUsedDaysAgo + ' days (threshold ' + staleDays + ').',
          lastUsedDaysAgo: grant.lastUsedDaysAgo,
          decision: 'pending',
          reviewer: null,
          note: null
        });
      }
    });

    asArray(org.users).forEach(function (user) {
      var orphanReasons = [];
      if (!user.managerId) orphanReasons.push('no manager recorded');
      else if (!users[user.managerId]) orphanReasons.push('manager ' + user.managerId + ' not found');
      if (user.employmentStatus === 'leaver' && user.accountEnabled !== false) {
        orphanReasons.push('leaver account still enabled');
      }
      if (!user.department) orphanReasons.push('no department recorded');
      if (orphanReasons.length) {
        items.push({
          id: 'review-orphan-' + user.id,
          type: 'orphan-account',
          userId: user.id,
          displayName: user.displayName,
          grantId: null,
          entitlement: 'account',
          severity: user.employmentStatus === 'leaver' ? 'critical' : 'high',
          reason: 'Orphan signals: ' + orphanReasons.join('; ') + '.',
          lastUsedDaysAgo: typeof user.lastLoginDaysAgo === 'number' ? user.lastLoginDaysAgo : null,
          decision: 'pending',
          reviewer: null,
          note: null
        });
      } else if (user.accountEnabled !== false &&
                 typeof user.lastLoginDaysAgo === 'number' &&
                 user.lastLoginDaysAgo > staleDays) {
        items.push({
          id: 'review-dormant-' + user.id,
          type: 'dormant-account',
          userId: user.id,
          displayName: user.displayName,
          grantId: null,
          entitlement: 'account',
          severity: hasAdminPermission(org, user.id) ? 'critical' : 'medium',
          reason: 'Enabled account with no login for ' + user.lastLoginDaysAgo + ' days.',
          lastUsedDaysAgo: user.lastLoginDaysAgo,
          decision: 'pending',
          reviewer: null,
          note: null
        });
      }
    });

    items.sort(function (a, b) {
      return (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
        a.userId.localeCompare(b.userId);
    });
    return {
      id: opts.id || 'campaign-1',
      staleDays: staleDays,
      items: items
    };
  }

  function applyReviewDecision(campaign, itemId, decision, reviewer, note) {
    if (decision !== 'certify' && decision !== 'revoke') {
      throw new Error('Decision must be "certify" or "revoke", got: ' + decision);
    }
    var found = false;
    var items = campaign.items.map(function (item) {
      if (item.id !== itemId) return item;
      found = true;
      return Object.assign({}, item, {
        decision: decision === 'certify' ? 'certified' : 'revoked',
        reviewer: reviewer || null,
        note: note || null
      });
    });
    if (!found) throw new Error('Unknown review item: ' + itemId);
    return Object.assign({}, campaign, { items: items });
  }

  function reviewProgress(campaign) {
    var total = campaign.items.length;
    var certified = campaign.items.filter(function (i) { return i.decision === 'certified'; }).length;
    var revoked = campaign.items.filter(function (i) { return i.decision === 'revoked'; }).length;
    var pending = total - certified - revoked;
    return {
      total: total,
      certified: certified,
      revoked: revoked,
      pending: pending,
      percentComplete: total === 0 ? 100 : Math.round(((certified + revoked) / total) * 100)
    };
  }

  /* ------------------- joiner / mover / leaver ------------------------ */

  function joinerMoverLeaverChecks(org) {
    var findings = [];
    var roles = byId(org.roles);
    asArray(org.users).forEach(function (user) {
      var effRoles = effectiveRoles(org, user.id);

      if (user.employmentStatus === 'leaver' && user.accountEnabled !== false) {
        findings.push({
          type: 'leaver-still-active', userId: user.id, displayName: user.displayName,
          severity: 'critical',
          detail: 'Leaver account is still enabled' +
            (typeof user.lastLoginDaysAgo === 'number' ? ' (last login ' + user.lastLoginDaysAgo + ' days ago)' : '') +
            '. Disable immediately and revoke sessions/tokens.'
        });
      }

      if (user.previousDepartment && user.department &&
          user.previousDepartment !== user.department) {
        var retained = effRoles.filter(function (er) {
          var role = roles[er.roleId];
          return role && role.department === user.previousDepartment;
        });
        if (retained.length) {
          findings.push({
            type: 'mover-retained-access', userId: user.id, displayName: user.displayName,
            severity: 'high',
            detail: 'Moved from ' + user.previousDepartment + ' to ' + user.department +
              ' but still holds ' + retained.map(function (r) { return r.roleId; }).join(', ') +
              ' from the old department.'
          });
        }
      }

      if (typeof user.joinedDaysAgo === 'number' && user.joinedDaysAgo <= 14 &&
          hasAdminPermission(org, user.id)) {
        findings.push({
          type: 'joiner-admin-too-soon', userId: user.id, displayName: user.displayName,
          severity: 'high',
          detail: 'Joined ' + user.joinedDaysAgo + ' days ago and already holds admin-tier access. ' +
            'Confirm the approval trail and consider just-in-time elevation instead.'
        });
      }

      if (user.employmentStatus === 'contractor' &&
          typeof user.contractEndedDaysAgo === 'number' && user.contractEndedDaysAgo > 0 &&
          user.accountEnabled !== false) {
        findings.push({
          type: 'contractor-expired-active', userId: user.id, displayName: user.displayName,
          severity: 'critical',
          detail: 'Contract ended ' + user.contractEndedDaysAgo +
            ' days ago but the account is still enabled.'
        });
      }
    });
    return findings.sort(function (a, b) {
      return (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
        a.userId.localeCompare(b.userId);
    });
  }

  /* ----------------------- MFA / posture scoring ---------------------- */
  /*
   * Risk score 0-100, higher is worse. Every point is explained by a
   * named factor so a reviewer can challenge the score line by line.
   */
  function postureScore(org, userId) {
    var users = byId(org.users);
    var user = users[userId];
    if (!user) return null;
    var factors = [];
    function add(points, label) { if (points > 0) factors.push({ points: points, label: label }); }

    var mfa = user.mfa || {};
    var methods = asArray(mfa.methods);
    if (!mfa.enabled || methods.length === 0) add(30, 'MFA not enabled');
    else if (methods.length === 1 && methods[0] === 'sms') add(15, 'SMS-only MFA (phishing/SIM-swap prone)');
    else if (methods.indexOf('security-key') === -1 && methods.indexOf('passkey') === -1) {
      add(5, 'No phishing-resistant factor (security key / passkey)');
    }

    var eff = effectivePermissions(org, userId);
    var adminCount = eff.filter(function (e) { return e.permission.tier === ADMIN_TIER; }).length;
    var sensitiveCount = eff.filter(function (e) { return e.permission.tier === 'sensitive'; }).length;
    add(Math.min(adminCount * 10, 30), adminCount + ' admin-tier permission(s) held');
    add(Math.min(sensitiveCount * 3, 15), sensitiveCount + ' sensitive permission(s) held');

    if (typeof user.lastLoginDaysAgo === 'number' && user.lastLoginDaysAgo > 90 &&
        user.accountEnabled !== false) {
      add(15, 'Dormant enabled account (no login for ' + user.lastLoginDaysAgo + ' days)');
    }
    if (user.employmentStatus === 'leaver' && user.accountEnabled !== false) {
      add(25, 'Leaver account still enabled');
    }
    if (user.deviceManaged === false) add(10, 'Unmanaged device posture');

    var sodCount = findSoDConflicts(org).filter(function (c) { return c.userId === userId; }).length;
    add(Math.min(sodCount * 10, 20), sodCount + ' separation-of-duties conflict(s)');
    var toxicCount = detectToxicCombos(org).filter(function (c) { return c.userId === userId; }).length;
    add(Math.min(toxicCount * 10, 20), toxicCount + ' toxic permission combination(s)');

    var score = Math.min(100, factors.reduce(function (sum, f) { return sum + f.points; }, 0));
    var grade = score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 25 ? 'medium' : 'low';
    return { userId: userId, displayName: user.displayName, riskScore: score, grade: grade, factors: factors };
  }

  function allPostureScores(org) {
    return asArray(org.users)
      .map(function (u) { return postureScore(org, u.id); })
      .sort(function (a, b) { return b.riskScore - a.riskScore; });
  }

  /* --------------------------- dashboard ------------------------------ */

  function orgRiskDashboard(org) {
    var users = asArray(org.users);
    var enabled = users.filter(function (u) { return u.accountEnabled !== false; });
    var mfaEnabled = enabled.filter(function (u) { return u.mfa && u.mfa.enabled; });
    var campaign = createReviewCampaign(org);
    var scores = allPostureScores(org);
    var buckets = { low: 0, medium: 0, high: 0, critical: 0 };
    scores.forEach(function (s) { buckets[s.grade] += 1; });
    var byDepartment = {};
    users.forEach(function (u) {
      var dept = u.department || '(none)';
      if (!byDepartment[dept]) byDepartment[dept] = { users: 0, adminUsers: 0 };
      byDepartment[dept].users += 1;
      if (hasAdminPermission(org, u.id)) byDepartment[dept].adminUsers += 1;
    });
    return {
      totalUsers: users.length,
      enabledUsers: enabled.length,
      mfaCoveragePercent: enabled.length === 0 ? 100
        : Math.round((mfaEnabled.length / enabled.length) * 100),
      adminUsers: users.filter(function (u) { return hasAdminPermission(org, u.id); }).length,
      sodConflicts: findSoDConflicts(org).length,
      toxicCombos: detectToxicCombos(org).length,
      privilegePathsToAdmin: allPrivilegePaths(org).length,
      reviewQueueSize: campaign.items.length,
      staleGrants: campaign.items.filter(function (i) { return i.type === 'stale-access'; }).length,
      orphanAccounts: campaign.items.filter(function (i) { return i.type === 'orphan-account'; }).length,
      jmlFindings: joinerMoverLeaverChecks(org).length,
      averageRiskScore: scores.length === 0 ? 0
        : Math.round(scores.reduce(function (s, x) { return s + x.riskScore; }, 0) / scores.length),
      riskBuckets: buckets,
      byDepartment: byDepartment
    };
  }


  /* Standing-admin review: December 2026 CISA KEV identity entries (PingIDM
   * CVE-2026-80325/80326, added 2026-12-04) showed a lower-privileged account
   * reaching identity control. Flag every enabled identity that can reach
   * admin tier AND carries a weakening factor, with each reason named.
   * Direct admins with phishing-resistant MFA and recent use are not flagged. */
  function standingAdminReview(org, options) {
    var dormantDays = options && typeof options.dormantDays === 'number' ? options.dormantDays : 90;
    var users = byId(org.users);
    return allPrivilegePaths(org).map(function (p) {
      var user = users[p.userId] || {};
      var methods = asArray(user.mfa && user.mfa.methods);
      var reasons = [];
      if (!p.direct) reasons.push('indirect path to admin (' + p.hops + ' hops)');
      if (!user.mfa || !user.mfa.enabled || methods.length === 0) reasons.push('MFA not enabled');
      else if (methods.length === 1 && methods[0] === 'sms') reasons.push('SMS-only MFA');
      else if (methods.indexOf('security-key') === -1 && methods.indexOf('passkey') === -1) {
        reasons.push('no phishing-resistant factor');
      }
      if (typeof user.lastLoginDaysAgo === 'number' && user.lastLoginDaysAgo > dormantDays) {
        reasons.push('dormant enabled account (no login for ' + user.lastLoginDaysAgo + ' days)');
      }
      if (user.employmentStatus === 'leaver') reasons.push('leaver account still enabled');
      if (user.employmentStatus === 'contractor') reasons.push('contractor holds standing admin');
      if (user.deviceManaged === false) reasons.push('unmanaged device posture');
      if (user.accountEnabled === false || reasons.length === 0) return null;
      var severity = reasons.some(function (r) {
        return r.indexOf('MFA not enabled') === 0 || r.indexOf('leaver') === 0 || r.indexOf('dormant') === 0;
      }) ? 'critical' : (p.direct ? 'medium' : 'high');
      return {
        userId: p.userId, displayName: user.displayName || p.userId,
        targetPermissionId: p.targetPermissionId, hops: p.hops, direct: p.direct,
        severity: severity, reasons: reasons,
        path: p.path.map(function (n) { return n.kind + ':' + n.id; })
      };
    }).filter(Boolean).sort(function (a, b) {
      return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.hops - a.hops;
    });
  }

  function exportReviewReport(org, campaign) {
    return {
      report: 'AegisGate access-review report',
      syntheticData: !!(org.meta && org.meta.synthetic),
      organisation: (org.meta && org.meta.name) || '(unnamed)',
      generatedFrom: 'local analysis only — no IdP was contacted',
      dashboard: orgRiskDashboard(org),
      review: {
        campaignId: campaign.id,
        staleDays: campaign.staleDays,
        progress: reviewProgress(campaign),
        items: campaign.items
      },
      sodConflicts: findSoDConflicts(org),
      toxicCombos: detectToxicCombos(org),
      joinerMoverLeaver: joinerMoverLeaverChecks(org),
      standingAdminReview: standingAdminReview(org),
      privilegePathsToAdmin: allPrivilegePaths(org).map(function (p) {
        return {
          userId: p.userId,
          targetPermissionId: p.targetPermissionId,
          hops: p.hops,
          path: p.path.map(function (n) { return n.kind + ':' + n.id; })
        };
      })
    };
  }

  return {
    TOXIC_COMBOS: TOXIC_COMBOS,
    matchesPattern: matchesPattern,
    validateOrg: validateOrg,
    effectiveRoles: effectiveRoles,
    effectivePermissions: effectivePermissions,
    effectivePermissionIds: effectivePermissionIds,
    hasAdminPermission: hasAdminPermission,
    evaluatePolicy: evaluatePolicy,
    findSoDConflicts: findSoDConflicts,
    detectToxicCombos: detectToxicCombos,
    buildAccessGraph: buildAccessGraph,
    shortestPathToAdmin: shortestPathToAdmin,
    allPrivilegePaths: allPrivilegePaths,
    createReviewCampaign: createReviewCampaign,
    applyReviewDecision: applyReviewDecision,
    reviewProgress: reviewProgress,
    joinerMoverLeaverChecks: joinerMoverLeaverChecks,
    postureScore: postureScore,
    allPostureScores: allPostureScores,
    standingAdminReview: standingAdminReview,
    orgRiskDashboard: orgRiskDashboard,
    exportReviewReport: exportReviewReport
  };
});
