/*
 * AegisGate UI. All organisation data (sample or imported) is rendered with
 * textContent / createElement only — never innerHTML — so imported JSON
 * cannot inject markup into the page.
 */
(function () {
  'use strict';
  var E = window.AegisGate;

  /* Embedded copy of samples/sample-org.json so the demo works from file://
   * with no server. Keep the two in sync; the test suite validates the JSON. */
  var EMBEDDED_SAMPLE = {
    "accessGrants": [
        {
            "entitlement": "role-payments-operator",
            "grantedDaysAgo": 420,
            "id": "grant-amara-payments",
            "lastUsedDaysAgo": 1,
            "tier": "sensitive",
            "userId": "u-amara"
        },
        {
            "entitlement": "role-payments-approver",
            "grantedDaysAgo": 600,
            "id": "grant-ivan-approver",
            "lastUsedDaysAgo": 2,
            "tier": "sensitive",
            "userId": "u-ivan"
        },
        {
            "entitlement": "role-payments-operator (retained after move to Support)",
            "grantedDaysAgo": 500,
            "id": "grant-eli-payments",
            "lastUsedDaysAgo": 140,
            "tier": "sensitive",
            "userId": "u-eli"
        },
        {
            "entitlement": "audit export (legacy)",
            "grantedDaysAgo": 800,
            "id": "grant-jade-audit-export",
            "lastUsedDaysAgo": 210,
            "tier": "standard",
            "userId": "u-jade"
        },
        {
            "entitlement": "role-deployer",
            "grantedDaysAgo": 240,
            "id": "grant-hana-deploy",
            "lastUsedDaysAgo": 130,
            "tier": "sensitive",
            "userId": "u-hana"
        },
        {
            "entitlement": "role-iam-admin",
            "grantedDaysAgo": 900,
            "id": "grant-dana-iam",
            "lastUsedDaysAgo": 1,
            "tier": "admin",
            "userId": "u-dana"
        },
        {
            "entitlement": "role-iam-operator",
            "grantedDaysAgo": 5,
            "id": "grant-grace-iam",
            "lastUsedDaysAgo": 1,
            "tier": "admin",
            "userId": "u-grace"
        },
        {
            "entitlement": "grp-helpdesk-leads membership",
            "grantedDaysAgo": 200,
            "id": "grant-kofi-helpdesk",
            "lastUsedDaysAgo": 95,
            "tier": "admin",
            "userId": "u-kofi"
        },
        {
            "entitlement": "role-ledger-accountant",
            "grantedDaysAgo": 450,
            "id": "grant-lena-ledger",
            "lastUsedDaysAgo": 6,
            "tier": "sensitive",
            "userId": "u-lena"
        }
    ],
    "groups": [
        {
            "id": "grp-payments-ops",
            "memberUserIds": [
                "u-amara",
                "u-ivan"
            ],
            "name": "Payments Operations",
            "roleIds": [
                "role-payments-operator"
            ]
        },
        {
            "id": "grp-helpdesk-leads",
            "memberUserIds": [
                "u-kofi"
            ],
            "name": "Helpdesk Leads",
            "roleIds": [
                "role-support-lead"
            ]
        },
        {
            "id": "grp-engineering",
            "memberUserIds": [
                "u-chidi",
                "u-hana"
            ],
            "name": "Engineering",
            "roleIds": [
                "role-deployer"
            ]
        }
    ],
    "meta": {
        "name": "Northbridge Pay \u2014 SYNTHETIC DEMO ORGANISATION",
        "note": "Every person, group, role and grant below is invented for demonstration. No real organisation or customer data. Several misconfigurations are planted on purpose so the detectors have something to find.",
        "synthetic": true
    },
    "permissions": [
        {
            "action": "create",
            "description": "Create a payment instruction",
            "id": "payments:create",
            "resource": "payments",
            "tier": "sensitive"
        },
        {
            "action": "approve",
            "description": "Approve/release a payment instruction",
            "id": "payments:approve",
            "resource": "payments",
            "tier": "sensitive"
        },
        {
            "action": "read",
            "description": "View payments",
            "id": "payments:read",
            "resource": "payments",
            "tier": "standard"
        },
        {
            "action": "post",
            "description": "Post ledger entries",
            "id": "ledger:post",
            "resource": "ledger",
            "tier": "sensitive"
        },
        {
            "action": "reconcile",
            "description": "Sign off ledger reconciliation",
            "id": "ledger:reconcile",
            "resource": "ledger",
            "tier": "sensitive"
        },
        {
            "action": "read",
            "description": "View ledger",
            "id": "ledger:read",
            "resource": "ledger",
            "tier": "standard"
        },
        {
            "action": "manage",
            "description": "Create/edit vendor bank details",
            "id": "vendors:manage",
            "resource": "vendors",
            "tier": "sensitive"
        },
        {
            "action": "read",
            "description": "View vendors",
            "id": "vendors:read",
            "resource": "vendors",
            "tier": "standard"
        },
        {
            "action": "production",
            "description": "Deploy to production",
            "id": "deploy:production",
            "resource": "deploy",
            "tier": "sensitive"
        },
        {
            "action": "read",
            "description": "View deployments",
            "id": "deploy:read",
            "resource": "deploy",
            "tier": "standard"
        },
        {
            "action": "read",
            "description": "Read production secrets",
            "id": "secrets:read",
            "resource": "secrets",
            "tier": "sensitive"
        },
        {
            "action": "create-user",
            "description": "Create identities",
            "id": "iam:create-user",
            "resource": "iam",
            "tier": "admin"
        },
        {
            "action": "assign-role",
            "description": "Assign roles to identities",
            "id": "iam:assign-role",
            "resource": "iam",
            "tier": "admin"
        },
        {
            "action": "read",
            "description": "View IAM configuration",
            "id": "iam:read",
            "resource": "iam",
            "tier": "standard"
        },
        {
            "action": "read",
            "description": "View audit logs",
            "id": "audit:read",
            "resource": "audit",
            "tier": "standard"
        },
        {
            "action": "delete",
            "description": "Delete audit logs (nobody should hold this)",
            "id": "audit:delete",
            "resource": "audit",
            "tier": "admin"
        },
        {
            "action": "read",
            "description": "View customer records",
            "id": "customers:read",
            "resource": "customers",
            "tier": "standard"
        },
        {
            "action": "update",
            "description": "Update support tickets",
            "id": "tickets:update",
            "resource": "tickets",
            "tier": "standard"
        },
        {
            "action": "assign",
            "description": "Assign support tickets",
            "id": "tickets:assign",
            "resource": "tickets",
            "tier": "standard"
        }
    ],
    "policies": [
        {
            "actions": [
                "create",
                "read"
            ],
            "conditions": {
                "allowedDepartments": [
                    "Payments",
                    "Treasury"
                ],
                "businessHoursOnly": true,
                "managedDeviceRequired": true,
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-payments-create",
            "name": "Payments operators may create payments in-hours with MFA on a managed device",
            "resources": [
                "payments/*"
            ],
            "subjects": {
                "roleIds": [
                    "role-payments-operator"
                ]
            }
        },
        {
            "actions": [
                "approve",
                "read"
            ],
            "conditions": {
                "businessHoursOnly": true,
                "managedDeviceRequired": true,
                "maxContextRisk": 60,
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-payments-approve",
            "name": "Approvers may approve payments with MFA on a managed device",
            "resources": [
                "payments/*"
            ],
            "subjects": {
                "roleIds": [
                    "role-payments-approver"
                ]
            }
        },
        {
            "actions": [
                "create-user",
                "assign-role",
                "read"
            ],
            "conditions": {
                "managedDeviceRequired": true,
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-iam-admin",
            "name": "IAM roles may administer identities with MFA on a managed device",
            "resources": [
                "iam/*"
            ],
            "subjects": {
                "roleIds": [
                    "role-iam-admin",
                    "role-iam-operator"
                ]
            }
        },
        {
            "actions": [
                "production",
                "read"
            ],
            "conditions": {
                "managedDeviceRequired": true,
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-engineering",
            "name": "Engineering may deploy and read secrets with MFA",
            "resources": [
                "deploy/*",
                "secrets/*"
            ],
            "subjects": {
                "departments": [
                    "Engineering"
                ]
            }
        },
        {
            "actions": [
                "post",
                "reconcile",
                "read",
                "manage"
            ],
            "conditions": {
                "businessHoursOnly": true,
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-finance-ledger",
            "name": "Finance may work the ledger and vendors in-hours with MFA",
            "resources": [
                "ledger/*",
                "vendors/*",
                "payments/*"
            ],
            "subjects": {
                "departments": [
                    "Finance"
                ]
            }
        },
        {
            "actions": [
                "read",
                "update",
                "assign"
            ],
            "conditions": {
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-support",
            "name": "Support may read customers and work tickets",
            "resources": [
                "customers/*",
                "tickets/*"
            ],
            "subjects": {
                "departments": [
                    "Support"
                ]
            }
        },
        {
            "actions": [
                "read"
            ],
            "conditions": {
                "mfaRequired": true
            },
            "effect": "allow",
            "id": "pol-audit-read",
            "name": "Auditors and IAM admins may read audit logs",
            "resources": [
                "audit/*"
            ],
            "subjects": {
                "roleIds": [
                    "role-auditor",
                    "role-iam-admin"
                ]
            }
        },
        {
            "actions": [
                "delete"
            ],
            "conditions": {},
            "effect": "deny",
            "id": "pol-deny-audit-delete",
            "name": "Nobody may delete audit logs",
            "resources": [
                "audit/*"
            ],
            "subjects": {
                "everyone": true
            }
        },
        {
            "actions": [
                "*"
            ],
            "conditions": {},
            "effect": "deny",
            "id": "pol-deny-contractor-sensitive",
            "name": "Contractors are denied sensitive money/secret resources",
            "resources": [
                "payments/*",
                "secrets/*",
                "ledger/*"
            ],
            "subjects": {
                "employmentStatuses": [
                    "contractor"
                ]
            }
        }
    ],
    "roles": [
        {
            "department": "Payments",
            "id": "role-payments-operator",
            "inheritsRoleIds": [],
            "name": "Payments Operator",
            "permissionIds": [
                "payments:create",
                "payments:read"
            ]
        },
        {
            "department": "Finance",
            "id": "role-payments-approver",
            "inheritsRoleIds": [],
            "name": "Payments Approver",
            "permissionIds": [
                "payments:approve",
                "payments:read"
            ]
        },
        {
            "department": "Finance",
            "id": "role-finance-viewer",
            "inheritsRoleIds": [],
            "name": "Finance Viewer",
            "permissionIds": [
                "ledger:read",
                "payments:read"
            ]
        },
        {
            "department": "Finance",
            "id": "role-ledger-accountant",
            "inheritsRoleIds": [],
            "name": "Ledger Accountant",
            "permissionIds": [
                "ledger:post",
                "ledger:reconcile",
                "ledger:read"
            ]
        },
        {
            "department": "Finance",
            "id": "role-vendor-manager",
            "inheritsRoleIds": [],
            "name": "Vendor Manager",
            "permissionIds": [
                "vendors:manage",
                "vendors:read"
            ]
        },
        {
            "department": "Engineering",
            "id": "role-deployer",
            "inheritsRoleIds": [],
            "name": "Production Deployer",
            "permissionIds": [
                "deploy:production",
                "deploy:read"
            ]
        },
        {
            "department": "Engineering",
            "id": "role-secrets-reader",
            "inheritsRoleIds": [],
            "name": "Secrets Reader",
            "permissionIds": [
                "secrets:read"
            ]
        },
        {
            "department": "IT",
            "id": "role-iam-operator",
            "inheritsRoleIds": [],
            "name": "IAM Operator",
            "permissionIds": [
                "iam:assign-role",
                "iam:read"
            ]
        },
        {
            "department": "IT",
            "id": "role-iam-admin",
            "inheritsRoleIds": [
                "role-iam-operator"
            ],
            "name": "IAM Administrator",
            "permissionIds": [
                "iam:create-user",
                "iam:assign-role",
                "iam:read",
                "audit:read"
            ]
        },
        {
            "department": "Support",
            "id": "role-support-agent",
            "inheritsRoleIds": [],
            "name": "Support Agent",
            "permissionIds": [
                "customers:read",
                "tickets:update"
            ]
        },
        {
            "department": "Support",
            "id": "role-support-lead",
            "inheritsRoleIds": [
                "role-iam-operator"
            ],
            "name": "Support Lead (planted misconfiguration: inherits IAM Operator)",
            "permissionIds": [
                "tickets:assign"
            ]
        },
        {
            "department": "Risk",
            "id": "role-auditor",
            "inheritsRoleIds": [],
            "name": "Auditor (read-only)",
            "permissionIds": [
                "audit:read",
                "ledger:read",
                "payments:read"
            ]
        }
    ],
    "sodRules": [
        {
            "id": "sod-maker-checker",
            "leftPermissionIds": [
                "payments:create"
            ],
            "name": "Maker-checker: create vs approve payments",
            "rationale": "Dual control over money movement.",
            "rightPermissionIds": [
                "payments:approve"
            ],
            "severity": "critical"
        },
        {
            "id": "sod-ledger",
            "leftPermissionIds": [
                "ledger:post"
            ],
            "name": "Ledger: post vs reconcile",
            "rationale": "Reconciliation must independently catch posting errors or fraud.",
            "rightPermissionIds": [
                "ledger:reconcile"
            ],
            "severity": "high"
        },
        {
            "id": "sod-vendor-pay",
            "leftPermissionIds": [
                "vendors:manage"
            ],
            "name": "Vendors vs payment approval",
            "rationale": "Prevents fictitious-vendor payment fraud.",
            "rightPermissionIds": [
                "payments:approve"
            ],
            "severity": "high"
        },
        {
            "id": "sod-iam-audit",
            "leftPermissionIds": [
                "iam:assign-role"
            ],
            "name": "IAM administration vs audit deletion",
            "rationale": "Privilege changes must leave an undeletable trail.",
            "rightPermissionIds": [
                "audit:delete"
            ],
            "severity": "critical"
        }
    ],
    "users": [
        {
            "accountEnabled": true,
            "department": "Payments",
            "deviceManaged": true,
            "displayName": "Amara O.",
            "employmentStatus": "active",
            "id": "u-amara",
            "joinedDaysAgo": 420,
            "lastLoginDaysAgo": 1,
            "managerId": "u-ivan",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app",
                    "security-key"
                ]
            },
            "roleIds": [
                "role-payments-operator"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Finance",
            "deviceManaged": true,
            "displayName": "Ben K.",
            "employmentStatus": "active",
            "id": "u-ben",
            "joinedDaysAgo": 610,
            "lastLoginDaysAgo": 2,
            "managerId": "u-ivan",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "roleIds": [
                "role-payments-approver",
                "role-finance-viewer"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Engineering",
            "deviceManaged": true,
            "displayName": "Chidi E.",
            "employmentStatus": "active",
            "id": "u-chidi",
            "joinedDaysAgo": 300,
            "lastLoginDaysAgo": 1,
            "managerId": "u-dana",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "roleIds": [
                "role-deployer",
                "role-secrets-reader"
            ]
        },
        {
            "accountEnabled": true,
            "department": "IT",
            "deviceManaged": true,
            "displayName": "Dana M.",
            "employmentStatus": "active",
            "id": "u-dana",
            "joinedDaysAgo": 900,
            "lastLoginDaysAgo": 1,
            "managerId": "u-ivan",
            "mfa": {
                "enabled": true,
                "methods": [
                    "security-key"
                ]
            },
            "roleIds": [
                "role-iam-admin"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Support",
            "deviceManaged": true,
            "displayName": "Eli R.",
            "employmentStatus": "active",
            "id": "u-eli",
            "joinedDaysAgo": 500,
            "lastLoginDaysAgo": 3,
            "managerId": "u-jade",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "previousDepartment": "Payments",
            "roleIds": [
                "role-payments-operator",
                "role-support-agent"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Finance",
            "deviceManaged": false,
            "displayName": "Femi A.",
            "employmentStatus": "leaver",
            "id": "u-femi",
            "joinedDaysAgo": 700,
            "lastLoginDaysAgo": 12,
            "managerId": "u-ivan",
            "mfa": {
                "enabled": true,
                "methods": [
                    "sms"
                ]
            },
            "roleIds": [
                "role-finance-viewer"
            ]
        },
        {
            "accountEnabled": true,
            "department": "IT",
            "deviceManaged": true,
            "displayName": "Grace L.",
            "employmentStatus": "active",
            "id": "u-grace",
            "joinedDaysAgo": 5,
            "lastLoginDaysAgo": 1,
            "managerId": "u-dana",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "roleIds": [
                "role-iam-operator"
            ]
        },
        {
            "accountEnabled": true,
            "contractEndedDaysAgo": 21,
            "department": "Engineering",
            "deviceManaged": false,
            "displayName": "Hana S.",
            "employmentStatus": "contractor",
            "id": "u-hana",
            "joinedDaysAgo": 240,
            "lastLoginDaysAgo": 130,
            "managerId": "u-dana",
            "mfa": {
                "enabled": false,
                "methods": []
            },
            "roleIds": [
                "role-deployer"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Treasury",
            "deviceManaged": true,
            "displayName": "Ivan P.",
            "employmentStatus": "active",
            "id": "u-ivan",
            "joinedDaysAgo": 1100,
            "lastLoginDaysAgo": 1,
            "managerId": "u-jade",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app",
                    "passkey"
                ]
            },
            "roleIds": [
                "role-payments-operator",
                "role-payments-approver"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Risk",
            "deviceManaged": true,
            "displayName": "Jade T.",
            "employmentStatus": "active",
            "id": "u-jade",
            "joinedDaysAgo": 800,
            "lastLoginDaysAgo": 4,
            "managerId": null,
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app",
                    "security-key"
                ]
            },
            "roleIds": [
                "role-auditor"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Support",
            "deviceManaged": true,
            "displayName": "Kofi N.",
            "employmentStatus": "active",
            "id": "u-kofi",
            "joinedDaysAgo": 380,
            "lastLoginDaysAgo": 2,
            "managerId": "u-jade",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "roleIds": [
                "role-support-agent"
            ]
        },
        {
            "accountEnabled": true,
            "department": "Finance",
            "deviceManaged": true,
            "displayName": "Lena V.",
            "employmentStatus": "active",
            "id": "u-lena",
            "joinedDaysAgo": 450,
            "lastLoginDaysAgo": 6,
            "managerId": "u-ivan",
            "mfa": {
                "enabled": true,
                "methods": [
                    "authenticator-app"
                ]
            },
            "roleIds": [
                "role-ledger-accountant",
                "role-vendor-manager"
            ]
        }
    ]
};

  var state = { org: null, campaign: null };

  /* ----------------------------- DOM helpers ----------------------------- */
  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function $(id) { return document.getElementById(id); }

  var SVG_NS = 'http://www.w3.org/2000/svg';
  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function pill(text, kind) { return el('span', text, 'pill pill-' + kind); }

  function buildTable(table, headers, rows, emptyMessage) {
    clear(table);
    var thead = el('thead');
    var hrow = el('tr');
    headers.forEach(function (h) { hrow.appendChild(el('th', h)); });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el('tbody');
    if (!rows.length) {
      var er = el('tr', null, 'empty-row');
      var td = el('td', emptyMessage || 'Nothing found.');
      td.colSpan = headers.length;
      er.appendChild(td);
      tbody.appendChild(er);
    }
    rows.forEach(function (cells) {
      var tr = el('tr');
      cells.forEach(function (cell) {
        var td = el('td');
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = cell === null || cell === undefined ? '—' : String(cell);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
  }

  /* ------------------------------- charts -------------------------------- */
  function barChart(container, entries) {
    clear(container);
    var max = Math.max.apply(null, entries.map(function (e) { return e.value; }).concat([1]));
    var rowH = 30, labelW = 92, width = 460;
    var svg = svgEl('svg', {
      viewBox: '0 0 ' + width + ' ' + (entries.length * rowH + 6),
      width: '100%', role: 'img',
      'aria-label': entries.map(function (e) { return e.label + ': ' + e.value; }).join(', ')
    });
    entries.forEach(function (entry, i) {
      var y = i * rowH + 4;
      var barW = Math.round(((width - labelW - 44) * entry.value) / max);
      svg.appendChild(svgEl('text', { x: 0, y: y + 16, fill: '#9db0cc', 'font-size': 13 }, entry.label));
      svg.appendChild(svgEl('rect', {
        x: labelW, y: y + 3, width: Math.max(barW, entry.value > 0 ? 4 : 0), height: 16,
        rx: 4, fill: entry.color
      }));
      svg.appendChild(svgEl('text', {
        x: labelW + barW + 8, y: y + 16, fill: '#e6edf7', 'font-size': 13, 'font-weight': 700
      }, entry.value));
    });
    container.appendChild(svg);
  }

  function donutChart(container, percent, caption) {
    clear(container);
    var r = 52, c = 2 * Math.PI * r;
    var svg = svgEl('svg', {
      viewBox: '0 0 150 150', width: '150', role: 'img',
      'aria-label': caption + ': ' + percent + '%'
    });
    svg.appendChild(svgEl('circle', {
      cx: 75, cy: 75, r: r, fill: 'none', stroke: '#1e2c47', 'stroke-width': 16
    }));
    svg.appendChild(svgEl('circle', {
      cx: 75, cy: 75, r: r, fill: 'none',
      stroke: percent >= 95 ? '#3ecf8e' : percent >= 80 ? '#f5b544' : '#f26d6d',
      'stroke-width': 16, 'stroke-linecap': 'round',
      'stroke-dasharray': (c * percent / 100) + ' ' + c,
      transform: 'rotate(-90 75 75)'
    }));
    svg.appendChild(svgEl('text', {
      x: 75, y: 84, 'text-anchor': 'middle', fill: '#e6edf7',
      'font-size': 28, 'font-weight': 750
    }, percent + '%'));
    container.appendChild(svg);
    container.appendChild(el('p', caption, 'chart-note'));
  }

  /* ------------------------------ dashboard ------------------------------ */
  function renderDashboard() {
    var d = E.orgRiskDashboard(state.org);
    var grid = $('stat-grid');
    clear(grid);
    var stats = [
      { num: d.totalUsers, label: 'identities analysed', cls: '' },
      { num: d.mfaCoveragePercent + '%', label: 'MFA coverage (enabled accounts)', cls: d.mfaCoveragePercent >= 95 ? 'good' : 'warn' },
      { num: d.adminUsers, label: 'identities reaching admin tier', cls: d.adminUsers > 2 ? 'warn' : '' },
      { num: d.sodConflicts, label: 'separation-of-duties conflicts', cls: d.sodConflicts ? 'bad' : 'good' },
      { num: d.toxicCombos, label: 'toxic permission combinations', cls: d.toxicCombos ? 'bad' : 'good' },
      { num: d.reviewQueueSize, label: 'access-review items queued', cls: d.reviewQueueSize ? 'warn' : 'good' },
      { num: d.jmlFindings, label: 'joiner/mover/leaver findings', cls: d.jmlFindings ? 'bad' : 'good' },
      { num: d.averageRiskScore, label: 'average posture risk (0–100)', cls: d.averageRiskScore >= 40 ? 'bad' : d.averageRiskScore >= 20 ? 'warn' : 'good' }
    ];
    stats.forEach(function (s) {
      var card = el('div', null, 'stat ' + s.cls);
      card.appendChild(el('div', s.num, 'num'));
      card.appendChild(el('div', s.label, 'label'));
      grid.appendChild(card);
    });

    barChart($('chart-risk'), [
      { label: 'Low', value: d.riskBuckets.low, color: '#3ecf8e' },
      { label: 'Medium', value: d.riskBuckets.medium, color: '#5aa9ff' },
      { label: 'High', value: d.riskBuckets.high, color: '#f5b544' },
      { label: 'Critical', value: d.riskBuckets.critical, color: '#f26d6d' }
    ]);
    donutChart($('chart-mfa'), d.mfaCoveragePercent,
      'Target 100%. Any enabled account without MFA is a standing finding.');
    barChart($('chart-dept'), Object.keys(d.byDepartment).sort().map(function (dept) {
      return {
        label: dept,
        value: d.byDepartment[dept].adminUsers,
        color: d.byDepartment[dept].adminUsers && dept !== 'IT' ? '#f26d6d' : '#2dd4bf'
      };
    }));
  }

  /* ---------------------------- policy tester ---------------------------- */
  function fillSelect(select, options, selected) {
    clear(select);
    options.forEach(function (opt) {
      var o = el('option', opt.label);
      o.value = opt.value;
      if (opt.value === selected) o.selected = true;
      select.appendChild(o);
    });
  }

  function renderPolicyOptions() {
    fillSelect($('pt-user'), state.org.users.map(function (u) {
      return { value: u.id, label: u.displayName + ' — ' + (u.department || 'no dept') + ' (' + u.id + ')' };
    }), 'u-amara');
    var actions = [];
    state.org.permissions.forEach(function (p) {
      if (actions.indexOf(p.action) === -1) actions.push(p.action);
    });
    fillSelect($('pt-action'), actions.sort().map(function (a) { return { value: a, label: a }; }), 'create');
  }

  function runPolicyTest() {
    var result = E.evaluatePolicy(state.org, {
      userId: $('pt-user').value,
      action: $('pt-action').value,
      resource: $('pt-resource').value.trim() || '*',
      context: {
        mfaVerified: $('pt-mfa').checked,
        deviceManaged: $('pt-device').checked,
        hour: Number($('pt-hour').value),
        riskScore: Number($('pt-risk').value)
      }
    });
    var verdict = $('verdict');
    verdict.textContent = result.verdict === 'allow' ? '✓ ALLOW' : '✗ DENY';
    verdict.className = 'verdict ' + result.verdict;
    var trace = $('trace');
    clear(trace);
    result.trace.forEach(function (step) {
      var li = el('li');
      li.appendChild(el('span', step.step + ' ', 'step'));
      li.appendChild(el('span', step.outcome + ' ', 'outcome outcome-' + step.outcome));
      li.appendChild(document.createTextNode('— ' + step.detail));
      trace.appendChild(li);
    });
  }

  /* ------------------------- SoD / toxic / JML --------------------------- */
  function renderConflicts() {
    buildTable($('sod-table'),
      ['Severity', 'User', 'Rule', 'Left side held', 'Right side held', 'Granted via roles'],
      E.findSoDConflicts(state.org).map(function (c) {
        return [pill(c.severity, c.severity), c.displayName + ' (' + c.userId + ')',
          c.ruleName, c.leftPermissionIds.join(', '), c.rightPermissionIds.join(', '),
          c.grantedByRoleIds.join(', ')];
      }),
      'No separation-of-duties conflicts found.');

    buildTable($('toxic-table'),
      ['Severity', 'User', 'Combination', 'Permissions held', 'Why it matters'],
      E.detectToxicCombos(state.org).map(function (f) {
        return [pill(f.severity, f.severity), f.displayName + ' (' + f.userId + ')',
          f.comboName, f.permissionIds.join(' + '), f.rationale];
      }),
      'No toxic permission combinations found.');

    buildTable($('jml-table'),
      ['Severity', 'User', 'Finding', 'Detail'],
      E.joinerMoverLeaverChecks(state.org).map(function (f) {
        return [pill(f.severity, f.severity), f.displayName + ' (' + f.userId + ')', f.type, f.detail];
      }),
      'No joiner/mover/leaver findings.');
  }

  /* --------------------------- privilege paths --------------------------- */
  var KIND_COLORS = { user: '#5aa9ff', group: '#b78bff', role: '#2dd4bf', permission: '#f26d6d' };

  function renderPathGraph() {
    var userId = $('path-user').value;
    var container = $('path-graph');
    var summary = $('path-summary');
    clear(container);
    var path = E.shortestPathToAdmin(state.org, userId);
    if (!path) {
      summary.textContent = 'No path to admin-tier access for this identity. That is the expected state for non-admin staff.';
      container.setAttribute('aria-label', 'No privilege path to admin for selected user');
      return;
    }
    var nodeW = 168, nodeH = 58, gap = 44;
    var width = path.path.length * nodeW + (path.path.length - 1) * gap + 8;
    var svg = svgEl('svg', {
      viewBox: '0 0 ' + width + ' 96', width: Math.min(width, 1100),
      role: 'img',
      'aria-label': 'Path: ' + path.path.map(function (n) { return n.kind + ' ' + n.label; }).join(', then ')
    });
    path.path.forEach(function (node, i) {
      var x = 4 + i * (nodeW + gap);
      if (i > 0) {
        svg.appendChild(svgEl('line', {
          x1: x - gap + 2, y1: 34, x2: x - 4, y2: 34, stroke: '#9db0cc', 'stroke-width': 2
        }));
        svg.appendChild(svgEl('path', {
          d: 'M ' + (x - 12) + ' 28 L ' + (x - 3) + ' 34 L ' + (x - 12) + ' 40',
          fill: 'none', stroke: '#9db0cc', 'stroke-width': 2
        }));
        svg.appendChild(svgEl('text', {
          x: x - gap / 2 - 2, y: 88, 'text-anchor': 'middle', fill: '#9db0cc', 'font-size': 10.5
        }, path.edges[i - 1]));
      }
      svg.appendChild(svgEl('rect', {
        x: x, y: 6, width: nodeW, height: nodeH, rx: 10,
        fill: '#0f1729', stroke: KIND_COLORS[node.kind] || '#9db0cc', 'stroke-width': 2
      }));
      svg.appendChild(svgEl('text', {
        x: x + nodeW / 2, y: 26, 'text-anchor': 'middle',
        fill: KIND_COLORS[node.kind] || '#9db0cc', 'font-size': 11,
        'font-weight': 700, 'letter-spacing': 1
      }, node.kind.toUpperCase()));
      var label = node.label.length > 26 ? node.label.slice(0, 25) + '…' : node.label;
      svg.appendChild(svgEl('text', {
        x: x + nodeW / 2, y: 46, 'text-anchor': 'middle', fill: '#e6edf7', 'font-size': 12.5
      }, label));
      svg.appendChild(svgEl('title', {}, node.kind + ': ' + node.id + ' — ' + node.label));
    });
    container.appendChild(svg);
    container.setAttribute('aria-label',
      'Shortest path to ' + path.targetPermissionId + ': ' +
      path.path.map(function (n) { return n.kind + ' ' + n.id; }).join(' to '));
    summary.textContent = path.hops + ' hops to ' + path.targetPermissionId +
      (path.direct
        ? ' — direct admin assignment (expected only for named IAM admins).'
        : ' — indirect path through group/inheritance links. Cutting any one link removes this route.');
  }

  function renderPaths() {
    fillSelect($('path-user'), state.org.users.map(function (u) {
      return { value: u.id, label: u.displayName + ' (' + u.id + ')' };
    }), state.org.users.some(function (u) { return u.id === 'u-kofi'; }) ? 'u-kofi' : undefined);
    buildTable($('paths-table'),
      ['User', 'Hops', 'Reaches', 'Shortest path', 'Type'],
      E.allPrivilegePaths(state.org).map(function (p) {
        var user = state.org.users.find(function (u) { return u.id === p.userId; });
        return [
          (user ? user.displayName : p.userId) + ' (' + p.userId + ')',
          p.hops,
          p.targetPermissionId,
          p.path.map(function (n) { return n.kind + ':' + n.id; }).join(' → '),
          p.direct ? 'direct admin' : 'INDIRECT — investigate'
        ];
      }),
      'No identity can reach admin-tier access.');
    renderPathGraph();
  }

  /* ----------------------------- access review ---------------------------- */
  function renderReview() {
    var progress = E.reviewProgress(state.campaign);
    $('review-progress').value = progress.percentComplete;
    $('review-progress-label').textContent =
      progress.percentComplete + '% complete — ' + progress.certified + ' certified, ' +
      progress.revoked + ' revoked, ' + progress.pending + ' pending of ' + progress.total;

    var rows = state.campaign.items.map(function (item) {
      var actions = el('div', null, 'decision-btns');
      ['certify', 'revoke'].forEach(function (decision) {
        var btn = el('button', decision === 'certify' ? 'Certify' : 'Revoke',
          'btn btn-small btn-' + decision);
        btn.type = 'button';
        btn.disabled = item.decision !== 'pending';
        btn.setAttribute('aria-label', decision + ' ' + item.entitlement + ' for ' + item.displayName);
        btn.addEventListener('click', function () {
          state.campaign = E.applyReviewDecision(state.campaign, item.id, decision, 'local-reviewer');
          renderReview();
        });
        actions.appendChild(btn);
      });
      return [
        pill(item.severity, item.severity),
        item.displayName + ' (' + item.userId + ')',
        item.type,
        item.entitlement,
        item.reason,
        pill(item.decision, item.decision),
        actions
      ];
    });
    buildTable($('review-table'),
      ['Severity', 'User', 'Type', 'Entitlement', 'Reason', 'Decision', 'Action'],
      rows, 'Review queue is empty — no stale, orphan or dormant access found.');
  }

  /* -------------------------------- posture ------------------------------- */
  function renderPosture() {
    var usersById = {};
    state.org.users.forEach(function (u) { usersById[u.id] = u; });
    buildTable($('posture-table'),
      ['User', 'Department', 'MFA', 'Risk score', 'Grade', 'Why'],
      E.allPostureScores(state.org).map(function (s) {
        var user = usersById[s.userId] || {};
        var bar = el('div', null, 'score-bar');
        var fill = el('div', null, 'score-fill ' + s.grade);
        fill.style.width = s.riskScore + '%';
        bar.appendChild(fill);
        var scoreCell = el('div');
        scoreCell.appendChild(el('div', s.riskScore + ' / 100'));
        scoreCell.appendChild(bar);

        var why;
        if (!s.factors.length) {
          why = 'No risk factors.';
        } else {
          why = el('details');
          why.appendChild(el('summary', s.factors.length + ' factor(s)'));
          var list = el('ul', null, 'factor-list');
          s.factors.forEach(function (f) {
            list.appendChild(el('li', '+' + f.points + ' — ' + f.label));
          });
          why.appendChild(list);
        }
        var mfa = user.mfa && user.mfa.enabled
          ? (user.mfa.methods || []).join(', ') : 'NOT ENABLED';
        return [
          s.displayName + ' (' + s.userId + ')',
          user.department || '—',
          mfa,
          scoreCell,
          pill(s.grade, s.grade),
          why
        ];
      }),
      'No identities to score.');
  }

  /* ------------------------------ import/export --------------------------- */
  function setStatus(message, kind) {
    var status = $('import-status');
    status.textContent = message;
    status.className = 'import-status ' + (kind || '');
  }

  function loadOrg(org, sourceLabel) {
    var validation = E.validateOrg(org);
    if (!validation.valid) {
      setStatus('Import rejected: ' + validation.errors.join(' '), 'error');
      return false;
    }
    state.org = org;
    state.campaign = E.createReviewCampaign(org);
    $('org-name').textContent = (org.meta && org.meta.name) || sourceLabel;
    renderDashboard();
    renderPolicyOptions();
    runPolicyTest();
    renderConflicts();
    renderPaths();
    renderReview();
    renderPosture();
    var warn = validation.warnings.length
      ? ' Warnings: ' + validation.warnings.join(' ') : '';
    setStatus('Loaded ' + sourceLabel + ': ' + org.users.length + ' identities, ' +
      org.roles.length + ' roles, ' + org.policies.length + ' policies.' + warn,
      validation.warnings.length ? '' : 'ok');
    return true;
  }

  function wireEvents() {
    $('policy-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      runPolicyTest();
    });
    ['pt-user', 'pt-action', 'pt-mfa', 'pt-device'].forEach(function (id) {
      $(id).addEventListener('change', runPolicyTest);
    });
    $('path-user').addEventListener('change', renderPathGraph);
    $('reset-sample').addEventListener('click', function () {
      loadOrg(structuredClone(EMBEDDED_SAMPLE), 'synthetic sample organisation');
    });
    $('import-file').addEventListener('change', function (ev) {
      var file = ev.target.files && ev.target.files[0];
      if (!file) return;
      file.text().then(function (text) {
        var parsed;
        try { parsed = JSON.parse(text); }
        catch (err) { setStatus('Import rejected: not valid JSON (' + err.message + ').', 'error'); return; }
        loadOrg(parsed, 'imported file "' + file.name + '"');
      }).catch(function (err) {
        setStatus('Could not read file: ' + err.message, 'error');
      });
      ev.target.value = '';
    });
    $('export-report').addEventListener('click', function () {
      var report = E.exportReviewReport(state.org, state.campaign);
      var blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = el('a');
      a.href = url;
      a.download = 'aegisgate-review-report.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });
  }

  wireEvents();
  loadOrg(structuredClone(EMBEDDED_SAMPLE), 'synthetic sample organisation');
})();
