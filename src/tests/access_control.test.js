import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 9 Access Control Editor & Live RBAC Enforcement Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'RbacPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `ac2-col-a-${suffix}`, code: `AC2_A_${suffix}`, name: 'AC2 Col A' });
  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');

  const superEmail = `rbac.super.${suffix}@college.edu`;
  const adminEmail = `rbac.admin.${suffix}@college.edu`;

  await db.createUser({ id: `u-rb-sup-${suffix}`, fullName: 'RBAC Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-rb-ada-${suffix}`, collegeId: colA.id, fullName: 'RBAC Admin A', email: adminEmail, passwordHash: passHash, roleId: colAdminRole.id });

  t.after(async () => { await app.close(); });

  async function login(email) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).accessToken;
  }

  const superToken = await login(superEmail);
  const adminToken = await login(adminEmail);

  await t.test('1-3. Overview, roles, permissions, 401/403 & SUPER_ADMIN protection', async () => {
    const unauth = await fetch(`${baseUrl}/admin/access-control/roles`);
    assert.equal(unauth.status, 401);

    const adminView = await fetch(`${baseUrl}/admin/access-control/roles`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminView.status, 403);

    const ov = await (await fetch(`${baseUrl}/admin/access-control/overview`, {
      headers: { Authorization: `Bearer ${superToken}` },
    })).json();
    assert.ok(ov.totalRoles >= 7);
    assert.ok(ov.totalPermissions >= 15);

    // Attempt to modify SUPER_ADMIN permissions -> 403
    const modSuper = await fetch(`${baseUrl}/admin/access-control/roles/${superRole.id}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ permissionIds: ['perm_docs_view'] }),
    });
    assert.equal(modSuper.status, 403);
  });

  await t.test('4-8. Custom role creation, unknown permission, wildcard escalation & live grant/revoke', async () => {
    // Platform scope disallowed for custom roles (400)
    const badScope = await fetch(`${baseUrl}/admin/access-control/roles`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `BAD_${suffix}`, scope: 'platform' }),
    });
    assert.equal(badScope.status, 400);

    // Create custom role
    const createRoleRes = await fetch(`${baseUrl}/admin/access-control/roles`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `CUSTOM_AUDITOR_${suffix}`, description: 'Custom test role', scope: 'college' }),
    });
    assert.equal(createRoleRes.status, 201);
    const customRole = await createRoleRes.json();

    // Create user with custom role & log in BEFORE granting permissions
    const customEmail = `rbac.custom.${suffix}@college.edu`;
    await db.createUser({
      id: `u-rb-cust-${suffix}`,
      collegeId: colA.id,
      fullName: 'Custom User',
      email: customEmail,
      passwordHash: passHash,
      roleId: customRole.id,
    });
    const customToken = await login(customEmail);

    // Initially custom user cannot view documents (403)
    const docsBefore = await fetch(`${baseUrl}/documents`, {
      headers: { Authorization: `Bearer ${customToken}` },
    });
    assert.equal(docsBefore.status, 403);

    // Unknown permission ID rejected (400)
    const unknownPerm = await fetch(`${baseUrl}/admin/access-control/roles/${customRole.id}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ permissionIds: ['perm_does_not_exist'] }),
    });
    assert.equal(unknownPerm.status, 400);

    // Wildcard '*' escalation rejected (403)
    const escPerm = await fetch(`${baseUrl}/admin/access-control/roles/${customRole.id}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ permissionIds: ['perm_wildcard'] }),
    });
    assert.equal(escPerm.status, 403);

    // Grant documents.view -> immediately works on existing active session!
    const grantRes = await fetch(`${baseUrl}/admin/access-control/roles/${customRole.id}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ permissionIds: ['perm_docs_view'] }),
    });
    assert.equal(grantRes.status, 200);

    const docsAfterGrant = await fetch(`${baseUrl}/documents`, {
      headers: { Authorization: `Bearer ${customToken}` },
    });
    assert.equal(docsAfterGrant.status, 200);

    // Revoke documents.view -> immediately returns 403 on existing active session!
    const revokeRes = await fetch(`${baseUrl}/admin/access-control/roles/${customRole.id}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ permissionIds: [] }),
    });
    assert.equal(revokeRes.status, 200);

    const docsAfterRevoke = await fetch(`${baseUrl}/documents`, {
      headers: { Authorization: `Bearer ${customToken}` },
    });
    assert.equal(docsAfterRevoke.status, 403);

    // Audit logs recorded
    const logs = await db.listAuditLogs(20);
    assert.ok(logs.some((l) => l.action === 'ROLE_CREATED'));
    assert.ok(logs.some((l) => l.action === 'ROLE_PERMISSION_GRANTED'));
    assert.ok(logs.some((l) => l.action === 'ROLE_PERMISSION_REVOKED'));
    assert.ok(logs.some((l) => l.action === 'ROLE_PERMISSION_BULK_UPDATED'));
  });
});
