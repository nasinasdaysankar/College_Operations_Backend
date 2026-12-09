import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { accessControlRepo } from '../db/accessControlRepo.js';
import { escapeCsvCell, sanitizeMetadata } from '../db/auditLogsRepo.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 13 Audit Logs Management, Sanitization, Export & Isolation Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'AuditPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `al-col-a-${suffix}`, code: `AL_A_${suffix}`, name: 'AL Col A' });
  const colB = await db.createCollege({ id: `al-col-b-${suffix}`, code: `AL_B_${suffix}`, name: 'AL Col B' });
  const deptA1 = await db.createDepartment({ id: `al-d-a1-${suffix}`, collegeId: colA.id, code: `CSE_${suffix}`, name: 'CSE' });
  const deptA2 = await db.createDepartment({ id: `al-d-a2-${suffix}`, collegeId: colA.id, code: `ECE_${suffix}`, name: 'ECE' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const hodRole = await db.getRoleByName('HOD');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `al.super.${suffix}@college.edu`;
  const adminAEmail = `al.admina.${suffix}@college.edu`;
  const hodA1Email = `al.hoda1.${suffix}@college.edu`;
  const stuAEmail = `al.stua.${suffix}@college.edu`;

  await db.createUser({ id: `u-al-sup-${suffix}`, fullName: 'AL Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-al-ada-${suffix}`, collegeId: colA.id, fullName: 'AL Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-al-hoda1-${suffix}`, collegeId: colA.id, departmentId: deptA1.id, fullName: 'AL HOD A1', email: hodA1Email, passwordHash: passHash, roleId: hodRole.id });
  await db.createUser({ id: `u-al-stua-${suffix}`, collegeId: colA.id, departmentId: deptA1.id, fullName: 'AL Stu A', email: stuAEmail, passwordHash: passHash, roleId: studentRole.id });

  // Seed historical/synthetic audit records across colleges, departments, and with sensitive metadata + CSV formula payload
  const secretEventId = `ev-sec-${suffix}`;
  const colBEventId = `ev-colb-${suffix}`;
  const deptA2EventId = `ev-da2-${suffix}`;
  const formulaEventId = `ev-csv-${suffix}`;

  await db.logAudit({
    id: secretEventId,
    actorId: `u-al-ada-${suffix}`,
    userName: 'AL Admin A',
    userRole: 'COLLEGE_ADMIN',
    collegeId: colA.id,
    departmentId: deptA1.id,
    action: 'INTEGRATION_UPDATED',
    entityType: 'integration',
    entityId: 'integ_smtp',
    ipAddress: '10.1.1.5',
    result: 'SUCCESS',
    details: {
      password: 'plaintext-password-123',
      nested: { apiKey: 'secret-api-key', refreshToken: 'raw-refresh-tok' },
      note: 'Authorization Bearer secretTokenXYZ',
    },
  });

  await db.logAudit({
    id: colBEventId,
    actorId: `u-al-sup-${suffix}`,
    userName: 'Col B Actor',
    userRole: 'COLLEGE_ADMIN',
    collegeId: colB.id,
    action: 'USER_UPDATED',
    entityType: 'user',
    entityId: `u-colb-${suffix}`,
    ipAddress: '10.2.2.2',
    result: 'FAILURE',
    details: { reason: 'validation' },
  });

  await db.logAudit({
    id: deptA2EventId,
    actorId: `u-al-ada-${suffix}`,
    userName: 'Dept A2 Actor',
    userRole: 'HOD',
    collegeId: colA.id,
    departmentId: deptA2.id,
    action: 'DOCUMENT_ARCHIVED',
    entityType: 'document',
    entityId: `doc-a2-${suffix}`,
    result: 'SUCCESS',
  });

  await db.logAudit({
    id: formulaEventId,
    actorId: `u-al-ada-${suffix}`,
    userName: '=CMD("calc")',
    userRole: 'COLLEGE_ADMIN',
    collegeId: colA.id,
    departmentId: deptA1.id,
    action: 'DOCUMENT_CREATED',
    entityType: 'document',
    entityId: '+1+1',
    result: 'SUCCESS',
    details: { formula: '@SUM(A1:A2)' },
  });

  t.after(async () => {
    await accessControlRepo.revokePermission(hodRole.id, 'audit_logs.view');
    await app.close();
  });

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
  const adminAToken = await login(adminAEmail);
  const hodA1Token = await login(hodA1Email);
  const stuAToken = await login(stuAEmail);

  await t.test('1. RBAC & unauthorized access enforcement', async () => {
    const unauth = await fetch(`${baseUrl}/admin/audit-logs/overview`);
    assert.equal(unauth.status, 401);

    const stuOverview = await fetch(`${baseUrl}/admin/audit-logs/overview`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(stuOverview.status, 403);

    const stuExport = await fetch(`${baseUrl}/admin/audit-logs/export`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(stuExport.status, 403);
  });

  await t.test('2. Overview statistics, listing, filtering, sorting, pagination & no recursive logging', async () => {
    const ovRes = await fetch(`${baseUrl}/admin/audit-logs/overview`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(ovRes.status, 200);
    const ovData = await ovRes.json();
    assert.ok(ovData.cards.totalEvents >= 4);
    assert.ok(ovData.cards.todayEvents >= 4);
    assert.ok(Array.isArray(ovData.byCategory));
    assert.ok(Array.isArray(ovData.topUsers));

    const listBefore = await fetch(`${baseUrl}/admin/audit-logs?page=1&limit=5&sortBy=action&sortDir=asc`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(listBefore.status, 200);
    const data1 = await listBefore.json();
    assert.equal(data1.limit, 5);
    assert.ok(data1.total >= 4);

    // Reading audit logs must NOT generate recursive audit events
    const listAfter = await fetch(`${baseUrl}/admin/audit-logs?page=1&limit=5`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    const data2 = await listAfter.json();
    assert.equal(data2.total, data1.total);

    // Date range validation
    const badRange = await fetch(`${baseUrl}/admin/audit-logs?dateFrom=2026-12-10&dateTo=2026-12-01`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(badRange.status, 400);

    // SQL injection resistance
    const sqliRes = await fetch(
      `${baseUrl}/admin/audit-logs?search=${encodeURIComponent("'; DROP TABLE audit_logs; --")}&sortBy=malicious_col`,
      { headers: { Authorization: `Bearer ${superToken}` } }
    );
    assert.equal(sqliRes.status, 200);
    const sqliData = await sqliRes.json();
    assert.equal(sqliData.items.length, 0);
  });

  await t.test('3. Metadata sanitization protects secrets without mutating history', async () => {
    const san = sanitizeMetadata({ password: 'abc', nested: { apiKey: 'xyz' } });
    assert.equal(san.password, '••••••••');
    assert.equal(san.nested.apiKey, '••••••••');

    const detRes = await fetch(`${baseUrl}/admin/audit-logs/${secretEventId}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(detRes.status, 200);
    const ev = await detRes.json();
    assert.equal(ev.details.password, '••••••••');
    assert.equal(ev.details.nested.apiKey, '••••••••');
    assert.equal(ev.details.nested.refreshToken, '••••••••');
    assert.ok(!JSON.stringify(ev).includes('plaintext-password-123'));
    assert.ok(!JSON.stringify(ev).includes('secret-api-key'));
    assert.ok(!JSON.stringify(ev).includes('secretTokenXYZ'));
  });

  await t.test('4. Multi-college & department tenant isolation', async () => {
    // College Admin A sees only Col A logs
    const admList = await fetch(`${baseUrl}/admin/audit-logs?limit=100`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(admList.status, 200);
    const admData = await admList.json();
    assert.ok(admData.items.every((i) => i.collegeId === colA.id));

    // College Admin A cannot query Col B or inspect Col B event
    const crossQuery = await fetch(`${baseUrl}/admin/audit-logs?collegeId=${colB.id}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(crossQuery.status, 403);

    const crossDetail = await fetch(`${baseUrl}/admin/audit-logs/${colBEventId}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(crossDetail.status, 403);

    // Grant audit_logs.view to HOD dynamically and verify department-level restriction
    await accessControlRepo.grantPermission(hodRole.id, 'audit_logs.view');
    const hodList = await fetch(`${baseUrl}/admin/audit-logs?limit=100`, {
      headers: { Authorization: `Bearer ${hodA1Token}` },
    });
    assert.equal(hodList.status, 200);
    const hodData = await hodList.json();
    assert.ok(hodData.items.every((i) => i.collegeId === colA.id && i.departmentId === deptA1.id));

    const crossDeptDetail = await fetch(`${baseUrl}/admin/audit-logs/${deptA2EventId}`, {
      headers: { Authorization: `Bearer ${hodA1Token}` },
    });
    assert.equal(crossDeptDetail.status, 403);

    // HOD does not have audit_logs.export
    const hodExport = await fetch(`${baseUrl}/admin/audit-logs/export`, {
      headers: { Authorization: `Bearer ${hodA1Token}` },
    });
    assert.equal(hodExport.status, 403);
  });

  await t.test('5. CSV export, formula injection protection, limits & export audit logging', async () => {
    assert.equal(escapeCsvCell('=CMD()'), `"'=CMD()"`);
    assert.equal(escapeCsvCell('+1+1'), `"'+1+1"`);
    assert.equal(escapeCsvCell('-1'), `"'-1"`);
    assert.equal(escapeCsvCell('@SUM()'), `"'@SUM()"`);

    const expRes = await fetch(`${baseUrl}/admin/audit-logs/export?maxRows=10`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(expRes.status, 200);
    assert.ok(expRes.headers.get('content-type').includes('text/csv'));
    const csvText = await expRes.text();
    assert.ok(csvText.includes('# Exported At:'));
    assert.ok(csvText.includes(`"'=CMD(""calc"")"`));
    assert.ok(!csvText.includes('plaintext-password-123'));

    // Verify AUDIT_LOGS_EXPORTED was logged
    const auditCheck = await fetch(`${baseUrl}/admin/audit-logs?action=AUDIT_LOGS_EXPORTED`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    const auditData = await auditCheck.json();
    assert.ok(auditData.items.some((e) => e.action === 'AUDIT_LOGS_EXPORTED'));
  });
});
