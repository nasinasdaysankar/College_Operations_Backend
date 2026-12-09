import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 2 Super Admin Dashboard APIs & Authorization', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'DashPass!2026';
  const passHash = await hashPassword(pass);

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const hodRole = await db.getRoleByName('HOD');

  const superEmail = `dash.super.${suffix}@college.edu`;
  const hodEmail = `dash.hod.${suffix}@college.edu`;

  await db.createUser({ id: `u-d-super-${suffix}`, fullName: 'Dash Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-d-hod-${suffix}`, fullName: 'Dash HOD', email: hodEmail, passwordHash: passHash, roleId: hodRole.id });

  t.after(async () => {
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
  const hodToken = await login(hodEmail);

  const endpoints = [
    '/admin/dashboard/overview',
    '/admin/dashboard/users',
    '/admin/dashboard/documents',
    '/admin/dashboard/ocr',
    '/admin/dashboard/system-health',
    '/admin/dashboard/recent-activity',
  ];

  await t.test('1. Unauthenticated returns 401 and non-Super-Admin returns 403', async () => {
    for (const ep of endpoints) {
      const unauth = await fetch(`${baseUrl}${ep}`);
      assert.equal(unauth.status, 401, `Expected 401 for ${ep}`);

      const forbidden = await fetch(`${baseUrl}${ep}`, {
        headers: { Authorization: `Bearer ${hodToken}` },
      });
      assert.equal(forbidden.status, 403, `Expected 403 for ${ep}`);
    }
  });

  await t.test('2. Super Admin receives real DB aggregates, BullMQ stats, health checks, and audit logs', async () => {
    const [ovRes, usRes, dcRes, ocRes, hlRes, acRes] = await Promise.all(
      endpoints.map((ep) =>
        fetch(`${baseUrl}${ep}`, { headers: { Authorization: `Bearer ${superToken}` } })
      )
    );
    for (const r of [ovRes, usRes, dcRes, ocRes, hlRes, acRes]) {
      assert.equal(r.status, 200);
    }

    const ov = await ovRes.json();
    const dbOv = await db.getDashboardOverview();
    assert.equal(ov.totalColleges, dbOv.totalColleges);
    assert.equal(ov.totalUsers, dbOv.totalUsers);
    assert.equal(ov.totalDocuments, dbOv.totalDocuments);
    assert.equal(ov.archivedDocuments, dbOv.archivedDocuments);

    const us = await usRes.json();
    assert.ok(Array.isArray(us.byRole));
    assert.ok(Array.isArray(us.byStatus));

    const dc = await dcRes.json();
    assert.equal(dc.totalDocuments, dbOv.totalDocuments);
    assert.equal(dc.archivedDocuments, dbOv.archivedDocuments);

    const oc = await ocRes.json();
    assert.ok(oc.queue);
    assert.ok(typeof oc.automatically_filed === 'number');

    const hl = await hlRes.json();
    assert.ok(hl.checks.some((c) => c.service === 'Database' && c.status === 'Healthy'));
    assert.ok(hl.checks.some((c) => c.service === 'Redis' && c.status === 'Healthy'));
    assert.ok(!JSON.stringify(hl).includes('jwtSecret'));

    const ac = await acRes.json();
    assert.ok(Array.isArray(ac.items));
    assert.ok(ac.items.length > 0);
  });
});
