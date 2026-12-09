import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { integrationsRepo } from '../db/integrationsRepo.js';
import { buildApp } from '../index.js';
import { decryptSecrets, encryptSecrets } from '../security/secretCrypto.js';

test('Phase 10 Integrations Management, Secret Encryption & Connection Test Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'IntegPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `in-col-a-${suffix}`, code: `IN_A_${suffix}`, name: 'IN Col A' });
  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');

  const superEmail = `in.super.${suffix}@college.edu`;
  const adminEmail = `in.admin.${suffix}@college.edu`;

  await db.createUser({ id: `u-in-sup-${suffix}`, fullName: 'IN Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-in-ada-${suffix}`, collegeId: colA.id, fullName: 'IN Admin A', email: adminEmail, passwordHash: passHash, roleId: colAdminRole.id });

  const prevEncKey = process.env.INTEGRATIONS_ENCRYPTION_KEY;
  t.after(async () => {
    if (prevEncKey === undefined) delete process.env.INTEGRATIONS_ENCRYPTION_KEY;
    else process.env.INTEGRATIONS_ENCRYPTION_KEY = prevEncKey;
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
  const adminToken = await login(adminEmail);

  await t.test('1-2. AES-256-GCM encryption roundtrip & missing key fails safely (503)', async () => {
    const testKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const enc = encryptSecrets({ apiKey: 'super-secret-value' }, testKey);
    assert.ok(!enc.includes('super-secret-value'));
    const dec = decryptSecrets(enc, testKey);
    assert.equal(dec.apiKey, 'super-secret-value');

    delete process.env.INTEGRATIONS_ENCRYPTION_KEY;
    const noKeyRes = await fetch(`${baseUrl}/admin/integrations/integ_gemini`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ secrets: { apiKey: 'should-not-save-plaintext' } }),
    });
    assert.equal(noKeyRes.status, 503);
  });

  await t.test('3-5. Secret masking, replacement, and zero plaintext exposure in API/logs', async () => {
    process.env.INTEGRATIONS_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    const secretVal = `fake-gemini-key-${suffix}`;
    const updRes = await fetch(`${baseUrl}/admin/integrations/integ_gemini`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ config: { model: 'gemini-2.5-flash' }, secrets: { apiKey: secretVal } }),
    });
    assert.equal(updRes.status, 200);
    const bodyText = await updRes.text();
    assert.ok(!bodyText.includes(secretVal), 'Secret must never appear in API response');

    const parsed = JSON.parse(bodyText);
    assert.equal(parsed.hasSecrets, true);
    assert.equal(parsed.maskedSecrets.apiKey, '••••••••');

    // Audit logs must not contain secret
    const logs = await db.listAuditLogs(20);
    assert.ok(!JSON.stringify(logs).includes(secretVal));
  });

  await t.test('6-8. Connection tests (DB, Redis, BullMQ, Storage, Mocked Gemini) & 401/403', async () => {
    const unauth = await fetch(`${baseUrl}/admin/integrations`);
    assert.equal(unauth.status, 401);

    const adminForbidden = await fetch(`${baseUrl}/admin/integrations/integ_redis`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminForbidden.status, 403);

    for (const id of ['integ_database', 'integ_redis', 'integ_bullmq', 'integ_storage']) {
      const testRes = await fetch(`${baseUrl}/admin/integrations/${id}/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${superToken}` },
      });
      assert.equal(testRes.status, 200);
      const data = await testRes.json();
      assert.equal(data.connectionStatus, 'Healthy', `Expected ${id} to be Healthy`);
    }

    // Mocked Gemini fetch test (no real paid API call)
    const mocked = await integrationsRepo.runConnectionTest('integ_gemini', {
      fetchImpl: async () => ({ ok: true, status: 200 }),
    });
    assert.equal(mocked.connectionStatus, 'Healthy');

    // Enable/disable toggle
    const disRes = await fetch(`${baseUrl}/admin/integrations/integ_smtp/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ isEnabled: false }),
    });
    assert.equal(disRes.status, 200);
    assert.equal((await disRes.json()).isEnabled, false);
  });
});
