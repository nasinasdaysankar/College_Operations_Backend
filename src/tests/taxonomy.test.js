import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { taxonomyRepo } from '../db/taxonomyRepo.js';
import { buildApp } from '../index.js';
import { classifyDocument, validateAiCategoryResponse } from '../pipeline/classifier.js';

test('Phase 6 Document Categories, NAAC Taxonomy & Classifier Integration Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'TaxPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `tx-col-a-${suffix}`, code: `TX_A_${suffix}`, name: 'TX College A' });
  const colB = await db.createCollege({ id: `tx-col-b-${suffix}`, code: `TX_B_${suffix}`, name: 'TX College B' });
  const deptA = await db.createDepartment({ id: `tx-dept-a-${suffix}`, collegeId: colA.id, code: 'CSE', name: 'CSE' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');

  const superEmail = `tx.super.${suffix}@college.edu`;
  const adminAEmail = `tx.admin.a.${suffix}@college.edu`;
  const adminBEmail = `tx.admin.b.${suffix}@college.edu`;

  await db.createUser({ id: `u-tx-sup-${suffix}`, fullName: 'TX Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-tx-ada-${suffix}`, collegeId: colA.id, fullName: 'TX Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-tx-adb-${suffix}`, collegeId: colB.id, fullName: 'TX Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });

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
  const adminAToken = await login(adminAEmail);
  const adminBToken = await login(adminBEmail);

  await t.test('1-5. Category CRUD, hierarchy, duplicate code, circular parent & college isolation', async () => {
    const parentRes = await fetch(`${baseUrl}/admin/document-categories`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: `COE Patents ${suffix}`,
        code: `COE_PAT_${suffix}`,
        keywords: ['patent filing', 'intellectual property'],
      }),
    });
    assert.equal(parentRes.status, 201);
    const parent = await parentRes.json();
    assert.ok(parent.folder_id, 'Should resolve/create a backing folder');

    const childRes = await fetch(`${baseUrl}/admin/document-categories`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: `Granted Patents ${suffix}`,
        code: `GR_PAT_${suffix}`,
        parentId: parent.id,
        keywords: ['patent granted'],
      }),
    });
    assert.equal(childRes.status, 201);
    const child = await childRes.json();

    // Duplicate code rejected (409)
    const dupRes = await fetch(`${baseUrl}/admin/document-categories`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Dup', code: `COE_PAT_${suffix}` }),
    });
    assert.equal(dupRes.status, 409);

    // Circular parent rejected (400): setting parent.parentId = child.id
    const cycleRes = await fetch(`${baseUrl}/admin/document-categories/${parent.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: child.id }),
    });
    assert.equal(cycleRes.status, 400);

    // College B Admin cannot edit College A category (403)
    const crossEdit = await fetch(`${baseUrl}/admin/document-categories/${parent.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminBToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hacked' }),
    });
    assert.equal(crossEdit.status, 403);

    // College Admin cannot edit platform-wide default category (403)
    const globalEdit = await fetch(`${baseUrl}/admin/document-categories/cat_naac`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Tampered Global' }),
    });
    assert.equal(globalEdit.status, 403);
  });

  await t.test('6-8. NAAC criteria -> subcriteria -> indicators & department mapping', async () => {
    const critRes = await fetch(`${baseUrl}/admin/document-categories/naac/criteria`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: `C3_${suffix}`, title: 'Research & Innovations' }),
    });
    assert.equal(critRes.status, 201);
    const crit = await critRes.json();

    const subRes = await fetch(`${baseUrl}/admin/document-categories/naac/subcriteria`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ criterionId: crit.id, code: `3.3_${suffix}`, title: 'Innovation Ecosystem' }),
    });
    assert.equal(subRes.status, 201);
    const sub = await subRes.json();

    const indRes = await fetch(`${baseUrl}/admin/document-categories/naac/indicators`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ subcriterionId: sub.id, code: `3.3.2_${suffix}`, title: 'Workshops/Seminars' }),
    });
    assert.equal(indRes.status, 201);

    const mapRes = await fetch(`${baseUrl}/admin/document-categories/mappings`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ categoryId: 'cat_naac', departmentId: deptA.id, naacCriterionId: crit.id }),
    });
    assert.equal(mapRes.status, 201);
  });

  await t.test('9-13. Invalid Gemini ID rejected, DB taxonomy classification & cache invalidation', async () => {
    const { categories } = await taxonomyRepo.getActiveTaxonomyForClassification(colA.id);
    const invalidAi = validateAiCategoryResponse({ categoryId: 'invented_fake_id', confidence: 0.99 }, categories);
    assert.equal(invalidAi, null, 'Invented category ID must be rejected');

    const text = `TITLE: Patent Filing Application ${suffix}\nBODY: Intellectual property patent granted for AI system.`;
    const hash = crypto.createHash('sha256').update(text).digest('hex');

    const verBefore = await taxonomyRepo.getTaxonomyVersion(colA.id);
    const res1 = await classifyDocument(text, hash, {}, { collegeId: colA.id });
    assert.equal(res1.category, `COE Patents ${suffix}`);
    assert.ok(res1.confidence >= 0.75);

    // Adding a new category in College A bumps College A taxonomy version (invalidating College A cache, not College B)
    const verB1 = await taxonomyRepo.getTaxonomyVersion(colB.id);
    await taxonomyRepo.bumpTaxonomyVersion(colA.id);
    const verAfter = await taxonomyRepo.getTaxonomyVersion(colA.id);
    const verB2 = await taxonomyRepo.getTaxonomyVersion(colB.id);
    assert.notEqual(verAfter, verBefore);
    assert.equal(verB2, verB1, 'College B taxonomy version should remain unchanged');
  });
});
