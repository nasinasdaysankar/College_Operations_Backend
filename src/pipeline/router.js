import crypto from 'node:crypto';
import { db } from '../db/index.js';
import { taxonomyRepo } from '../db/taxonomyRepo.js';

const AUTO_FILE_CONFIDENCE_THRESHOLD = 0.75;

/**
 * Stage E & F: Validated Folder Matching (< 200ms) and Automatic Routing.
 * Persists immutable AI suggestion in document_classifications.
 */
export async function matchAndRouteDocument(documentId, classification, tenant = null) {
  const start = performance.now();
  const folders = await db.listFolders(tenant);

  let matchedFolder = null;
  if (classification.folderId) {
    matchedFolder = folders.find((f) => f.id === classification.folderId);
  }
  if (!matchedFolder && classification.category) {
    matchedFolder = folders.find(
      (f) => f.id !== 'all' && f.name.toLowerCase() === classification.category.toLowerCase()
    );
  }

  const isConfident = Boolean(matchedFolder && classification.confidence >= AUTO_FILE_CONFIDENCE_THRESHOLD);
  const finalStatus = isConfident ? 'automatically_filed' : 'awaiting_confirmation';
  const routingDurationMs = Math.round(performance.now() - start);

  await taxonomyRepo.saveAiClassification({
    id: crypto.randomUUID(),
    documentId,
    taxonomyVersion: classification.taxonomyVersion || 'g1',
    categoryId: classification.categoryId || null,
    categoryName: classification.category || 'Uncategorized',
    folderId: matchedFolder ? matchedFolder.id : null,
    confidence: classification.confidence ?? 0,
    reasoning: classification.reasoning || '',
    alternatives: classification.alternatives || [],
    provider: classification.provider || 'none',
  });

  const updated = await db.updateDocument(documentId, {
    folderId: matchedFolder ? matchedFolder.id : null,
    category: matchedFolder ? matchedFolder.name : classification.category,
    documentType: classification.documentType,
    classificationConfidence: classification.confidence,
    naacCriterion: classification.naacCriterion,
    status: finalStatus,
    timings: { routingDurationMs },
  });

  await db.logAudit({
    id: crypto.randomUUID(),
    userName: 'SYSTEM_PIPELINE',
    userRole: 'Automated',
    collegeId: updated.college_id || null,
    departmentId: updated.department_id || null,
    action: isConfident ? 'AUTO_FILED' : 'AWAITING_CONFIRMATION',
    entityId: documentId,
    details: {
      folderId: matchedFolder?.id || null,
      category: updated.category,
      confidence: classification.confidence,
      taxonomyVersion: classification.taxonomyVersion,
      provider: classification.provider,
    },
  });

  return {
    document: updated,
    routingDurationMs,
    finalStatus,
  };
}
