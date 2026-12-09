import crypto from 'node:crypto';
import { Worker } from 'bullmq';
import { config } from './config.js';
import { db, initDb } from './db/index.js';
import { classifyDocument } from './pipeline/classifier.js';
import { normalizeAndCompactText } from './pipeline/normalize.js';
import { runIntelligentOcr } from './pipeline/ocrEngine.js';
import { preprocessDocument } from './pipeline/preprocess.js';
import { matchAndRouteDocument } from './pipeline/router.js';
import { getRedisConnection, QUEUE_NAME, statusBus } from './queue/documentQueue.js';
import { NOTIFICATION_QUEUE_NAME, startNotificationWorker } from './queue/notificationQueue.js';

async function emitStage(documentId, status, extra = {}) {
  await db.updateDocument(documentId, { status, ...extra });
  statusBus.emit('status', { documentId, status, ...extra, ts: Date.now() });
}

export async function processDocumentPipeline(documentId, job = null) {
  const totalStart = performance.now();
  const doc = await db.getDocument(documentId);
  if (!doc) throw new Error(`Document ${documentId} not found`);

  // Idempotency guard: skip if already filed and not forced
  if (doc.status === 'automatically_filed' && !job?.data?.force) {
    return doc;
  }

  const startedAtIso = new Date().toISOString();
  await db.updateDocument(documentId, {
    timings: {
      jobId: job?.id ? String(job.id) : `doc-${documentId}-${config.ocrVersion}`,
      attemptsMade: (job?.attemptsMade ?? 0) + 1,
      startedAt: startedAtIso,
    },
  });

  try {
    // Stage A: Document preprocessing
    const prep = await preprocessDocument(doc);
    await db.updateDocument(documentId, {
      pageCount: prep.pageCount,
      thumbnailKey: prep.thumbnailKey,
      timings: { preprocessDurationMs: prep.preprocessDurationMs },
    });

    // Stage B: OCR text extraction
    await emitStage(documentId, 'ocr_processing');
    if (job) await job.updateProgress({ documentId, status: 'ocr_processing' });

    const ocr = await runIntelligentOcr(doc, prep.pageCount);
    await emitStage(documentId, 'ocr_completed', {
      extractedText: ocr.text,
      timings: { ocrDurationMs: ocr.ocrDurationMs, ocrMethod: ocr.method },
    });
    if (job) await job.updateProgress({ documentId, status: 'ocr_completed' });

    // Stage C: Text normalization & compact representation
    const norm = normalizeAndCompactText(ocr.text);
    await db.updateDocument(documentId, {
      compactSummary: norm.compactText,
      timings: { normalizeDurationMs: norm.normalizeDurationMs },
    });

    // Stage D: AI document classification
    await emitStage(documentId, 'ai_classification');
    if (job) await job.updateProgress({ documentId, status: 'ai_classification' });

    const classification = await classifyDocument(norm.compactText, norm.textHash, norm.entities, {
      collegeId: doc.college_id || null,
    });
    await db.updateDocument(documentId, {
      timings: {
        classificationDurationMs: classification.classificationDurationMs,
        classifierProvider: classification.provider,
        taxonomyVersion: classification.taxonomyVersion,
      },
    });

    // Stage E & F: Folder matching & automatic routing
    await emitStage(documentId, 'folder_matching');
    if (job) await job.updateProgress({ documentId, status: 'folder_matching' });

    const routed = await matchAndRouteDocument(documentId, classification, {
      scope: doc.college_id ? 'college' : 'platform',
      collegeId: doc.college_id || null,
    });
    const totalPipelineMs = Math.round(performance.now() - totalStart);
    const finalDoc = await db.updateDocument(documentId, {
      timings: { totalPipelineMs, completedAt: new Date().toISOString() },
    });

    statusBus.emit('status', {
      documentId,
      status: routed.finalStatus,
      category: finalDoc.category,
      folderId: finalDoc.folder_id,
      confidence: finalDoc.classification_confidence,
      timings: finalDoc.timings,
      ts: Date.now(),
    });
    if (job) await job.updateProgress({ documentId, status: routed.finalStatus });

    return finalDoc;
  } catch (err) {
    await emitStage(documentId, 'failed', {
      errorMessage: err.message,
      timings: { failedAt: new Date().toISOString() },
    });
    await db.logAudit({
      id: crypto.randomUUID(),
      userName: 'OCR_WORKER',
      userRole: 'Automated',
      collegeId: doc.college_id || null,
      departmentId: doc.department_id || null,
      action: 'OCR_PROCESSING_FAILED',
      entityType: 'ocr_job',
      entityId: documentId,
      result: 'FAILURE',
      details: { error: err.message },
    });
    throw err;
  }
}

export function startWorker() {
  const worker = new Worker(
    QUEUE_NAME,
    async (job) => processDocumentPipeline(job.data.documentId, job),
    {
      connection: getRedisConnection(),
      concurrency: config.workerConcurrency,
    }
  );
  return worker;
}

// Allow running as standalone worker process: `npm run worker`
if (process.argv[1]?.endsWith('worker.js')) {
  await initDb();
  const worker = startWorker();
  const notifWorker = startNotificationWorker();
  console.log(`[worker] BullMQ workers listening on "${QUEUE_NAME}" & "${NOTIFICATION_QUEUE_NAME}" (concurrency=${config.workerConcurrency})`);
  process.on('SIGINT', async () => {
    await worker.close();
    await notifWorker.close();
    process.exit(0);
  });
}
