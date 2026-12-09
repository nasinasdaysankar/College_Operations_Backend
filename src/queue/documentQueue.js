import { EventEmitter } from 'node:events';
import { Queue, QueueEvents } from 'bullmq';
import IORedis from 'ioredis';
import { config } from '../config.js';

export const QUEUE_NAME = 'document-processing';
export const statusBus = new EventEmitter();
statusBus.setMaxListeners(100);

let connection = null;
let queue = null;
let queueEvents = null;

export function getRedisConnection() {
  if (!connection) {
    connection = new IORedis(config.redisUrl, {
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
    });
  }
  return connection;
}

export function getDocumentQueue() {
  if (!queue) {
    queue = new Queue(QUEUE_NAME, {
      connection: getRedisConnection(),
      defaultJobOptions: {
        attempts: 3,
        backoff: { type: 'exponential', delay: 1000 },
        removeOnComplete: { count: 500 },
        removeOnFail: { count: 200 },
      },
    });
  }
  return queue;
}

export function initQueueEvents() {
  if (!queueEvents) {
    queueEvents = new QueueEvents(QUEUE_NAME, { connection: getRedisConnection() });
    queueEvents.on('progress', ({ jobId, data }) => {
      statusBus.emit('status', { jobId, ...data });
    });
    queueEvents.on('failed', ({ jobId, failedReason }) => {
      statusBus.emit('status', { jobId, status: 'failed', error: failedReason });
    });
  }
  return queueEvents;
}

export async function enqueueDocumentProcessing(documentId, options = {}) {
  const q = getDocumentQueue();
  const jobId = `doc-${documentId}-${config.ocrVersion}`;
  const job = await q.add(
    'process-document',
    {
      documentId,
      enqueuedAt: Date.now(),
      ...options,
    },
    { jobId }
  );
  return job;
}

export async function getQueueMetrics() {
  const q = getDocumentQueue();
  const counts = await q.getJobCounts('waiting', 'active', 'completed', 'failed', 'delayed');
  return counts;
}

export async function closeQueue() {
  if (queueEvents) await queueEvents.close();
  if (queue) await queue.close();
  if (connection) await connection.quit();
  queueEvents = null;
  queue = null;
  connection = null;
}
