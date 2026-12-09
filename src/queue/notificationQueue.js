import crypto from 'node:crypto';
import { Queue, Worker } from 'bullmq';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { notificationsRepo, renderTemplateString } from '../db/notificationsRepo.js';
import { dispatchChannelDelivery } from '../notifications/providers.js';
import { getRedisConnection } from './documentQueue.js';

export const NOTIFICATION_QUEUE_NAME = 'notifications-delivery';

let notifQueue = null;

export function getNotificationQueue() {
  if (!notifQueue) {
    notifQueue = new Queue(NOTIFICATION_QUEUE_NAME, {
      connection: getRedisConnection(),
      defaultJobOptions: {
        attempts: 3,
        backoff: { type: 'exponential', delay: 1000 },
        removeOnComplete: { count: 500 },
        removeOnFail: { count: 200 },
      },
    });
  }
  return notifQueue;
}

export async function enqueueNotificationDispatch(notificationId, { delayMs = 0, retryFailedOnly = false } = {}) {
  const q = getNotificationQueue();
  const jobId = retryFailedOnly
    ? `notif-retry-${notificationId}-${Date.now()}`
    : `notif-dispatch-${notificationId}`;

  return q.add(
    retryFailedOnly ? 'retry-notification' : 'dispatch-notification',
    { notificationId, retryFailedOnly, enqueuedAt: Date.now() },
    {
      jobId,
      ...(delayMs > 0 ? { delay: delayMs } : {}),
    }
  );
}

export async function removeScheduledNotificationJob(notificationId) {
  const q = getNotificationQueue();
  const job = await q.getJob(`notif-dispatch-${notificationId}`);
  if (job) {
    try {
      await job.remove();
    } catch {
      // job may already be active or completed
    }
  }
}

export async function processNotificationJob({ notificationId, retryFailedOnly = false }) {
  const notif = await notificationsRepo.getNotificationById(notificationId);
  if (!notif || notif.status === 'cancelled') {
    return { skipped: true, reason: notif ? 'cancelled' : 'not_found' };
  }

  const recipients = await notificationsRepo.getNotificationRecipientsWithUsers(notificationId);
  const channels = Array.isArray(notif.channels) && notif.channels.length ? notif.channels : ['in_app'];
  const isCriticalOrSecurity = notif.notificationType === 'security' || notif.priority === 'critical';

  let anyDelivered = false;
  let anyFailed = false;

  for (const r of recipients) {
    if (retryFailedOnly && r.delivery_status !== 'failed' && r.delivery_status !== 'partially_failed') {
      if (r.delivery_status === 'delivered' || r.delivery_status === 'submitted') anyDelivered = true;
      continue;
    }

    const prefs = await notificationsRepo.getPreferences(r.user_id, r.college_id);
    const vars = {
      student_name: r.full_name,
      college_name: r.college_name || 'CollegeOps',
      department_name: r.department_name || 'General',
      academic_year: new Date().getFullYear().toString(),
      notification_date: new Date().toLocaleDateString('en-US'),
    };
    const renderedSubject = renderTemplateString(notif.title, vars, { escapeValues: false });
    const renderedBody = renderTemplateString(notif.message, vars, { escapeValues: false });
    const renderedHtml = renderTemplateString(notif.message, vars, { escapeValues: true });

    let recipientDelivered = false;
    let recipientFailed = false;

    for (const channel of channels) {
      // Check if already succeeded for this (notification, recipient, channel) — idempotency
      const alreadyDone = await notificationsRepo.hasSucceededAttempt(notificationId, r.recipient_id, channel);
      if (alreadyDone) {
        recipientDelivered = true;
        continue;
      }

      // Check user preferences (security/critical in_app cannot be opted out)
      const categoryEnabled = isCriticalOrSecurity || prefs.categoryPreferences?.[notif.notificationType] !== false;
      const channelEnabled =
        (channel === 'in_app' && (isCriticalOrSecurity || prefs.inAppEnabled)) ||
        (channel === 'email' && prefs.emailEnabled) ||
        (channel === 'sms' && prefs.smsEnabled);

      const attemptNumber = await notificationsRepo.getNextAttemptNumber(notificationId, r.recipient_id, channel);
      const idempotencyKey = `${notificationId}:${r.recipient_id}:${channel}:att_${attemptNumber}`;

      if (!categoryEnabled || !channelEnabled) {
        await notificationsRepo.recordDeliveryAttempt({
          notificationId,
          recipientId: r.recipient_id,
          channel,
          provider: channel === 'in_app' ? 'in_app_db' : channel === 'email' ? 'smtp_email' : 'sms_gateway',
          status: 'skipped',
          attemptNumber,
          idempotencyKey,
          errorCode: 'PREFERENCE_OPT_OUT',
          errorMessage: 'Recipient opted out of this channel or category',
        });
        continue;
      }

      const result = await dispatchChannelDelivery({
        channel,
        recipient: {
          recipientId: r.recipient_id,
          userId: r.user_id,
          email: r.email,
          phone: r.phone,
          fullName: r.full_name,
        },
        subject: renderedSubject,
        body: renderedBody,
        htmlBody: renderedHtml,
        metadata: { notificationId, category: notif.notificationType, priority: notif.priority },
      });

      await notificationsRepo.recordDeliveryAttempt({
        notificationId,
        recipientId: r.recipient_id,
        channel,
        provider: result.provider,
        status: result.status,
        attemptNumber,
        idempotencyKey,
        providerMessageId: result.providerMessageId || null,
        errorCode: result.errorCode || null,
        errorMessage: result.errorMessage || null,
      });

      if (result.status === 'delivered' || result.status === 'submitted') {
        recipientDelivered = true;
      } else if (result.status === 'failed' || result.status === 'unavailable') {
        recipientFailed = true;
      }
    }

    if (recipientDelivered && !recipientFailed) {
      await notificationsRepo.updateRecipientDeliveryStatus(r.recipient_id, 'delivered');
      anyDelivered = true;
    } else if (recipientDelivered && recipientFailed) {
      await notificationsRepo.updateRecipientDeliveryStatus(r.recipient_id, 'partially_failed');
      anyDelivered = true;
      anyFailed = true;
    } else if (recipientFailed) {
      await notificationsRepo.updateRecipientDeliveryStatus(r.recipient_id, 'failed');
      anyFailed = true;
    } else {
      await notificationsRepo.updateRecipientDeliveryStatus(r.recipient_id, 'skipped');
    }
  }

  let finalStatus = 'dispatched';
  if (anyDelivered && anyFailed) finalStatus = 'partially_failed';
  else if (!anyDelivered && anyFailed) finalStatus = 'failed';

  await notificationsRepo.updateNotificationStatus(notificationId, finalStatus, {
    dispatchedAt: new Date().toISOString(),
  });

  if (anyFailed) {
    await db.logAudit({
      id: crypto.randomUUID(),
      userName: 'NOTIFICATION_WORKER',
      userRole: 'Automated',
      collegeId: notif.collegeId,
      action: 'NOTIFICATION_DELIVERY_FAILED',
      entityType: 'notification',
      entityId: notificationId,
      result: 'FAILURE',
      details: { finalStatus },
    });
  }

  return { notificationId, finalStatus };
}

export function startNotificationWorker() {
  return new Worker(
    NOTIFICATION_QUEUE_NAME,
    async (job) => processNotificationJob(job.data),
    {
      connection: getRedisConnection(),
      concurrency: config.workerConcurrency,
    }
  );
}

export async function closeNotificationQueue() {
  if (notifQueue) {
    await notifQueue.close();
    notifQueue = null;
  }
}
