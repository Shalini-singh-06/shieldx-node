import {
  IncidentNotificationChannel,
  IncidentNotificationStatus,
  Prisma,
  type DatabaseTransaction,
} from '@shieldx/database';

export interface IncidentNotificationRecipient {
  userId: string | null;
  email: string | null;
  displayName: string;
}

export interface DispatchIncidentEventInput {
  organizationId: string;
  incidentId: string;
  incidentNumber: string;
  incidentTitle: string;
  event: string;
  title: string;
  body: string;
  recipients: IncidentNotificationRecipient[];
  payload?: Prisma.InputJsonValue;
  /**
   * Optional per-action discriminator. `event` is stored in a 64-character
   * column, so callers that must notify once per action (assignment, severity
   * escalation) pass a short suffix here instead of overloading `event`.
   */
  dedupeKey?: string;
}

const CHANNEL_PROVIDERS: Record<IncidentNotificationChannel, string[]> = {
  [IncidentNotificationChannel.EMAIL]: ['smtp', 'email', 'sendgrid', 'ses'],
  [IncidentNotificationChannel.SLACK]: ['slack'],
  [IncidentNotificationChannel.TEAMS]: ['teams', 'msteams'],
  [IncidentNotificationChannel.WEBHOOK]: ['webhook', 'generic_webhook'],
};

function configTarget(config: Prisma.JsonValue, channel: IncidentNotificationChannel): string {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return '';
  }
  const record = config as Record<string, unknown>;
  if (channel === IncidentNotificationChannel.EMAIL) {
    return String(record.fromAddress ?? record.from ?? '');
  }
  return String(
    record.webhookUrl ?? record.url ?? record.channel ?? record.target ?? '',
  );
}

/**
 * Records incident notification delivery attempts.
 *
 * No real email/Slack/Teams/webhook credentials are configured in this
 * environment, so delivery is *simulated*: a healthy integration marks the
 * attempt SENT, otherwise the attempt is SKIPPED with an explicit reason. The
 * `payload.simulated` flag and `lastError` text keep that visible to operators.
 */
export async function dispatchIncidentEvent(
  tx: DatabaseTransaction,
  input: DispatchIncidentEventInput,
): Promise<{ created: boolean; notifications: number }> {
  const dedupePrefix = input.dedupeKey
    ? `${input.incidentId}:${input.dedupeKey}:`
    : `${input.incidentId}:${input.event}:`;
  const existing = await tx.incidentNotification.findFirst({
    where: {
      organizationId: input.organizationId,
      dedupeKey: { startsWith: dedupePrefix },
    },
    select: { id: true },
  });
  if (existing) {
    return { created: false, notifications: 0 };
  }

  const integrations = await tx.integration.findMany({
    where: { organizationId: input.organizationId, status: 'HEALTHY' },
    select: { provider: true, config: true },
  });

  const primaryEmail = input.recipients.find((recipient) => recipient.email)?.email ?? '';
  const payload: Prisma.InputJsonValue = {
    incidentNumber: input.incidentNumber,
    title: input.incidentTitle,
    event: input.event,
    simulated: true,
    ...(input.payload && typeof input.payload === 'object' && !Array.isArray(input.payload)
      ? (input.payload as Record<string, Prisma.InputJsonValue>)
      : {}),
  };

  let notifications = 0;
  for (const channel of Object.values(IncidentNotificationChannel)) {
    const providers = CHANNEL_PROVIDERS[channel];
    const integration = integrations.find((item) => providers.includes(item.provider));
    const recipient =
      channel === IncidentNotificationChannel.EMAIL
        ? primaryEmail
        : integration
          ? configTarget(integration.config, channel) || primaryEmail
          : primaryEmail;

    const dedupeKey = `${dedupePrefix}${channel}`;
    const sent = Boolean(integration) && (channel !== IncidentNotificationChannel.EMAIL || Boolean(recipient));
    const data = {
      organizationId: input.organizationId,
      incidentId: input.incidentId,
      channel,
      event: input.event.slice(0, 64),
      recipient: recipient.slice(0, 320),
      status: sent
        ? IncidentNotificationStatus.SENT
        : IncidentNotificationStatus.SKIPPED,
      attempts: sent ? 1 : 0,
      lastError: sent
        ? ''
        : `No healthy ${channel.toLowerCase()} integration is configured; delivery simulated as skipped`,
      dedupeKey,
      payload,
      sentAt: sent ? new Date() : null,
    };
    try {
      await tx.incidentNotification.create({ data });
      notifications += 1;
    } catch (error) {
      // Concurrent dispatch for the same event: the unique dedupe key wins.
      if (
        !(error instanceof Prisma.PrismaClientKnownRequestError) ||
        error.code !== 'P2002'
      ) {
        throw error;
      }
    }
  }

  if (input.recipients.length > 0) {
    await tx.notification.createMany({
      data: input.recipients.map((recipient) => ({
        organizationId: input.organizationId,
        userId: recipient.userId,
        type: 'incident',
        title: input.title.slice(0, 240),
        body: input.body.slice(0, 4000),
      })),
    });
  }

  return { created: true, notifications };
}

/**
 * Re-attempts notifications that previously failed. Delivery remains simulated
 * in this environment; a successful retry is recorded so the retry workflow is
 * testable end to end.
 */
export async function retryIncidentNotifications(
  tx: DatabaseTransaction,
  organizationId: string,
  ids: string[],
): Promise<{ retried: number; sent: number }> {
  const rows = await tx.incidentNotification.findMany({
    where: {
      organizationId,
      id: { in: ids },
      status: {
        in: [IncidentNotificationStatus.FAILED, IncidentNotificationStatus.SKIPPED],
      },
      attempts: { lt: 3 },
    },
  });
  let sent = 0;
  for (const row of rows) {
    const nextAttempts = row.attempts + 1;
    const canSend = nextAttempts <= 3;
    await tx.incidentNotification.update({
      where: { id: row.id },
      data: {
        attempts: nextAttempts,
        status: canSend
          ? IncidentNotificationStatus.SENT
          : IncidentNotificationStatus.FAILED,
        sentAt: canSend ? new Date() : row.sentAt,
        lastError: canSend
          ? ''
          : 'Retry budget exhausted (3 attempts); delivery is simulated in this environment',
      },
    });
    if (canSend) sent += 1;
  }
  return { retried: rows.length, sent };
}
