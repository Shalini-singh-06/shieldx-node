import type { SecurityEventV2 } from '@shieldx/security-contracts';
import { withRetry } from './retry';

export type FetchLike = typeof fetch;

export interface ClickHouseStoreOptions {
  url: string;
  database: string;
  table: string;
  user?: string;
  password?: string;
  retentionDays: number;
  fetchImpl?: FetchLike;
  insertAttempts?: number;
  requestTimeoutMs?: number;
}

export interface ClickHouseHealth {
  driver: 'clickhouse';
  ok: boolean;
  detail: string;
}

/**
 * ClickHouse HTTP store.
 *
 * Events are appended with `JSONEachRow` into a MergeTree table partitioned by
 * day (`toYYYYMMDD`) and expired with a TTL derived from the configured
 * retention policy. The HTTP interface avoids a native client dependency and
 * keeps deployment configuration explicit.
 */
export class ClickHouseEventStore {
  private readonly fetchImpl: FetchLike;
  private schemaReady: Promise<void> | null = null;

  constructor(private readonly options: ClickHouseStoreOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  get tableName(): string {
    return `${this.options.database}.${this.options.table}`;
  }

  private get timeoutMs(): number {
    return this.options.requestTimeoutMs ?? 5_000;
  }

  private headers(): Record<string, string> {
    const headers: Record<string, string> = { 'content-type': 'text/plain' };
    if (this.options.user) {
      headers['x-clickhouse-user'] = this.options.user;
    }
    if (this.options.password) {
      headers['x-clickhouse-key'] = this.options.password;
    }
    return headers;
  }

  private async post(query: string, body = ''): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchImpl(`${this.options.url.replace(/\/$/, '')}/`, {
        method: 'POST',
        headers: this.headers(),
        body: `${query}${body ? `\n${body}` : ''}`,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async ensureSchema(): Promise<void> {
    if (!this.schemaReady) {
      this.schemaReady = this.createSchema().catch((error: unknown) => {
        this.schemaReady = null;
        throw error;
      });
    }
    return this.schemaReady;
  }

  private async createSchema(): Promise<void> {
    const retention = Math.max(1, Math.trunc(this.options.retentionDays));
    const ddl = `
CREATE TABLE IF NOT EXISTS ${this.tableName} (
  event_id UUID,
  organization_id UUID,
  website_id Nullable(UUID),
  occurred_at DateTime64(3, 'UTC'),
  received_at DateTime64(3, 'UTC'),
  request_id String,
  source_ip String,
  category LowCardinality(String),
  rule_id String,
  severity LowCardinality(String),
  action LowCardinality(String),
  gateway_id LowCardinality(String),
  method LowCardinality(String),
  path String,
  status_code UInt16,
  metadata String
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(occurred_at)
ORDER BY (organization_id, occurred_at, event_id)
TTL toDateTime(occurred_at) + INTERVAL ${retention} DAY
SETTINGS index_granularity = 8192`.trim();
    const response = await this.post(ddl);
    if (!response.ok) {
      throw new Error(`ClickHouse schema creation failed: ${await responseText(response)}`);
    }
  }

  async insert(events: SecurityEventV2[], receivedAt = new Date()): Promise<void> {
    if (events.length === 0) {
      return;
    }
    await this.ensureSchema();
    const body = events.map((event) => JSON.stringify(toClickHouseRow(event, receivedAt))).join('\n');
    await withRetry(
      async () => {
        const response = await this.post(
          `INSERT INTO ${this.tableName} FORMAT JSONEachRow`,
          body,
        );
        if (!response.ok) {
          throw new Error(`ClickHouse insert failed (${response.status}): ${await responseText(response)}`);
        }
      },
      {
        attempts: this.options.insertAttempts ?? 3,
        baseDelayMs: 200,
        maxDelayMs: 2_000,
      },
    );
  }

  async health(): Promise<ClickHouseHealth> {
    try {
      const response = await this.post('SELECT 1');
      return {
        driver: 'clickhouse',
        ok: response.ok,
        detail: response.ok ? this.tableName : await responseText(response),
      };
    } catch (error) {
      return {
        driver: 'clickhouse',
        ok: false,
        detail: error instanceof Error ? error.message : 'ClickHouse request failed',
      };
    }
  }
}

export function toClickHouseRow(event: SecurityEventV2, receivedAt: Date) {
  return {
    event_id: event.eventId,
    organization_id: event.organizationId,
    website_id: event.websiteId ?? null,
    occurred_at: new Date(event.occurredAt).toISOString().replace('T', ' ').replace('Z', ''),
    received_at: receivedAt.toISOString().replace('T', ' ').replace('Z', ''),
    request_id: event.requestId,
    source_ip: event.sourceIp,
    category: event.category,
    rule_id: event.ruleId,
    severity: event.severity,
    action: event.action,
    gateway_id: event.gatewayId,
    method: event.method ?? '',
    path: event.path ?? '',
    status_code: event.statusCode ?? 0,
    metadata: JSON.stringify(event.metadata ?? {}),
  };
}

async function responseText(response: Response): Promise<string> {
  try {
    return (await response.text()).slice(0, 500);
  } catch {
    return `HTTP ${response.status}`;
  }
}
