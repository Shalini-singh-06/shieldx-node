import { ActivityAction, EventSeverity } from '@shieldx/database';
import {
  ACTIVITY_CSV_HEADERS,
  buildActivityCsv,
  type ActivityCsvRow,
} from '../src/activity-logs/activity-log.csv';
import {
  buildActivityWhere,
  resolveActivityWindow,
} from '../src/activity-logs/activity-log.filters';
import {
  ACTIVITY_RETENTION_DEFAULT_DAYS,
  ACTIVITY_RETENTION_MAX_DAYS,
  ACTIVITY_RETENTION_MIN_DAYS,
  clampRetentionDays,
  retentionCutoff,
} from '../src/activity-logs/activity-log.retention';
import type { ActivityLogQuery } from '../src/activity-logs/dto/activity-log.dto';

const ORG = '11111111-1111-4111-8111-111111111111';
const WEBSITE = '22222222-2222-4222-8222-222222222222';
const DAY = 86_400_000;

function baseRow(overrides: Partial<ActivityCsvRow> = {}): ActivityCsvRow {
  return {
    requestAt: new Date('2026-01-02T03:04:05.000Z'),
    website: { name: 'Northwind Storefront', domain: 'storefront.example.test' },
    requestId: 'req-0001',
    eventId: '33333333-3333-4333-8333-333333333333',
    sourceIp: '203.0.113.7',
    method: 'get',
    path: '/api/orders',
    statusCode: 200,
    action: ActivityAction.ALLOWED,
    actionReason: null,
    responseAt: new Date('2026-01-02T03:04:05.120Z'),
    durationMs: 120,
    respondingService: 'shieldx-gateway',
    severity: EventSeverity.LOW,
    dataSource: 'gateway',
    ...overrides,
  };
}

function cell(rows: string[][], row: number, column: number): string {
  return rows[row]?.[column] ?? '<missing>';
}

function parseCsv(text: string): string[][] {
  // Minimal RFC 4180 parser good enough to assert the export shape.
  const body = text.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  for (let index = 0; index < body.length; index += 1) {
    const char = body[index];
    if (quoted) {
      if (char === '"' && body[index + 1] === '"') {
        cell += '"';
        index += 1;
      } else if (char === '"') {
        quoted = false;
      } else {
        cell += char;
      }
    } else if (char === '"') {
      quoted = true;
    } else if (char === ',') {
      row.push(cell);
      cell = '';
    } else if (char === '\r' && body[index + 1] === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      index += 1;
    } else {
      cell += char;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

describe('activity CSV export', () => {
  it('keeps the documented column order', () => {
    expect(ACTIVITY_CSV_HEADERS).toEqual([
      'Timestamp',
      'Website',
      'Request ID',
      'Event ID',
      'Source IP',
      'HTTP method',
      'Path',
      'Status code',
      'Action',
      'Action reason',
      'Response timestamp',
      'Duration',
      'Responding service',
      'Severity',
      'Data source',
    ]);
  });

  it('writes a BOM, CRLF endings and ISO 8601 UTC timestamps', () => {
    const csv = buildActivityCsv([baseRow()]);
    expect(csv.startsWith('\uFEFF')).toBe(true);
    expect(csv.endsWith('\r\n')).toBe(true);
    const rows = parseCsv(csv);
    expect(rows).toHaveLength(2);
    expect(cell(rows, 1, 0)).toBe('2026-01-02T03:04:05.000Z');
    expect(cell(rows, 1, 10)).toBe('2026-01-02T03:04:05.120Z');
    expect(cell(rows, 1, 5)).toBe('GET');
  });

  it('renders the website as name and domain and labels actions', () => {
    const rows = parseCsv(buildActivityCsv([baseRow()]));
    expect(cell(rows, 1, 1)).toBe('Northwind Storefront (storefront.example.test)');
    expect(cell(rows, 1, 8)).toBe('Allowed');
    expect(cell(rows, 1, 13)).toBe('Low');
    expect(cell(rows, 1, 14)).toBe('gateway');
  });

  it('leaves a cell empty when the source did not report a value', () => {
    const rows = parseCsv(
      buildActivityCsv([
        baseRow({
          website: null,
          eventId: null,
          sourceIp: null,
          statusCode: null,
          actionReason: null,
          responseAt: null,
          durationMs: null,
          respondingService: null,
          severity: null,
          action: ActivityAction.UNKNOWN,
        }),
      ]),
    );
    expect(cell(rows, 1, 1)).toBe('');
    expect(cell(rows, 1, 3)).toBe('');
    expect(cell(rows, 1, 4)).toBe('');
    expect(cell(rows, 1, 7)).toBe('');
    expect(cell(rows, 1, 9)).toBe('');
    expect(cell(rows, 1, 10)).toBe('');
    expect(cell(rows, 1, 11)).toBe('');
    expect(cell(rows, 1, 12)).toBe('');
    expect(cell(rows, 1, 13)).toBe('');
    expect(cell(rows, 1, 8)).toBe('Unknown');
  });

  it('neutralises spreadsheet formulas without losing the original text', () => {
    const rows = parseCsv(
      buildActivityCsv([
        baseRow({ actionReason: '=HYPERLINK("http://evil")' }),
        baseRow({ path: '+cmd|calc' }),
        baseRow({ requestId: '-1+1' }),
        baseRow({ sourceIp: '@SUM(A1)' }),
        baseRow({ respondingService: '\tTabbed' }),
      ]),
    );
    expect(cell(rows, 1, 9)).toBe('\'=HYPERLINK("http://evil")');
    expect(cell(rows, 2, 6)).toBe("'+cmd|calc");
    expect(cell(rows, 3, 2)).toBe("'-1+1");
    expect(cell(rows, 4, 4)).toBe("'@SUM(A1)");
    expect(cell(rows, 5, 12)).toBe("'\tTabbed");
  });

  it('quotes cells containing commas, quotes or newlines', () => {
    const csv = buildActivityCsv([
      baseRow({ actionReason: 'blocked, rule "942100"\nsecond line' }),
    ]);
    expect(csv).toContain('"blocked, rule ""942100""\nsecond line"');
    const rows = parseCsv(csv);
    expect(cell(rows, 1, 9)).toBe('blocked, rule "942100"\nsecond line');
  });

  it('still emits a header row for an empty result set', () => {
    const rows = parseCsv(buildActivityCsv([]));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toEqual([...ACTIVITY_CSV_HEADERS]);
  });
});

describe('activity filters', () => {
  const baseQuery: ActivityLogQuery = { limit: 50, offset: 0 };

  it('always scopes to the organization and the resolved window', () => {
    const now = new Date('2026-02-01T12:00:00.000Z');
    const where = buildActivityWhere(ORG, { ...baseQuery, range: '7d' }, 'UTC', now);
    expect(where.organizationId).toBe(ORG);
    expect(where.requestAt).toEqual({
      gte: new Date(now.getTime() - 7 * DAY),
      lte: now,
    });
  });

  it('maps every structured filter and keeps search case-insensitive', () => {
    const where = buildActivityWhere(
      ORG,
      {
        ...baseQuery,
        websiteId: WEBSITE,
        status: 403,
        action: ActivityAction.BLOCKED,
        severity: EventSeverity.HIGH,
        method: 'post',
        respondingService: 'shieldx-waf',
        dataSource: 'gateway',
        search: 'req-9',
      },
      'UTC',
    );
    expect(where).toMatchObject({
      organizationId: ORG,
      websiteId: WEBSITE,
      statusCode: 403,
      action: ActivityAction.BLOCKED,
      severity: EventSeverity.HIGH,
      method: { equals: 'post', mode: 'insensitive' },
      respondingService: { equals: 'shieldx-waf', mode: 'insensitive' },
      dataSource: 'gateway',
    });
    expect(Array.isArray((where as { OR?: unknown[] }).OR)).toBe(true);
  });

  it('omits filters that were not supplied', () => {
    const where = buildActivityWhere(ORG, baseQuery, 'UTC');
    expect(where).toEqual({ organizationId: ORG });
  });

  it('lets explicit from/to values override a preset', () => {
    const now = new Date('2026-02-01T12:00:00.000Z');
    const from = new Date('2026-01-05T00:00:00.000Z');
    const to = new Date('2026-01-06T00:00:00.000Z');
    const window = resolveActivityWindow({ range: '30d', from, to }, 'UTC', now);
    expect(window).toEqual({ from, to });
  });

  it('resolves the preset when no explicit dates are supplied', () => {
    const now = new Date('2026-02-01T12:00:00.000Z');
    const window = resolveActivityWindow({ range: '24h' }, 'UTC', now);
    expect(window.from).toEqual(new Date(now.getTime() - DAY));
    expect(window.to).toEqual(now);
  });
});

describe('activity retention window', () => {
  it('clamps to the supported range', () => {
    expect(clampRetentionDays(1)).toBe(ACTIVITY_RETENTION_MIN_DAYS);
    expect(clampRetentionDays(0)).toBe(ACTIVITY_RETENTION_MIN_DAYS);
    expect(clampRetentionDays(-30)).toBe(ACTIVITY_RETENTION_MIN_DAYS);
    expect(clampRetentionDays(90)).toBe(90);
    expect(clampRetentionDays(99_999)).toBe(ACTIVITY_RETENTION_MAX_DAYS);
    expect(clampRetentionDays(Number.NaN)).toBe(ACTIVITY_RETENTION_DEFAULT_DAYS);
    expect(clampRetentionDays(30.9)).toBe(30);
  });

  it('computes the cutoff from the clamped window', () => {
    const now = new Date('2026-03-01T00:00:00.000Z');
    expect(retentionCutoff(now, 30)).toEqual(new Date(now.getTime() - 30 * DAY));
    // Out-of-range values fall back to the minimum instead of deleting too much.
    expect(retentionCutoff(now, 1)).toEqual(
      new Date(now.getTime() - ACTIVITY_RETENTION_MIN_DAYS * DAY),
    );
  });
});
