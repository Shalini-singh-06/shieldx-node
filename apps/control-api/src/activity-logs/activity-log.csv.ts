import type { ActivityAction, EventSeverity } from '@shieldx/database';

/**
 * Column order is part of the client-facing contract. Do not reorder or rename
 * these without updating the export documentation and the export test.
 */
export const ACTIVITY_CSV_HEADERS = [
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
] as const;

export interface ActivityCsvRow {
  requestAt: Date;
  website: { name: string; domain: string } | null;
  requestId: string;
  eventId: string | null;
  sourceIp: string | null;
  method: string;
  path: string;
  statusCode: number | null;
  action: ActivityAction;
  actionReason: string | null;
  responseAt: Date | null;
  durationMs: number | null;
  respondingService: string | null;
  severity: EventSeverity | null;
  dataSource: string;
}

const ACTION_LABELS: Record<ActivityAction, string> = {
  ALLOWED: 'Allowed',
  BLOCKED: 'Blocked',
  CHALLENGED: 'Challenged',
  LOGGED: 'Logged',
  REPORTED: 'Reported',
  UNKNOWN: 'Unknown',
};

const SEVERITY_LABELS: Record<EventSeverity, string> = {
  INFO: 'Info',
  LOW: 'Low',
  MEDIUM: 'Medium',
  HIGH: 'High',
  CRITICAL: 'Critical',
};

/**
 * Spreadsheet programs execute a cell that starts with `=`, `+`, `-`, `@`, a
 * tab or a carriage return. Prefixing such values with an apostrophe keeps the
 * original text visible while preventing formula execution on open.
 */
function guardFormula(value: string): string {
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
}

function csvCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '';
  const text = guardFormula(String(value));
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function websiteLabel(row: ActivityCsvRow): string {
  if (!row.website) return '';
  if (row.website.domain) return `${row.website.name} (${row.website.domain})`;
  return row.website.name;
}

/**
 * Builds a UTF-8 CSV export. Empty cells mean the source did not report the
 * value; nothing is inferred from the status code. Timestamps are ISO 8601 UTC
 * so the file is unambiguous regardless of the reader's locale.
 */
export function buildActivityCsv(rows: ActivityCsvRow[]): string {
  const lines: string[] = [ACTIVITY_CSV_HEADERS.map((header) => csvCell(header)).join(',')];
  for (const row of rows) {
    lines.push(
      [
        csvCell(row.requestAt.toISOString()),
        csvCell(websiteLabel(row)),
        csvCell(row.requestId),
        csvCell(row.eventId),
        csvCell(row.sourceIp),
        csvCell(row.method ? row.method.toUpperCase() : ''),
        csvCell(row.path),
        csvCell(row.statusCode),
        csvCell(ACTION_LABELS[row.action] ?? row.action),
        csvCell(row.actionReason),
        csvCell(row.responseAt ? row.responseAt.toISOString() : null),
        csvCell(row.durationMs),
        csvCell(row.respondingService),
        csvCell(row.severity ? SEVERITY_LABELS[row.severity] : null),
        csvCell(row.dataSource),
      ].join(','),
    );
  }
  // Excel on Windows needs the BOM to detect UTF-8 without an import step.
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}
