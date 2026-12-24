export interface ExportableReport {
  incidentNumber: string;
  incidentTitle: string;
  incidentStatus: string;
  severity: string;
  priority: string;
  detectedAt: Date | string;
  resolvedAt: Date | string | null;
  closedAt: Date | string | null;
  resolutionSummary: string;
  rootCause: string;
  actionsTaken: string;
  remainingRisks: string;
  executiveSummary: string;
  lessonsLearned: string;
  preventiveRecommendations: string;
  timeline: Array<{ occurredAt: Date | string; type: string; message: string; actor: string }>;
  tasks: Array<{ title: string; status: string; owner: string; dueAt: Date | string | null }>;
  reportStatus: string;
  generatedAt: Date | string;
}

function asIso(value: Date | string | null): string {
  if (!value) return '';
  return typeof value === 'string' ? value : value.toISOString();
}

function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  // Prevent spreadsheet formula injection: Excel/LibreOffice execute cells that
  // start with = + - @ even when the cell is quoted.
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

export function reportToCsv(report: ExportableReport): string {
  const rows: Array<[string, string]> = [
    ['Incident', report.incidentNumber],
    ['Title', report.incidentTitle],
    ['Report status', report.reportStatus],
    ['Incident status', report.incidentStatus],
    ['Severity', report.severity],
    ['Priority', report.priority],
    ['Detected at', asIso(report.detectedAt)],
    ['Resolved at', asIso(report.resolvedAt)],
    ['Closed at', asIso(report.closedAt)],
    ['Generated at', asIso(report.generatedAt)],
    ['Executive summary', report.executiveSummary],
    ['Resolution summary', report.resolutionSummary],
    ['Root cause', report.rootCause],
    ['Actions taken', report.actionsTaken],
    ['Remaining risks', report.remainingRisks],
    ['Lessons learned', report.lessonsLearned],
    ['Preventive recommendations', report.preventiveRecommendations],
  ];
  const lines = [['Section', 'Value'], ...rows].map(([key, value]) =>
    `${csvCell(key)},${csvCell(value)}`,
  );
  lines.push('');
  lines.push('Timeline');
  lines.push(['Occurred at', 'Type', 'Actor', 'Message'].map(csvCell).join(','));
  for (const entry of report.timeline) {
    lines.push(
      [asIso(entry.occurredAt), entry.type, entry.actor, entry.message].map(csvCell).join(','),
    );
  }
  lines.push('');
  lines.push('Remediation tasks');
  lines.push(['Title', 'Status', 'Owner', 'Due at'].map(csvCell).join(','));
  for (const task of report.tasks) {
    lines.push([task.title, task.status, task.owner, asIso(task.dueAt)].map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

function pdfText(value: string): string {
  return value
    .normalize('NFKD')
    .replace(/[^\x20-\x7e]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrap(text: string, width = 92): string[] {
  const output: string[] = [];
  for (const paragraph of text.split(/\r?\n/)) {
    if (!paragraph.trim()) {
      output.push('');
      continue;
    }
    let line = '';
    for (const word of paragraph.split(/\s+/)) {
      if ((line + ' ' + word).trim().length > width) {
        output.push(line.trim());
        line = word;
      } else {
        line = `${line} ${word}`;
      }
    }
    if (line.trim()) output.push(line.trim());
  }
  return output;
}

/** Small dependency-free PDF writer for post-incident report export. */
export function reportToPdf(report: ExportableReport): Buffer {
  const lines: Array<{ text: string; heading?: boolean }> = [];
  const push = (text: string, heading = false) => {
    for (const line of wrap(text)) lines.push({ text: line, heading });
  };
  push(`Post-Incident Report ${report.incidentNumber}`, true);
  push(report.incidentTitle);
  push('');
  push('Overview', true);
  push(
    `Status: ${report.incidentStatus}   Severity: ${report.severity}   Priority: ${report.priority}   Report: ${report.reportStatus}`,
  );
  push(`Detected: ${asIso(report.detectedAt)}   Resolved: ${asIso(report.resolvedAt)}   Closed: ${asIso(report.closedAt)}`);
  push(`Generated: ${asIso(report.generatedAt)}`);
  push('');
  const section = (title: string, value: string) => {
    if (!value.trim()) return;
    push(title, true);
    push(value);
    push('');
  };
  section('Executive summary', report.executiveSummary);
  section('Resolution summary', report.resolutionSummary);
  section('Root cause', report.rootCause);
  section('Actions taken', report.actionsTaken);
  section('Remaining risks', report.remainingRisks);
  section('Lessons learned', report.lessonsLearned);
  section('Preventive recommendations', report.preventiveRecommendations);
  section(
    'Remediation tasks',
    report.tasks
      .map(
        (task) =>
          `- ${task.title} [${task.status}] owner ${task.owner || 'unassigned'} due ${asIso(task.dueAt) || 'none'}`,
      )
      .join('\n'),
  );
  section(
    'Timeline',
    report.timeline
      .map(
        (entry) =>
          `${asIso(entry.occurredAt)} ${entry.type} ${entry.actor}: ${entry.message}`,
      )
      .join('\n'),
  );

  const perPage = 52;
  const pages: string[][] = [];
  for (let index = 0; index < lines.length; index += perPage) {
    pages.push(lines.slice(index, index + perPage).map((line) => line.text));
  }
  if (pages.length === 0) pages.push([]);

  const objects: string[] = [];
  const kids: string[] = [];
  const contentIds: number[] = [];
  const pageIds: number[] = [];
  // Object 1 catalog, 2 pages, 3 font, then page/content pairs.
  let nextId = 4;
  for (let index = 0; index < pages.length; index += 1) {
    pageIds.push(nextId);
    contentIds.push(nextId + 1);
    nextId += 2;
  }
  for (const id of pageIds) kids.push(`${id} 0 R`);

  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  objects[2] = `<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages.length} >>`;
  objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';

  pages.forEach((pageLines, index) => {
    const parts = ['BT', '/F1 11 Tf', '14 TL', '50 790 Td'];
    for (const line of pageLines) {
      parts.push(`(${pdfText(line)}) Tj`, 'T*');
    }
    parts.push('ET');
    const stream = parts.join('\n');
    objects[pageIds[index]!] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentIds[index]} 0 R >>`;
    objects[contentIds[index]!] =
      `<< /Length ${Buffer.byteLength(stream, 'latin1')} >>\nstream\n${stream}\nendstream`;
  });

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [];
  for (let id = 1; id < objects.length; id += 1) {
    offsets[id] = Buffer.byteLength(pdf, 'latin1');
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefStart = Buffer.byteLength(pdf, 'latin1');
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (let id = 1; id < objects.length; id += 1) {
    pdf += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  return Buffer.from(pdf, 'latin1');
}
