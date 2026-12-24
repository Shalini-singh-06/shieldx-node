/**
 * Minimal, dependency-free PDF writer.
 *
 * The control plane has no PDF library in its dependency tree, and adding one
 * just for a security report download is not worth the supply-chain surface.
 * This writes a plain, text-only PDF using the built-in Helvetica font. It is
 * intentionally simple: no images, no charts, no embedded fonts. Charts are
 * represented as tab-separated text rows so the document stays a valid PDF on
 * every reader.
 */

const PAGE_WIDTH = 595; // A4 in points
const PAGE_HEIGHT = 842;
const MARGIN = 50;
const LINE_HEIGHT = 15;
const FONT_SIZE = 10;
const MAX_CHARS = 92;
const BOTTOM = PAGE_HEIGHT - MARGIN;

function escapeText(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    // The standard Helvetica encoding is WinAnsi; drop anything outside ASCII
    // to keep the byte stream predictable across readers.
    .replace(/[^\x20-\x7E]/g, '?');
}

function wrap(line: string): string[] {
  if (line.length <= MAX_CHARS) {
    return [line];
  }
  const chunks: string[] = [];
  let remaining = line;
  while (remaining.length > MAX_CHARS) {
    let cut = remaining.lastIndexOf(' ', MAX_CHARS);
    if (cut <= 0) {
      cut = MAX_CHARS;
    }
    chunks.push(remaining.slice(0, cut));
    remaining = remaining.slice(cut).trimStart();
  }
  if (remaining.length > 0) {
    chunks.push(remaining);
  }
  return chunks;
}

export interface PdfOptions {
  title: string;
  subtitle?: string;
  lines: string[];
}

export function buildPdf(options: PdfOptions): Buffer {
  const wrapped: string[] = [];
  if (options.subtitle) {
    wrapped.push(...wrap(options.subtitle));
    wrapped.push('');
  }
  for (const line of options.lines) {
    wrapped.push(...wrap(line));
  }

  const maxLinesPerPage = Math.floor((BOTTOM - MARGIN) / LINE_HEIGHT);
  const pageChunks: string[][] = [];
  for (let index = 0; index < wrapped.length; index += maxLinesPerPage) {
    pageChunks.push(wrapped.slice(index, index + maxLinesPerPage));
  }
  if (pageChunks.length === 0) {
    pageChunks.push([]);
  }

  const objects: string[] = [];
  const pageObjectNumbers: number[] = [];
  const pageCount = pageChunks.length;
  const fontObjectNumber = 3 + pageCount * 2;

  // 1: Catalog, 2: Pages.
  objects[1] = '';
  objects[2] = '';

  pageChunks.forEach((lines, pageIndex) => {
    const pageObjectNumber = 3 + pageIndex * 2;
    const contentObjectNumber = pageObjectNumber + 1;
    pageObjectNumbers.push(pageObjectNumber);

    const header = [
      `BT`,
      `/F1 ${FONT_SIZE} Tf`,
      `${LINE_HEIGHT} TL`,
      `${MARGIN} ${BOTTOM} Td`,
      `(${escapeText(options.title)}) Tj`,
      `T*`,
      `(${escapeText(
        pageIndex === 0
          ? `Generated ${new Date().toISOString()}`
          : `Page ${pageIndex + 1} of ${pageCount}`,
      )}) Tj`,
      `T*`,
    ];
    const body: string[] = [];
    for (const line of lines) {
      body.push(`(${escapeText(line)}) Tj`, 'T*');
    }
    const footer = [`ET`, `BT`, `/F1 8 Tf`, `${MARGIN} ${MARGIN - 10} Td`, `(ShieldX security report) Tj`, `ET`];
    const stream = [...header, ...body, ...footer].join('\n');
    const streamLength = Buffer.byteLength(stream, 'latin1');

    objects[pageObjectNumber] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] ` +
      `/Resources << /Font << /F1 ${fontObjectNumber} 0 R >> >> /Contents ${contentObjectNumber} 0 R >>`;
    objects[contentObjectNumber] =
      `<< /Length ${streamLength} >>\nstream\n${stream}\nendstream`;
  });

  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  objects[2] =
    `<< /Type /Pages /Count ${pageCount} /Kids [${pageObjectNumbers
      .map((number) => `${number} 0 R`)
      .join(' ')}] >>`;
  objects[fontObjectNumber] =
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';

  const totalObjects = fontObjectNumber;
  const chunks: Buffer[] = [];
  let offset = 0;
  const push = (text: string) => {
    const buffer = Buffer.from(text, 'latin1');
    chunks.push(buffer);
    offset += buffer.length;
  };

  push('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n');
  const offsets: number[] = [];
  for (let number = 1; number <= totalObjects; number += 1) {
    offsets[number] = offset;
    push(`${number} 0 obj\n${objects[number]}\nendobj\n`);
  }

  const xrefOffset = offset;
  const xrefLines = [`xref`, `0 ${totalObjects + 1}`, `0000000000 65535 f `];
  for (let number = 1; number <= totalObjects; number += 1) {
    xrefLines.push(`${String(offsets[number]).padStart(10, '0')} 00000 n `);
  }
  push(`${xrefLines.join('\n')}\n`);
  push(
    `trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );

  return Buffer.concat(chunks);
}
