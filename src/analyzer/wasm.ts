import * as fs from 'fs';
import * as path from 'path';

export interface WasmArtifact {
  fileName: string;
  filePath: string;
  sizeBytes: number;
  sizeKb: number;
  isOptimized: boolean;
  exceedsThreshold: boolean;
  isValidWasm: boolean;
  hasDebugSymbols: boolean;
  hasSorobanSpec: boolean;
}

export interface WasmAuditResult {
  artifacts: WasmArtifact[];
  totalSizeKb: number;
  hasExceeded: boolean;
}

interface WasmSectionSummary {
  isValidWasm: boolean;
  hasDebugSymbols: boolean;
  hasSorobanSpec: boolean;
}

function readLeb128(buf: Buffer, offset: number): { value: number; nextOffset: number } | null {
  let result = 0;
  let shift = 0;
  let pos = offset;

  while (pos < buf.length && shift < 35) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
  }
  return null;
}

export function inspectWasmBinary(buf: Buffer): WasmSectionSummary {
  // Check WASM magic (\0asm) and version (1)
  if (
    buf.length < 8 ||
    buf[0] !== 0x00 ||
    buf[1] !== 0x61 ||
    buf[2] !== 0x73 ||
    buf[3] !== 0x6d ||
    buf[4] !== 0x01 ||
    buf[5] !== 0x00 ||
    buf[6] !== 0x00 ||
    buf[7] !== 0x00
  ) {
    return { isValidWasm: false, hasDebugSymbols: false, hasSorobanSpec: false };
  }

  let hasDebugSymbols = false;
  let hasSorobanSpec = false;
  let pos = 8;

  while (pos < buf.length) {
    const sectionId = buf[pos++];
    const sizeInfo = readLeb128(buf, pos);
    if (!sizeInfo) break;

    const sectionStart = sizeInfo.nextOffset;
    const sectionEnd = sectionStart + sizeInfo.value;
    if (sectionEnd > buf.length) break;

    // Custom section (ID 0) carries name length + UTF-8 name
    if (sectionId === 0) {
      const nameLenInfo = readLeb128(buf, sectionStart);
      if (nameLenInfo && nameLenInfo.nextOffset + nameLenInfo.value <= sectionEnd) {
        const name = buf
          .subarray(nameLenInfo.nextOffset, nameLenInfo.nextOffset + nameLenInfo.value)
          .toString('utf8');

        if (name === 'name' || name.startsWith('.debug_') || name.startsWith('reloc.')) {
          hasDebugSymbols = true;
        }
        if (
          name === 'contractspecv0' ||
          name === 'contractmetav0' ||
          name === 'contractenvmetav0'
        ) {
          hasSorobanSpec = true;
        }
      }
    }

    pos = sectionEnd;
  }

  return { isValidWasm: true, hasDebugSymbols, hasSorobanSpec };
}

export function findWasmFiles(dir: string, fileList: string[] = []): string[] {
  if (!fs.existsSync(dir)) {
    return fileList;
  }

  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Skip hidden directories and huge caches
      if (entry.name !== '.git' && entry.name !== 'node_modules') {
        findWasmFiles(fullPath, fileList);
      }
    } else if (entry.isFile() && entry.name.endsWith('.wasm')) {
      fileList.push(fullPath);
    }
  }
  return fileList;
}

export function analyzeWasmFiles(
  baseDir: string,
  maxWasmSizeKb: number
): WasmAuditResult {
  const wasmPaths = findWasmFiles(baseDir);
  const artifacts: WasmArtifact[] = [];

  let totalSizeKb = 0;
  let hasExceeded = false;

  for (const wPath of wasmPaths) {
    const buf = fs.readFileSync(wPath);
    const sizeBytes = buf.length;
    const sizeKb = Number((sizeBytes / 1024).toFixed(2));
    const exceedsThreshold = sizeKb > maxWasmSizeKb;

    if (exceedsThreshold) {
      hasExceeded = true;
    }
    totalSizeKb += sizeKb;

    const binary = inspectWasmBinary(buf);
    const isOptimized = binary.isValidWasm
      ? !binary.hasDebugSymbols && !wPath.includes('debug')
      : !wPath.includes('debug') && (wPath.includes('optimized') || sizeKb < 100);

    artifacts.push({
      fileName: path.basename(wPath),
      filePath: wPath,
      sizeBytes,
      sizeKb,
      isOptimized,
      exceedsThreshold,
      isValidWasm: binary.isValidWasm,
      hasDebugSymbols: binary.hasDebugSymbols,
      hasSorobanSpec: binary.hasSorobanSpec,
    });
  }

  return {
    artifacts,
    totalSizeKb: Number(totalSizeKb.toFixed(2)),
    hasExceeded,
  };
}
