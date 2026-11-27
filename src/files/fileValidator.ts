import type { DocumentFormat, LoadedDocumentMeta } from '../types/workspace.js';

/** Maximum allowed upload size: 5 MB */
export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

export interface ValidatedFileContent {
  text: string;
  meta: LoadedDocumentMeta;
}

export class FileValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FileValidationError';
  }
}

const SUPPORTED_EXTENSIONS = new Set(['txt', 'csv']);

/**
 * Checks raw bytes for common binary magic headers (PDF, PNG, JPEG, ZIP/XLSX, ELF, PE/EXE).
 */
function hasBinaryMagicHeader(bytes: Uint8Array): boolean {
  if (bytes.length >= 4) {
    // %PDF
    if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
      return true;
    }
    // PNG
    if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
      return true;
    }
    // ZIP / DOCX / XLSX
    if (bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05)) {
      return true;
    }
    // ELF
    if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
      return true;
    }
  }
  if (bytes.length >= 3) {
    // JPEG
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
      return true;
    }
  }
  if (bytes.length >= 2) {
    // MZ (Windows PE)
    if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
      return true;
    }
  }
  return false;
}

/**
 * Checks decoded string or raw bytes for null bytes and excessive non-printable control characters.
 */
function containsBinaryControlBytes(bytes: Uint8Array): boolean {
  const sampleLimit = Math.min(bytes.length, 65_536);
  let suspiciousControls = 0;

  for (let i = 0; i < sampleLimit; i++) {
    const b = bytes[i]!;
    if (b === 0x00) {
      return true;
    }
    // Control chars other than tab (9), LF (10), VT (11), FF (12), CR (13)
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0b && b !== 0x0c && b !== 0x0d) {
      suspiciousControls += 1;
    }
  }

  return sampleLimit > 0 && suspiciousControls / sampleLimit > 0.05;
}

export function getExtensionFormat(filename: string): DocumentFormat | null {
  const dotIndex = filename.lastIndexOf('.');
  if (dotIndex <= 0 || dotIndex === filename.length - 1) {
    return null;
  }
  const ext = filename.slice(dotIndex + 1).toLowerCase();
  if (!SUPPORTED_EXTENSIONS.has(ext)) {
    return null;
  }
  return ext as DocumentFormat;
}

function readFileAsArrayBuffer(file: File): Promise<ArrayBuffer> {
  if (typeof file.arrayBuffer === 'function') {
    return file.arrayBuffer();
  }
  return new Promise<ArrayBuffer>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(reader.result);
      } else {
        reject(new FileValidationError(`Unable to read "${file.name}" as binary buffer.`));
      }
    };
    reader.onerror = () => {
      reject(new FileValidationError(`Failed to read "${file.name}".`));
    };
    reader.readAsArrayBuffer(file);
  });
}

/**
 * Validates file extension, byte size, binary signatures, UTF-8 encoding, and non-empty content.
 * Does not trust browser-reported MIME types alone.
 */
export async function validateAndReadUploadedFile(file: File): Promise<ValidatedFileContent> {
  const format = getExtensionFormat(file.name);
  if (!format) {
    throw new FileValidationError(
      `Unsupported file "${file.name}". Only .txt and .csv files are accepted.`,
    );
  }

  if (file.size === 0) {
    throw new FileValidationError(`"${file.name}" is empty (0 bytes).`);
  }

  if (file.size > MAX_UPLOAD_BYTES) {
    const mb = (file.size / (1024 * 1024)).toFixed(2);
    throw new FileValidationError(
      `"${file.name}" (${mb} MB) exceeds the 5.00 MB client-side safety limit.`,
    );
  }

  // Reject blatantly incompatible MIME types if provided, while still verifying bytes below
  const mime = file.type.toLowerCase();
  if (
    mime &&
    (mime.startsWith('image/') ||
      mime.startsWith('video/') ||
      mime.startsWith('audio/') ||
      mime === 'application/pdf' ||
      mime === 'application/zip')
  ) {
    throw new FileValidationError(
      `"${file.name}" has binary MIME type (${file.type}) and cannot be processed as text.`,
    );
  }

  const buffer = await readFileAsArrayBuffer(file);
  const bytes = new Uint8Array(buffer);

  if (hasBinaryMagicHeader(bytes) || containsBinaryControlBytes(bytes)) {
    throw new FileValidationError(
      `"${file.name}" appears to contain binary or non-text data and was rejected.`,
    );
  }

  let decodedText: string;
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    decodedText = decoder.decode(bytes);
  } catch {
    throw new FileValidationError(
      `"${file.name}" is not valid UTF-8 encoded text. Please re-save the file as UTF-8.`,
    );
  }

  // Strip optional UTF-8 BOM
  if (decodedText.startsWith('\uFEFF')) {
    decodedText = decodedText.slice(1);
  }

  if (decodedText.trim().length === 0) {
    throw new FileValidationError(`"${file.name}" contains only whitespace and no text to scan.`);
  }

  return {
    text: decodedText,
    meta: {
      filename: file.name,
      sizeBytes: file.size,
      format,
      encoding: 'UTF-8',
      isSample: false,
    },
  };
}
