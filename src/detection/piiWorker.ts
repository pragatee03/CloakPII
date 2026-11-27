import { detectPii } from './detectors.js';
import { scanCsvDocument, type CsvScanCache } from '../files/csvProcessor.js';
import type { DetectionOptions, DetectionResult } from '../types/pii.js';

export type WorkerScanRequest =
  | {
      requestId: number;
      kind: 'TXT';
      text: string;
      options?: DetectionOptions;
    }
  | {
      requestId: number;
      kind: 'CSV';
      text: string;
      options?: DetectionOptions;
    };

export type WorkerScanResponse =
  | {
      requestId: number;
      kind: 'TXT';
      result?: DetectionResult;
      error?: string;
    }
  | {
      requestId: number;
      kind: 'CSV';
      csvCache?: CsvScanCache;
      error?: string;
    };

self.onmessage = (event: MessageEvent<WorkerScanRequest>) => {
  const { requestId, kind, text, options } = event.data;
  try {
    if (kind === 'CSV') {
      const csvCache = scanCsvDocument(text, options);
      const response: WorkerScanResponse = { requestId, kind: 'CSV', csvCache };
      self.postMessage(response);
    } else {
      const result = detectPii(text, options);
      const response: WorkerScanResponse = { requestId, kind: 'TXT', result };
      self.postMessage(response);
    }
  } catch (err) {
    const error = err instanceof Error ? err.message : 'Worker scan failed.';
    const response: WorkerScanResponse =
      kind === 'CSV' ? { requestId, kind: 'CSV', error } : { requestId, kind: 'TXT', error };
    self.postMessage(response);
  }
};
