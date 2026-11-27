import { detectPii } from './detectors.js';
import type { DetectionOptions, DetectionResult } from '../types/pii.js';

export interface WorkerScanRequest {
  requestId: number;
  text: string;
  options?: DetectionOptions;
}

export interface WorkerScanResponse {
  requestId: number;
  result?: DetectionResult;
  error?: string;
}

self.onmessage = (event: MessageEvent<WorkerScanRequest>) => {
  const { requestId, text, options } = event.data;
  try {
    const result = detectPii(text, options);
    const response: WorkerScanResponse = { requestId, result };
    self.postMessage(response);
  } catch (err) {
    const response: WorkerScanResponse = {
      requestId,
      error: err instanceof Error ? err.message : 'Worker scan failed.',
    };
    self.postMessage(response);
  }
};
