import { useCallback, useEffect, useRef, useState } from 'react';
import { buildTxtAuthoritativeResult } from '../analysis/analyzer.js';
import { detectPii } from '../detection/detectors.js';
import type { WorkerScanRequest, WorkerScanResponse } from '../detection/piiWorker.js';
import {
  buildCsvAuthoritativeResult,
  scanCsvDocument,
  type CsvScanCache,
} from '../files/csvProcessor.js';
import {
  buildAggregateAuditReport,
  buildSafeExportFilename,
  triggerSanitizedDownload,
} from '../files/exporter.js';
import { validateAndReadUploadedFile } from '../files/fileValidator.js';
import { Pseudonymizer } from '../pseudonymization/pseudonymizer.js';
import type { DetectionResult, PiiCategory, RedactionMode } from '../types/pii.js';
import type {
  AuthoritativeAnalysisResult,
  DocumentFormat,
  DocumentLifecycleStatus,
  LoadedDocumentMeta,
  ProcessingLogEntry,
} from '../types/workspace.js';
import { computeUtf8ByteLength } from '../utils/limits.js';
import { SYNTHETIC_SAMPLE_FILENAME, SYNTHETIC_SAMPLE_TEXT } from '../utils/sampleData.js';

const WORKER_THRESHOLD_CHARS = 25_000;
const DEBOUNCE_EDIT_MS = 160;

const DEFAULT_META: LoadedDocumentMeta = {
  filename: 'pasted_document.txt',
  sizeBytes: 0,
  format: 'txt',
  encoding: 'UTF-8',
  isSample: false,
};

function makeLogId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function nowTimeString(): string {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

export interface PrivacyGuardNotice {
  type: 'success' | 'error' | 'info';
  message: string;
}

export function usePrivacyGuard() {
  const [rawText, setRawText] = useState<string>('');
  const [documentMeta, setDocumentMeta] = useState<LoadedDocumentMeta>(DEFAULT_META);
  const [redactionMode, setRedactionMode] = useState<RedactionMode>('FULL_MASK');
  const [lifecycleStatus, setLifecycleStatus] = useState<DocumentLifecycleStatus>('EMPTY');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AuthoritativeAnalysisResult | null>(null);
  const [selectedDetectionId, setSelectedDetectionId] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<PiiCategory | 'ALL'>('ALL');
  const [processingLogs, setProcessingLogs] = useState<ProcessingLogEntry[]>([]);
  const [notice, setNotice] = useState<PrivacyGuardNotice | null>(null);
  const [announcement, setAnnouncement] = useState<string>('');

  const pseudonymizerRef = useRef<Pseudonymizer>(new Pseudonymizer());
  const cachedTxtDetectionRef = useRef<{ text: string; detection: DetectionResult } | null>(null);
  const cachedCsvScanRef = useRef<{ text: string; scanCache: CsvScanCache } | null>(null);
  const requestIdRef = useRef<number>(0);
  const debounceTimerRef = useRef<number | null>(null);
  const workerRef = useRef<Worker | null>(null);
  const workerJobRef = useRef<{
    requestId: number;
    text: string;
    fallbackSync: () => void;
  } | null>(null);
  const redactionModeRef = useRef<RedactionMode>(redactionMode);
  redactionModeRef.current = redactionMode;

  const appendLog = useCallback(
    (
      event: ProcessingLogEntry['event'],
      description: string,
      aggregateCounts?: Record<string, number | string>,
    ) => {
      setProcessingLogs((prev) => [
        {
          id: makeLogId(),
          timestamp: nowTimeString(),
          event,
          description,
          aggregateCounts,
        },
        ...prev.slice(0, 99),
      ]);
    },
    [],
  );

  const cancelPendingAsync = useCallback(() => {
    requestIdRef.current += 1;
    workerJobRef.current = null;
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  const commitAuthoritativeResult = useCallback(
    (result: AuthoritativeAnalysisResult, logPipeline: boolean) => {
      setAnalysis(result);
      setLifecycleStatus('SANITIZED');
      setErrorMessage(null);
      setSelectedDetectionId((prev) =>
        prev && result.detections.some((d) => d.id === prev) ? prev : null,
      );

      if (logPipeline) {
        const validated =
          result.stats.byValidationStatus.CHECKSUM_VALID +
          result.stats.byValidationStatus.SYNTAX_VALID;
        appendLog('DETECTION_COMPLETED', 'Local pattern scanning finished.', {
          matches: result.stats.totalMatches,
          chars: result.stats.inputLength,
        });
        appendLog('VALIDATION_COMPLETED', 'Category validators & overlap resolution finished.', {
          validated,
          formatCandidates: result.stats.byValidationStatus.FORMAT_VALID,
          rejected: result.stats.rejectedCandidateCount,
        });
        appendLog('SANITIZATION_COMPLETED', `Sanitized output generated (${result.mode}).`, {
          redacted: result.detections.length,
          durationMs: result.stats.durationMs,
        });
      }

      setAnnouncement(
        `Scan complete: ${result.stats.totalMatches} entities detected and sanitized in ${result.stats.durationMs} milliseconds.`,
      );
    },
    [appendLog],
  );

  const getOrCreateWorker = useCallback((): Worker | null => {
    if (typeof Worker === 'undefined') {
      return null;
    }
    if (!workerRef.current) {
      try {
        const worker = new Worker(new URL('../detection/piiWorker.ts', import.meta.url), {
          type: 'module',
        });

        worker.onmessage = (event: MessageEvent<WorkerScanResponse>) => {
          const job = workerJobRef.current;
          if (!job || event.data.requestId !== job.requestId) return;
          workerJobRef.current = null;

          if (job.requestId !== requestIdRef.current) return;

          if (event.data.error) {
            cachedTxtDetectionRef.current = null;
            cachedCsvScanRef.current = null;
            setAnalysis(null);
            setLifecycleStatus('ERROR');
            setErrorMessage(event.data.error);
            appendLog('ERROR', event.data.error);
            setAnnouncement(`Error: ${event.data.error}`);
            return;
          }

          if (event.data.kind === 'TXT' && event.data.result) {
            cachedCsvScanRef.current = null;
            cachedTxtDetectionRef.current = { text: job.text, detection: event.data.result };
            const result = buildTxtAuthoritativeResult(
              job.text,
              redactionModeRef.current,
              event.data.result,
              pseudonymizerRef.current,
            );
            commitAuthoritativeResult(result, true);
            return;
          }

          if (event.data.kind === 'CSV' && event.data.csvCache) {
            cachedTxtDetectionRef.current = null;
            cachedCsvScanRef.current = { text: job.text, scanCache: event.data.csvCache };
            const result = buildCsvAuthoritativeResult(
              event.data.csvCache,
              redactionModeRef.current,
              pseudonymizerRef.current,
            );
            commitAuthoritativeResult(result, true);
            return;
          }

          const fallbackMsg = 'Web Worker scan returned an empty payload.';
          setAnalysis(null);
          setLifecycleStatus('ERROR');
          setErrorMessage(fallbackMsg);
          appendLog('ERROR', fallbackMsg);
        };

        worker.onerror = () => {
          const job = workerJobRef.current;
          workerJobRef.current = null;
          if (job && job.requestId === requestIdRef.current) {
            job.fallbackSync();
          }
        };

        workerRef.current = worker;
      } catch {
        return null;
      }
    }
    return workerRef.current;
  }, [appendLog, commitAuthoritativeResult]);

  useEffect(() => {
    return () => {
      cancelPendingAsync();
      if (workerRef.current) {
        workerRef.current.terminate();
        workerRef.current = null;
      }
    };
  }, [cancelPendingAsync]);

  const runAnalysis = useCallback(
    (text: string, format: DocumentFormat, mode: RedactionMode, forceSync = false) => {
      cancelPendingAsync();

      if (text.trim().length === 0) {
        cachedTxtDetectionRef.current = null;
        cachedCsvScanRef.current = null;
        setAnalysis(null);
        setSelectedDetectionId(null);
        setErrorMessage(null);
        setLifecycleStatus('EMPTY');
        return;
      }

      const activeRequestId = ++requestIdRef.current;
      setLifecycleStatus('SCANNING');
      setErrorMessage(null);
      appendLog('SCAN_STARTED', `Scanning ${format.toUpperCase()} document in browser memory.`, {
        chars: text.length,
      });

      const executeSync = () => {
        if (activeRequestId !== requestIdRef.current) return;
        try {
          if (format === 'txt') {
            cachedCsvScanRef.current = null;
            const detection = detectPii(text);
            if (activeRequestId !== requestIdRef.current) return;
            cachedTxtDetectionRef.current = { text, detection };
            const result = buildTxtAuthoritativeResult(
              text,
              mode,
              detection,
              pseudonymizerRef.current,
            );
            commitAuthoritativeResult(result, true);
          } else {
            cachedTxtDetectionRef.current = null;
            const scanCache = scanCsvDocument(text);
            if (activeRequestId !== requestIdRef.current) return;
            cachedCsvScanRef.current = { text, scanCache };
            const result = buildCsvAuthoritativeResult(scanCache, mode, pseudonymizerRef.current);
            commitAuthoritativeResult(result, true);
          }
        } catch (err) {
          if (activeRequestId !== requestIdRef.current) return;
          const message = err instanceof Error ? err.message : 'Document analysis failed.';
          cachedTxtDetectionRef.current = null;
          cachedCsvScanRef.current = null;
          setAnalysis(null);
          setLifecycleStatus('ERROR');
          setErrorMessage(message);
          appendLog('ERROR', message);
          setAnnouncement(`Error: ${message}`);
        }
      };

      // Use Web Worker for large TXT or CSV documents when Worker API is available
      if (!forceSync && text.length >= WORKER_THRESHOLD_CHARS) {
        const worker = getOrCreateWorker();
        if (worker) {
          workerJobRef.current = {
            requestId: activeRequestId,
            text,
            fallbackSync: executeSync,
          };
          const payload: WorkerScanRequest = {
            requestId: activeRequestId,
            kind: format === 'csv' ? 'CSV' : 'TXT',
            text,
          };
          worker.postMessage(payload);
          return;
        }
      }

      executeSync();
    },
    [appendLog, cancelPendingAsync, commitAuthoritativeResult, getOrCreateWorker],
  );

  const updateRawText = useCallback(
    (nextText: string) => {
      setRawText(nextText);
      setNotice(null);
      const byteSize = computeUtf8ByteLength(nextText);
      const nextMeta: LoadedDocumentMeta = {
        ...documentMeta,
        sizeBytes: byteSize,
        isSample: false,
      };
      setDocumentMeta(nextMeta);

      if (nextText.trim().length === 0) {
        cancelPendingAsync();
        cachedTxtDetectionRef.current = null;
        cachedCsvScanRef.current = null;
        setAnalysis(null);
        setSelectedDetectionId(null);
        setErrorMessage(null);
        setLifecycleStatus('EMPTY');
        return;
      }

      setLifecycleStatus('READY');
      cancelPendingAsync();
      debounceTimerRef.current = window.setTimeout(() => {
        runAnalysis(nextText, nextMeta.format, redactionModeRef.current);
      }, DEBOUNCE_EDIT_MS);
    },
    [cancelPendingAsync, documentMeta, runAnalysis],
  );

  const loadSampleDocument = useCallback(() => {
    cancelPendingAsync();
    pseudonymizerRef.current.reset();
    cachedTxtDetectionRef.current = null;
    cachedCsvScanRef.current = null;
    setSelectedDetectionId(null);
    setCategoryFilter('ALL');
    setNotice({
      type: 'info',
      message: 'Loaded synthetic fictional sample document. Session pseudonym mappings reset.',
    });

    const sizeBytes = computeUtf8ByteLength(SYNTHETIC_SAMPLE_TEXT);
    const sampleMeta: LoadedDocumentMeta = {
      filename: SYNTHETIC_SAMPLE_FILENAME,
      sizeBytes,
      format: 'txt',
      encoding: 'UTF-8',
      isSample: true,
    };

    setRawText(SYNTHETIC_SAMPLE_TEXT);
    setDocumentMeta(sampleMeta);
    setLifecycleStatus('LOADING');
    appendLog('DOCUMENT_LOADED', `Loaded synthetic sample (${SYNTHETIC_SAMPLE_FILENAME}).`, {
      bytes: sizeBytes,
    });

    runAnalysis(SYNTHETIC_SAMPLE_TEXT, 'txt', redactionModeRef.current, true);
  }, [appendLog, cancelPendingAsync, runAnalysis]);

  const loadUploadedFile = useCallback(
    async (file: File) => {
      cancelPendingAsync();
      const uploadRequestId = requestIdRef.current;
      setLifecycleStatus('LOADING');
      setErrorMessage(null);
      setNotice(null);

      try {
        const validated = await validateAndReadUploadedFile(file);
        if (uploadRequestId !== requestIdRef.current) {
          return;
        }
        pseudonymizerRef.current.reset();
        cachedTxtDetectionRef.current = null;
        cachedCsvScanRef.current = null;
        setSelectedDetectionId(null);
        setCategoryFilter('ALL');
        setRawText(validated.text);
        setDocumentMeta(validated.meta);

        appendLog('DOCUMENT_LOADED', `Loaded ${validated.meta.format.toUpperCase()} file.`, {
          bytes: validated.meta.sizeBytes,
        });

        runAnalysis(validated.text, validated.meta.format, redactionModeRef.current, false);
        setNotice({
          type: 'success',
          message: `Loaded "${validated.meta.filename}" (${validated.meta.format.toUpperCase()}) locally.`,
        });
      } catch (err) {
        if (uploadRequestId !== requestIdRef.current) {
          return;
        }
        const message = err instanceof Error ? err.message : 'Unable to read uploaded file.';
        setLifecycleStatus('ERROR');
        setErrorMessage(message);
        setAnalysis(null);
        appendLog('ERROR', message);
        setAnnouncement(`Upload error: ${message}`);
      }
    },
    [appendLog, cancelPendingAsync, runAnalysis],
  );

  const changeRedactionMode = useCallback(
    (nextMode: RedactionMode) => {
      if (nextMode === redactionModeRef.current) return;
      setRedactionMode(nextMode);
      redactionModeRef.current = nextMode;
      appendLog('MODE_CHANGED', `Redaction mode changed to ${nextMode}.`);

      if (rawText.trim().length === 0) {
        return;
      }

      // Immediately regenerate sanitized output using authoritative detections (no stale offsets)
      try {
        if (documentMeta.format === 'txt' && cachedTxtDetectionRef.current?.text === rawText) {
          const regenerated = buildTxtAuthoritativeResult(
            rawText,
            nextMode,
            cachedTxtDetectionRef.current.detection,
            pseudonymizerRef.current,
          );
          setAnalysis(regenerated);
          setLifecycleStatus('SANITIZED');
          appendLog('SANITIZATION_COMPLETED', `Regenerated sanitized view (${nextMode}).`, {
            redacted: regenerated.detections.length,
          });
        } else if (
          documentMeta.format === 'csv' &&
          cachedCsvScanRef.current?.text === rawText
        ) {
          const regenerated = buildCsvAuthoritativeResult(
            cachedCsvScanRef.current.scanCache,
            nextMode,
            pseudonymizerRef.current,
          );
          setAnalysis(regenerated);
          setLifecycleStatus('SANITIZED');
          appendLog('SANITIZATION_COMPLETED', `Regenerated sanitized view (${nextMode}).`, {
            redacted: regenerated.detections.length,
          });
        } else {
          runAnalysis(rawText, documentMeta.format, nextMode, true);
        }
        setAnnouncement(`Redaction mode updated to ${nextMode.replace('_', ' ').toLowerCase()}.`);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to regenerate sanitized text.';
        setLifecycleStatus('ERROR');
        setErrorMessage(message);
      }
    },
    [appendLog, documentMeta.format, rawText, runAnalysis],
  );

  const changeDocumentFormat = useCallback(
    (nextFormat: DocumentFormat) => {
      if (nextFormat === documentMeta.format) return;
      setDocumentMeta((prev) => ({ ...prev, format: nextFormat }));
      if (rawText.trim().length > 0) {
        runAnalysis(rawText, nextFormat, redactionModeRef.current, true);
      }
    },
    [documentMeta.format, rawText, runAnalysis],
  );

  const clearDocument = useCallback(() => {
    cancelPendingAsync();
    pseudonymizerRef.current.reset();
    cachedTxtDetectionRef.current = null;
    cachedCsvScanRef.current = null;
    setRawText('');
    setDocumentMeta(DEFAULT_META);
    setAnalysis(null);
    setSelectedDetectionId(null);
    setCategoryFilter('ALL');
    setErrorMessage(null);
    setLifecycleStatus('EMPTY');
    setNotice({
      type: 'info',
      message: 'Document, audit state, and temporary pseudonym mappings cleared from memory.',
    });
    appendLog('SESSION_RESET', 'Document and in-memory pseudonym mappings cleared.');
    setAnnouncement('Document cleared and temporary session state reset.');
  }, [appendLog, cancelPendingAsync]);

  const resetPseudonyms = useCallback(() => {
    pseudonymizerRef.current.reset();
    appendLog('SESSION_RESET', 'Pseudonymization counter and in-memory map reset.');
    setNotice({
      type: 'info',
      message: 'Session pseudonym mappings reset.',
    });

    if (rawText.trim().length > 0 && redactionModeRef.current === 'PSEUDONYMIZE') {
      if (documentMeta.format === 'txt' && cachedTxtDetectionRef.current?.text === rawText) {
        const regenerated = buildTxtAuthoritativeResult(
          rawText,
          'PSEUDONYMIZE',
          cachedTxtDetectionRef.current.detection,
          pseudonymizerRef.current,
        );
        setAnalysis(regenerated);
      } else if (
        documentMeta.format === 'csv' &&
        cachedCsvScanRef.current?.text === rawText
      ) {
        const regenerated = buildCsvAuthoritativeResult(
          cachedCsvScanRef.current.scanCache,
          'PSEUDONYMIZE',
          pseudonymizerRef.current,
        );
        setAnalysis(regenerated);
      } else {
        runAnalysis(rawText, documentMeta.format, 'PSEUDONYMIZE', true);
      }
    }
  }, [appendLog, documentMeta.format, rawText, runAnalysis]);

  const clearLogs = useCallback(() => {
    setProcessingLogs([]);
    setAnnouncement('Processing log cleared.');
  }, []);

  const copySanitizedToClipboard = useCallback(async () => {
    if (!analysis || analysis.sanitizedText.length === 0) {
      setNotice({ type: 'error', message: 'No sanitized content available to copy.' });
      return;
    }
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(analysis.sanitizedText);
      appendLog('EXPORT_GENERATED', 'Copied sanitized output to clipboard.', {
        chars: analysis.sanitizedText.length,
      });
      setNotice({ type: 'success', message: 'Sanitized content copied to clipboard.' });
      setAnnouncement('Sanitized content copied to clipboard.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Clipboard copy failed.';
      setNotice({ type: 'error', message: msg });
    }
  }, [analysis, appendLog]);

  const downloadSanitizedFile = useCallback(
    (targetFormat: 'txt' | 'csv') => {
      if (!analysis || analysis.sanitizedText.length === 0) {
        setNotice({ type: 'error', message: 'No sanitized content available to export.' });
        return;
      }
      try {
        let exportContent = analysis.sanitizedText;
        // If user exports TXT as CSV or CSV as TXT, handle safely
        if (targetFormat === 'csv' && analysis.format === 'txt') {
          const lines = analysis.sanitizedText.split(/\r?\n/);
          exportContent = [
            'line_number,sanitized_content',
            ...lines.map((line, idx) => `${idx + 1},"${line.replace(/"/g, '""')}"`),
          ].join('\r\n');
        }

        const filename = buildSafeExportFilename(documentMeta.filename, 'sanitized', targetFormat);
        const mime = targetFormat === 'csv' ? 'text/csv' : 'text/plain';
        triggerSanitizedDownload(exportContent, filename, mime);

        appendLog('EXPORT_GENERATED', `Downloaded sanitized ${targetFormat.toUpperCase()} file.`, {
          bytes: exportContent.length,
        });
        setNotice({ type: 'success', message: `Exported "${filename}".` });
        setAnnouncement(`Downloaded ${filename}.`);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Export failed.';
        setNotice({ type: 'error', message: msg });
      }
    },
    [analysis, appendLog, documentMeta.filename],
  );

  const downloadAuditReport = useCallback(() => {
    if (!analysis) {
      setNotice({ type: 'error', message: 'Scan a document before exporting an audit report.' });
      return;
    }
    try {
      const report = buildAggregateAuditReport(analysis, documentMeta, lifecycleStatus);
      const json = JSON.stringify(report, null, 2);
      const filename = buildSafeExportFilename(documentMeta.filename, 'audit_report', 'json');
      triggerSanitizedDownload(json, filename, 'application/json');

      appendLog('EXPORT_GENERATED', 'Downloaded aggregate JSON audit report (no raw PII).', {
        detected: report.metrics.totalDetectedEntities,
      });
      setNotice({ type: 'success', message: `Exported aggregate audit report "${filename}".` });
      setAnnouncement(`Downloaded ${filename}.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Audit report export failed.';
      setNotice({ type: 'error', message: msg });
    }
  }, [analysis, appendLog, documentMeta, lifecycleStatus]);

  const downloadTxt = useCallback(() => {
    downloadSanitizedFile('txt');
  }, [downloadSanitizedFile]);

  const downloadCsv = useCallback(() => {
    downloadSanitizedFile('csv');
  }, [downloadSanitizedFile]);

  return {
    rawText,
    documentMeta,
    redactionMode,
    lifecycleStatus,
    errorMessage,
    analysis,
    selectedDetectionId,
    setSelectedDetectionId,
    categoryFilter,
    setCategoryFilter,
    processingLogs,
    notice,
    setNotice,
    announcement,
    updateRawText,
    changeDocumentFormat,
    loadSampleDocument,
    loadUploadedFile,
    changeRedactionMode,
    clearDocument,
    resetPseudonyms,
    clearLogs,
    copySanitizedToClipboard,
    downloadSanitizedFile,
    downloadTxt,
    downloadCsv,
    downloadAuditReport,
  };
}
