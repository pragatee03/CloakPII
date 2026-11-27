import { memo, useMemo, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import {
  AlertTriangle,
  FileCode2,
  FileText,
  Info,
  KeyRound,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { countWords } from '../files/txtProcessor.js';
import type {
  DocumentFormat,
  DocumentLifecycleStatus,
  LoadedDocumentMeta,
} from '../types/workspace.js';

interface InputWorkspaceProps {
  rawText: string;
  documentMeta: LoadedDocumentMeta;
  lifecycleStatus: DocumentLifecycleStatus;
  errorMessage: string | null;
  onChangeText: (value: string) => void;
  onChangeFormat: (format: DocumentFormat) => void;
  onUploadFile: (file: File) => void;
  onLoadSample: () => void;
  onClearDocument: () => void;
  onResetPseudonyms: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const LIFECYCLE_BADGE: Record<
  DocumentLifecycleStatus,
  { label: string; className: string }
> = {
  EMPTY: {
    label: 'EMPTY',
    className: 'border-slate-700 bg-slate-900 text-slate-300',
  },
  LOADING: {
    label: 'LOADING',
    className: 'border-blue-500/40 bg-blue-950/60 text-blue-200',
  },
  READY: {
    label: 'READY',
    className: 'border-cyan-500/40 bg-cyan-950/60 text-cyan-200',
  },
  SCANNING: {
    label: 'SCANNING',
    className: 'border-amber-500/40 bg-amber-950/60 text-amber-200',
  },
  SANITIZED: {
    label: 'SANITIZED',
    className: 'border-emerald-500/40 bg-emerald-950/60 text-emerald-200',
  },
  ERROR: {
    label: 'ERROR',
    className: 'border-rose-500/40 bg-rose-950/60 text-rose-200',
  },
};

export const InputWorkspace = memo(function InputWorkspace({
  rawText,
  documentMeta,
  lifecycleStatus,
  errorMessage,
  onChangeText,
  onChangeFormat,
  onUploadFile,
  onLoadSample,
  onClearDocument,
  onResetPseudonyms,
}: InputWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [confirmingClear, setConfirmingClear] = useState(false);

  const charCount = rawText.length;
  const wordCount = useMemo(() => countWords(rawText), [rawText]);
  const statusInfo = LIFECYCLE_BADGE[lifecycleStatus];

  const handleFileSelection = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      setConfirmingClear(false);
      onUploadFile(file);
    }
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      setConfirmingClear(false);
      onUploadFile(file);
    }
  };

  const handleClearClick = () => {
    if (rawText.trim().length === 0) {
      onClearDocument();
      setConfirmingClear(false);
      return;
    }
    setConfirmingClear(true);
  };

  const handleConfirmClear = () => {
    setConfirmingClear(false);
    onClearDocument();
  };

  return (
    <section
      aria-labelledby="input-workspace-heading"
      className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-xl shadow-black/30"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 id="input-workspace-heading" className="text-lg font-semibold text-white">
              Document Input Workspace
            </h1>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${statusInfo.className}`}
            >
              {statusInfo.label}
            </span>
            {documentMeta.isSample && (
              <span className="rounded-full border border-cyan-500/40 bg-cyan-950/60 px-2.5 py-0.5 text-[11px] font-medium text-cyan-200">
                Fictional Synthetic Sample
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Paste raw text or upload UTF-8 <code className="text-cyan-300">.txt</code> /{' '}
            <code className="text-cyan-300">.csv</code> files (max 5.00 MB). Nothing leaves your
            browser.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setConfirmingClear(false);
              onLoadSample();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25"
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Load Sample Data</span>
          </button>

          <button
            type="button"
            onClick={onResetPseudonyms}
            title="Reset in-memory pseudonymization map and counters for the active session"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            <KeyRound className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
            <span>Reset Pseudonyms</span>
          </button>

          {!confirmingClear ? (
            <button
              type="button"
              onClick={handleClearClick}
              disabled={rawText.length === 0 && lifecycleStatus === 'EMPTY'}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-rose-500/50 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Clear Document</span>
            </button>
          ) : (
            <div
              role="alertdialog"
              aria-label="Confirm clearing document and session state"
              className="inline-flex items-center gap-2 rounded-lg border border-rose-500/50 bg-rose-950/50 px-2.5 py-1"
            >
              <span className="text-xs text-rose-200">Purge text &amp; session map?</span>
              <button
                type="button"
                onClick={handleConfirmClear}
                className="rounded bg-rose-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-rose-500"
              >
                Confirm Clear
              </button>
              <button
                type="button"
                onClick={() => setConfirmingClear(false)}
                className="rounded border border-slate-600 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </div>

      {lifecycleStatus === 'EMPTY' && !errorMessage && (
        <div className="mt-4 flex items-start gap-3 rounded-xl border border-cyan-800/50 bg-cyan-950/25 px-4 py-3 text-xs text-cyan-100">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
          <div>
            <p className="font-medium text-cyan-200">Getting started with Cloak-PII</p>
            <p className="mt-0.5 text-slate-300">
              Paste unstructured text or CSV data below, drag and drop a <code>.txt</code> or{' '}
              <code>.csv</code> file, or click <strong>Load Sample Data</strong> to inspect how
              Cloak-PII detects, validates, and masks PII locally.
            </p>
          </div>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="mt-4 flex items-start gap-3 rounded-xl border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-sm text-rose-100"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
          <div>
            <p className="font-semibold text-rose-200">Input Validation Error</p>
            <p className="mt-0.5 text-xs text-rose-100/90">{errorMessage}</p>
          </div>
        </div>
      )}

      <div className="mt-4 grid gap-4 lg:grid-cols-[1fr_280px]">
        <div>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="document-editor" className="text-xs font-medium text-slate-300">
              Source Document Text
            </label>
            <div className="flex items-center gap-2">
              <span className="text-[11px] text-slate-400">Parse mode:</span>
              <div
                role="group"
                aria-label="Document parsing format"
                className="inline-flex rounded-lg border border-slate-700 bg-slate-900 p-0.5"
              >
                <button
                  type="button"
                  onClick={() => onChangeFormat('txt')}
                  aria-pressed={documentMeta.format === 'txt'}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    documentMeta.format === 'txt'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  TXT
                </button>
                <button
                  type="button"
                  onClick={() => onChangeFormat('csv')}
                  aria-pressed={documentMeta.format === 'csv'}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    documentMeta.format === 'csv'
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  CSV (RFC-4180)
                </button>
              </div>
            </div>
          </div>

          <textarea
            id="document-editor"
            value={rawText}
            onChange={(e) => onChangeText(e.target.value)}
            rows={8}
            spellCheck={false}
            placeholder="Paste raw text, logs, support tickets, or CSV records here..."
            className="w-full rounded-xl border border-slate-700/90 bg-[#060b14] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder-slate-400 transition-colors focus:border-cyan-500 focus:outline-none"
          />

          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-3">
              <span>
                Characters: <strong className="text-slate-200">{charCount.toLocaleString()}</strong>
              </span>
              <span>
                Words: <strong className="text-slate-200">{wordCount.toLocaleString()}</strong>
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1">
                {documentMeta.format === 'csv' ? (
                  <FileCode2 className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                ) : (
                  <FileText className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                )}
                <strong className="text-slate-200">{documentMeta.filename}</strong>
              </span>
              <span>Size: {formatBytes(documentMeta.sizeBytes)}</span>
              <span>Encoding: {documentMeta.encoding}</span>
            </div>
          </div>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-5 text-center transition-colors ${
            isDragging
              ? 'border-cyan-400 bg-cyan-950/30'
              : 'border-slate-700/80 bg-[#070d19] hover:border-slate-600'
          }`}
        >
          <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-slate-700 bg-slate-900">
            <Upload className="h-5 w-5 text-cyan-300" aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-slate-200">Drag &amp; drop file</p>
          <p className="mt-1 text-xs text-slate-400">
            Supports UTF-8 <code>.txt</code> and <code>.csv</code> up to 5 MB. Binary files are
            rejected.
          </p>
          <input
            ref={fileInputRef}
            id="file-upload-input"
            type="file"
            accept=".txt,.csv,text/plain,text/csv"
            onChange={handleFileSelection}
            className="sr-only"
            aria-label="Upload TXT or CSV file"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="mt-4 rounded-lg border border-slate-600 bg-slate-800 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:border-cyan-400 hover:bg-slate-700"
          >
            Browse Files
          </button>
        </div>
      </div>
    </section>
  );
});
