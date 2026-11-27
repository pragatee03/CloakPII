import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: ReactNode;
  onResetSession?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

/**
 * Isolates unexpected rendering failures without exposing sensitive document contents.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public state: ErrorBoundaryState = { hasError: false };

  public static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  public componentDidCatch(error: Error, info: ErrorInfo): void {
    // Log only non-sensitive error metadata
    console.error('PrivacyGuard UI boundary caught an error:', error.name, info.componentStack);
  }

  private handleReset = (): void => {
    this.props.onResetSession?.();
    this.setState({ hasError: false });
  };

  public render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="mx-auto my-10 max-w-xl rounded-2xl border border-rose-500/40 bg-[#0b1220] p-6 text-slate-100 shadow-xl"
        >
          <div className="flex items-center gap-2.5 text-rose-300">
            <AlertTriangle className="h-5 w-5" aria-hidden="true" />
            <h1 className="text-lg font-semibold">Workspace Recovery Mode</h1>
          </div>
          <p className="mt-2 text-sm text-slate-300">
            An unexpected rendering error occurred. Your document was processed strictly in browser
            memory and no data was transmitted externally.
          </p>
          <button
            type="button"
            onClick={this.handleReset}
            className="mt-4 inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            <span>Reset Session &amp; Recover</span>
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
