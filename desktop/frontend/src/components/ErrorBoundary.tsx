import { Component, ErrorInfo, ReactNode } from "react";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null, errorInfo: null };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, errorInfo: null };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("VEXAR Interface Error:", error, errorInfo);
    this.setState({ errorInfo });
  }

  handleReload = () => {
    window.location.reload();
  };

  handleReset = () => {
    try {
      const keepKeys = new Set(["vexar.theme", "vexar.fontSize", "vexar.editorSettings", "vexar_tamper_draft"]);
      for (const k of Object.keys(localStorage)) {
        if (k.startsWith("vexar.") && !keepKeys.has(k)) {
          localStorage.removeItem(k);
        }
      }
    } catch {}
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          style={{
            height: "100vh",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            background: "var(--bg, #1c1d22)",
            color: "var(--text, #f0f2f5)",
            fontFamily: "var(--font-sans, system-ui, -apple-system, sans-serif)",
            padding: 24,
          }}
        >
          <div
            style={{
              maxWidth: 600,
              width: "100%",
              background: "var(--bg-elev-1, #24262d)",
              border: "1px solid var(--border, #383c48)",
              borderRadius: "var(--radius-lg, 8px)",
              padding: 24,
              boxShadow: "0 12px 36px rgba(0,0,0,0.35)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 16 }}>
              <span style={{ fontSize: 20, color: "var(--accent, #e05d26)", fontWeight: 700 }}>!</span>
              <h2 style={{ margin: 0, fontSize: 16, fontWeight: 700 }}>
                VEXAR Interface Recovered
              </h2>
            </div>
            <p style={{ margin: "0 0 16px", color: "var(--text-dim, #9aa0ac)", fontSize: 13, lineHeight: 1.5 }}>
              A UI rendering error occurred. The application caught it to prevent a blank window.
            </p>
            {this.state.error && (
              <pre
                style={{
                  background: "var(--bg-elev-2, #16171b)",
                  border: "1px solid var(--border, #383c48)",
                  borderRadius: 4,
                  padding: 12,
                  fontSize: 11,
                  fontFamily: "var(--font-mono, ui-monospace, monospace)",
                  color: "var(--err, #ff7733)",
                  overflowX: "auto",
                  maxHeight: 180,
                  margin: "0 0 16px",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-all",
                }}
              >
                {this.state.error.toString()}
                {this.state.errorInfo?.componentStack}
              </pre>
            )}
            <div style={{ display: "flex", gap: 10 }}>
              <button
                onClick={this.handleReload}
                style={{
                  background: "var(--accent, #e05d26)",
                  color: "#ffffff",
                  border: "none",
                  borderRadius: 4,
                  padding: "8px 16px",
                  cursor: "pointer",
                  fontWeight: 600,
                  fontSize: 12,
                }}
              >
                Reload Window
              </button>
              <button
                onClick={this.handleReset}
                style={{
                  background: "var(--bg-elev-3, #2c2f38)",
                  color: "var(--text, #f0f2f5)",
                  border: "1px solid var(--border, #383c48)",
                  borderRadius: 4,
                  padding: "8px 16px",
                  cursor: "pointer",
                  fontSize: 12,
                }}
              >
                Reset Layout Cache &amp; Reload
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
