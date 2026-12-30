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
      const keepKeys = new Set(["vexar.theme", "vexar.fontSize", "vexar.customFontSize", "vexar.appearance", "vexar.editorSettings", "vexar_tamper_draft"]);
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
        <div className="eb-root">
          <div className="eb-card">
            <div className="row g10 mb16">
              <span className="c-acc fw7" style={{ fontSize: 20 }}>!</span>
              <h2 className="m0" style={{ fontSize: 16 }}>VEXAR Interface Recovered</h2>
            </div>
            <p className="c-dim fs13 m0 mb16" style={{ lineHeight: 1.5 }}>
              A UI rendering error occurred. The application caught it to prevent a blank window.
            </p>
            {this.state.error && (
              <pre className="eb-pre">
                {this.state.error.toString()}
                {this.state.errorInfo?.componentStack}
              </pre>
            )}
            <div className="row g10">
              <button onClick={this.handleReload} className="primary">Reload Window</button>
              <button onClick={this.handleReset}>Reset Layout Cache &amp; Reload</button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
