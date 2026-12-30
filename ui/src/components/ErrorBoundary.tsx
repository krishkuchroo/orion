import { Component, type ReactNode } from "react";

/** A screen that throws (for example on a malformed stored file) shows this, and the rest of the app keeps working. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null };

  static getDerivedStateFromError(e: unknown) {
    return { error: e instanceof Error ? e.message : String(e) };
  }

  render() {
    if (this.state.error === null) return this.props.children;
    return (
      <div className="notice error" role="alert">
        <div>
          <p>
            <b>This screen could not be shown.</b>
          </p>
          <p className="wrap">{this.state.error}</p>
        </div>
        <button className="btn small" onClick={() => this.setState({ error: null })}>
          Try again
        </button>
      </div>
    );
  }
}
