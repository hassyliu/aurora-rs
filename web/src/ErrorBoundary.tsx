import { Component, type ReactNode } from "react";
import { Button } from "./ui";

/** 页面出错时只替换内容区，不让整个应用白屏；切换页面（resetKey 变化）后自动恢复 */
export class ErrorBoundary extends Component<{ resetKey: string; children: ReactNode }, { error: Error | null; key: string }> {
  state = { error: null as Error | null, key: this.props.resetKey };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  static getDerivedStateFromProps(props: { resetKey: string }, state: { error: Error | null; key: string }) {
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null;
  }

  componentDidCatch(error: Error) {
    console.error(error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="mx-auto flex max-w-[480px] flex-col items-start gap-3 py-16">
        <h1 className="text-[20px]">这个页面出错了</h1>
        <p className="text-muted">可以换到其他页面继续使用，或者重新加载。如果反复出现，把下面的错误信息发给管理员。</p>
        <pre className="w-full overflow-x-auto rounded-ctl bg-sunken px-3 py-2 font-mono text-[12px] text-bad">{String(this.state.error.message || this.state.error)}</pre>
        <Button variant="primary" onClick={() => location.reload()}>
          重新加载
        </Button>
      </div>
    );
  }
}
