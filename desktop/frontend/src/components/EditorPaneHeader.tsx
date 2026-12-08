import type { ReactNode } from "react";

interface Props {
  title: string;
  controls?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
}

export default function EditorPaneHeader({ title, controls, meta, children }: Props) {
  return (
    <header className="msg-head">
      <strong className="msg-head-title">{title}</strong>
      {controls}
      <span className="grow" />
      {meta && <span className="dim">{meta}</span>}
      {children && <div className="msg-toolbar-group">{children}</div>}
    </header>
  );
}
