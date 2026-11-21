import { useEffect, useState } from "react";
import Icon, { IconName } from "./Icon";
import { dismissToast, subscribeToasts, Toast, ToastKind } from "../lib/toast";

const KIND_ICON: Record<ToastKind, IconName> = {
  info: "info",
  ok: "check",
  warn: "alert",
  error: "alert",
};

export default function Toaster() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  useEffect(() => subscribeToasts(setToasts), []);

  if (toasts.length === 0) return null;

  return (
    <div className="toaster" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          <Icon name={KIND_ICON[t.kind]} size={15} />
          <span className="toast-text">{t.text}</span>
          <button className="toast-close" title="Dismiss" onClick={() => dismissToast(t.id)}>
            <Icon name="x" size={13} />
          </button>
        </div>
      ))}
    </div>
  );
}
