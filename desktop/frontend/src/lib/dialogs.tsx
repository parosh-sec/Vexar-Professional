import { useEffect, useRef, useState } from "react";

interface ConfirmRequest {
  kind: "confirm";
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  resolve: (value: boolean) => void;
}

interface PromptRequest {
  kind: "prompt";
  title: string;
  message?: string;
  defaultValue?: string;
  placeholder?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  resolve: (value: string | null) => void;
}

type DialogRequest = ConfirmRequest | PromptRequest;

type Listener = (req: DialogRequest | null) => void;

const queue: DialogRequest[] = [];
let active: DialogRequest | null = null;
const listeners = new Set<Listener>();

function notify() {
  for (const fn of listeners) fn(active);
}

function pump() {
  if (!active && queue.length > 0) {
    active = queue.shift() ?? null;
    notify();
  }
}

function enqueue(req: DialogRequest) {
  queue.push(req);
  pump();
}

function finish(result: boolean | string | null) {
  const cur = active;
  active = null;
  notify();
  if (cur) {
    if (cur.kind === "confirm") {
      cur.resolve(Boolean(result));
    } else {
      cur.resolve(typeof result === "string" ? result : null);
    }
  }
  pump();
}

export interface ConfirmOptions {
  title?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
}

export function confirmDialog(message: string, opts: ConfirmOptions = {}): Promise<boolean> {
  return new Promise((resolve) => {
    enqueue({
      kind: "confirm",
      title: opts.title ?? "Confirm action",
      message,
      confirmLabel: opts.confirmLabel ?? "Confirm",
      cancelLabel: opts.cancelLabel ?? "Cancel",
      danger: opts.danger,
      resolve,
    });
  });
}

export interface PromptOptions {
  title?: string;
  defaultValue?: string;
  placeholder?: string;
  confirmLabel?: string;
  cancelLabel?: string;
}

export function promptDialog(message: string, defaultValue = "", opts: PromptOptions = {}): Promise<string | null> {
  return new Promise((resolve) => {
    enqueue({
      kind: "prompt",
      title: opts.title ?? "Enter value",
      message,
      defaultValue: opts.defaultValue ?? defaultValue,
      placeholder: opts.placeholder,
      confirmLabel: opts.confirmLabel ?? "OK",
      cancelLabel: opts.cancelLabel ?? "Cancel",
      resolve,
    });
  });
}

export function DialogHost() {
  const [req, setReq] = useState<DialogRequest | null>(active);
  const [value, setValue] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const confirmBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const listener: Listener = (next) => {
      setReq(next);
      if (next?.kind === "prompt") {
        setValue(next.defaultValue ?? "");
      }
    };
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);

  useEffect(() => {
    if (!req) return;
    const t = setTimeout(() => {
      if (req.kind === "prompt") {
        inputRef.current?.focus();
        inputRef.current?.select();
      } else {
        confirmBtnRef.current?.focus();
      }
    }, 10);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        finish(req.kind === "confirm" ? false : null);
      } else if (e.key === "Enter" && req.kind === "prompt") {
        e.preventDefault();
        e.stopPropagation();
        finish(inputRef.current ? inputRef.current.value : value);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      clearTimeout(t);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [req, value]);

  if (!req) return null;

  const cancelValue = req.kind === "confirm" ? false : null;

  return (
    <div
      className="modal-backdrop vexar-dialog-backdrop"
      role="presentation"
      onClick={() => finish(cancelValue)}
    >
      <div
        className="modal-card vexar-dialog-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="vexar-dialog-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="vexar-dialog-header">
          <h3 id="vexar-dialog-title" className="vexar-dialog-title">
            {req.title}
          </h3>
        </div>
        {req.message && (
          <p className="vexar-dialog-message">{req.message}</p>
        )}
        {req.kind === "prompt" && (
          <input
            ref={inputRef}
            className="input vexar-dialog-input"
            type="text"
            value={value}
            placeholder={req.placeholder}
            onChange={(e) => setValue(e.target.value)}
          />
        )}
        <div className="vexar-dialog-actions">
          <button
            type="button"
            className="btn"
            onClick={() => finish(cancelValue)}
          >
            {req.cancelLabel ?? "Cancel"}
          </button>
          <button
            ref={confirmBtnRef}
            type="button"
            className={`btn ${req.kind === "confirm" && req.danger ? "btn-danger" : "btn-primary"}`}
            onClick={() => finish(req.kind === "confirm" ? true : value)}
          >
            {req.confirmLabel ?? (req.kind === "confirm" ? "Confirm" : "OK")}
          </button>
        </div>
      </div>
    </div>
  );
}
