// Tiny toast store. Components call notify() instead of alert(); the <Toaster>
// mounted at the app root renders the queue.

export type ToastKind = "info" | "ok" | "warn" | "error";

export interface Toast {
  id: number;
  kind: ToastKind;
  text: string;
}

type Listener = (toasts: Toast[]) => void;

let nextId = 1;
let toasts: Toast[] = [];
const listeners = new Set<Listener>();

function emit() {
  const snapshot = toasts.slice();
  listeners.forEach((fn) => fn(snapshot));
}

export function subscribeToasts(fn: Listener): () => void {
  listeners.add(fn);
  fn(toasts.slice());
  return () => {
    listeners.delete(fn);
  };
}

export function dismissToast(id: number) {
  toasts = toasts.filter((t) => t.id !== id);
  emit();
}

/** notify shows a transient message. Errors stay a little longer. */
export function notify(text: string, kind: ToastKind = "info", ttlMs?: number): number {
  const id = nextId++;
  toasts = [...toasts.slice(-4), { id, kind, text }];
  emit();
  const ttl = ttlMs ?? (kind === "error" ? 7000 : 3500);
  if (ttl > 0) setTimeout(() => dismissToast(id), ttl);
  return id;
}

/** runToast executes fn and shows an optional ok toast or an error toast on failure. */
export async function runToast<T>(fn: () => Promise<T>, okText?: string): Promise<T | undefined> {
  try {
    const res = await fn();
    if (okText) notify(okText, "ok");
    return res;
  } catch (e: unknown) {
    notify(e instanceof Error ? e.message : String(e), "error");
    return undefined;
  }
}
