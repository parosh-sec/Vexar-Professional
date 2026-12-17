export interface FloatingWindowRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export const MIN_W = 540;
export const MIN_H = 340;

export function getDefaultFloatingRect(index = 0): FloatingWindowRect {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const w = Math.max(MIN_W, Math.min(1040, vw - 110));
  const h = Math.max(MIN_H, Math.min(680, vh - 110));
  const step = (index % 5) * 28;
  const x = Math.max(20, Math.min(vw - w - 20, Math.round((vw - w) / 2) + step));
  const y = Math.max(48, Math.min(vh - h - 20, Math.round((vh - h) / 2) + step));
  return clampRect({ x, y, w, h });
}

export function clampRect(r: FloatingWindowRect): FloatingWindowRect {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const w = Math.min(Math.max(1, vw - 16), Math.max(MIN_W, r.w));
  const h = Math.min(Math.max(1, vh - 46), Math.max(MIN_H, r.h));
  const x = Math.max(0, Math.min(vw - w - 8, Math.max(8, r.x)));
  const y = Math.max(0, Math.min(vh - h - 8, Math.max(38, r.y)));
  return { x, y, w, h };
}
