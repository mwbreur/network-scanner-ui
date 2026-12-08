import { useCallback, useEffect, useState } from "react";
import type { PointerEvent as ReactPointerEvent, KeyboardEvent as ReactKeyboardEvent } from "react";

/** Persisted, drag-resizable width for the host list panel. */
export function usePanelWidth(storageKey: string, defaultWidth = 384, min = 280, max = 720) {
  const [width, setWidth] = useState<number>(() => {
    const saved = Number(localStorage.getItem(storageKey));
    return saved >= min && saved <= max ? saved : defaultWidth;
  });

  useEffect(() => {
    localStorage.setItem(storageKey, String(width));
  }, [storageKey, width]);

  const startDrag = useCallback((e: ReactPointerEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startWidth = width;
    const move = (ev: PointerEvent) =>
      setWidth(Math.min(max, Math.max(min, startWidth + ev.clientX - startX)));
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      document.body.style.cursor = "";
      document.body.style.userSelect = "";
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
  }, [width, min, max]);

  const onKeyDown = useCallback((e: ReactKeyboardEvent) => {
    if (e.key === "ArrowLeft") { e.preventDefault(); setWidth((w) => Math.max(min, w - 16)); }
    if (e.key === "ArrowRight") { e.preventDefault(); setWidth((w) => Math.min(max, w + 16)); }
  }, [min, max]);

  const reset = useCallback(() => setWidth(defaultWidth), [defaultWidth]);

  return { width, startDrag, onKeyDown, reset };
}
