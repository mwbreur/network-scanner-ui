"use client";

import { forwardRef, useImperativeHandle, useRef } from "react";
import { cn } from "@/lib/utils";

/** Imperative API exposed via ref. */
export interface ScrollAreaHandle {
  scrollTo: (options?: ScrollToOptions | number, y?: number) => void;
  getScrollElement: () => HTMLDivElement | null;
}

const ScrollArea = forwardRef<ScrollAreaHandle, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, children, ...props }, ref) => {
    const scrollRef = useRef<HTMLDivElement>(null);

    useImperativeHandle(ref, () => ({
      scrollTo: (options?: ScrollToOptions | number, y?: number) => {
        // Accept both the DOM signature (x, y) and the options-object form.
        if (typeof options === "number") scrollRef.current?.scrollTo(options, y ?? 0);
        else scrollRef.current?.scrollTo(options);
      },
      getScrollElement: () => scrollRef.current,
    }));
    
    return (
      <div
        ref={scrollRef}
        className={cn(
          "flex h-full w-full overflow-auto",
          "scrollbar-thin scrollbar-track-background scrollbar-thumb-border",
          className
        )}
        {...props}
      >
        {children}
      </div>
    );
  }
);
ScrollArea.displayName = "ScrollArea";

export { ScrollArea };