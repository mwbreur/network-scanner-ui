"use client";

import { forwardRef, useImperativeHandle, useRef } from "react";
import { cn } from "@/lib/utils";

const ScrollArea = forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, children, ...props }, ref) => {
    const scrollRef = useRef<HTMLDivElement>(null);
    
    useImperativeHandle(ref, () => ({
      scrollTo: (options: ScrollToOptions) => {
        scrollRef.current?.scrollTo(options);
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