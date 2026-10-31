"use client";

import { Progress } from "@/components/ui/Progress";
import { cn } from "@/lib/utils";
import { ScanProgress } from "@/types";
import { formatDuration } from "@/lib/utils";

interface ScanProgressProps {
  progress: ScanProgress | null;
  status: string;
}

export function ScanProgressBar({ progress, status }: ScanProgressProps) {
  if (!progress || status === 'idle') return null;
  
  const percentage = progress.total > 0 ? (progress.current / progress.total) * 100 : 0;
  const elapsed = Date.now() - progress.startTime;
  const estimatedTotal = progress.current > 0 ? (elapsed / progress.current) * progress.total : 0;
  const remaining = estimatedTotal - elapsed;
  
  return (
    <div className="fixed bottom-0 left-0 right-0 z-50 border-t border-border bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60 p-4">
      <div className="container mx-auto">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between text-sm mb-2">
              <span className="font-medium truncate">
                Scanning {progress.currentIp} ({progress.current}/{progress.total})
              </span>
              <span className="text-muted-foreground shrink-0 ml-2">
                {formatDuration(elapsed)} elapsed
                {remaining > 0 && (
                  <>
                    {' | '}
                    ~{formatDuration(remaining)} remaining
                  </>
                )}
              </span>
            </div>
            <Progress value={percentage} className="h-2" />
          </div>
          {status === 'scanning' && (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <svg className="animate-spin h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
              </svg>
              <span>Scanning in progress...</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}