"use client";

import { Card, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Separator } from "@/components/ui/Separator";
import { ScrollArea } from "@/components/ui/ScrollArea";
import { cn } from "@/lib/utils";
import { HostState } from "@/types";
import { getPortServiceName, getStatusColor, getStatusBadgeVariant } from "@/lib/utils";

interface HostCardProps {
  host: HostState;
  isSelected: boolean;
  onClick: () => void;
}

function HostCard({ host, isSelected, onClick }: HostCardProps) {
  const { ip, info, status, lastSeen } = host;
  const portCount = info.open_ports.length;
  
  return (
    <div
      className={cn(
        "group relative w-full cursor-pointer transition-all duration-200",
        "rounded-lg border p-4",
        "bg-card border-border",
        "hover:bg-card\/75 hover:border-border",
        isSelected && "bg-primary/10 border-primary/30"
      )}
      onClick={onClick}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0 flex-1">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/10">
            <svg className="h-5 w-5 text-primary" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01" />
            </svg>
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-medium truncate">{ip}</span>
              <Badge 
                variant={getStatusBadgeVariant(status)} 
                className={cn("text-xs gap-1", getStatusColor(status))}
              >
                {status.charAt(0).toUpperCase() + status.slice(1)}
              </Badge>
            </div>
            <div className="flex items-center gap-3 mt-1 text-xs text-muted-foreground">
              <span className="flex items-center gap-1">
                <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                </svg>
                {portCount} port{portCount !== 1 ? 's' : ''} open
              </span>
              <span className="flex items-center gap-1">
                <svg className="h-3 w-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                {new Date(lastSeen).toLocaleTimeString()}
              </span>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {info.open_ports.slice(0, 4).map((port) => (
            <Badge key={port} variant="outline" className="text-xs font-mono px-2 py-0.5">
              {port}
            </Badge>
          ))}
          {info.open_ports.length > 4 && (
            <Badge variant="outline" className="text-xs text-muted-foreground">
              +{info.open_ports.length - 4}
            </Badge>
          )}
        </div>
      </div>
      
      {isSelected && (
        <div className="absolute inset-0 border-2 border-primary/50 rounded-lg pointer-events-none" />
      )}
    </div>
  );
}

interface HostListProps {
  hosts: HostState[];
  selectedHost: HostState | null;
  onSelectHost: (host: HostState) => void;
  scanStatus: string;
}

export function HostList({ hosts, selectedHost, onSelectHost, scanStatus }: HostListProps) {
  if (hosts.length === 0) {
    return (
      <Card className="flex-1 flex flex-col">
        <CardContent className="flex-1 flex items-center justify-center p-8">
          <div className="text-center">
            <svg className="mx-auto h-12 w-12 text-muted-foreground/50" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M13 10V3L4 14h7v7l9-11h-7z" />
            </svg>
            <h3 className="mt-4 text-lg font-medium">No hosts discovered</h3>
            <p className="mt-2 text-sm text-muted-foreground">
              {scanStatus === 'scanning' 
                ? 'Scanning network...' 
                : 'Click "Start Scan" to discover hosts on your network'}
            </p>
          </div>
        </CardContent>
      </Card>
    );
  }
  
  const addedHosts = hosts.filter(h => h.status === 'added');
  const modifiedHosts = hosts.filter(h => h.status === 'modified');
  const unchangedHosts = hosts.filter(h => h.status === 'unchanged');
  const removedHosts = hosts.filter(h => h.status === 'removed');
  
  const renderSection = (title: string, hosts: HostState[], icon: React.ReactNode) => {
    if (hosts.length === 0) return null;
    return (
      <div key={title} className="space-y-2">
        <div className="flex items-center gap-2 px-2 text-xs font-medium text-muted-foreground uppercase tracking-wider">
          {icon}
          <span>{title} ({hosts.length})</span>
        </div>
        <div className="space-y-1">
          {hosts.map((host) => (
            <HostCard
              key={host.ip}
              host={host}
              isSelected={selectedHost?.ip === host.ip}
              onClick={() => onSelectHost(host)}
            />
          ))}
        </div>
      </div>
    );
  };
  
  return (
    <Card className="flex-1 flex flex-col min-h-0">
      <CardContent className="flex-1 p-0">
        <ScrollArea className="flex-1 p-4">
          <div className="space-y-6">
            {renderSection(
              'New Hosts',
              addedHosts,
              <svg className="h-3 w-3 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" /></svg>
            )}
            {renderSection(
              'Modified',
              modifiedHosts,
              <svg className="h-3 w-3 text-amber-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" /></svg>
            )}
            {renderSection(
              'Unchanged',
              unchangedHosts,
              <svg className="h-3 w-3 text-muted-foreground" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
            )}
            {renderSection(
              'Offline',
              removedHosts,
              <svg className="h-3 w-3 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" /></svg>
            )}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}