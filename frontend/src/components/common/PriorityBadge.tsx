import React from 'react';

interface PriorityBadgeProps {
  priority: string;
  reason?: string | null;
  size?: 'sm' | 'md';
}

export const PriorityBadge: React.FC<PriorityBadgeProps> = ({ priority, reason, size = 'md' }) => {
  const p = (priority || 'P3').toUpperCase();

  const config = {
    P1: {
      bg: 'bg-red-500/15',
      text: 'text-red-400',
      border: 'border-red-500/40',
      dot: 'bg-red-500',
      label: 'P1 CRITICAL',
    },
    P2: {
      bg: 'bg-amber-500/15',
      text: 'text-amber-400',
      border: 'border-amber-500/40',
      dot: 'bg-amber-500',
      label: 'P2 HIGH',
    },
    P3: {
      bg: 'bg-sky-500/15',
      text: 'text-sky-400',
      border: 'border-sky-500/30',
      dot: 'bg-sky-500',
      label: 'P3 MEDIUM',
    },
    P4: {
      bg: 'bg-slate-500/15',
      text: 'text-slate-400',
      border: 'border-slate-500/30',
      dot: 'bg-slate-500',
      label: 'P4 ROUTINE',
    },
  }[p] || {
    bg: 'bg-slate-500/15',
    text: 'text-slate-400',
    border: 'border-slate-500/30',
    dot: 'bg-slate-400',
    label: p,
  };

  const pad = size === 'sm' ? 'px-1.5 py-0.5 text-xs' : 'px-2 py-0.5 text-xs font-medium';

  return (
    <span
      title={reason || undefined}
      className={`inline-flex items-center gap-1.5 rounded border ${config.bg} ${config.text} ${config.border} ${pad} tracking-wide font-mono`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${config.dot} ${p === 'P1' ? 'animate-pulse' : ''}`} />
      {p}
    </span>
  );
};
