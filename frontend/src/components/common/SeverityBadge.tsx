import React from 'react';

interface SeverityBadgeProps {
  severity: string;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity }) => {
  const s = (severity || 'low').toLowerCase();

  const styles = {
    high: 'bg-red-950/40 text-red-300 border-red-800/50',
    medium: 'bg-amber-950/40 text-amber-300 border-amber-800/50',
    low: 'bg-teal-950/40 text-teal-300 border-teal-800/50',
  }[s] || 'bg-slate-900 text-slate-300 border-slate-700';

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wider border ${styles}`}>
      {severity}
    </span>
  );
};
