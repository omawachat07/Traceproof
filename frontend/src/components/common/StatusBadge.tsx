import React from 'react';

interface StatusBadgeProps {
  status: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status }) => {
  const st = (status || 'new').toLowerCase();

  const styles = {
    new: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    triaged: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
    investigating: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    escalated: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
    resolved: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    false_positive: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    // Case statuses
    open: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    closed: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
  }[st] || 'bg-slate-500/10 text-slate-400 border-slate-500/30';

  const label = st.replace('_', ' ');

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono uppercase tracking-wider border ${styles}`}>
      {label}
    </span>
  );
};
