import React from 'react';

interface StatusBadgeProps {
  status: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status }) => {
  const st = (status || 'new').toLowerCase();

  const styles: Record<string, string> = {
    new: 'bg-[#43D4F4]/10 text-[#43D4F4] border-[#43D4F4]/30',
    triaged: 'bg-[#43E7E0]/10 text-[#43E7E0] border-[#43E7E0]/30',
    investigating: 'bg-[#F59E0B]/10 text-[#F59E0B] border-[#F59E0B]/30',
    escalated: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30',
    resolved: 'bg-[#71F0AB]/10 text-[#71F0AB] border-[#71F0AB]/30',
    false_positive: 'bg-[#64748B]/15 text-[#94A3B8] border-[#243140]',
    open: 'bg-[#43D4F4]/10 text-[#43D4F4] border-[#43D4F4]/30',
    closed: 'bg-[#64748B]/15 text-[#94A3B8] border-[#243140]',
  };

  const style = styles[st] || 'bg-[#101722] text-[#94A3B8] border-[#243140]';
  const label = st.replace('_', ' ');

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono uppercase tracking-wider border ${style}`}>
      {label}
    </span>
  );
};
