import React from 'react';

interface SeverityBadgeProps {
  severity: string;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity }) => {
  const s = (severity || 'low').toLowerCase();

  const styles: Record<string, string> = {
    critical: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40 font-semibold',
    high: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30',
    medium: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    low: 'bg-[#71F0AB]/10 text-[#71F0AB] border-[#71F0AB]/30',
    info: 'bg-[#43D4F4]/10 text-[#43D4F4] border-[#43D4F4]/30',
  };

  const style = styles[s] || 'bg-[#101722] text-[#94A3B8] border-[#243140]';

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono uppercase tracking-wider border ${style}`}>
      {severity}
    </span>
  );
};
