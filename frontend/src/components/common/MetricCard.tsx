import React from 'react';
import { motion } from 'motion/react';
import type { LucideIcon } from 'lucide-react';

interface MetricCardProps {
  title: string;
  value: number | string;
  subtitle?: string;
  icon: LucideIcon;
  badge?: {
    text: string;
    variant: 'danger' | 'warning' | 'success' | 'info' | 'neutral';
  };
  onClick?: () => void;
}

export const MetricCard: React.FC<MetricCardProps> = ({
  title,
  value,
  subtitle,
  icon: Icon,
  badge,
  onClick,
}) => {
  const badgeStyles = {
    danger: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30',
    warning: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    success: 'bg-[#71F0AB]/15 text-[#71F0AB] border-[#71F0AB]/30',
    info: 'bg-[#43D4F4]/15 text-[#43D4F4] border-[#43D4F4]/30',
    neutral: 'bg-[#151E2B] text-[#94A3B8] border-[#243140]',
  }[badge?.variant || 'neutral'];

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.15 }}
      onClick={onClick}
      className={`relative p-5 rounded-lg border border-[#243140] bg-[#101722]/85 backdrop-blur-sm shadow-sm transition-all duration-150 ${
        onClick ? 'cursor-pointer hover:border-[#324458] hover:bg-[#151E2B]' : ''
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1">
          <span className="text-[11px] font-mono uppercase tracking-wider text-[#94A3B8] block">
            {title}
          </span>
          <div className="text-2xl font-bold font-mono tracking-tight text-[#F8FAFC]">
            {value}
          </div>
        </div>

        <div className="p-2.5 rounded bg-[#080B10] border border-[#243140] text-[#43D4F4]">
          <Icon className="w-4 h-4" />
        </div>
      </div>

      {(subtitle || badge) && (
        <div className="mt-3 pt-3 border-t border-[#243140]/80 flex items-center justify-between gap-2 text-xs">
          {subtitle && (
            <span className="text-[11px] text-[#64748B] truncate font-sans">
              {subtitle}
            </span>
          )}
          {badge && (
            <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase border ${badgeStyles}`}>
              {badge.text}
            </span>
          )}
        </div>
      )}
    </motion.div>
  );
};
