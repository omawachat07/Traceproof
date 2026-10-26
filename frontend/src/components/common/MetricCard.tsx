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
    danger: 'bg-red-500/15 text-red-400 border-red-500/30',
    warning: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    success: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    info: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
    neutral: 'bg-slate-700/30 text-slate-400 border-slate-700',
  }[badge?.variant || 'neutral'];

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      onClick={onClick}
      className={`relative p-5 rounded-lg border border-[#1e2a44] bg-[#0c1222] shadow-sm transition-all duration-200 ${
        onClick ? 'cursor-pointer hover:border-[#2d3e64] hover:bg-[#10172b]' : ''
      }`}
    >
      <div className="flex items-start justify-between">
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-400 tracking-wide uppercase">{title}</p>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold tracking-tight text-slate-100 font-mono">{value}</span>
            {badge && (
              <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-medium border ${badgeStyles}`}>
                {badge.text}
              </span>
            )}
          </div>
          {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
        </div>
        <div className="p-2.5 rounded-md bg-[#131b31] border border-[#202c48] text-slate-400">
          <Icon className="w-5 h-5" />
        </div>
      </div>
    </motion.div>
  );
};
