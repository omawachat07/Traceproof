import React from 'react';
import type { LucideIcon } from 'lucide-react';

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon: Icon,
  title,
  description,
  actionLabel,
  onAction,
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-12 text-center border border-dashed border-[#243140] rounded-lg bg-[#101722]/50">
      <div className="p-3.5 mb-4 rounded-lg bg-[#080B10] border border-[#243140] text-[#43D4F4]">
        <Icon className="w-6 h-6" />
      </div>
      <h3 className="text-sm font-semibold text-[#F8FAFC] tracking-wide">{title}</h3>
      <p className="mt-1.5 max-w-md text-xs text-[#94A3B8] leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <button
          onClick={onAction}
          className="mt-5 px-4 py-2 text-xs font-mono font-semibold text-[#080B10] bg-[#43D4F4] hover:bg-[#43E7E0] rounded transition-colors cursor-pointer shadow-sm"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
};
