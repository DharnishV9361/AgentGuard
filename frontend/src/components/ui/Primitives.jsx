export function Card({ children, className = '' }) {
  return <div className={`ag-card p-5 ${className}`}>{children}</div>;
}

const BADGE_STYLES = {
  cyan: 'bg-[#B9F4F7]/50 text-[#102D3A] border-[#56DCE9]',
  success: 'bg-[#16A085]/10 text-[#16A085] border-[#16A085]/30',
  warning: 'bg-[#F4A340]/15 text-[#B4690E] border-[#F4A340]/40',
  danger: 'bg-[#E85D75]/15 text-[#C0304B] border-[#E85D75]/40',
  neutral: 'bg-[#F4FBFD] text-[#64808C] border-[#D7F0F3]',
};

export function Badge({ children, variant = 'neutral', className = '' }) {
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        BADGE_STYLES[variant] || BADGE_STYLES.neutral
      } ${className}`}
    >
      {children}
    </span>
  );
}

const BTN_VARIANTS = {
  primary:
    'bg-[#00D9E8] hover:bg-[#00c4d2] text-[#102D3A] font-semibold shadow-sm border border-[#00D9E8]',
  secondary:
    'bg-white hover:bg-[#F4FBFD] text-[#102D3A] font-medium border border-[#D7F0F3]',
  danger:
    'bg-[#E85D75] hover:bg-[#d64a63] text-white font-semibold border border-[#E85D75]',
};

export function Button({
  children,
  variant = 'primary',
  className = '',
  disabled = false,
  ...props
}) {
  return (
    <button
      disabled={disabled}
      className={`inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
        BTN_VARIANTS[variant] || BTN_VARIANTS.primary
      } ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function StatCard({ label, value, icon: Icon, hint, tone = 'cyan' }) {
  const iconTone =
    tone === 'danger'
      ? 'bg-[#E85D75]/10 text-[#E85D75]'
      : tone === 'warning'
      ? 'bg-[#F4A340]/15 text-[#F4A340]'
      : tone === 'success'
      ? 'bg-[#16A085]/10 text-[#16A085]'
      : 'bg-[#B9F4F7]/60 text-[#102D3A]';

  return (
    <Card className="flex items-start justify-between">
      <div>
        <p className="text-xs font-medium uppercase tracking-wider text-[#64808C]">{label}</p>
        <p className="mt-2 text-2xl font-bold text-[#102D3A]">{value}</p>
        {hint && <p className="mt-1 text-xs text-[#64808C]">{hint}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-xl ${iconTone}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </Card>
  );
}
