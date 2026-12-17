import { AlertCircle, Inbox, Loader2 } from 'lucide-react';
import { Button, Card } from './Primitives';

export function LoadingState({ message = 'Loading security telemetry...' }) {
  return (
    <Card className="flex flex-col items-center justify-center py-12 text-center">
      <Loader2 className="w-7 h-7 animate-spin text-[#00D9E8]" />
      <p className="mt-3 text-sm font-medium text-[#64808C]">{message}</p>
    </Card>
  );
}

export function EmptyState({ title = 'No records yet', description }) {
  return (
    <Card className="flex flex-col items-center justify-center py-12 text-center">
      <div className="p-3 rounded-full bg-[#B9F4F7]/50 text-[#102D3A]">
        <Inbox className="w-6 h-6" />
      </div>
      <h3 className="mt-3 text-sm font-semibold text-[#102D3A]">{title}</h3>
      {description && <p className="mt-1 text-xs text-[#64808C] max-w-md">{description}</p>}
    </Card>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <Card className="flex flex-col items-center justify-center py-10 text-center border-[#E85D75]/40">
      <div className="p-3 rounded-full bg-[#E85D75]/10 text-[#E85D75]">
        <AlertCircle className="w-6 h-6" />
      </div>
      <h3 className="mt-3 text-sm font-semibold text-[#102D3A]">Unable to load data</h3>
      <p className="mt-1 text-xs text-[#64808C] max-w-md">{message}</p>
      {onRetry && (
        <Button variant="secondary" className="mt-4" onClick={onRetry}>
          Retry
        </Button>
      )}
    </Card>
  );
}

export function ConfirmModal({ open, title, message, confirmLabel = 'Confirm', onConfirm, onCancel, children }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#102D3A]/40 p-4">
      <div className="ag-card w-full max-w-md p-6">
        <h3 className="text-base font-semibold text-[#102D3A]">{title}</h3>
        <p className="mt-2 text-sm text-[#64808C]">{message}</p>
        {children && <div className="mt-4">{children}</div>}
        <div className="mt-6 flex justify-end gap-3">
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="danger" onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}
