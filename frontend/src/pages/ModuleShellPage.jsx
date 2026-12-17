import { Layers } from 'lucide-react';
import { Badge, Card } from '../components/ui/Primitives';

export function ModuleShellPage({ title, moduleNumber, description, plannedFeatures }) {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-[#102D3A]">{title}</h2>
          <p className="text-sm text-[#64808C]">{description}</p>
        </div>
        <Badge variant="cyan">Module {moduleNumber} — Next Incremental Phase</Badge>
      </div>

      <Card className="p-8">
        <div className="flex items-start gap-4">
          <div className="p-3 rounded-xl bg-[#B9F4F7]/60 text-[#102D3A]">
            <Layers className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-[#102D3A]">
              Module Foundation Ready — Implementation Queued
            </h3>
            <p className="mt-1 text-sm text-[#64808C]">
              Database schema and API contracts are defined. Following AgentGuard&apos;s incremental build plan, this module&apos;s deterministic backend engine and interactive UI will be implemented and verified next (no simulated buttons or fake data).
            </p>
            <ul className="mt-4 space-y-1.5 text-xs text-[#102D3A] list-disc list-inside">
              {plannedFeatures.map((feat) => (
                <li key={feat}>{feat}</li>
              ))}
            </ul>
          </div>
        </div>
      </Card>
    </div>
  );
}
