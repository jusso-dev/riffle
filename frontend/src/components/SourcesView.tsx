import { useRef, useState } from "react";
import type { DataSourceConfig, ScanRecord } from "../types";
import { SourceForm, type SourceDraft } from "./SourceForm";
import { SourceList } from "./SourceList";

interface SourcesViewProps {
  sources: DataSourceConfig[];
  latestScan: ScanRecord | null;
  canEdit: boolean;
  scanning: boolean;
  onCreateSource: (draft: SourceDraft) => Promise<void>;
  onUpdateSource: (id: string, change: { name?: string; enabled?: boolean; settings?: SourceDraft["settings"] }) => Promise<void>;
  onTestSource: (id: string) => Promise<void>;
  onScanSource: (id: string) => Promise<void>;
  onDeleteSource: (id: string) => Promise<void>;
}

export function SourcesView({ sources, canEdit, onCreateSource, onUpdateSource, ...list }: SourcesViewProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const editing = sources.find((source) => source.id === editingId);
  const opener = useRef<Element | null>(null);
  const close = () => {
    setEditingId(null);
    setAdding(false);
    if (opener.current instanceof HTMLElement) opener.current.focus();
  };

  const showForm = canEdit && (adding || editing !== undefined || sources.length === 0);

  return (
    <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-12">
      <div className={showForm ? "xl:col-span-7" : "xl:col-span-12"}>
        <SourceList
          sources={sources}
          canEdit={canEdit}
          adding={showForm}
          onAdd={() => {
            opener.current = document.activeElement;
            setEditingId(null);
            setAdding(true);
          }}
          onEdit={(id) => {
            opener.current = document.activeElement;
            setAdding(false);
            setEditingId(id);
          }}
          onToggle={(source) => onUpdateSource(source.id, { enabled: !source.enabled })}
          {...list}
        />
      </div>
      {showForm && (
        <div className="xl:col-span-5">
          {editing ? (
            <SourceForm
              key={editing.id}
              source={editing}
              onCancel={close}
              onSave={async ({ name, settings }) => {
                await onUpdateSource(editing.id, { name, settings });
                close();
              }}
            />
          ) : (
            <SourceForm
              key="new"
              onCancel={sources.length > 0 ? close : undefined}
              onSave={async (draft) => {
                await onCreateSource(draft);
                close();
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}
