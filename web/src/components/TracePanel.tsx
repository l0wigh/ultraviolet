/**
 * Trace d'exécution (E5) : `GET /events` décodé par le service (`text`), un
 * clic sur une ligne fait `g <pc>`, « Record trace » active le hook de code et
 * « Export CSV » télécharge `/trace.csv`.
 */
import { useEffect, useState } from "react";
import { emuApi, type EmuEvent } from "../lib/emu-api";

interface Props {
  active: boolean;
  seq?: number;
  onGoTo: (address: string) => void;
}

export function TracePanel({ active, seq, onGoTo }: Props) {
  const [events, setEvents] = useState<EmuEvent[]>([]);
  const [recording, setRecording] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const controller = new AbortController();
    void emuApi
      .events(0, controller.signal)
      .then((result) => {
        if (!cancelled) setEvents(result.events ?? []);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [active, seq]);

  const toggle = async () => {
    try {
      const result = await emuApi.trace(!recording);
      setRecording(result.on);
      setNotice(null);
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : "trace error");
    }
  };

  const exportCsv = async () => {
    try {
      const csv = await emuApi.traceCsv();
      const blob = new Blob([csv], { type: "text/csv" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "trace.csv";
      link.click();
      URL.revokeObjectURL(url);
      setNotice(null);
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : "export error");
    }
  };

  return (
    <div className="flex h-full flex-col text-[calc(11px*var(--uv-ui-scale))]">
      <div className="flex shrink-0 items-center gap-2 border-b border-glass-white-10 px-2 py-1">
        <button
          type="button"
          aria-label="Record trace"
          aria-pressed={recording}
          className={`shrink-0 rounded-full border px-2 py-[1px] ${recording ? "border-emu-bp text-emu-bp" : "border-glass-white-10 text-ash-lilac"}`}
          onClick={() => void toggle()}
        >
          Record trace
        </button>
        <button type="button" aria-label="Export CSV" className="shrink-0 rounded-full border border-glass-white-10 px-2 py-[1px] text-ash-lilac" onClick={() => void exportCsv()}>
          Export CSV
        </button>
        {notice ? <span className="truncate text-danger">{notice}</span> : null}
      </div>
      <div data-emu-trace className="min-h-0 flex-1 overflow-auto p-2">
        {events.length === 0 ? <p className="text-dim-fog">No event yet.</p> : null}
        {events.map((event) => (
          <button
            key={`${event.seq}-${event.pc}`}
            type="button"
            data-emu-event={event.kind}
            data-emu-event-pc={event.pc}
            className="uv-code flex w-full min-w-0 gap-2 whitespace-pre text-left hover:text-soft-quartz"
            onClick={() => onGoTo(event.pc)}
          >
            <span className="shrink-0 text-dim-fog">{event.pc}</span>
            <span className="shrink-0 text-ash-lilac">{event.kind}</span>
            <span className="truncate text-soft-quartz">{event.text}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
