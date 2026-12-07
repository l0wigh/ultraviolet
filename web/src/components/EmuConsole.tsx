/**
 * Console de l'émulation : stdout et stderr du démon, et un champ stdin où
 * Entrée envoie la ligne suivie de `\n`.
 */
import { useEffect, useRef, useState } from "react";
import { emuApi } from "../lib/emu-api";

interface Props {
  active: boolean;
  /** Session terminée : on relit `/output` une dernière fois. */
  finished?: boolean;
  onStdin: (text: string) => void;
}

interface Line {
  fd: 1 | 2;
  text: string;
}

const decode = (b64: string): string => {
  try {
    return atob(b64);
  } catch {
    return "";
  }
};

export function EmuConsole({ active, finished = false, onStdin }: Props) {
  const [lines, setLines] = useState<Line[]>([]);
  const [draft, setDraft] = useState("");
  const after = useRef(0);

  useEffect(() => {
    if (!active) {
      after.current = 0;
      setLines([]);
      return;
    }
    let stopped = false;
    let controller = new AbortController();
    const loop = async () => {
      while (!stopped) {
        try {
          const { chunks } = await emuApi.output(after.current, controller.signal);
          if (stopped) return;
          for (const chunk of chunks) {
            after.current = Math.max(after.current, chunk.seq);
            setLines((current) => [...current, { fd: chunk.fd, text: decode(chunk.b64) }]);
          }
          if (chunks.length === 0) {
            await new Promise((resolve) => window.setTimeout(resolve, 250));
          }
        } catch {
          if (stopped) return;
          await new Promise((resolve) => window.setTimeout(resolve, 500));
          controller = new AbortController();
        }
      }
    };
    void loop();
    return () => {
      stopped = true;
      controller.abort();
    };
  }, [active]);

  // la sortie peut arriver juste avant `exited` : dernière lecture à l'arrêt
  useEffect(() => {
    if (!finished) return;
    let cancelled = false;
    void emuApi
      .output(after.current)
      .then(({ chunks }) => {
        if (cancelled) return;
        for (const chunk of chunks) {
          after.current = Math.max(after.current, chunk.seq);
          setLines((current) => [...current, { fd: chunk.fd, text: decode(chunk.b64) }]);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [finished]);

  return (
    <div className="flex h-full flex-col text-[calc(11px*var(--uv-ui-scale))]">
      <div data-emu-console className="uv-code min-h-0 flex-1 overflow-auto p-2">
        {lines.length === 0 ? <span className="text-dim-fog">No output yet.</span> : null}
        {lines.map((line, index) => (
          <div key={index} data-emu-line={line.fd === 2 ? "stderr" : "stdout"} className={line.fd === 2 ? "text-danger" : "text-soft-quartz"}>
            {line.text}
          </div>
        ))}
      </div>
      <input
        autoComplete="off"
        spellCheck={false}
        aria-label="Emulation stdin"
        className="uv-code shrink-0 border-t border-glass-white-10 bg-glass-white-04 px-2 py-1 text-soft-quartz focus:outline-none"
        placeholder="stdin… (Enter sends the line)"
        value={draft}
        onChange={(event) => setDraft(event.target.value)}
        onKeyDown={(event) => {
          if (event.key !== "Enter") return;
          const text = draft;
          setDraft("");
          setLines((current) => [...current, { fd: 1, text: `${text}\n` }]);
          onStdin(`${text}\n`);
        }}
      />
    </div>
  );
}
