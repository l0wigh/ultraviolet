/**
 * Tiroir Analysis (Ghidra, G11, `docs/CONTRACT-analysis.md` § 7) : ancré à droite, pleine hauteur (même gabarit
 * que le panneau Search), fermé par Échap. Deux onglets : `Analyzers` (liste, relance, progression, Function ID,
 * Debug info) et `Log`. Chaque bloc suit la famille de capacités `analysis`.
 */
import { useEffect, useRef, useState } from "react";
import { notifyFunctionChanged } from "../api/ghidra-function";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { AnalyzersTab } from "./AnalysisAnalyzersTab";
import { LogTab } from "./AnalysisLogTab";
import { CANCEL_CLASS } from "./InlineEditor";
import { Segmented } from "./Segmented";

type DrawerTab = "analyzers" | "log";

interface Props {
  projectId: string;
  capabilities?: CapabilityGate;
  /** Adresse du service : navigation dans l'ASM / le listing (même mécanisme que Search et les signets). */
  onGotoAddress?: (address: string) => void;
  /** Le modèle a changé (run, FID, debug info). Par défaut : `uv:function-changed`, que le workspace écoute déjà. */
  onChanged?: () => void;
  onClose: () => void;
}

export function AnalysisDrawer({ projectId, capabilities = PERMISSIVE_GATE, onGotoAddress, onChanged = notifyFunctionChanged, onClose }: Props) {
  const showAnalyzers = ["options", "run", "fid", "debug-info"].some((action) => capabilities.can("analysis", action));
  const showLog = capabilities.can("analysis", "log");
  const [tab, setTab] = useState<DrawerTab>(showAnalyzers ? "analyzers" : "log");
  const [logKey, setLogKey] = useState(0);
  const root = useRef<HTMLDivElement | null>(null);

  // le focus entre dans le tiroir : Échap le ferme, comme le panneau Search
  useEffect(() => root.current?.focus(), []);

  const current: DrawerTab = tab === "log" && showLog ? "log" : showAnalyzers ? "analyzers" : "log";

  return (
    <div
      ref={root}
      role="dialog"
      aria-label="Analysis"
      data-analysis-drawer=""
      tabIndex={-1}
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        event.preventDefault();
        event.stopPropagation();
        onClose();
      }}
      className="absolute inset-y-0 right-0 z-20 flex w-[560px] max-w-full flex-col overflow-hidden border-l border-border bg-island shadow-xl focus:outline-none"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border bg-island-head px-3 py-2">
        <span className="text-[calc(12px*var(--uv-ui-scale))] font-semibold text-t1">Analysis</span>
        <button type="button" onClick={onClose} className={CANCEL_CLASS}>
          Close
        </button>
      </div>

      {showAnalyzers && showLog ? (
        <div className="border-b border-border px-3 py-2.5">
          <Segmented
            label="Analysis section"
            size="sm"
            fill
            segments={[
              { id: "analyzers", label: "Analyzers", pressed: current === "analyzers", onClick: () => setTab("analyzers") },
              { id: "log", label: "Log", pressed: current === "log", onClick: () => setTab("log") },
            ]}
          />
        </div>
      ) : null}

      {showAnalyzers ? (
        <div hidden={current !== "analyzers"} className={current === "analyzers" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
          <AnalyzersTab
            projectId={projectId}
            capabilities={capabilities}
            onGotoAddress={onGotoAddress}
            onChanged={onChanged}
            onRunFinished={() => setLogKey((key) => key + 1)}
          />
        </div>
      ) : null}
      {showLog ? (
        <div hidden={current !== "log"} className={current === "log" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
          <LogTab active={current === "log"} refreshKey={logKey} onGotoAddress={onGotoAddress} />
        </div>
      ) : null}
    </div>
  );
}
