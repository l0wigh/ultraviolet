/**
 * État des analyseurs de l'import Ghidra (G11, `docs/CONTRACT-analysis.md` § 1) : catalogue (chargé à la
 * première ouverture d'« Advanced »), case « Full analysis » synchronisée avec les 3 analyseurs du
 * préréglage, et surcharges `{ nom: bool }` envoyées à l'import (seulement ce qui diffère du défaut).
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { FULL_PRESET_ANALYZERS, ghidraAnalysis, type AnalyzerOption } from "../api/ghidra-analysis";

export interface ImportAnalyzers {
  /** `null` : pas encore demandé (ou en cours). */
  catalog: AnalyzerOption[] | null;
  loadError: string | null;
  fullAnalysis: boolean;
  setFullAnalysis: (next: boolean) => void;
  isChecked: (analyzer: AnalyzerOption) => boolean;
  toggle: (analyzer: AnalyzerOption, enabled: boolean) => void;
  /** Surcharges à envoyer (`{}` : rien). */
  overrides: Record<string, boolean>;
}

export function useImportAnalyzers(wanted: boolean): ImportAnalyzers {
  const [catalog, setCatalog] = useState<AnalyzerOption[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [fullAnalysis, setFull] = useState(true);
  /** Choix explicites de l'utilisateur ; les analyseurs du préréglage suivent « Full analysis » tant qu'ils n'y figurent pas. */
  const [picked, setPicked] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!wanted || catalog !== null) return;
    let alive = true;
    ghidraAnalysis
      .options(true)
      .then((list) => {
        if (!alive) return;
        setCatalog(list.analyzers);
        setLoadError(null);
      })
      .catch((cause: unknown) => {
        if (alive) setLoadError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      alive = false;
    };
  }, [wanted, catalog]);

  const presetNames = useMemo(() => (catalog ?? []).map((entry) => entry.name).filter((name) => FULL_PRESET_ANALYZERS.includes(name)), [catalog]);

  const checkedOf = useCallback(
    (entry: AnalyzerOption, full: boolean, choices: Record<string, boolean>): boolean =>
      choices[entry.name] ?? (full && FULL_PRESET_ANALYZERS.includes(entry.name) ? true : entry.defaultEnabled),
    [],
  );
  const isChecked = useCallback((entry: AnalyzerOption) => checkedOf(entry, fullAnalysis, picked), [checkedOf, fullAnalysis, picked]);

  const setFullAnalysis = useCallback((next: boolean) => {
    setFull(next);
    // les 3 analyseurs du préréglage reviennent sous la coupe de la case
    setPicked((current) => Object.fromEntries(Object.entries(current).filter(([name]) => !FULL_PRESET_ANALYZERS.includes(name))));
  }, []);

  const toggle = useCallback(
    (entry: AnalyzerOption, enabled: boolean) => {
      const next = { ...picked, [entry.name]: enabled };
      if (!FULL_PRESET_ANALYZERS.includes(entry.name)) {
        setPicked(next);
        return;
      }
      // « Full analysis » reste cochée tant que les analyseurs du préréglage le sont tous
      const states = (catalog ?? []).filter((item) => presetNames.includes(item.name)).map((item) => ({ item, on: checkedOf(item, fullAnalysis, next) }));
      const allOn = states.length > 0 && states.every((state) => state.on);
      setFull(allOn);
      const rest = Object.fromEntries(Object.entries(next).filter(([name]) => !FULL_PRESET_ANALYZERS.includes(name)));
      setPicked(allOn ? rest : { ...rest, ...Object.fromEntries(states.map((state) => [state.item.name, state.on])) });
    },
    [catalog, checkedOf, fullAnalysis, picked, presetNames],
  );

  const overrides = useMemo(() => {
    const out: Record<string, boolean> = {};
    for (const entry of catalog ?? []) {
      const explicit = picked[entry.name];
      if (explicit !== undefined && explicit !== entry.defaultEnabled) out[entry.name] = explicit;
    }
    return out;
  }, [catalog, picked]);

  return { catalog, loadError, fullAnalysis, setFullAnalysis, isChecked, toggle, overrides };
}
