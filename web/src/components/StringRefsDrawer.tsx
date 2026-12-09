import { useEffect, useRef, useState } from "react";
import type { AddressRef, FunctionSummary, StringEntry } from "../api/types";

interface Props {
  entry: StringEntry;
  refs: AddressRef[] | null;
  error: string | null;
  functions: FunctionSummary[];
  onOpen: (ref: AddressRef) => void;
  onClose: () => void;
}

/**
 * Tiroir des références d'une chaîne, sous la liste : fonction appelante,
 * adresse et instruction. ↑↓ choisissent, Entrée ouvre, Échap ferme.
 */
export function StringRefsDrawer({ entry, refs, error, functions, onOpen, onClose }: Props) {
  const [active, setActive] = useState(0);
  const list = useRef<HTMLUListElement | null>(null);
  const section = useRef<HTMLElement | null>(null);
  useEffect(() => setActive(0), [entry.address]);
  useEffect(() => {
    if (refs && refs.length > 0) list.current?.focus();
    else section.current?.focus();
  }, [refs, error]);
  const known = (ref: AddressRef) => functions.some((candidate) => candidate.id === ref.function);
  const count = refs?.length ?? 0;
  return (
    <section
      ref={section}
      tabIndex={-1}
      role="region"
      aria-label="String references"
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          onClose();
        }
      }}
      className="flex max-h-[40%] min-h-0 shrink-0 flex-col border-t border-border bg-well focus:outline-none"
    >
      <div className="flex items-center gap-2 px-3 py-1 font-mono text-[calc(11px*var(--uv-ui-scale))] text-t3">
        <span data-string-refs-value="" className="min-w-0 flex-1 truncate text-soft-quartz" title={entry.value}>
          {entry.value}
        </span>
        <span className="shrink-0 text-dim-fog">
          {refs ? `${count} ${count === 1 ? "ref" : "refs"}` : error ? "" : "Loading…"}
        </span>
        <button
          type="button"
          aria-label="Close references"
          onClick={onClose}
          className="shrink-0 rounded-sm px-1 hover:bg-glass-white-04 hover:text-soft-quartz"
        >
          ×
        </button>
      </div>
      {error ? (
        <p role="alert" className="px-3 pb-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : refs && refs.length > 0 ? (
        <ul
          ref={list}
          role="listbox"
          aria-label="References"
          tabIndex={0}
          aria-activedescendant={`string-ref-${active}`}
          onKeyDown={(event) => {
            if (event.key === "ArrowDown") {
              event.preventDefault();
              setActive((current) => Math.min(current + 1, count - 1));
            } else if (event.key === "ArrowUp") {
              event.preventDefault();
              setActive((current) => Math.max(current - 1, 0));
            } else if (event.key === "Enter") {
              event.preventDefault();
              const ref = refs[active];
              if (ref && known(ref)) onOpen(ref);
            }
          }}
          className="min-h-0 flex-1 overflow-y-auto focus:outline-none"
        >
          {refs.map((ref, index) => (
            <li
              key={`${ref.address}-${index}`}
              id={`string-ref-${index}`}
              role="option"
              aria-selected={index === active}
              aria-disabled={known(ref) ? undefined : true}
              onClick={() => known(ref) && onOpen(ref)}
              className={[
                known(ref) ? "cursor-pointer" : "cursor-default opacity-60",
                "flex items-center gap-3 px-3 py-[2px] font-mono text-[calc(11.5px*var(--uv-ui-scale))]",
                index === active ? "bg-elevated text-t1" : "text-ash-lilac hover:bg-glass-white-02",
              ].join(" ")}
            >
              <span className="min-w-0 truncate text-soft-quartz">
                {functions.find((candidate) => candidate.id === ref.function)?.name ?? "no function"}
              </span>
              <span className="shrink-0 text-dim-fog">{ref.address}</span>
              <span className="min-w-0 flex-1 truncate">{ref.text}</span>
            </li>
          ))}
        </ul>
      ) : refs ? (
        <p className="px-3 pb-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">No references</p>
      ) : null}
    </section>
  );
}
