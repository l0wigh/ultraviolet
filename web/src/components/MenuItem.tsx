import type { ReactNode } from "react";

/** Entrée de menu contextuel : libellé à gauche, raccourci existant à droite. */
export function MenuItem({
  children,
  shortcut,
  danger = false,
  checked,
  title,
  onClick,
}: {
  children: ReactNode;
  shortcut?: string;
  danger?: boolean;
  /** Défini : l'entrée est une case (`menuitemcheckbox`), cochée quand `true`. */
  checked?: boolean;
  title?: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role={checked === undefined ? "menuitem" : "menuitemcheckbox"}
      aria-checked={checked}
      title={title}
      onClick={onClick}
      data-shortcut={shortcut}
      aria-keyshortcuts={shortcut}
      className={`flex w-full items-center justify-between gap-6 rounded-md px-2 py-1 text-left after:font-mono after:text-[calc(10px*var(--uv-ui-scale))] after:text-dim-fog after:content-[attr(data-shortcut)] hover:bg-glass-white-04 ${
        danger ? "text-danger-soft" : checked ? "text-iris-soft" : "text-soft-quartz"
      }`}
    >
      {children}
    </button>
  );
}

/** Groupes séparés par un filet : navigation, édition, puis destructif isolé en dernier. */
export function MenuGroups({ groups }: { groups: { name: string; items: ReactNode[] }[] }) {
  const shown = groups.filter((group) => group.items.length > 0);
  return (
    <>
      {shown.map((group, index) => (
        <div key={group.name} role="group" aria-label={group.name} data-menu-group={group.name}>
          {index > 0 ? <div role="separator" className="my-1 h-px bg-glass-white-10" /> : null}
          {group.items}
        </div>
      ))}
    </>
  );
}
