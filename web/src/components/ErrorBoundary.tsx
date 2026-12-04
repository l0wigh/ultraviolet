/**
 * Garde-fou de rendu autour de la zone de travail.
 *
 * Une erreur de rendu ne doit **jamais** laisser un écran noir : on affiche le
 * message, un bouton pour revenir à la liste des projets et un bouton « Retry »
 * qui remonte l'arbre. Le reste de l'application (barre de commandes comprise)
 * reste utilisable quand l'erreur est contenue dans une sous-vue.
 */
import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
  /** Recharger l'état fautif (par défaut : remonter l'arbre). */
  onRetry?: () => void;
  /** Titre du panneau ; « Something went wrong » par défaut. */
  title?: string;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // la trace reste dans la console pour le diagnostic, jamais à l'écran
    console.error("[uv] render error", error, info.componentStack);
  }

  private retry = (): void => {
    this.props.onRetry?.();
    this.setState({ error: null });
  };

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div role="alert" data-error-boundary="" className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
        <p className="text-[calc(13px*var(--uv-ui-scale))] text-soft-quartz">{this.props.title ?? "Something went wrong"}</p>
        <p className="max-w-[520px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-danger-soft">{error.message}</p>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={this.retry}
            className="rounded-full border border-horizon-glow/60 bg-horizon-glow/15 px-4 py-[5px] text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz"
          >
            Retry
          </button>
          <button
            type="button"
            onClick={() => {
              window.location.hash = "#/";
            }}
            className="rounded-full border border-glass-white-10 px-4 py-[5px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
          >
            ← Projects
          </button>
        </div>
      </div>
    );
  }
}
