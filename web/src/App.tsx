import { useEffect, useState } from "react";
import { Home } from "./screens/Home";
import { Workspace } from "./screens/Workspace";
import { useFunctions } from "./lib/useFunctions";
import { useRoute } from "./lib/useRoute";
import { service, type Project } from "./api";
import { serviceIndexSource } from "./api/indexSource";
import { serviceFunctionsSource } from "./api/functions";
import { loadCapabilities, type Capabilities } from "./lib/capabilities";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { GenerativeBackdrop } from "./components/GenerativeBackdrop";

/**
 * L'application entière est sous une garde de rendu : une erreur dans
 * n'importe quelle sous-vue, y compris l'en-tête ou la barre de commandes,
 * affiche un message au lieu de laisser la page vide (écran noir).
 */
export default function App() {
  return (
    <ErrorBoundary title="Ultraviolet hit an unexpected error">
      <AppContent />
    </ErrorBoundary>
  );
}

function AppContent() {
  const { route, navigate } = useRoute();

  if (route.name === "home") {
    // Le fond génératif n'est monté que là où des interstices le laissent voir :
    // l'accueil et l'espace de travail (îlots opaques).
    return (
      <>
        <GenerativeBackdrop />
        <Home
          onOpen={(projectId) => navigate({ name: "workspace", projectId, functionId: null, at: null })}
        />
      </>
    );
  }

  return (
    <>
    <GenerativeBackdrop />
    <ProjectWorkspace
      key={route.projectId}
      projectId={route.projectId}
      functionId={route.functionId}
      at={route.at}
      onHome={() => navigate({ name: "home" })}
      onSelect={(functionId, at = null) =>
        navigate({ name: "workspace", projectId: route.projectId, functionId, at })
      }
      onReplaceSelection={(functionId, at = null) =>
        navigate({ name: "workspace", projectId: route.projectId, functionId, at }, { replace: true })
      }
    />
    </>
  );
}

interface ProjectWorkspaceProps {
  projectId: string;
  /** Fonction lue dans l'URL (`#/project/<id>/fn/<id-fn>`), ou `null`. */
  functionId: string | null;
  /** Instruction lue dans l'URL (`…/at/0x…`), ou `null`. */
  at: string | null;
  onHome: () => void;
  /**
   * Sélection d'une fonction (et, si fournie, d'une instruction) : nouvelle
   * entrée d'historique — c'est l'historique du suivi de saut, façon IDA.
   */
  onSelect: (functionId: string, at?: string | null) => void;
  /** Fonction par défaut : inscrite dans l'URL sans créer d'entrée d'historique. */
  onReplaceSelection: (functionId: string, at?: string | null) => void;
}

/**
 * Espace de travail d'un projet.
 *
 * Avant toute lecture, on rend le projet actif (`POST /open`) : le service
 * démarre le daemon dessus et renvoie `engineBase`. C'est aussi ce qui se passe
 * au rechargement de la page sur `#/project/<id>/fn/<id-fn>` : l'URL suffit à
 * rouvrir le projet et la fonction.
 *
 */
function ProjectWorkspace({
  projectId,
  functionId,
  at,
  onHome,
  onSelect,
  onReplaceSelection,
}: ProjectWorkspaceProps) {
  const source = serviceFunctionsSource;
  const index = serviceIndexSource;

  const [project, setProject] = useState<Project | null>(null);
  /** Ce que le moteur du projet sait faire (`GET /api/uv/capabilities`) ; `null` : rien n'est masqué. */
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null);
  const [opening, setOpening] = useState(true);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setOpening(true);
    setFailure(null);
    (async () => {
      try {
        // Ordre imposé : le projet doit être ouvert (moteur relancé dessus)
        // AVANT toute lecture du modèle.
        await service.openProject(projectId, controller.signal);
        if (controller.signal.aborted) return;
        const detail = await service.getProject(projectId, controller.signal);
        // la table du moteur, chargée une fois à l'ouverture (jamais bloquante : `null` en cas d'échec)
        const table = await loadCapabilities(controller.signal);
        if (!controller.signal.aborted) {
          setCapabilities(table);
          setProject(detail);
        }
      } catch (cause) {
        if (!controller.signal.aborted) setFailure(cause instanceof Error ? cause.message : String(cause));
      } finally {
        if (!controller.signal.aborted) setOpening(false);
      }
    })();
    return () => controller.abort();
  }, [projectId]);

  const { functions, status, error, loading, reload } = useFunctions(source, !opening && !failure);

  // Pas de fonction dans l'URL : on prend la première et on l'inscrit dans l'URL
  // (remplacement, pour ne pas ajouter une entrée d'historique fantôme).
  useEffect(() => {
    if (functionId !== null || functions.length === 0) return;
    onReplaceSelection(functions[0].id);
  }, [functionId, functions, onReplaceSelection]);

  if (opening) {
    return (
      <main className="flex min-h-full items-center justify-center bg-night-violet">
        <p className="text-body text-dim-fog" role="status">
          Opening project…
        </p>
      </main>
    );
  }

  if (failure) {
    return (
      <main className="flex min-h-full items-center justify-center bg-night-violet px-8">
        <div className="flex max-w-[560px] flex-col gap-4 rounded-xl border border-danger-line/40 bg-danger-tint/10 p-6">
          <h1 className="font-sora text-[calc(20px*var(--uv-ui-scale))] font-bold text-soft-quartz">This project could not be opened</h1>
          <p role="alert" className="text-body text-danger-soft">
            {failure}
          </p>
          <button
            type="button"
            onClick={onHome}
            className="w-fit rounded-md border border-glass-white-10 px-4 py-[5px] text-body text-soft-quartz"
          >
            ← Projects
          </button>
        </div>
      </main>
    );
  }

  return (
    <Workspace
      functions={functions}
      projectId={projectId}
      engine={project?.engine ?? "rizin"}
      analysis={project?.analysis ?? "default"}
      capabilities={capabilities}
      status={status}
      loading={loading}
      error={error}
      selectedId={functionId}
      at={at}
      index={index}
      projectName={project?.name ?? projectId}
      onSelect={onSelect}
      onReplaceSelection={onReplaceSelection}
      onHome={onHome}
      onFunctionsChanged={reload}
    />
  );
}
