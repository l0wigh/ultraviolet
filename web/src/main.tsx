import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

/* Polices embarquées (offline, pas de CDN). Inter = UI, Sora = titres de l'accueil,
   JetBrains Mono = code. */
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/700.css";
import "@fontsource/sora/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
/* Polices du code proposées dans Settings (embarquées, aucun réseau). */
import "@fontsource/fira-code/400.css";
import "@fontsource/source-code-pro/400.css";
import "@fontsource/ibm-plex-mono/400.css";

import "./index.css";
import App from "./App";
import { applyTheme, readThemeChoice, resolveTheme } from "./lib/theme";
import { applyLayoutVars } from "./lib/layout-prefs";

/* le script d'index.html l'a déjà fait avant le premier rendu ; on le refait
   ici pour que le thème reste correct même si ce script est bloqué. */
applyTheme(resolveTheme(readThemeChoice()));
applyLayoutVars();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
