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

import "./index.css";
import App from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
