/** Abonnement à `uv:function-changed` (G7) ; l'émission est `notifyFunctionChanged` de `ghidra-function.ts`. */
import { FUNCTION_CHANGED_EVENT } from "./ghidra-function";

/** Renvoie la fonction de désabonnement. */
export function onFunctionChanged(listener: () => void): () => void {
  const handler = () => listener();
  window.addEventListener(FUNCTION_CHANGED_EVENT, handler);
  return () => window.removeEventListener(FUNCTION_CHANGED_EVENT, handler);
}
