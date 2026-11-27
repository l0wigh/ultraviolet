/**
 * Point d'entrée du service : écoute sur 0.0.0.0:7777 DANS le conteneur.
 * La publication côté hôte est restreinte à 127.0.0.1 par le script `ultraviolet`.
 */
import { createApp } from "./app";
import { MAX_UPLOAD_BYTES, SERVICE_PORT, WEB_ROOT } from "./config";
import { UltravioletService } from "./service";

const service = new UltravioletService();
const app = createApp(service, WEB_ROOT);

const server = Bun.serve({
	port: SERVICE_PORT,
	hostname: "0.0.0.0",
	// Un peu au-dessus de la limite applicative : le refus 413 reste explicite
	// (au-delà, Bun couperait la requête sans notre message).
	maxRequestBodySize: MAX_UPLOAD_BYTES + 1024 * 1024,
	// Une requête d'index ou un artefact lent peut attendre plusieurs dizaines de
	// secondes derrière un lot du moteur : avec le défaut de Bun (10 s) la
	// connexion était coupée sans réponse (« Empty reply from server », mesuré).
	idleTimeout: 180,
	fetch: app.fetch,
});

console.log(`ultraviolet service listening on http://0.0.0.0:${server.port}`);

const shutdown = async (signal: string): Promise<void> => {
	console.log(`ultraviolet service: ${signal}, shutting down`);
	server.stop(true);
	await service.shutdown();
	process.exit(0);
};

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
