/**
 * Contrat du service local, testé par la vraie couche `src/api` (`service`,
 * `createDaemonSource`) contre le faux service : routes, codes, corps d'erreur,
 * transitions d'état. Aucun réseau.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ENGINE_BASE, service, ServiceError } from "./service";
import { createDaemonSource, DaemonError } from "./daemon";
import { FakeService } from "../test/fake-service";

let fake: FakeService;

beforeEach(() => {
  fake = new FakeService().install();
});

afterEach(() => {
  fake.uninstall();
});

function file(name: string, size: number): File {
  return new File([new Uint8Array(size)], name, { type: "application/octet-stream" });
}

describe("POST /api/uv/projects (import)", () => {
  it("envoie un multipart `file` et reçoit un Project `queued`", async () => {
    const project = await service.upload(file("ls", 128));

    expect(project.name).toBe("ls");
    expect(project.size).toBe(128);
    expect(project.status).toBe("queued");
    expect(project.timeoutMs).toBe(30 * 60 * 1000);

    const call = fake.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    const form = call!.body as FormData;
    expect(form instanceof FormData).toBe(true);
    expect((form.get("file") as File).name).toBe("ls");
  });

  it("remonte une 413 en ServiceError lisible", async () => {
    fake = new FakeService({ maxUploadBytes: 1024 * 1024 }).install();
    const failure = await service.upload(file("huge", 2 * 1024 * 1024)).catch((cause: unknown) => cause);

    expect(failure).toBeInstanceOf(ServiceError);
    expect((failure as ServiceError).status).toBe(413);
    expect((failure as ServiceError).code).toBe("payload-too-large");
    expect((failure as ServiceError).message).toContain("1 MB limit");
  });

  it("remonte une 400 du service (champ `file` absent)", async () => {
    const failure = await fetch("/api/uv/projects", { method: "POST", body: new FormData() })
      .then(async (response) => response.json());
    expect(failure).toEqual({ error: { code: "missing-file", message: "Missing `file` field" } });
  });
});

describe("cycle d'un projet", () => {
  it("liste, suit la progression, annule", async () => {
    const project = await service.upload(file("ls", 100));

    let list = await service.listProjects();
    expect(list).toHaveLength(1);
    expect(list[0].status).toBe("analyzing");

    fake.tick(5000);
    list = await service.listProjects();
    expect(list[0].elapsedMs).toBe(5000);

    const cancelled = await service.cancelProject(project.id);
    expect(cancelled.status).toBe("cancelled");
  });

  it("passe un projet en `failed` au-delà de la limite", async () => {
    fake = new FakeService({ analysisTimeoutMs: 60_000 }).install();
    const project = await service.upload(file("big-static", 100));
    await service.listProjects(); // démarre l'analyse

    fake.tick(61_000);
    const after = await service.getProject(project.id);

    expect(after.status).toBe("failed");
    expect(after.error).toBe("Analysis timed out after 1 min");
  });

  it("accepte une 204 sans corps à la suppression", async () => {
    const project = await service.upload(file("ls", 10));
    await expect(service.deleteProject(project.id)).resolves.toBeUndefined();
    await expect(service.listProjects()).resolves.toEqual([]);
  });

  it("refuse d'ouvrir un projet qui n'est pas prêt", async () => {
    const project = await service.upload(file("ls", 10));
    const failure = await service.openProject(project.id).catch((cause: unknown) => cause);
    expect(failure).toBeInstanceOf(ServiceError);
    expect((failure as ServiceError).code).toBe("project-not-ready");
  });

  it("ouvre un projet prêt et renvoie engineBase", async () => {
    const project = await service.upload(file("ls", 10));
    fake.finish(project.id, "ready");

    const result = await service.openProject(project.id);
    expect(result).toEqual({ engineBase: "/api/uv/engine" });
    expect(ENGINE_BASE).toBe("/api/uv/engine");
  });
});

describe("relais moteur", () => {
  it("répond 409 no-active-project quand rien n'est ouvert", async () => {
    // La liste des fonctions vient des index du service ; c'est le relais
    // d'artefacts qui doit refuser quand aucun projet n'est actif.
    const source = createDaemonSource({ baseUrl: ENGINE_BASE });
    const failure = await source.getPtml("/function/0x1000:Code_x86_64", "c").catch((cause: unknown) => cause);

    expect(failure).toBeInstanceOf(DaemonError);
    expect((failure as DaemonError).status).toBe(409);
    // la lecture de l'epoch passe en premier : c'est elle qui reçoit le refus
    expect((failure as DaemonError).message).toContain("409");
  });

  it("lit la liste des fonctions depuis les index du service", async () => {
    const project = await service.upload(file("ls", 10));
    fake.finish(project.id, "ready");
    await service.openProject(project.id);

    const source = createDaemonSource({ baseUrl: ENGINE_BASE });
    const functions = await source.listFunctions();

    expect(functions).toHaveLength(1);
    expect(functions[0].name).toBe("demo_entry");
    expect(functions[0].id).toBe("/function/0x1000:Code_x86_64");
    // plus de YAML : la liste vient de /api/uv/index/functions
    expect(fake.calls.some((call) => call.url === "/api/uv/index/functions")).toBe(true);
    expect(fake.calls.some((call) => call.url.endsWith("/api/model"))).toBe(false);
  });

  it("ne parse pas une 500 du moteur (corps texte)", async () => {
    const project = await service.upload(file("ls", 10));
    fake.finish(project.id, "ready");
    await service.openProject(project.id);
    fake.engineFails = true;

    const source = createDaemonSource({ baseUrl: ENGINE_BASE });
    const failure = await source.getPtml("/function/0x1000:Code_x86_64", "c").catch((cause: unknown) => cause);

    expect(failure).toBeInstanceOf(DaemonError);
    expect((failure as DaemonError).status).toBe(500);
    expect((failure as DaemonError).message).toContain("500");
    expect((failure as DaemonError).message).not.toContain("Traceback");
  });
});
