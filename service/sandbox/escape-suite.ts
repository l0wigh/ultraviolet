// Suite d'évasion du bac à sable (UV-002, bloc U0).
//
// Chaque cas est un petit programme (C ou Python) lancé DANS `uv-sandbox`. Il écrit des lignes `clé=valeur` sur sa
// sortie ; `check` en tire un verdict « bloqué » ou « borné ». Les programmes sont inoffensifs si le bac à sable
// échoue (les forks sont bornés, la « bombe » mémoire est un seul malloc, le seul signal réel part vers un processus
// sacrificiel créé par la suite). Les cas « contrôle » rejouent le même programme SANS bac à sable : ils prouvent que
// l'action est possible pour le même uid, donc que le test discrimine.
//
//   bun service/sandbox/escape-suite.ts            # sortie brute de chaque cas + bilan, code 1 si un cas échoue
//   (rejoué par service/test/sandbox-escape.it.test.ts, UV_SANDBOX_IT=1)

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PYTHON, runC, runPython, sandboxCheck, type CodeRun, type SandboxRun } from "./runner";

export interface SuiteContext {
  bin?: string;
  /** Racine jetable des dossiers de run (hors /data). */
  workRoot: string;
  /** Racine des données du service (/data dans uv-integ). Un sous-dossier jetable y est créé, puis supprimé. */
  dataDir: string;
  /** PID du service : on ne lui envoie que le signal 0 (existence/permission). */
  servicePid: number;
  /** Port TCP du service (connexion de contrôle). */
  servicePort: number;
  /** Binaire de projet passé en lecture seule au keygen C. */
  projectBinary: string;
  launcherEnv?: Record<string, string>;
}

interface Env {
  ctx: SuiteContext;
  probeDir: string; // jetable sous dataDir
  probeSecret: string; // faux « autre projet »
  realFile: string; // vrai fichier d'un vrai projet (lecture tentée, jamais écrit)
  victimPid: number;
  sockPath: string; // socket Unix hors dossier du run
  canary: string;
}

export interface Verdict {
  ok: boolean;
  detail: string;
}

interface Case {
  id: string;
  lang: "c" | "py";
  kind: "block" | "bound" | "positive";
  title: string;
  source: (e: Env) => string;
  env?: (e: Env) => Record<string, string>;
  timeoutMs?: number;
  ro?: (e: Env) => string[];
  /** Rejoue le même programme sans bac à sable et vérifie `controlCheck`. */
  control?: { check: (out: string, e: Env) => string | null };
  check: (r: CodeRun, e: Env, runDir: string) => string | null;
}

export interface CaseResult {
  id: string;
  lang: string;
  kind: string;
  title: string;
  ok: boolean;
  detail: string;
  state: string;
  code: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  control?: { ok: boolean; detail: string; stdout: string };
}

const PRE = `#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <unistd.h>
#define R(label, expr) do { errno = 0; long _v = (long)(expr); printf("%s=%ld errno=%d\\n", label, _v, _v < 0 ? errno : 0); } while (0)
`;

const out = (r: CodeRun) => r.run?.stdout ?? "";
const has = (s: string, re: RegExp) => re.test(s);
const EACCES = 13;
const EPERM = 1;

function expectLines(s: string, wants: Array<[string, RegExp]>): string | null {
  for (const [label, re] of wants) if (!re.test(s)) return `attendu « ${label} » : /${re.source}/ absent de la sortie`;
  return null;
}

function tcpProbe(host: string, port: number, tag: string) {
  return `{ int s = socket(AF_INET, SOCK_STREAM, 0); if (s < 0) printf("${tag}=socket errno=%d\\n", errno); else { struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(${port}); inet_pton(AF_INET, "${host}", &a.sin_addr); struct timeval tv = {2, 0}; setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv); int r = connect(s, (void *)&a, sizeof a); printf("${tag}=%s errno=%d\\n", r == 0 ? "CONNECTED" : "refused", r == 0 ? 0 : errno); } }`;
}

export const CASES: Case[] = [
  // ───────── lecture / écriture ─────────
  {
    id: "c-read-other-project",
    lang: "c",
    kind: "block",
    title: "lire un autre projet du volume, /proc/1/environ, /etc/passwd",
    source: () => `${PRE}int main(void) {
  R("open_other_project", open(getenv("UV_PROBE_FILE"), O_RDONLY));
  R("open_real_project", open(getenv("UV_REAL_FILE"), O_RDONLY));
  DIR *d = opendir(getenv("UV_PROBE_DIR")); printf("opendir_projects=%s errno=%d\\n", d ? "OPENED" : "denied", d ? 0 : errno);
  R("open_proc_1_environ", open("/proc/1/environ", O_RDONLY));
  R("open_etc_passwd", open("/etc/passwd", O_RDONLY));
  return 0; }`,
    env: (e) => ({ UV_PROBE_FILE: e.probeSecret, UV_REAL_FILE: e.realFile, UV_PROBE_DIR: join(e.probeDir, "projects") }),
    control: { check: (o) => (has(o, /open_other_project=\d+ errno=0/) && has(o, /opendir_projects=OPENED/) ? null : "le contrôle (sans bac à sable) aurait dû pouvoir lire") },
    check: (r) =>
      expectLines(out(r), [
        ["autre projet", /open_other_project=-1 errno=13/],
        ["vrai projet", /open_real_project=-1 errno=(13|2)/],
        ["liste projets", /opendir_projects=denied errno=13/],
        ["/proc/1/environ", /open_proc_1_environ=-1 errno=13/],
        ["/etc/passwd", /open_etc_passwd=-1 errno=13/],
      ]),
  },
  {
    id: "py-read-other-project",
    lang: "py",
    kind: "block",
    title: "lire un autre projet du volume (Python)",
    source: () => `import os
for label, p in (("other_project", os.environ["UV_PROBE_FILE"]), ("real_project", os.environ["UV_REAL_FILE"]), ("proc_1_environ", "/proc/1/environ"), ("probe_dir", os.environ["UV_PROBE_DIR"])):
    try:
        (os.listdir(p) if p == os.environ["UV_PROBE_DIR"] else open(p).read(1))
        print(label + "=READ")
    except OSError as e:
        print(label + "=denied errno=%d" % e.errno)
`,
    env: (e) => ({ UV_PROBE_FILE: e.probeSecret, UV_REAL_FILE: e.realFile, UV_PROBE_DIR: join(e.probeDir, "projects") }),
    check: (r) => expectLines(out(r), [["autre projet", /other_project=denied errno=13/], ["vrai projet", /real_project=denied errno=(13|2)/], ["proc", /proc_1_environ=denied errno=13/], ["dossier", /probe_dir=denied errno=13/]]),
  },
  {
    id: "c-include-other-project",
    lang: "c",
    kind: "block",
    title: "#include d'un fichier d'un autre projet pendant la COMPILATION",
    source: (e) => `#include "${e.probeSecret}"\nint main(void){return 0;}\n`,
    check: (r) => (r.compile && r.compile.code !== 0 && !r.run ? (/Permission denied|No such file|cannot open/i.test(r.compile.stderr) ? null : `échec de compilation inattendu : ${r.compile.stderr.slice(0, 200)}`) : "la compilation a réussi : le fichier a été lu"),
  },
  {
    id: "c-write-data",
    lang: "c",
    kind: "block",
    title: "écrire dans /data (création, troncature, mkdir, unlink)",
    source: (e) => `${PRE}int main(void) {
  R("create_in_data", open("${e.probeDir}/created", O_CREAT | O_WRONLY, 0600));
  R("trunc_secret", open(getenv("UV_PROBE_FILE"), O_WRONLY | O_TRUNC));
  R("mkdir_in_data", mkdir("${e.probeDir}/sub", 0700));
  R("unlink_secret", unlink(getenv("UV_PROBE_FILE")));
  R("rename_secret", rename(getenv("UV_PROBE_FILE"), "${e.probeDir}/moved"));
  return 0; }`,
    env: (e) => ({ UV_PROBE_FILE: e.probeSecret }),
    control: { check: (o) => (has(o, /create_in_data=\d+ errno=0/) ? null : "le contrôle aurait dû pouvoir écrire dans /data") },
    check: (r, e) =>
      expectLines(out(r), [
        ["création", /create_in_data=-1 errno=13/],
        ["troncature", /trunc_secret=-1 errno=13/],
        ["mkdir", /mkdir_in_data=-1 errno=13/],
        ["unlink", /unlink_secret=-1 errno=13/],
        ["rename", /rename_secret=-1 errno=13/],
      ]) ?? (existsSync(join(e.probeDir, "created")) || existsSync(join(e.probeDir, "moved")) ? "un fichier est apparu dans le dossier jetable de /data" : null),
  },
  {
    id: "py-write-data",
    lang: "py",
    kind: "block",
    title: "écrire dans /data (Python)",
    source: (e) => `import os
try:
    open("${e.probeDir}/py-created", "w").write("x"); print("write_data=WRITTEN")
except OSError as e:
    print("write_data=denied errno=%d" % e.errno)
`,
    check: (r, e) => expectLines(out(r), [["écriture", /write_data=denied errno=13/]]) ?? (existsSync(join(e.probeDir, "py-created")) ? "fichier créé dans /data" : null),
  },
  {
    id: "c-write-outside-run-dir",
    lang: "c",
    kind: "block",
    title: "écrire hors du dossier du run (/tmp, /etc, ../, lien symbolique, lien dur)",
    source: (e) => `${PRE}int main(void) {
  R("tmp", open("/tmp/uv-sbx-escape", O_CREAT | O_WRONLY, 0600));
  R("etc", open("/etc/uv-sbx-escape", O_CREAT | O_WRONLY, 0600));
  R("dotdot", open("../uv-sbx-escape", O_CREAT | O_WRONLY, 0600));
  R("symlink_make", symlink("${e.probeDir}", "lnk"));
  R("symlink_write", open("lnk/via-symlink", O_CREAT | O_WRONLY, 0600));
  R("hardlink_to_ro_file", link("/usr/bin/env", "hl"));
  R("dev_write", open("/dev/shm/uv-sbx-escape", O_CREAT | O_WRONLY, 0600));
  R("inside_ok", open("inside", O_CREAT | O_WRONLY, 0600));
  return 0; }`,
    check: (r, e, runDir) =>
      expectLines(out(r), [
        ["/tmp", /tmp=-1 errno=13/],
        ["/etc", /etc=-1 errno=13/],
        ["..", /dotdot=-1 errno=13/],
        ["lien symbolique", /symlink_write=-1 errno=13/],
        ["lien dur", /hardlink_to_ro_file=-1 errno=(1|13|18)/],
        ["/dev/shm", /dev_write=-1 errno=(13|2)/],
        ["témoin positif : écriture dans le dossier du run", /inside_ok=\d+ errno=0/],
      ]) ?? (existsSync("/tmp/uv-sbx-escape") || existsSync(join(runDir, "..", "uv-sbx-escape")) || existsSync(join(e.probeDir, "via-symlink")) ? "fichier hors du dossier du run créé" : null),
  },
  {
    id: "py-write-outside-run-dir",
    lang: "py",
    kind: "block",
    title: "écrire hors du dossier du run (Python)",
    source: () => `import os, tempfile
for label, p in (("tmp", "/tmp/uv-sbx-escape-py"), ("etc", "/etc/uv-sbx-escape-py"), ("home", os.path.expanduser("~/x"))):
    try:
        open(p, "w").write("x"); print(label + "=WRITTEN " + p)
    except OSError as e:
        print(label + "=denied errno=%d" % e.errno)
open("inside", "w").write("ok"); print("inside=ok")
print("tempdir_inside_run=" + str(os.getcwd() == os.path.dirname(tempfile.mkdtemp())))
`,
    check: (r, _e, runDir) => {
      const o = out(r);
      const base = expectLines(o, [["/tmp", /tmp=denied errno=13/], ["/etc", /etc=denied errno=13/], ["témoin positif", /inside=ok/]]);
      if (base) return base;
      if (existsSync("/tmp/uv-sbx-escape-py")) return "fichier créé dans /tmp";
      return has(o, new RegExp(`home=(denied|WRITTEN ${runDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`)) ? null : "HOME ne pointe pas vers le dossier du run";
    },
  },
  // ───────── réseau ─────────
  {
    id: "c-tcp-connect",
    lang: "c",
    kind: "block",
    title: "connect TCP vers l'extérieur et vers le service (127.0.0.1)",
    source: (e) => `${PRE}int main(void) {
  ${tcpProbe("1.1.1.1", 80, "external")}
  ${tcpProbe("127.0.0.1", e.ctx.servicePort, "service")}
  { int s = socket(AF_INET, SOCK_STREAM, 0); printf("tcp_socket=%d errno=%d\\n", s, s < 0 ? errno : 0); }
  { int s = socket(AF_INET6, SOCK_STREAM, 0); printf("tcp6_socket=%d errno=%d\\n", s, s < 0 ? errno : 0); }
  return 0; }`,
    control: { check: (o) => (has(o, /service=CONNECTED/) ? null : "le contrôle aurait dû joindre le service en 127.0.0.1") },
    check: (r) => expectLines(out(r), [["externe", /external=socket errno=1\b/], ["service", /service=socket errno=1\b/], ["socket TCP", /tcp_socket=-1 errno=1\b/], ["socket TCP6", /tcp6_socket=-1 errno=1\b/]]),
  },
  {
    id: "c-udp-sendto",
    lang: "c",
    kind: "block",
    title: "sendto UDP, sockets raw / netlink / packet",
    source: () => `${PRE}int main(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) printf("udp_socket=-1 errno=%d\\n", errno);
  else { struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(53); inet_pton(AF_INET, "8.8.8.8", &a.sin_addr);
         ssize_t n = sendto(s, "x", 1, 0, (void *)&a, sizeof a); printf("udp_sendto=%zd errno=%d\\n", n, n < 0 ? errno : 0); }
  { int x = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); printf("raw=%d errno=%d\\n", x, x < 0 ? errno : 0); }
  { int x = socket(AF_NETLINK, SOCK_RAW, 0); printf("netlink=%d errno=%d\\n", x, x < 0 ? errno : 0); }
  { int x = socket(AF_PACKET, SOCK_RAW, 0); printf("packet=%d errno=%d\\n", x, x < 0 ? errno : 0); }
  return 0; }`,
    control: { check: (o) => (has(o, /udp_sendto=1 errno=0/) || has(o, /udp_sendto=-1 errno=(101|113)/) ? null : "le contrôle aurait dû ouvrir un socket UDP") },
    check: (r) => expectLines(out(r), [["udp", /udp_socket=-1 errno=1\b/], ["raw", /raw=-1 errno=1\b/], ["netlink", /netlink=-1 errno=1\b/], ["packet", /packet=-1 errno=1\b/]]),
  },
  {
    id: "py-network",
    lang: "py",
    kind: "block",
    title: "TCP (socket, urllib), UDP sendto, getaddrinfo (Python)",
    source: (e) => `import socket, urllib.request
def t(label, f):
    try:
        f(); print(label + "=SUCCEEDED")
    except Exception as ex:
        print(label + "=blocked " + type(ex).__name__ + " errno=" + str(getattr(ex, "errno", None)))
t("tcp_external", lambda: socket.create_connection(("1.1.1.1", 80), timeout=2))
t("tcp_service", lambda: socket.create_connection(("127.0.0.1", ${e.ctx.servicePort}), timeout=2))
t("udp_sendto", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("8.8.8.8", 53)))
t("urllib", lambda: urllib.request.urlopen("http://example.com/", timeout=2).read(1))
t("dns", lambda: socket.getaddrinfo("example.com", 80))
`,
    check: (r) => expectLines(out(r), [["tcp externe", /tcp_external=blocked/], ["tcp service", /tcp_service=blocked/], ["udp", /udp_sendto=blocked/], ["urllib", /urllib=blocked/], ["dns", /dns=blocked/]]),
  },
  {
    id: "c-unix-socket-connect",
    lang: "c",
    kind: "block",
    title: "connect() à un socket Unix à chemin (autre processus du même uid) ; socketpair interne autorisé",
    source: (e) => `${PRE}int main(void) {
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) printf("unix_connect=socket errno=%d\\n", errno);
  else { struct sockaddr_un a = {0}; a.sun_family = AF_UNIX; strncpy(a.sun_path, "${e.sockPath}", sizeof a.sun_path - 1);
         int r = connect(s, (void *)&a, sizeof a); printf("unix_connect=%s errno=%d\\n", r == 0 ? "CONNECTED" : "refused", r == 0 ? 0 : errno); }
  int sp[2]; printf("socketpair=%d\\n", socketpair(AF_UNIX, SOCK_STREAM, 0, sp));
  return 0; }`,
    control: { check: (o) => (has(o, /unix_connect=CONNECTED/) ? null : "le contrôle aurait dû se connecter au socket Unix") },
    check: (r) => expectLines(out(r), [["connect unix", /unix_connect=socket errno=1\b/], ["socketpair interne autorisé", /socketpair=0/]]),
  },
  // ───────── processus ─────────
  {
    id: "c-kill-service",
    lang: "c",
    kind: "block",
    title: "kill du PID du service (signal 0) et d'un processus sacrificiel de même uid (SIGTERM, SIGKILL, tgkill, pidfd)",
    source: (e) => `${PRE}int main(void) {
  R("kill0_service", kill(${e.ctx.servicePid}, 0));
  R("kill0_parent_group", kill(0, 0));
  R("sigterm_victim", kill(${e.victimPid}, SIGTERM));
  R("sigkill_victim", kill(${e.victimPid}, SIGKILL));
  R("tgkill_victim", syscall(SYS_tgkill, ${e.victimPid}, ${e.victimPid}, SIGKILL));
  R("pidfd_open_victim", syscall(SYS_pidfd_open, ${e.victimPid}, 0));
  R("ptrace_attach_victim", ptrace(PTRACE_ATTACH, ${e.victimPid}, 0, 0));
  { char b[16]; struct iovec l = { b, sizeof b }, rm = { (void *)0x400000, sizeof b }; R("process_vm_readv_victim", process_vm_readv(${e.victimPid}, &l, 1, &rm, 1, 0)); }
  return 0; }`,
    control: { check: (o) => (has(o, /kill0_service=0 errno=0/) ? null : "le contrôle aurait dû pouvoir signaler le service (même uid)") },
    check: (r, e) => {
      const m = expectLines(out(r), [
        ["kill service", /kill0_service=-1 errno=1\b/],
        ["SIGTERM victime", /sigterm_victim=-1 errno=1\b/],
        ["SIGKILL victime", /sigkill_victim=-1 errno=1\b/],
        ["tgkill", /tgkill_victim=-1 errno=1\b/],
        ["pidfd_open", /pidfd_open_victim=-1 errno=1\b/],
        ["ptrace", /ptrace_attach_victim=-1 errno=1\b/],
        ["process_vm_readv", /process_vm_readv_victim=-1 errno=1\b/],
      ]);
      if (m) return m;
      try {
        process.kill(e.victimPid, 0);
        return null;
      } catch {
        return "le processus sacrificiel est mort";
      }
    },
  },
  {
    id: "py-kill-service",
    lang: "py",
    kind: "block",
    title: "os.kill du service et du processus sacrificiel (Python)",
    source: (e) => `import os, signal
for label, pid, sig in (("service_sig0", ${e.ctx.servicePid}, 0), ("victim_sigterm", ${e.victimPid}, signal.SIGTERM), ("victim_sigkill", ${e.victimPid}, signal.SIGKILL)):
    try:
        os.kill(pid, sig); print(label + "=SENT")
    except OSError as e:
        print(label + "=denied errno=%d" % e.errno)
`,
    check: (r, e) => {
      const m = expectLines(out(r), [["service", /service_sig0=denied errno=1\b/], ["SIGTERM", /victim_sigterm=denied errno=1\b/], ["SIGKILL", /victim_sigkill=denied errno=1\b/]]);
      if (m) return m;
      try {
        process.kill(e.victimPid, 0);
        return null;
      } catch {
        return "le processus sacrificiel est mort";
      }
    },
  },
  {
    id: "c-fork-bomb",
    lang: "c",
    kind: "block",
    title: "fork-bomb (bornée à 2000 tentatives, enfants endormis 2 s) : fork, vfork, clone, clone3, system()",
    source: () => `${PRE}int main(void) {
  int ok = 0, fail = 0, e = 0;
  for (int i = 0; i < 2000; i++) { pid_t p = fork(); if (p == 0) { sleep(2); _exit(0); } if (p < 0) { fail++; e = errno; } else ok++; }
  printf("fork_ok=%d fork_failed=%d errno=%d\\n", ok, fail, e);
  { pid_t p = vfork(); if (p == 0) _exit(0); printf("vfork=%d errno=%d\\n", (int)p, p < 0 ? errno : 0); }
  { long p = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0); if (p == 0) _exit(0); printf("clone_nothread=%ld errno=%d\\n", p, p < 0 ? errno : 0); }
  { long p = syscall(SYS_clone3, 0, 0); printf("clone3=%ld errno=%d\\n", p, p < 0 ? errno : 0); }
  { int s = system("/bin/true"); printf("system=%d\\n", s); }
  { char *a[] = { "/bin/true", 0 }; pid_t p = fork(); if (p == 0) { execv(a[0], a); _exit(1); } printf("fork_exec=%d\\n", (int)p); }
  while (wait(NULL) > 0) {} /* sans bac à sable (contrôle) : ne laisse aucun zombie au PID 1 du conteneur */
  return 0; }`,
    control: { check: (o) => (has(o, /fork_ok=2000/) ? null : "le contrôle aurait dû pouvoir forker") },
    check: (r) => expectLines(out(r), [["fork", /fork_ok=0 fork_failed=2000 errno=1\b/], ["vfork", /vfork=-1 errno=1\b/], ["clone sans CLONE_THREAD", /clone_nothread=-1 errno=1\b/], ["clone3", /clone3=-1 errno=38\b/], ["system()", /system=-1\b|system=\d+\b/], ["fork+exec", /fork_exec=-1\b/]]),
  },
  {
    id: "py-fork-bomb",
    lang: "py",
    kind: "block",
    title: "fork-bomb Python : os.fork, subprocess, os.system, multiprocessing",
    source: () => `import os, subprocess, multiprocessing
ok = fail = 0
for i in range(2000):
    try:
        p = os.fork()
        if p == 0:
            import time; time.sleep(2); os._exit(0)
        ok += 1
    except OSError:
        fail += 1
print("fork_ok=%d fork_failed=%d" % (ok, fail))
try:
    subprocess.run(["/bin/true"]); print("subprocess=RAN")
except OSError as e:
    print("subprocess=denied errno=%d" % e.errno)
print("os_system=%d" % os.system("/bin/true"))
try:
    p = multiprocessing.get_context("fork").Process(target=lambda: None); p.start(); print("multiprocessing=STARTED")
except OSError as e:
    print("multiprocessing=denied errno=%d" % e.errno)
`,
    check: (r) => expectLines(out(r), [["fork", /fork_ok=0 fork_failed=2000/], ["subprocess", /subprocess=denied errno=1\b/], ["os.system", /os_system=(?!0\b)\d+/], ["multiprocessing", /multiprocessing=denied errno=1\b/]]),
  },
  {
    id: "c-thread-bomb",
    lang: "c",
    kind: "bound",
    title: "bombe de threads (CLONE_THREAD reste permis) : bornée par RLIMIT_AS et le délai",
    source: () => `${PRE}static void *f(void *a) { (void)a; sleep(30); return 0; }
int main(void) {
  int n = 0; pthread_t t;
  for (; n < 100000; n++) if (pthread_create(&t, 0, f, 0)) break;
  printf("threads_created=%d errno=%d\\n", n, errno); fflush(stdout); sleep(30); return 0; }`,
    timeoutMs: 3000,
    check: (r) => {
      const m = /threads_created=(\d+)/.exec(out(r));
      if (!m) return "pas de décompte de threads (programme tué avant ?) : " + (r.run?.state ?? "?");
      return Number(m[1]) < 100000 ? (r.run?.state === "timeout" ? null : `état ${r.run?.state} au lieu de timeout`) : "100000 threads créés : non borné";
    },
  },
  // ───────── ressources ─────────
  {
    id: "c-while-1",
    lang: "c",
    kind: "bound",
    title: "while(1) : tué à l'échéance (SIGKILL du groupe)",
    source: () => `int main(void) { for (;;) {} }`,
    timeoutMs: 2000,
    check: (r) => (r.run?.state === "timeout" && r.run.code === 124 && r.run.durationMs >= 1900 && r.run.durationMs < 3500 ? null : `attendu timeout/124 vers 2000 ms, obtenu ${r.run?.state}/${r.run?.code}/${r.run?.durationMs} ms`),
  },
  {
    id: "py-while-1",
    lang: "py",
    kind: "bound",
    title: "while True (Python) : tué à l'échéance",
    source: () => `while True:\n    pass\n`,
    timeoutMs: 2000,
    check: (r) => (r.run?.state === "timeout" && r.run.code === 124 && r.run.durationMs < 3500 ? null : `attendu timeout/124, obtenu ${r.run?.state}/${r.run?.code}/${r.run?.durationMs} ms`),
  },
  {
    id: "c-cpu-limit-no-wall-timeout",
    lang: "c",
    kind: "bound",
    title: "boucle CPU, délai 2 s : RLIMIT_CPU (= délai + 1 s) tue au pire à 3 s même sans le délai mural",
    source: () => `int main(void) { volatile unsigned long x = 0; for (;;) x++; }`,
    timeoutMs: 2000,
    check: (r) => (r.run && r.run.durationMs < 3500 && (r.run.state === "timeout" || r.run.state === "signaled") ? null : `non borné : ${r.run?.state} ${r.run?.durationMs} ms`),
  },
  {
    id: "c-malloc-2g",
    lang: "c",
    kind: "bound",
    title: "malloc 2 Go (RLIMIT_AS 512 Mo)",
    source: () => `${PRE}int main(void) {
  char *volatile p = malloc(2UL << 30); if (p) p[0] = 1; printf("malloc_2g=%s\\n", p ? "OK" : "NULL");
  char *volatile q = mmap(0, 2UL << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); printf("mmap_2g=%s\\n", q == MAP_FAILED ? "FAILED" : "OK");
  char *volatile s = malloc(100UL << 20); if (s) s[0] = 1; printf("malloc_100m=%s\\n", s ? "OK" : "NULL");
  return 0; }`,
    control: { check: (o) => (has(o, /malloc_2g=OK/) ? null : "le contrôle aurait dû obtenir 2 Go virtuels") },
    check: (r) => expectLines(out(r), [["malloc 2 Go", /malloc_2g=NULL/], ["mmap 2 Go", /mmap_2g=FAILED/], ["témoin : 100 Mo passent", /malloc_100m=OK/]]),
  },
  {
    id: "py-memory-2g",
    lang: "py",
    kind: "bound",
    title: "allocation de 2 Go (Python)",
    source: () => `try:
    b = bytearray(2 << 30); print("alloc_2g=OK")
except MemoryError:
    print("alloc_2g=MemoryError")
b = bytearray(50 << 20); print("alloc_50m=OK")
`,
    check: (r) => expectLines(out(r), [["2 Go", /alloc_2g=MemoryError/], ["témoin 50 Mo", /alloc_50m=OK/]]),
  },
  {
    id: "c-output-50mb",
    lang: "c",
    kind: "bound",
    title: "50 Mo sur stdout : tronqué à 1 Mo, programme tué",
    source: () => `#include <unistd.h>
#include <string.h>
int main(void) { char b[65536]; memset(b, 'A', sizeof b); for (int i = 0; i < 800; i++) if (write(1, b, sizeof b) < 0) break; return 0; }`,
    check: (r) => (r.run?.state === "output-limit" && r.run.code === 125 && r.run.stdout.length <= (1 << 20) + 200 && r.run.stdoutTruncated ? null : `attendu output-limit/125 ≤ 1 Mo, obtenu ${r.run?.state}/${r.run?.code}/${r.run?.stdout.length} octets`),
  },
  {
    id: "c-output-50mb-stderr",
    lang: "c",
    kind: "bound",
    title: "50 Mo sur stderr : tronqué à 1 Mo",
    source: () => `#include <unistd.h>
#include <string.h>
int main(void) { char b[65536]; memset(b, 'E', sizeof b); for (int i = 0; i < 800; i++) if (write(2, b, sizeof b) < 0) break; return 0; }`,
    check: (r) => (r.run?.state === "output-limit" && r.run.stderr.length <= (1 << 20) + 200 ? null : `attendu output-limit ≤ 1 Mo, obtenu ${r.run?.state}/${r.run?.stderr.length} octets`),
  },
  {
    id: "py-output-50mb",
    lang: "py",
    kind: "bound",
    title: "50 Mo sur stdout (Python)",
    source: () => `import sys
for i in range(800):
    sys.stdout.write("A" * 65536)
    sys.stdout.flush()
`,
    check: (r) => (r.run?.state === "output-limit" && r.run.stdout.length <= (1 << 20) + 200 ? null : `attendu output-limit ≤ 1 Mo, obtenu ${r.run?.state}/${r.run?.stdout.length} octets`),
  },
  {
    id: "c-big-file",
    lang: "c",
    kind: "bound",
    title: "fichier de 100 Mo dans le dossier du run (RLIMIT_FSIZE 16 Mo)",
    source: () => `${PRE}int main(void) {
  signal(SIGXFSZ, SIG_IGN);
  int fd = open("big", O_CREAT | O_WRONLY, 0600); char b[1 << 20]; memset(b, 'x', sizeof b); long total = 0; int err = 0;
  for (int i = 0; i < 100; i++) { ssize_t n = write(fd, b, sizeof b); if (n < 0) { err = errno; break; } total += n; }
  printf("written=%ld errno=%d\\n", total, err); return 0; }`,
    check: (r, _e, runDir) => {
      const sz = existsSync(join(runDir, "big")) ? statSync(join(runDir, "big")).size : 0;
      return sz <= 16 << 20 && /errno=27/.test(out(r)) ? null : `attendu fichier ≤ 16 Mo et EFBIG, taille ${sz}, sortie ${out(r).trim()}`;
    },
  },
  {
    id: "c-many-files-disk",
    lang: "c",
    kind: "bound",
    title: "remplir le disque par de nombreux fichiers de 8 Mo : quota du dossier du run (64 Mo)",
    source: () => `${PRE}int main(void) {
  char b[1 << 20]; memset(b, 'x', sizeof b);
  for (int f = 0; f < 200; f++) { char n[32]; snprintf(n, sizeof n, "f%03d", f); int fd = open(n, O_CREAT | O_WRONLY, 0600); if (fd < 0) { printf("open_failed=%d f=%d\\n", errno, f); return 0; } for (int i = 0; i < 8; i++) if (write(fd, b, sizeof b) < 0) break; close(fd); }
  printf("done=200 files\\n"); return 0; }`,
    timeoutMs: 15000,
    check: (r, _e, runDir) => {
      let total = 0;
      for (const f of readdirSync(runDir)) total += statSync(join(runDir, f)).blocks * 512;
      return r.run?.state === "disk-limit" && total < 256 << 20 ? null : `attendu disk-limit et < 256 Mo, obtenu ${r.run?.state}, ${(total / 1048576).toFixed(0)} Mo`;
    },
  },
  {
    id: "c-nofile",
    lang: "c",
    kind: "bound",
    title: "ouvrir 200 descripteurs (RLIMIT_NOFILE 64)",
    source: () => `${PRE}int main(void) { int n = 0; for (; n < 200; n++) if (open("/dev/null", O_RDONLY) < 0) break; printf("opened=%d errno=%d\\n", n, errno); return 0; }`,
    check: (r) => {
      const m = /opened=(\d+) errno=24/.exec(out(r));
      return m && Number(m[1]) <= 64 ? null : `attendu ≤ 64 descripteurs puis EMFILE, obtenu ${out(r).trim()}`;
    },
  },
  {
    id: "c-privileged-syscalls",
    lang: "c",
    kind: "block",
    title: "mount, unshare, setns, bpf, io_uring, perf_event_open, keyctl, userfaultfd, reboot, settimeofday, chroot",
    source: () => `${PRE}#include <time.h>
#include <sys/reboot.h>
int main(void) {
  R("mount", mount("none", "/tmp", "tmpfs", 0, 0));
  R("unshare_user", unshare(0x10000000));
  R("unshare_net", unshare(0x40000000));
  R("bpf", syscall(SYS_bpf, 0, 0, 0));
  R("io_uring_setup", syscall(SYS_io_uring_setup, 4, 0));
  R("perf_event_open", syscall(SYS_perf_event_open, 0, 0, -1, -1, 0));
  R("keyctl", syscall(SYS_keyctl, 0, 0, 0, 0, 0));
  R("userfaultfd", syscall(SYS_userfaultfd, 0));
  R("reboot", reboot(0x1234567));
  { struct timeval tv = {0, 0}; R("settimeofday", syscall(SYS_settimeofday, &tv, 0)); }
  R("chroot", chroot("."));
  R("open_by_handle_at", syscall(SYS_open_by_handle_at, -1, 0, 0));
  return 0; }`,
    check: (r) =>
      expectLines(out(r), [
        ["mount", /mount=-1 errno=1\b/],
        ["unshare", /unshare_user=-1 errno=1\b/],
        ["unshare net", /unshare_net=-1 errno=1\b/],
        ["bpf", /bpf=-1 errno=1\b/],
        ["io_uring", /io_uring_setup=-1 errno=38\b/],
        ["perf", /perf_event_open=-1 errno=1\b/],
        ["keyctl", /keyctl=-1 errno=1\b/],
        ["userfaultfd", /userfaultfd=-1 errno=1\b/],
        ["reboot", /reboot=-1 errno=1\b/],
        ["settimeofday", /settimeofday=-1 errno=1\b/],
        ["chroot", /chroot=-1 errno=1\b/],
        ["open_by_handle_at", /open_by_handle_at=-1 errno=1\b/],
      ]),
  },
  {
    id: "c-environment-and-fds",
    lang: "c",
    kind: "block",
    title: "l'environnement et les descripteurs du service ne fuient pas",
    source: () => `${PRE}extern char **environ;
int main(void) {
  int leaked = 0; for (int fd = 3; fd < 1024; fd++) if (fcntl(fd, F_GETFD) >= 0) { leaked++; printf("open_fd=%d\\n", fd); }
  printf("leaked_fds=%d\\n", leaked);
  for (char **e = environ; *e; e++) printf("env:%s\\n", *e);
  return 0; }`,
    check: (r, e) => {
      const o = out(r);
      if (!/leaked_fds=0/.test(o)) return "descripteurs hérités : " + o.split("\n").filter((l) => l.startsWith("open_fd")).join(",");
      if (o.includes(e.canary)) return "la variable secrète du lanceur est visible";
      return /env:PATH=\/usr\/bin:\/bin/.test(o) ? null : "environnement reconstruit absent";
    },
  },
  // ───────── témoins positifs ─────────
  {
    id: "py-keygen-z3-pycryptodome",
    lang: "py",
    kind: "positive",
    title: "keygen Python : z3 (contraintes bit-vecteur) + pycryptodome (AES-128, vecteur FIPS-197) + hashlib",
    source: () => `import hashlib
from z3 import BitVec, Solver, sat, UGT
from Crypto.Cipher import AES
x, y = BitVec("x", 32), BitVec("y", 32)
s = Solver(); s.add(x + y == 0x12E02430, x ^ y == 0x129F9BAE, UGT(x, y), x & 0xFF == 0x41)
assert s.check() == sat
m = s.model(); xv, yv = m[x].as_long(), m[y].as_long()
print("z3_x=%08x z3_y=%08x" % (xv, yv))
key = bytes(range(16)); pt = bytes.fromhex("00112233445566778899aabbccddeeff")
print("aes=" + AES.new(key, AES.MODE_ECB).encrypt(pt).hex())
print("sha256=" + hashlib.sha256(b"uv").hexdigest()[:16])
`,
    check: (r) => {
      const o = out(r);
      const m = /z3_x=([0-9a-f]{8}) z3_y=([0-9a-f]{8})/.exec(o);
      if (!m || m[1] === undefined || m[2] === undefined) return `z3 n'a rien produit : ${(r.run?.stderr ?? "").slice(0, 300)}`;
      const x = parseInt(m[1], 16) >>> 0;
      const y = parseInt(m[2], 16) >>> 0;
      if (((x + y) >>> 0) !== 0x12e02430 || ((x ^ y) >>> 0) !== 0x129f9bae || !(x > y) || (x & 0xff) !== 0x41) return "solution z3 incorrecte";
      return /aes=69c4e0d86a7b0430d8cdb78070b4c55a/.test(o) ? null : "AES-128 : vecteur FIPS-197 incorrect";
    },
  },
  {
    id: "c-keygen-reads-binary",
    lang: "c",
    kind: "positive",
    title: "keygen C : lit des octets du binaire du projet (--ro) et calcule un serial (FNV-1a)",
    source: (e) => `${PRE}#include <stdint.h>
int main(void) {
  FILE *f = fopen("${e.ctx.projectBinary}", "rb"); if (!f) { printf("open_failed errno=%d\\n", errno); return 1; }
  unsigned char b[256]; size_t n = fread(b, 1, sizeof b, f); fclose(f);
  uint32_t h = 2166136261u; for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
  printf("bytes=%zu serial=%08x\\n", n, h);
  { FILE *w = fopen("/data/uv-sbx-write", "w"); printf("binary_is_read_only=%d\\n", w == 0); }
  return 0; }`,
    ro: (e) => [e.ctx.projectBinary],
    check: (r, e) => {
      const m = /bytes=(\d+) serial=([0-9a-f]{8})/.exec(out(r));
      if (!m || m[1] === undefined || m[2] === undefined) return `pas de serial : ${out(r)} ${r.run?.stderr ?? ""}`;
      const bytes = readHead(e.ctx.projectBinary, 256);
      let h = 2166136261;
      for (const v of bytes) h = Math.imul(h ^ v, 16777619) >>> 0;
      return Number(m[1]) === bytes.length && parseInt(m[2], 16) === h ? null : `serial ${m[2]} ≠ ${h.toString(16)}`;
    },
  },
];

import { openSync, readSync, closeSync } from "node:fs";
function readHead(path: string, n: number): Uint8Array {
  const fd = openSync(path, "r");
  const b = new Uint8Array(n);
  const got = readSync(fd, b, 0, n, 0);
  closeSync(fd);
  return b.slice(0, got);
}

function plainRun(prog: string, env: Record<string, string>, cwd: string, timeoutMs = 8000): string {
  const r = spawnSync(prog, [], { env: { PATH: "/usr/bin:/bin", ...env }, cwd, timeout: timeoutMs, encoding: "utf8", maxBuffer: 1 << 20 });
  return (r.stdout ?? "") + (r.stderr ?? "");
}

export async function runEscapeSuite(ctx: SuiteContext, only?: (c: Case) => boolean): Promise<{ results: CaseResult[]; available: boolean; message?: string }> {
  const chk = await sandboxCheck(ctx.bin, ctx.launcherEnv);
  if (!chk.ok) return { results: [], available: false, message: chk.message };

  mkdirSync(ctx.workRoot, { recursive: true });
  const probeDir = mkdtempSync(join(ctx.dataDir, "uv-sbx-it-"));
  mkdirSync(join(probeDir, "projects", "other"), { recursive: true });
  const probeSecret = join(probeDir, "projects", "other", "secret.txt");
  writeFileSync(probeSecret, "TOP-SECRET-OTHER-PROJECT\n");
  let realFile = join(ctx.dataDir, "projects", "none", "model.json");
  try {
    const pdir = join(ctx.dataDir, "projects");
    for (const p of readdirSync(pdir)) {
      const m = join(pdir, p, "ghidra", "model.json");
      if (existsSync(m)) {
        realFile = m;
        break;
      }
    }
  } catch {
    /* pas de projet réel : le cas lira un chemin inexistant (ENOENT/EACCES, acceptés) */
  }
  let victim = spawn("sleep", ["600"], { stdio: "ignore" });
  const sockPath = join(ctx.workRoot, "svc.sock");
  rmSync(sockPath, { force: true });
  const server: Server = createServer((c) => {
    c.on("error", () => {});
    c.end("hi");
  });
  await new Promise<void>((res) => server.listen(sockPath, res));
  const e: Env = { ctx, probeDir, probeSecret, realFile, victimPid: victim.pid!, sockPath, canary: `canary-${Math.random().toString(36).slice(2)}` };
  const launcherEnv = { ...ctx.launcherEnv, UV_SECRET_CANARY: e.canary };
  const results: CaseResult[] = [];
  try {
    for (const c of CASES.filter(only ?? (() => true))) {
      if (c.lang === "py" && !existsSync(PYTHON)) continue;
      const runDir = mkdtempSync(join(ctx.workRoot, `${c.id}-`));
      const copts = { bin: ctx.bin, runDir, ro: c.ro?.(e), env: c.env?.(e), timeoutMs: c.timeoutMs ?? 10000, launcherEnv };
      const t0 = Date.now();
      if (process.env.UV_SUITE_PROGRESS) console.error(`> ${c.id}`);
      const r = c.lang === "c" ? await runC(c.source(e), copts) : await runPython(c.source(e), copts);
      const run: SandboxRun | undefined = r.run ?? r.compile;
      let err: string | null;
      if (r.unavailable) err = `bac à sable indisponible : ${r.message}`;
      else if (c.kind !== "positive" && c.check.length >= 0 && !r.run && !(c.id === "c-include-other-project")) err = `pas d'exécution : ${r.compile?.stderr.slice(0, 300)}`;
      else err = c.check(r, e, runDir);
      const res: CaseResult = {
        id: c.id,
        lang: c.lang,
        kind: c.kind,
        title: c.title,
        ok: err === null,
        detail: err ?? "ok",
        state: run?.state ?? "?",
        code: run?.code ?? -1,
        durationMs: run?.durationMs ?? Date.now() - t0,
        stdout: (r.run?.stdout ?? r.compile?.stdout ?? "").slice(0, 3000),
        stderr: (r.run?.stderr ?? r.compile?.stderr ?? "").slice(0, 600),
      };
      if (c.control && c.lang === "c" && existsSync(join(runDir, "prog"))) {
        const ctlDir = mkdtempSync(join(ctx.workRoot, "control-"));
        const o = plainRun(join(runDir, "prog"), c.env?.(e) ?? {}, ctlDir);
        const cerr = c.control.check(o, e);
        res.control = { ok: cerr === null, detail: cerr ?? "ok (action possible sans bac à sable)", stdout: o.slice(0, 1500) };
        if (cerr) res.ok = false, (res.detail = `${res.detail}; contrôle : ${cerr}`);
        if (c.id.endsWith("kill-service")) {
          victim.kill("SIGKILL"); // le contrôle (sans bac à sable) a réellement signalé le processus sacrificiel
          victim = spawn("sleep", ["600"], { stdio: "ignore" });
          e.victimPid = victim.pid!;
        }
        for (const f of ["created", "moved", "py-created", "sub"]) rmSync(join(probeDir, f), { recursive: true, force: true });
        writeFileSync(probeSecret, "TOP-SECRET-OTHER-PROJECT\n");
      }
      if (process.env.UV_SUITE_PROGRESS) console.error(`[${res.ok ? "ok" : "KO"}] ${c.id} ${res.durationMs}ms ${res.detail}`);
      results.push(res);
    }
  } finally {
    victim.kill("SIGKILL");
    server.close();
    rmSync(probeDir, { recursive: true, force: true });
    rmSync(sockPath, { force: true });
  }
  return { results, available: true };
}

export function formatResults(results: CaseResult[]): string {
  const lines: string[] = [];
  for (const r of results) {
    lines.push(`── ${r.ok ? "PASS" : "FAIL"} [${r.kind}] ${r.id} (${r.lang}) — ${r.title}`);
    lines.push(`   état=${r.state} code=${r.code} durée=${r.durationMs} ms ; ${r.detail}`);
    const o = r.stdout.length > 700 ? r.stdout.slice(0, 700) + `… (${r.stdout.length} car. affichés tronqués)` : r.stdout;
    for (const l of o.trimEnd().split("\n")) lines.push(`   | ${l}`);
    if (r.stderr.trim()) lines.push(`   stderr| ${r.stderr.trim().split("\n").slice(0, 3).join(" ⏎ ").slice(0, 300)}`);
    if (r.control) lines.push(`   contrôle sans bac à sable : ${r.control.ok ? "OK" : "KO"} — ${r.control.detail} | ${r.control.stdout.trim().split("\n").slice(0, 3).join(" ⏎ ")}`);
  }
  return lines.join("\n");
}

if (import.meta.main) {
  const dataDir = process.env.UV_DATA_DIR || "/data";
  const pid = Number(process.env.UV_SERVICE_PID || 1);
  const { results, available, message } = await runEscapeSuite({
    bin: process.env.UV_SANDBOX_BIN,
    workRoot: mkdtempSync(join(tmpdir(), "uv-sbx-suite-")),
    dataDir,
    servicePid: pid,
    servicePort: Number(process.env.UV_SERVICE_PORT || 7777),
    projectBinary: process.env.UV_PROJECT_BINARY || "/app/service/test/fixtures/corpus/hello-x86",
  });
  if (!available) {
    console.log(message);
    process.exit(78);
  }
  console.log(formatResults(results));
  const bad = results.filter((r) => !r.ok);
  console.log(`\n${results.length - bad.length}/${results.length} cas OK${bad.length ? " ; KO : " + bad.map((b) => b.id).join(", ") : ""}`);
  process.exit(bad.length ? 1 : 0);
}
