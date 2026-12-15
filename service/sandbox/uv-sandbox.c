/*
 * uv-sandbox : lanceur de code utilisateur (C compilé, Python) pour Ultraviolet (UV-002, bloc U0).
 *
 * Un processus non privilégié (uid 10001, aucune capacité) se restreint lui-même avant d'exécuter
 * la commande demandée :
 *   - NO_NEW_PRIVS ;
 *   - Landlock : lecture seule sur la toolchain et les chemins passés en `--ro`, écriture UNIQUEMENT dans
 *     `--run-dir`, TCP interdit (bind/connect), signaux et sockets abstraits vers l'extérieur interdits (ABI 6) ;
 *   - seccomp : liste de refus explicite (voir `build_filter`, justifiée dans sandbox/README.md) ;
 *   - rlimits : AS, FSIZE, NOFILE, CPU, CORE ;
 *   - le parent (superviseur) impose le délai (SIGKILL du groupe) et tronque la sortie.
 *
 * Fail-closed : si une étape de confinement échoue (Landlock absent, ABI < 4, seccomp refusé…), la commande
 * n'est JAMAIS exécutée : code 78 et « Code execution is unavailable on this machine ».
 *
 *   uv-sandbox --check
 *   uv-sandbox --phase compile|run --run-dir DIR [--ro PATH]... [--env K=V]... [--timeout-ms N]
 *              [--max-output N] [--as-mb N] [--max-disk-mb N] [--status-fd N] -- CMD [ARGS...]
 *
 * Phases : `compile` (gcc : fork/clone autorisés, aucun code utilisateur exécuté) et `run` (fork/clone sans
 * CLONE_THREAD refusés). Le reste de la politique est identique.
 *
 * Codes de sortie : celui de la commande, 128+n si tuée par le signal n, 124 délai dépassé, 125 sortie > limite,
 * 123 dossier du run > quota disque,
 * 143 arrêt demandé (SIGTERM/SIGINT/SIGHUP au superviseur), 127 exec impossible, 78 bac à sable indisponible,
 * 64 erreur d'usage. Si `--status-fd` est donné, une ligne JSON de bilan y est écrite.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#if defined(__x86_64__)
#define UV_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define UV_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "uv-sandbox : architecture non prise en charge (x86-64 et aarch64 seulement)"
#endif
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "uv-sandbox : little-endian uniquement (les arguments seccomp sont lus par leur mot bas)"
#endif

/* ---------- Landlock (déclarations locales : ne dépend pas de la version des en-têtes) ---------- */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif
struct ll_ruleset_attr {
	uint64_t handled_access_fs;
	uint64_t handled_access_net;
	uint64_t scoped;
};
struct ll_path_beneath {
	uint64_t allowed_access;
	int32_t parent_fd;
} __attribute__((packed));
#define LL_CREATE_RULESET_VERSION (1U << 0)
#define LL_RULE_PATH_BENEATH 1
#define LL_FS_EXECUTE (1ULL << 0)
#define LL_FS_WRITE_FILE (1ULL << 1)
#define LL_FS_READ_FILE (1ULL << 2)
#define LL_FS_READ_DIR (1ULL << 3)
#define LL_FS_REFER (1ULL << 13)
#define LL_FS_TRUNCATE (1ULL << 14)
#define LL_FS_IOCTL_DEV (1ULL << 15)
#define LL_NET_BIND_TCP (1ULL << 0)
#define LL_NET_CONNECT_TCP (1ULL << 1)
#define LL_SCOPE_ABSTRACT_UNIX (1ULL << 0)
#define LL_SCOPE_SIGNAL (1ULL << 1)
#define UV_MIN_LANDLOCK_ABI 4

/* Numéros communs aux deux architectures (table « générique », >= 424), au cas où les en-têtes sont anciens. */
#ifndef __NR_pidfd_send_signal
#define __NR_pidfd_send_signal 424
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#define __NR_io_uring_enter 426
#define __NR_io_uring_register 427
#endif
#ifndef __NR_open_tree
#define __NR_open_tree 428
#define __NR_move_mount 429
#define __NR_fsopen 430
#define __NR_fsconfig 431
#define __NR_fsmount 432
#define __NR_fspick 433
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#ifndef __NR_process_madvise
#define __NR_process_madvise 440
#endif
#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif

#define UNAVAILABLE_PREFIX "Code execution is unavailable on this machine"
#define MAX_LIST 64

/* ---------- configuration ---------- */
struct cfg {
	int check;
	int phase_compile;
	const char *run_dir;
	const char *ro[MAX_LIST];
	int nro;
	const char *env[MAX_LIST];
	int nenv;
	long timeout_ms;
	long max_output;
	long as_mb;
	long max_disk_mb;
	int status_fd;
	char **cmd;
};

static void die_usage(const char *msg)
{
	fprintf(stderr, "uv-sandbox: %s\n", msg);
	fprintf(stderr, "usage: uv-sandbox --check | --phase compile|run --run-dir DIR [--ro PATH]... [--env K=V]... "
			"[--timeout-ms N] [--max-output N] [--as-mb N] [--max-disk-mb N] [--status-fd N] -- CMD [ARGS...]\n");
	exit(64);
}

static long parse_num(const char *s, long lo, long hi, const char *what)
{
	char *end = NULL;
	errno = 0;
	long v = strtol(s, &end, 10);
	if (errno || !end || *end || v < lo || v > hi) {
		char buf[160];
		snprintf(buf, sizeof buf, "%s : valeur invalide (%ld..%ld attendu)", what, lo, hi);
		die_usage(buf);
	}
	return v;
}

static void parse_args(int argc, char **argv, struct cfg *c)
{
	memset(c, 0, sizeof *c);
	c->timeout_ms = 10000;
	c->max_output = 1 << 20;
	c->as_mb = 512;
	c->max_disk_mb = 64;
	c->status_fd = -1;
	int have_phase = 0;
	int i = 1;
	for (; i < argc; i++) {
		const char *a = argv[i];
		if (!strcmp(a, "--")) {
			i++;
			break;
		}
		if (!strcmp(a, "--check")) {
			c->check = 1;
			continue;
		}
		if (i + 1 >= argc)
			die_usage("option sans valeur");
		const char *v = argv[++i];
		if (!strcmp(a, "--phase")) {
			if (!strcmp(v, "compile"))
				c->phase_compile = 1;
			else if (!strcmp(v, "run"))
				c->phase_compile = 0;
			else
				die_usage("--phase : compile ou run");
			have_phase = 1;
		} else if (!strcmp(a, "--run-dir"))
			c->run_dir = v;
		else if (!strcmp(a, "--ro")) {
			if (c->nro >= MAX_LIST)
				die_usage("trop de --ro");
			c->ro[c->nro++] = v;
		} else if (!strcmp(a, "--env")) {
			if (c->nenv >= MAX_LIST || !strchr(v, '='))
				die_usage("--env K=V");
			c->env[c->nenv++] = v;
		} else if (!strcmp(a, "--timeout-ms"))
			c->timeout_ms = parse_num(v, 1, 60000, "--timeout-ms"); /* 60 s au maximum (plan U0) */
		else if (!strcmp(a, "--max-output"))
			c->max_output = parse_num(v, 1, 1 << 20, "--max-output"); /* 1 Mo au maximum */
		else if (!strcmp(a, "--as-mb"))
			c->as_mb = parse_num(v, 16, 512, "--as-mb"); /* 512 Mo au maximum */
		else if (!strcmp(a, "--max-disk-mb"))
			c->max_disk_mb = parse_num(v, 1, 1024, "--max-disk-mb");
		else if (!strcmp(a, "--status-fd"))
			c->status_fd = (int)parse_num(v, 3, 1024, "--status-fd");
		else
			die_usage("option inconnue");
	}
	c->cmd = &argv[i];
	if (c->check)
		return;
	if (!have_phase)
		die_usage("--phase obligatoire");
	if (!c->run_dir || c->run_dir[0] != '/')
		die_usage("--run-dir obligatoire (chemin absolu)");
	if (i >= argc)
		die_usage("commande manquante après --");
}

/* ---------- Landlock ---------- */
static int ll_abi(void)
{
	long v = syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION);
	if (v < 0)
		return -errno; /* ENOSYS, EOPNOTSUPP (désactivé au démarrage), EPERM (seccomp de l'hôte)… */
	const char *cap = getenv("UV_SANDBOX_MAX_ABI"); /* tests uniquement : simule un noyau plus ancien */
	if (cap && *cap && atol(cap) < v)
		v = atol(cap);
	return (int)v;
}

static uint64_t fs_mask(int abi)
{
	uint64_t m = (1ULL << 13) - 1; /* bits 0..12 : ABI 1 */
	if (abi >= 2)
		m |= LL_FS_REFER;
	if (abi >= 3)
		m |= LL_FS_TRUNCATE;
	if (abi >= 5)
		m |= LL_FS_IOCTL_DEV;
	return m;
}

static int ll_allow(int ruleset, const char *path, uint64_t access, uint64_t handled, int must_exist, char *err, size_t errlen)
{
	int fd = open(path, O_PATH | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT && !must_exist)
			return 0;
		snprintf(err, errlen, "chemin inaccessible : %s (%s)", path, strerror(errno));
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) < 0) {
		close(fd);
		snprintf(err, errlen, "fstat %s : %s", path, strerror(errno));
		return -1;
	}
	uint64_t a = access & handled;
	if (!S_ISDIR(st.st_mode)) /* hors dossier : seuls les droits « fichier » sont acceptés par le noyau */
		a &= LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_TRUNCATE | LL_FS_IOCTL_DEV;
	struct ll_path_beneath pb = { .allowed_access = a, .parent_fd = fd };
	int r = (int)syscall(__NR_landlock_add_rule, ruleset, LL_RULE_PATH_BENEATH, &pb, 0);
	int e = errno;
	close(fd);
	if (r < 0) {
		snprintf(err, errlen, "landlock_add_rule %s : %s", path, strerror(e));
		return -1;
	}
	return 0;
}

/* Lecture + exécution dans la toolchain ; /dev : seulement les périphériques utiles. Rien d'autre
 * (ni /proc, ni /sys, ni /data, ni /app, ni /tmp hors dossier du run). */
static const char *const DEFAULT_RO[] = { "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/ld.so.conf",
	"/etc/ld.so.conf.d", "/etc/alternatives", "/etc/localtime", "/opt/uv-emu", "/dev/zero", "/dev/urandom", "/dev/random", NULL };

static int apply_landlock(const struct cfg *c, int abi, int *scope_signal, char *err, size_t errlen)
{
	uint64_t handled = fs_mask(abi);
	struct ll_ruleset_attr attr = { .handled_access_fs = handled };
	size_t size = 8;
	if (abi >= 4) {
		attr.handled_access_net = LL_NET_BIND_TCP | LL_NET_CONNECT_TCP; /* aucune règle réseau : tout TCP refusé */
		size = 16;
	}
	if (abi >= 6) {
		attr.scoped = LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL;
		size = 24;
	}
	*scope_signal = abi >= 6;
	int rs = (int)syscall(__NR_landlock_create_ruleset, &attr, size, 0);
	if (rs < 0) {
		snprintf(err, errlen, "landlock_create_ruleset : %s", strerror(errno));
		return -1;
	}
	const uint64_t RO = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
	for (int i = 0; DEFAULT_RO[i]; i++)
		if (ll_allow(rs, DEFAULT_RO[i], RO, handled, 0, err, errlen) < 0)
			goto fail;
	for (int i = 0; i < c->nro; i++)
		if (ll_allow(rs, c->ro[i], RO, handled, 1, err, errlen) < 0)
			goto fail;
	if (ll_allow(rs, "/dev/null", LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_TRUNCATE, handled, 0, err, errlen) < 0)
		goto fail;
	if (c->run_dir && ll_allow(rs, c->run_dir, handled, handled, 1, err, errlen) < 0) /* seul dossier inscriptible */
		goto fail;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
		snprintf(err, errlen, "NO_NEW_PRIVS : %s", strerror(errno));
		goto fail;
	}
	if (syscall(__NR_landlock_restrict_self, rs, 0) < 0) {
		snprintf(err, errlen, "landlock_restrict_self : %s", strerror(errno));
		goto fail;
	}
	close(rs);
	return 0;
fail:
	close(rs);
	return -1;
}

/* ---------- seccomp : liste de refus ---------- */
struct filter {
	struct sock_filter ins[640];
	unsigned n;
};

static void emit(struct filter *f, struct sock_filter i)
{
	if (f->n >= sizeof f->ins / sizeof f->ins[0]) {
		fprintf(stderr, "uv-sandbox: filtre seccomp trop grand\n");
		_exit(70);
	}
	f->ins[f->n++] = i;
}
#define LD_NR() (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define LD_ARG0() (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]))
#define RET_ERR(e) (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ((e) & SECCOMP_RET_DATA))

/* nr -> errno, sans condition. */
static void deny(struct filter *f, long nr, int err)
{
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1));
	emit(f, RET_ERR(err));
}
/* nr refusé sauf si arg0 == val (int, mot bas). */
static void deny_unless_arg0_eq(struct filter *f, long nr, uint32_t val, int err)
{
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 4));
	emit(f, LD_ARG0());
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, val, 1, 0));
	emit(f, RET_ERR(err));
	emit(f, LD_NR());
}
/* nr refusé sauf si arg0 contient le bit `mask`. */
static void deny_unless_arg0_has(struct filter *f, long nr, uint32_t mask, int err)
{
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 4));
	emit(f, LD_ARG0());
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, mask, 1, 0));
	emit(f, RET_ERR(err));
	emit(f, LD_NR());
}

/*
 * Politique (défaut : autoriser ; on refuse explicitement ce qui sert à sortir du bac à sable, à atteindre
 * un autre processus ou le noyau). Une liste blanche casserait glibc/Python/gcc à chaque mise à jour.
 *  - arch inattendue (x32, i386) : le processus est tué (sinon contournement par numéros d'appel d'une autre ABI).
 */
static void build_filter(struct filter *f, int phase_compile, int scope_signal)
{
	f->n = 0;
	emit(f, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, UV_AUDIT_ARCH, 1, 0));
	emit(f, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
	emit(f, LD_NR());
#ifdef __x86_64__
	emit(f, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000u, 0, 1)); /* x32 */
	emit(f, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
#endif

	/* 1. Réseau. Le brief demandait « tout sauf AF_UNIX ». L'essai d'évasion a montré que cela ne suffit pas :
	 *    Landlock (ABI <= 8) ne contrôle PAS connect() vers un socket Unix à chemin (RESOLVE_UNIX n'arrive qu'en
	 *    ABI 9) : un programme pouvait se connecter à tout socket du système de fichiers lisible par son uid, et
	 *    seccomp ne peut pas lire le chemin (pointeur). On refuse donc socket() quelle que soit la famille (TCP, UDP,
	 *    raw, netlink, packet, ET Unix) et on ne laisse que socketpair(AF_UNIX) : paire anonyme déjà connectée,
	 *    suffisante pour l'IPC interne (Python, threads), sans moyen de joindre un autre processus. Les sockets
	 *    abstraits sont de toute façon cloisonnés par Landlock ABI 6 (scope). */
	deny(f, __NR_socket, EPERM);
#ifdef __NR_socketpair
	deny_unless_arg0_eq(f, __NR_socketpair, AF_UNIX, EPERM);
#endif
	deny(f, __NR_connect, EPERM); /* inutile sans socket(), mais bloque un descripteur hérité par erreur */
	deny(f, __NR_sendto, EPERM);  /* idem : pas d'envoi datagramme adressé */

	/* 2. Création de processus (phase run uniquement) : ni fork-bomb ni sous-processus. Un thread reste permis
	 *    (CLONE_THREAD). clone3 passe ses drapeaux par un pointeur que seccomp ne lit pas : ENOSYS, glibc
	 *    retombe sur clone(). setsid/setpgid : pas d'évasion du groupe que le superviseur tue. */
	if (!phase_compile) {
#ifdef __NR_fork
		deny(f, __NR_fork, EPERM);
#endif
#ifdef __NR_vfork
		deny(f, __NR_vfork, EPERM);
#endif
		deny_unless_arg0_has(f, __NR_clone, CLONE_THREAD, EPERM);
		deny(f, __NR_clone3, ENOSYS);
		deny(f, __NR_setsid, EPERM);
		deny(f, __NR_setpgid, EPERM);
	}

	/* 3. Signaux : Landlock ABI 6 interdit déjà tout signal vers un processus hors du bac à sable. En dessous,
	 *    on retombe sur seccomp : kill(0, …) (son propre groupe) reste permis, le reste est refusé. */
	if (!scope_signal) {
		deny_unless_arg0_eq(f, __NR_kill, 0, EPERM);
		deny(f, __NR_tkill, EPERM);
		deny(f, __NR_tgkill, EPERM);
		deny(f, __NR_rt_sigqueueinfo, EPERM);
		deny(f, __NR_rt_tgsigqueueinfo, EPERM);
		deny(f, __NR_pidfd_send_signal, EPERM);
	}

	/* 4. Autres processus : lecture/écriture mémoire, vol de descripteurs (même uid, Yama permissif). */
	deny(f, __NR_ptrace, EPERM);
	deny(f, __NR_process_vm_readv, EPERM);
	deny(f, __NR_process_vm_writev, EPERM);
	deny(f, __NR_kcmp, EPERM);
	deny(f, __NR_process_madvise, EPERM);
	deny(f, __NR_pidfd_open, EPERM);
	deny(f, __NR_pidfd_getfd, EPERM);

	/* 5. IPC partagée avec le service (même espace de noms IPC) : Landlock ne couvre ni SysV ni les files POSIX. */
	deny(f, __NR_shmget, EPERM);
	deny(f, __NR_shmat, EPERM);
	deny(f, __NR_shmctl, EPERM);
	deny(f, __NR_shmdt, EPERM);
	deny(f, __NR_msgget, EPERM);
	deny(f, __NR_msgsnd, EPERM);
	deny(f, __NR_msgrcv, EPERM);
	deny(f, __NR_msgctl, EPERM);
	deny(f, __NR_semget, EPERM);
	deny(f, __NR_semop, EPERM);
	deny(f, __NR_semctl, EPERM);
	deny(f, __NR_semtimedop, EPERM);
	deny(f, __NR_mq_open, EPERM);

	/* 6. Systèmes de fichiers et espaces de noms : défense en profondeur (sans capacité, ces appels échouent déjà). */
	deny(f, __NR_mount, EPERM);
	deny(f, __NR_umount2, EPERM);
	deny(f, __NR_pivot_root, EPERM);
	deny(f, __NR_chroot, EPERM);
	deny(f, __NR_unshare, EPERM);
	deny(f, __NR_setns, EPERM);
	deny(f, __NR_open_tree, EPERM);
	deny(f, __NR_move_mount, EPERM);
	deny(f, __NR_fsopen, EPERM);
	deny(f, __NR_fsconfig, EPERM);
	deny(f, __NR_fsmount, EPERM);
	deny(f, __NR_fspick, EPERM);
	deny(f, __NR_mount_setattr, EPERM);
	deny(f, __NR_open_by_handle_at, EPERM);

	/* 7. Surface d'attaque du noyau : eBPF, perf, io_uring (contourne une partie des LSM), userfaultfd, keyrings,
	 *    modules, kexec. */
	deny(f, __NR_bpf, EPERM);
	deny(f, __NR_perf_event_open, EPERM);
	deny(f, __NR_userfaultfd, EPERM);
	deny(f, __NR_io_uring_setup, ENOSYS);
	deny(f, __NR_io_uring_enter, ENOSYS);
	deny(f, __NR_io_uring_register, ENOSYS);
	deny(f, __NR_keyctl, EPERM);
	deny(f, __NR_add_key, EPERM);
	deny(f, __NR_request_key, EPERM);
	deny(f, __NR_kexec_load, EPERM);
	deny(f, __NR_kexec_file_load, EPERM);
	deny(f, __NR_init_module, EPERM);
	deny(f, __NR_finit_module, EPERM);
	deny(f, __NR_delete_module, EPERM);
	deny(f, __NR_syslog, EPERM);
	deny(f, __NR_lookup_dcookie, EPERM);
#ifdef __NR_modify_ldt
	deny(f, __NR_modify_ldt, EPERM);
#endif
#ifdef __NR_iopl
	deny(f, __NR_iopl, EPERM);
	deny(f, __NR_ioperm, EPERM);
#endif
#ifdef __NR__sysctl
	deny(f, __NR__sysctl, EPERM);
#endif
#ifdef __NR_uselib
	deny(f, __NR_uselib, EPERM);
#endif

	/* 8. État global de la machine. */
	deny(f, __NR_reboot, EPERM);
	deny(f, __NR_swapon, EPERM);
	deny(f, __NR_swapoff, EPERM);
	deny(f, __NR_acct, EPERM);
	deny(f, __NR_quotactl, EPERM);
	deny(f, __NR_settimeofday, EPERM);
	deny(f, __NR_clock_settime, EPERM);
	deny(f, __NR_clock_adjtime, EPERM);
	deny(f, __NR_adjtimex, EPERM);
	deny(f, __NR_sethostname, EPERM);
	deny(f, __NR_setdomainname, EPERM);

	emit(f, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

static int apply_seccomp(int phase_compile, int scope_signal, char *err, size_t errlen)
{
	static struct filter f;
	build_filter(&f, phase_compile, scope_signal);
	struct sock_fprog prog = { .len = (unsigned short)f.n, .filter = f.ins };
	if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) < 0) {
		snprintf(err, errlen, "seccomp : %s", strerror(errno));
		return -1;
	}
	return 0;
}

/* ---------- enfant : confinement puis exec ---------- */
static void report(int fd, char kind, const char *msg)
{
	char buf[512];
	int n = snprintf(buf, sizeof buf, "%c%s", kind, msg);
	if (n > 0)
		(void)!write(fd, buf, (size_t)n);
}

static void set_limit(int res, rlim_t v)
{
	struct rlimit r = { v, v };
	setrlimit(res, &r);
}

static char *find_exec(const char *cmd, char *buf, size_t len)
{
	if (strchr(cmd, '/'))
		return (char *)cmd;
	static const char *const dirs[] = { "/usr/bin", "/bin", "/usr/local/bin", NULL };
	for (int i = 0; dirs[i]; i++) {
		snprintf(buf, len, "%s/%s", dirs[i], cmd);
		if (access(buf, X_OK) == 0)
			return buf;
	}
	return (char *)cmd;
}

static void child_main(const struct cfg *c, int rep_fd, int out_w, int err_w, pid_t parent)
{
	char err[300] = "";
	setpgid(0, 0);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (getppid() != parent)
		_exit(70);
	if (dup2(out_w, 1) < 0 || dup2(err_w, 2) < 0) {
		report(rep_fd, 'S', "dup2 impossible");
		_exit(78);
	}
	if (fcntl(0, F_GETFD) < 0) {
		int nul = open("/dev/null", O_RDONLY);
		if (nul > 0)
			dup2(nul, 0);
	}
	/* Aucun descripteur du service ne survit à l'exec (sockets, pipes, journaux). */
	syscall(__NR_close_range, 3U, ~0U, CLOSE_RANGE_CLOEXEC);

	if (!c->check && chdir(c->run_dir) < 0) {
		snprintf(err, sizeof err, "dossier du run inaccessible : %s", strerror(errno));
		report(rep_fd, 'S', err);
		_exit(78);
	}
	int abi = ll_abi();
	if (abi < 0) {
		snprintf(err, sizeof err, "Landlock indisponible (%s)", strerror(-abi));
		report(rep_fd, 'S', err);
		_exit(78);
	}
	if (abi < UV_MIN_LANDLOCK_ABI) {
		snprintf(err, sizeof err, "Landlock ABI %d < %d requis (noyau 6.7 ou plus récent)", abi, UV_MIN_LANDLOCK_ABI);
		report(rep_fd, 'S', err);
		_exit(78);
	}
	int scope_signal = 0;
	if (apply_landlock(c, abi, &scope_signal, err, sizeof err) < 0 || apply_seccomp(c->phase_compile, scope_signal, err, sizeof err) < 0) {
		report(rep_fd, 'S', err);
		_exit(78);
	}
	if (c->check) {
		char ok[64];
		snprintf(ok, sizeof ok, "abi=%d", abi);
		report(rep_fd, 'K', ok);
		_exit(0);
	}

	long cpu = (c->timeout_ms + 999) / 1000 + 1; /* CPU = temps + 1 s */
	set_limit(RLIMIT_AS, (rlim_t)c->as_mb << 20);
	set_limit(RLIMIT_FSIZE, (rlim_t)16 << 20);
	set_limit(RLIMIT_NOFILE, 64);
	set_limit(RLIMIT_CPU, (rlim_t)cpu);
	set_limit(RLIMIT_CORE, 0);

	/* Environnement reconstruit : rien ne fuit depuis celui du service. */
	char *envp[MAX_LIST + 8];
	int ne = 0;
	static char home[PATH_MAX + 8], tmp[PATH_MAX + 8];
	snprintf(home, sizeof home, "HOME=%s", c->run_dir);
	snprintf(tmp, sizeof tmp, "TMPDIR=%s", c->run_dir);
	envp[ne++] = "PATH=/usr/bin:/bin";
	envp[ne++] = home;
	envp[ne++] = tmp;
	envp[ne++] = "LANG=C.UTF-8";
	envp[ne++] = "PYTHONDONTWRITEBYTECODE=1";
	for (int i = 0; i < c->nenv; i++)
		envp[ne++] = (char *)c->env[i];
	envp[ne] = NULL;

	char path[PATH_MAX];
	char *file = find_exec(c->cmd[0], path, sizeof path);
	execve(file, c->cmd, envp);
	snprintf(err, sizeof err, "exec %s : %s", c->cmd[0], strerror(errno));
	report(rep_fd, 'X', err);
	_exit(127);
}

/* ---------- parent : supervision ---------- */
static volatile sig_atomic_t g_stop;
static void on_stop(int s)
{
	(void)s;
	g_stop = 1;
}

static long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

struct stream {
	int in, out;
	long count, max;
	int open, truncated;
	const char *name;
};

/* Retourne 1 si la limite vient d'être dépassée. */
static int pump(struct stream *s)
{
	char buf[65536];
	ssize_t n = read(s->in, buf, sizeof buf);
	if (n < 0) {
		if (errno == EINTR || errno == EAGAIN)
			return 0;
		n = 0;
	}
	if (n == 0) {
		close(s->in);
		s->open = 0;
		return 0;
	}
	long room = s->max - s->count;
	long take = n < room ? n : room;
	if (take > 0) {
		long done = 0;
		while (done < take) {
			ssize_t w = write(s->out, buf + done, (size_t)(take - done));
			if (w < 0) {
				if (errno == EINTR)
					continue;
				break; /* lecteur parti : on jette */
			}
			done += w;
		}
		s->count += take;
	}
	if (n > take && !s->truncated) {
		s->truncated = 1;
		return 1;
	}
	return 0;
}

static void kill_group(pid_t pid)
{
	kill(-pid, SIGKILL);
	kill(pid, SIGKILL);
}

/* Occupation du dossier du run (blocs réellement alloués, récursif, bornée en profondeur et en nombre d'entrées).
 * Retourne -1 si la borne d'entrées est dépassée (traité comme un dépassement). */
static long dir_usage(int dfd, int depth, long *entries, long limit_bytes)
{
	DIR *d = fdopendir(dfd);
	if (!d) {
		close(dfd);
		return 0;
	}
	long total = 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (++*entries > 4096) {
			closedir(d);
			return -1;
		}
		struct stat st;
		if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue;
		total += (long)st.st_blocks * 512;
		if (S_ISDIR(st.st_mode) && depth < 16) {
			int sub = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (sub >= 0) {
				long r = dir_usage(sub, depth + 1, entries, limit_bytes);
				if (r < 0) {
					closedir(d);
					return -1;
				}
				total += r;
			}
		}
		if (total > limit_bytes)
			break;
	}
	closedir(d);
	return total;
}

static int disk_exceeded(const char *run_dir, long limit_bytes)
{
	int fd = open(run_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	long entries = 0;
	long u = dir_usage(fd, 0, &entries, limit_bytes);
	return u < 0 || u > limit_bytes;
}

static int supervise(const struct cfg *c)
{
	int rep[2], po[2], pe[2];
	if (pipe2(rep, O_CLOEXEC) < 0 || pipe2(po, O_CLOEXEC) < 0 || pipe2(pe, O_CLOEXEC) < 0) {
		perror("uv-sandbox: pipe");
		return 70;
	}
	struct sigaction sa = { .sa_handler = on_stop };
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	prctl(PR_SET_CHILD_SUBREAPER, 1); /* les petits-enfants de gcc nous reviennent : pas de zombies chez le service */

	pid_t me = getpid();
	long t0 = now_ms();
	pid_t pid = fork();
	if (pid < 0) {
		perror("uv-sandbox: fork");
		return 70;
	}
	if (pid == 0)
		child_main(c, rep[1], po[1], pe[1], me);
	close(rep[1]);
	close(po[1]);
	close(pe[1]);
	fcntl(po[0], F_SETFL, O_NONBLOCK); /* pump() ne doit jamais bloquer : le délai est surveillé dans la même boucle */
	fcntl(pe[0], F_SETFL, O_NONBLOCK);

	/* Rapport de confinement : EOF sans données = exec réussi. */
	char rbuf[512];
	ssize_t rn;
	do
		rn = read(rep[0], rbuf, sizeof rbuf - 1);
	while (rn < 0 && errno == EINTR);
	close(rep[0]);
	const char *state = "exited";
	int unavailable = 0, exec_failed = 0, check_ok = 0;
	char msg[512] = "";
	if (rn > 0) {
		rbuf[rn] = 0;
		snprintf(msg, sizeof msg, "%s", rbuf + 1);
		unavailable = rbuf[0] == 'S';
		exec_failed = rbuf[0] == 'X';
		check_ok = rbuf[0] == 'K';
	}

	struct stream so = { po[0], 1, 0, c->max_output, 1, 0, "stdout" };
	struct stream se = { pe[0], 2, 0, c->max_output, 1, 0, "stderr" };
	int status = 0, reaped = 0, killed = 0;
	long deadline = now_ms() + c->timeout_ms;
	const char *why = NULL;
	long next_disk = now_ms() + 100;
	while (!reaped) {
		struct pollfd p[2];
		int np = 0;
		if (so.open)
			p[np++] = (struct pollfd){ so.in, POLLIN, 0 };
		if (se.open)
			p[np++] = (struct pollfd){ se.in, POLLIN, 0 };
		long left = deadline - now_ms();
		if (left < 0)
			left = 0;
		int wait = (int)(left < 50 ? left : 50);
		if (np)
			poll(p, (nfds_t)np, wait);
		else
			poll(NULL, 0, wait);
		int over = 0;
		if (so.open)
			over |= pump(&so) ? 1 : 0;
		if (se.open)
			over |= pump(&se) ? 2 : 0;
		if (!killed) {
			if (g_stop) {
				why = "stopped";
				killed = 1;
			} else if (over) {
				why = "output-limit";
				killed = 1;
				const char *m = "\n[uv-sandbox] Output truncated\n";
				(void)!write(over & 1 ? 1 : 2, m, strlen(m));
			} else if (now_ms() >= deadline) {
				why = "timeout";
				killed = 1;
			} else if (now_ms() >= next_disk) {
				next_disk = now_ms() + 100;
				if (disk_exceeded(c->run_dir, c->max_disk_mb << 20)) {
					why = "disk-limit";
					killed = 1;
				}
			}
			if (killed)
				kill_group(pid);
		}
		pid_t r = waitpid(pid, &status, WNOHANG);
		if (r == pid)
			reaped = 1;
	}
	kill(-pid, SIGKILL); /* le chef est parti : rien ne doit rester dans le groupe */
	/* Récolte tous les descendants récupérés comme subreaper. */
	for (int i = 0; i < 40; i++) {
		int st;
		pid_t r = waitpid(-1, &st, WNOHANG);
		if (r > 0)
			continue;
		if (r < 0 && errno == ECHILD)
			break;
		usleep(5000);
	}
	/* Vide ce qui reste dans les tubes (non bloquant). */
	fcntl(so.in, F_SETFL, O_NONBLOCK);
	fcntl(se.in, F_SETFL, O_NONBLOCK);
	for (int i = 0; i < 64 && (so.open || se.open); i++) {
		if (so.open)
			pump(&so);
		if (se.open)
			pump(&se);
	}

	int code, sig = 0, exit_code = -1;
	if (WIFEXITED(status))
		exit_code = WEXITSTATUS(status);
	if (WIFSIGNALED(status))
		sig = WTERMSIG(status);
	if (unavailable) {
		state = "unavailable";
		code = 78;
		fprintf(stderr, UNAVAILABLE_PREFIX ": %s\n", msg);
	} else if (exec_failed) {
		state = "exec-failed";
		code = 127;
		fprintf(stderr, "uv-sandbox: %s\n", msg);
	} else if (why) {
		state = why;
		code = !strcmp(why, "timeout") ? 124 : !strcmp(why, "output-limit") ? 125 : !strcmp(why, "disk-limit") ? 123 : 143;
	} else if (sig) {
		state = "signaled";
		code = 128 + sig;
	} else {
		code = exit_code;
	}
	if (c->check) {
		if (check_ok)
			printf("{\"ok\":true,\"landlockAbi\":%s}\n", msg + 4);
		else
			printf("{\"ok\":false,\"reason\":\"unavailable\"}\n");
	}
	if (c->status_fd >= 3 && fcntl(c->status_fd, F_GETFD) >= 0) {
		dprintf(c->status_fd,
			"{\"state\":\"%s\",\"exitCode\":%d,\"signal\":%d,\"durationMs\":%ld,\"stdoutBytes\":%ld,\"stderrBytes\":%ld,"
			"\"stdoutTruncated\":%s,\"stderrTruncated\":%s}\n",
			state, exit_code, sig, now_ms() - t0, so.count, se.count, so.truncated ? "true" : "false", se.truncated ? "true" : "false");
	}
	return code;
}

int main(int argc, char **argv)
{
	struct cfg c;
	parse_args(argc, argv, &c);
	return supervise(&c);
}
