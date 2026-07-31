/* ============================================================================
 *  sandbox.c  --  User-Space Malware Analysis Sandbox
 *  Runs an UNTRUSTED binary as a child and enforces a resource/lifetime
 *  policy on it entirely from the OUTSIDE. The monitored program never
 *  participates in its own monitoring or termination.
 *
 *  Build:  gcc -Wall -Wextra -O2 -pthread -o sandbox sandbox.c
 *  Usage:  ./sandbox [options] -- <binary> [args...]
 * ==========================================================================*/

#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <ctype.h>
#include <signal.h>
#include <pthread.h>
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <limits.h>
#include <sys/prctl.h>

/* ---------------- 1. POLICY (set by the SUPERVISOR only) --------------- */
typedef struct {
    int    wall_limit_sec;      /* max wall-clock lifetime               */
    int    cpu_limit_sec;       /* RLIMIT_CPU  (kernel sends SIGXCPU)    */
    long   rss_limit_kb;        /* soft limit watched from /proc         */
    long   as_limit_kb;         /* RLIMIT_AS   (hard address-space cap)  */
    long   fsize_limit_kb;      /* RLIMIT_FSIZE(kernel sends SIGXFSZ)    */
    int    proc_limit;          /* max processes in the sandbox group    */
    int    nproc_rlimit;        /* RLIMIT_NPROC (anti fork-bomb)         */
    int    sample_ms;           /* /proc sampling interval               */
    int    grace_ms;            /* SIGTERM -> SIGKILL grace period       */
    char  *logfile;
    char  *workdir;
} policy_t;

/* ------------- 2. SHARED STATE - 3 threads, so mutex protected --------- */
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t  cv;         /* broadcast whenever state changes     */

    pid_t  child_pid;           /* == process-group id of the sandbox   */
    int    child_alive;         /* 1 until waitpid() returns            */
    int    child_status;        /* raw status from waitpid()            */

    int    term_requested;      /* SIGTERM already sent?                */
    int    kill_escalated;      /* SIGKILL already sent?                */
    struct timespec term_time;  /* when SIGTERM was sent                */

    long   peak_rss_kb;
    double peak_cpu_sec;
    int    peak_procs;
    long   samples;

    char   verdict[64];
    char   detail[192];
} shared_state_t;

static shared_state_t   ST;
static policy_t         POL;
static FILE            *LOGFP   = NULL;
static pthread_mutex_t  LOGLOCK = PTHREAD_MUTEX_INITIALIZER;
static struct timespec  T0;
static volatile sig_atomic_t g_operator_abort = 0;   /* set by Ctrl-C   */

/* ---------------- 3. TIME + LOGGING ------------------------------------ */
static double now_elapsed(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - T0.tv_sec) + (t.tv_nsec - T0.tv_nsec) / 1e9;
}

/* Every thread logs through here. One mutex serialises writes so that two
 * threads can never interleave half a line into the log file.           */
static void logmsg(const char *tag, const char *fmt, ...)
{
    char body[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    char stamp[32];
    time_t raw = time(NULL);
    struct tm tmv;
    localtime_r(&raw, &tmv);
    strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tmv);

    pthread_mutex_lock(&LOGLOCK);
    fprintf(stdout, "[%s] [%8.3fs] [%-9s] %s\n", stamp, now_elapsed(), tag, body);
    fflush(stdout);
    if (LOGFP) {
        fprintf(LOGFP, "[%s] [%8.3fs] [%-9s] %s\n", stamp, now_elapsed(), tag, body);
        fflush(LOGFP);
    }
    pthread_mutex_unlock(&LOGLOCK);
}

/* ------- 4. /proc PARSING - observation without cooperation ------------ */
static int proc_sample(pid_t pid, long *rss_kb, double *cpu_sec)
{
    char path[64], buf[2048];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    /* field 2 (comm) may contain spaces and ')' -> start after LAST ')' */
    char *p = strrchr(buf, ')');
    if (!p) return -1;
    p += 2;                                  /* skip ") "               */

    long   fields_l[24];
    int    idx = 0;
    char  *tok = strtok(p, " ");
    tok = strtok(NULL, " ");                 /* skip the state char     */
    while (tok && idx < 24) {
        fields_l[idx++] = strtol(tok, NULL, 10);
        tok = strtok(NULL, " ");
    }
    /* after state: 0=ppid 1=pgrp 2=session 3=tty 4=tpgid 5=flags
       6=minflt 7=cminflt 8=majflt 9=cmajflt 10=utime 11=stime
       ... 20=rss(pages)                                               */
    if (idx < 21) return -1;

    long ticks = fields_l[10] + fields_l[11];
    long hz    = sysconf(_SC_CLK_TCK);
    *cpu_sec   = (hz > 0) ? (double)ticks / (double)hz : 0.0;

    long pages = fields_l[20];
    *rss_kb    = pages * (sysconf(_SC_PAGESIZE) / 1024);
    return 0;
}

/* Count live processes belonging to process-group `pgid`.               */
static int proc_group_count(pid_t pgid, long *group_rss_kb)
{
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *e;
    int count = 0;
    long rss_total = 0;

    while ((e = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        pid_t pid = (pid_t)atoi(e->d_name);

        char path[64], buf[2048];
        snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';

        char *p = strrchr(buf, ')');
        if (!p) continue;
        p += 2;
        char *save = NULL;
        char *t1 = strtok_r(p, " ", &save);      /* state  */
        char *t2 = strtok_r(NULL, " ", &save);   /* ppid   */
        char *t3 = strtok_r(NULL, " ", &save);   /* pgrp   */
        (void)t2;
        if (!t1 || !t3) continue;
        if (t1[0] == 'Z') continue;              /* zombie: already dead */
        if ((pid_t)atoi(t3) == pgid) {
            count++;
            long r; double c;
            if (proc_sample(pid, &r, &c) == 0) rss_total += r;
        }
    }
    closedir(d);
    if (group_rss_kb) *group_rss_kb = rss_total;
    return count;
}

/* ---------- 5. TERMINATION POLICY (SIGTERM -> grace -> SIGKILL) -------- */
static void request_termination(const char *verdict, const char *detail)
{
    pthread_mutex_lock(&ST.lock);
    if (!ST.child_alive || ST.term_requested) {      /* already handled */
        pthread_mutex_unlock(&ST.lock);
        return;
    }
    ST.term_requested = 1;
    clock_gettime(CLOCK_MONOTONIC, &ST.term_time);
    snprintf(ST.verdict, sizeof(ST.verdict), "%s", verdict);
    snprintf(ST.detail,  sizeof(ST.detail),  "%s", detail);
    pid_t pgid = ST.child_pid;
    pthread_cond_broadcast(&ST.cv);
    pthread_mutex_unlock(&ST.lock);

    logmsg("POLICY", "VIOLATION: %s -- %s", verdict, detail);
    logmsg("SIGNAL", "sending SIGTERM to process group -%d (polite stop)",
           (int)pgid);
    if (kill(-pgid, SIGTERM) < 0)
        logmsg("SIGNAL", "kill(SIGTERM) failed: %s", strerror(errno));
}

static void escalate_to_sigkill(void)
{
    pthread_mutex_lock(&ST.lock);
    if (!ST.child_alive || ST.kill_escalated) {
        pthread_mutex_unlock(&ST.lock);
        return;
    }
    ST.kill_escalated = 1;
    pid_t pgid = ST.child_pid;
    pthread_mutex_unlock(&ST.lock);

    logmsg("SIGNAL", "child ignored SIGTERM after %d ms grace -- ESCALATING",
           POL.grace_ms);
    logmsg("SIGNAL", "sending SIGKILL to process group -%d (uncatchable)",
           (int)pgid);
    if (kill(-pgid, SIGKILL) < 0)
        logmsg("SIGNAL", "kill(SIGKILL) failed: %s", strerror(errno));
}

/* ------- 6. THREAD A : WATCHDOG - deadline + kill escalation ----------- */
static void *watchdog_thread(void *arg)
{
    (void)arg;
    logmsg("WATCHDOG", "started - wall-clock limit %d s, grace %d ms",
           POL.wall_limit_sec, POL.grace_ms);

    for (;;) {
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += 100L * 1000000L;          /* wake every 100ms */
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }

        pthread_mutex_lock(&ST.lock);
        while (ST.child_alive)
            if (pthread_cond_timedwait(&ST.cv, &ST.lock, &deadline) == ETIMEDOUT)
                break;
        int alive  = ST.child_alive;
        int termed = ST.term_requested;
        struct timespec tt = ST.term_time;
        pthread_mutex_unlock(&ST.lock);

        if (!alive) break;                            /* child finished  */

        if (g_operator_abort && !termed) {
            request_termination("OPERATOR_ABORT",
                                "analyst pressed Ctrl-C - tearing down sandbox");
            continue;
        }

        double el = now_elapsed();
        if (!termed && el >= (double)POL.wall_limit_sec) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "wall-clock budget of %d s exhausted (ran %.2f s) - "
                     "binary is hanging or spinning", POL.wall_limit_sec, el);
            request_termination("WALL_CLOCK_TIMEOUT", msg);
            continue;
        }

        if (termed) {                                 /* grace countdown */
            struct timespec nowt;
            clock_gettime(CLOCK_MONOTONIC, &nowt);
            double since = (nowt.tv_sec - tt.tv_sec)
                         + (nowt.tv_nsec - tt.tv_nsec) / 1e9;
            if (since * 1000.0 >= POL.grace_ms)
                escalate_to_sigkill();
        }
    }
    logmsg("WATCHDOG", "exiting - child no longer alive");
    return NULL;
}

/* ------- 7. THREAD B : MONITOR - samples /proc from the outside -------- */
static void *monitor_thread(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&ST.lock);
    pid_t pgid = ST.child_pid;
    pthread_mutex_unlock(&ST.lock);

    logmsg("MONITOR", "started - RSS limit %ld kB, process limit %d, "
                      "interval %d ms",
           POL.rss_limit_kb, POL.proc_limit, POL.sample_ms);

    for (;;) {
        pthread_mutex_lock(&ST.lock);
        int alive = ST.child_alive;
        pthread_mutex_unlock(&ST.lock);
        if (!alive) break;

        long grp_rss = 0;
        int  nproc = proc_group_count(pgid, &grp_rss);
        long rss = 0; double cpu = 0.0;
        proc_sample(pgid, &rss, &cpu);
        if (grp_rss > rss) rss = grp_rss;   /* charge the whole group   */

        if (nproc <= 0) {
            struct timespec ts = {0, (long)POL.sample_ms * 1000000L};
            nanosleep(&ts, NULL);
            continue;
        }

        pthread_mutex_lock(&ST.lock);
        ST.samples++;
        if (rss   > ST.peak_rss_kb)  ST.peak_rss_kb  = rss;
        if (cpu   > ST.peak_cpu_sec) ST.peak_cpu_sec = cpu;
        if (nproc > ST.peak_procs)   ST.peak_procs   = nproc;
        long snap_samples = ST.samples;
        pthread_mutex_unlock(&ST.lock);

        if (snap_samples % 5 == 1)          /* keep the log readable    */
            logmsg("MONITOR", "sample #%ld: procs=%d rss=%ld kB cpu=%.2f s",
                   snap_samples, nproc, rss, cpu);

        if (POL.rss_limit_kb > 0 && rss > POL.rss_limit_kb) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "resident memory %ld kB exceeded limit %ld kB - "
                     "possible memory-exhaustion attack", rss, POL.rss_limit_kb);
            request_termination("MEMORY_LIMIT_EXCEEDED", msg);
        }
        if (POL.proc_limit > 0 && nproc > POL.proc_limit) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "%d processes in sandbox group exceeds limit %d - "
                     "possible fork bomb", nproc, POL.proc_limit);
            request_termination("PROCESS_LIMIT_EXCEEDED", msg);
        }

        struct timespec ts = {0, (long)POL.sample_ms * 1000000L};
        nanosleep(&ts, NULL);
    }
    logmsg("MONITOR", "exiting - final sample count %ld", ST.samples);
    return NULL;
}

/* ------- 8. THREAD C : REAPER - blocks in waitpid(), publishes result -- */
static void *reaper_thread(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&ST.lock);
    pid_t pid = ST.child_pid;
    pthread_mutex_unlock(&ST.lock);

    logmsg("REAPER", "blocking in waitpid() on pid %d", (int)pid);

    int status = 0;
    pid_t r;
    do { r = waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);

    pthread_mutex_lock(&ST.lock);
    ST.child_alive  = 0;
    ST.child_status = status;
    if (ST.verdict[0] == '\0') {
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            snprintf(ST.verdict, sizeof(ST.verdict), "COMPLETED_CLEAN");
            snprintf(ST.detail, sizeof(ST.detail),
                     "binary finished on its own inside every limit");
        } else if (WIFEXITED(status)) {
            snprintf(ST.verdict, sizeof(ST.verdict), "COMPLETED_NONZERO");
            snprintf(ST.detail, sizeof(ST.detail),
                     "binary exited by itself with code %d", WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            snprintf(ST.verdict, sizeof(ST.verdict), "KERNEL_RLIMIT_KILL");
            snprintf(ST.detail, sizeof(ST.detail),
                     "kernel killed it with %s (a setrlimit ceiling was hit)",
                     strsignal(WTERMSIG(status)));
        }
    }
    pthread_cond_broadcast(&ST.cv);
    pthread_mutex_unlock(&ST.lock);

    logmsg("REAPER", "waitpid() returned - child %d reaped", (int)pid);

    /* Sweep up orphans the malware may have left behind in the group.  */
    if (kill(-pid, 0) == 0) {
        int leftovers = proc_group_count(pid, NULL);
        logmsg("REAPER", "%d leftover process(es) still in group -%d "
                         "-> SIGKILL sweep", leftovers, (int)pid);
        kill(-pid, SIGKILL);
        usleep(200000);

        /* thanks to PR_SET_CHILD_SUBREAPER the orphans were re-parented
         * to US, not to init, so we can reap them and leave no zombies */
        int reaped = 0, st;
        while (waitpid(-1, &st, WNOHANG) > 0) reaped++;
        logmsg("REAPER", "reaped %d orphaned grandchild process(es)", reaped);
        logmsg("REAPER", "post-sweep live process count in group -%d: %d",
               (int)pid, proc_group_count(pid, NULL));
    }
    return NULL;
}

/* ---------- 9. CONTROLLER SIGNAL HANDLING (async-signal-safe) ---------- */
static void controller_sig_handler(int sig)
{
    (void)sig;
    g_operator_abort = 1;      /* only a flag - real work done by thread */
}

/* ---------- 10. CHILD SIDE : lock-down, then execve -------------------- */
static void set_limit(int res, rlim_t val, const char *name)
{
    struct rlimit rl;
    rl.rlim_cur = val;
    rl.rlim_max = val;
    if (setrlimit(res, &rl) < 0)
        fprintf(stderr, "[sandbox-child] setrlimit(%s) failed: %s\n",
                name, strerror(errno));
}

static void child_entry(char **argv_child)
{
    /* (a) New session + process group: the child and EVERY process it
     *     ever forks share pgid == our pid, so one kill(-pgid) removes
     *     the entire infection.                                        */
    if (setsid() < 0)
        fprintf(stderr, "[sandbox-child] setsid failed: %s\n", strerror(errno));

    /* (b) Kernel ceilings applied BEFORE the untrusted code runs. They
     *     are inherited across execve and cannot be raised again.      */
    if (POL.cpu_limit_sec > 0) {
        /* soft < hard on purpose: SIGXCPU first (diagnosable), then an
         * unblockable SIGKILL at the hard limit as the backstop.       */
        struct rlimit rl;
        rl.rlim_cur = (rlim_t)POL.cpu_limit_sec;
        rl.rlim_max = (rlim_t)POL.cpu_limit_sec + 2;
        if (setrlimit(RLIMIT_CPU, &rl) < 0)
            fprintf(stderr, "[sandbox-child] setrlimit(RLIMIT_CPU) failed: %s\n",
                    strerror(errno));
    }
    if (POL.as_limit_kb > 0)
        set_limit(RLIMIT_AS, (rlim_t)POL.as_limit_kb * 1024, "RLIMIT_AS");
    if (POL.fsize_limit_kb > 0)
        set_limit(RLIMIT_FSIZE, (rlim_t)POL.fsize_limit_kb * 1024, "RLIMIT_FSIZE");
    if (POL.nproc_rlimit > 0)
        set_limit(RLIMIT_NPROC, POL.nproc_rlimit, "RLIMIT_NPROC");
    set_limit(RLIMIT_CORE, 0, "RLIMIT_CORE");        /* no core dumps   */

    /* (c) Confine file activity to a throw-away directory.             */
    if (POL.workdir && chdir(POL.workdir) < 0)
        fprintf(stderr, "[sandbox-child] chdir(%s) failed: %s\n",
                POL.workdir, strerror(errno));

    /* (d) Minimal, sanitised environment - no host secrets leak in.    */
    char *envp[] = { "PATH=/usr/bin:/bin", "HOME=/tmp", "LANG=C",
                     "SANDBOX=1", NULL };

    execve(argv_child[0], argv_child, envp);

    fprintf(stderr, "[sandbox-child] execve(%s) failed: %s\n",
            argv_child[0], strerror(errno));
    _exit(127);
}

/* ---------------- 11. USAGE ------------------------------------------- */
static void usage(const char *me)
{
    fprintf(stderr,
"User-Space Malware Analysis Sandbox\n"
"Usage: %s [options] -- <binary> [args ...]\n\n"
"  -t SEC   wall-clock limit                 (default 10)\n"
"  -c SEC   RLIMIT_CPU cpu-time limit        (default 5)\n"
"  -m KB    RSS soft limit watched via /proc (default 65536)\n"
"  -M KB    RLIMIT_AS hard address space cap (default 0 = off)\n"
"  -f KB    RLIMIT_FSIZE max file size       (default 1024)\n"
"  -p N     max processes in sandbox group   (default 8)\n"
"  -n N     RLIMIT_NPROC per-user proc cap   (default 0 = off)\n"
"  -i MS    /proc sampling interval          (default 200)\n"
"  -g MS    SIGTERM->SIGKILL grace period    (default 2000)\n"
"  -d DIR   working directory for the child  (default ./sandbox_fs)\n"
"  -l FILE  log file                         (default logs/sandbox.log)\n"
"  -h       this help\n", me);
}

/* ---------------- 12. MAIN -------------------------------------------- */
int main(int argc, char **argv)
{
    POL.wall_limit_sec = 10;
    POL.cpu_limit_sec  = 5;
    POL.rss_limit_kb   = 65536;      /* 64 MB */
    POL.as_limit_kb    = 0;
    POL.fsize_limit_kb = 1024;       /* 1 MB  */
    POL.proc_limit     = 8;
    POL.nproc_rlimit   = 0;
    POL.sample_ms      = 200;
    POL.grace_ms       = 2000;
    POL.workdir        = "./sandbox_fs";
    POL.logfile        = "logs/sandbox.log";

    int opt;
    while ((opt = getopt(argc, argv, "t:c:m:M:f:p:n:i:g:d:l:h")) != -1) {
        switch (opt) {
            case 't': POL.wall_limit_sec = atoi(optarg); break;
            case 'c': POL.cpu_limit_sec  = atoi(optarg); break;
            case 'm': POL.rss_limit_kb   = atol(optarg); break;
            case 'M': POL.as_limit_kb    = atol(optarg); break;
            case 'f': POL.fsize_limit_kb = atol(optarg); break;
            case 'p': POL.proc_limit     = atoi(optarg); break;
            case 'n': POL.nproc_rlimit   = atoi(optarg); break;
            case 'i': POL.sample_ms      = atoi(optarg); break;
            case 'g': POL.grace_ms       = atoi(optarg); break;
            case 'd': POL.workdir        = optarg;       break;
            case 'l': POL.logfile        = optarg;       break;
            default : usage(argv[0]); return 2;
        }
    }
    if (optind >= argc) { usage(argv[0]); return 2; }

    char **child_argv = &argv[optind];

    /* Resolve the target to an ABSOLUTE path now, because the child
     * chdir()s into the sandbox directory before execve().            */
    static char target_abs[PATH_MAX];
    if (child_argv[0][0] != '/') {
        if (realpath(child_argv[0], target_abs))
            child_argv[0] = target_abs;
    }

    mkdir("logs", 0755);
    mkdir(POL.workdir, 0755);
    LOGFP = fopen(POL.logfile, "a");
    if (!LOGFP) fprintf(stderr, "warning: cannot open log %s: %s\n",
                        POL.logfile, strerror(errno));

    clock_gettime(CLOCK_MONOTONIC, &T0);

    memset(&ST, 0, sizeof(ST));
    pthread_mutex_init(&ST.lock, NULL);
    pthread_cond_init(&ST.cv, NULL);
    ST.child_alive = 1;

    logmsg("SANDBOX", "==================================================");
    logmsg("SANDBOX", "analysis session start - target: %s", child_argv[0]);
    logmsg("SANDBOX", "policy: wall=%ds cpu=%ds rss=%ldkB as=%ldkB "
                      "fsize=%ldkB procs=%d grace=%dms",
           POL.wall_limit_sec, POL.cpu_limit_sec, POL.rss_limit_kb,
           POL.as_limit_kb, POL.fsize_limit_kb, POL.proc_limit, POL.grace_ms);
    logmsg("SANDBOX", "supervisor pid %d", (int)getpid());

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = controller_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* Become a child subreaper: orphaned grandchildren are re-parented
     * to THIS supervisor instead of init, so nothing escapes.         */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0)
        logmsg("SANDBOX", "supervisor registered as child subreaper");

    /* ---- FORK ---- */
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }

    if (pid == 0) {
        child_entry(child_argv);           /* never returns            */
        _exit(127);
    }

    /* ---- PARENT = supervisor ---- */
    pthread_mutex_lock(&ST.lock);
    ST.child_pid = pid;
    pthread_mutex_unlock(&ST.lock);

    logmsg("SANDBOX", "fork() ok - untrusted child pid %d (process group -%d)",
           (int)pid, (int)pid);

    pthread_t th_watch, th_mon, th_reap;
    pthread_create(&th_reap,  NULL, reaper_thread,   NULL);
    pthread_create(&th_watch, NULL, watchdog_thread, NULL);
    pthread_create(&th_mon,   NULL, monitor_thread,  NULL);

    pthread_join(th_reap,  NULL);
    pthread_join(th_watch, NULL);
    pthread_join(th_mon,   NULL);

    /* ---- FORENSIC SUMMARY ---- */
    struct rusage ru;
    getrusage(RUSAGE_CHILDREN, &ru);
    double elapsed = now_elapsed();

    pthread_mutex_lock(&ST.lock);
    int  status  = ST.child_status;
    long peakrss = ST.peak_rss_kb;
    int  peakp   = ST.peak_procs;
    long nsamp   = ST.samples;
    char verdict[64], detail[192];
    snprintf(verdict, sizeof(verdict), "%s",
             ST.verdict[0] ? ST.verdict : "UNKNOWN");
    snprintf(detail, sizeof(detail), "%s", ST.detail);
    pthread_mutex_unlock(&ST.lock);

    logmsg("RESULT", "--------------------------------------------------");
    logmsg("RESULT", "verdict          : %s", verdict);
    if (detail[0]) logmsg("RESULT", "reason           : %s", detail);
    if (WIFEXITED(status))
        logmsg("RESULT", "child outcome    : exited normally, code %d",
               WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        logmsg("RESULT", "child outcome    : KILLED by signal %d (%s)",
               WTERMSIG(status), strsignal(WTERMSIG(status)));
    logmsg("RESULT", "wall clock       : %.3f s", elapsed);
    logmsg("RESULT", "cpu (user/sys)   : %.3f s / %.3f s",
           ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6,
           ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6);
    logmsg("RESULT", "peak RSS (/proc) : %ld kB", peakrss);
    logmsg("RESULT", "peak RSS (rusage): %ld kB", ru.ru_maxrss);
    logmsg("RESULT", "peak proc count  : %d", peakp);
    logmsg("RESULT", "samples taken    : %ld", nsamp);
    logmsg("SANDBOX", "analysis session end");
    logmsg("SANDBOX", "==================================================");

    if (LOGFP) fclose(LOGFP);
    pthread_mutex_destroy(&ST.lock);
    pthread_cond_destroy(&ST.cv);

    if (!strcmp(verdict, "COMPLETED_CLEAN"))   return 0;
    if (!strncmp(verdict, "COMPLETED", 9))     return 1;
    return 3;                                   /* policy termination  */
}