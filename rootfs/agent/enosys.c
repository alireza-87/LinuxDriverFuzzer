/*
 * vdevgen-enosys: run a program with some syscall numbers answering ENOSYS.
 *
 *   vdevgen-enosys <program> [args...]     numbers from /etc/vdevgen-enosys
 *   vdevgen-modprobe [args...]             (symlink) = vdevgen-enosys /sbin/modprobe ...
 *
 * Used with custom kernels that gave a syscall number of current Linux to a
 * syscall of their own (vendor hooks). The guest user space is built for
 * current Linux: glibc tries e.g. faccessat2 (439) first and falls back on
 * ENOSYS. With the filter, every process started under it (the agent is PID
 * 1, so: all of user space) gets ENOSYS for those numbers instead of
 * running the custom kernel's syscall with unrelated arguments. The kernel
 * itself is unchanged: its syscalls still work for anything not filtered.
 *
 * Freestanding (no libc): built by docker/scripts/mkinitrd.sh with the
 * builder's compiler for the guest architecture.
 */
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

#if defined(__x86_64__)
#define NR_read 0
#define NR_write 1
#define NR_open 2
#define NR_close 3
#define NR_execve 59
#define NR_exit 60
#define NR_prctl 157
#define ARCH AUDIT_ARCH_X86_64
static long sc(long n, long a, long b, long c, long d, long e)
{
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
}
__asm__(".globl _start\n_start:\n xor %rbp,%rbp\n mov %rsp,%rdi\n and $-16,%rsp\n call cmain\n hlt\n");
#elif defined(__aarch64__)
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_exit 93
#define NR_execve 221
#define NR_prctl 167
#define ARCH AUDIT_ARCH_AARCH64
static long sc(long n, long a, long b, long c, long d, long e)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}
__asm__(".globl _start\n_start:\n mov x0, sp\n bl cmain\n");
#else
#error "vdevgen-enosys: unsupported architecture"
#endif

#define ENOSYS_ERR 38
#define MAXN 64
#define PR_SET_SECCOMP_ 22
#define PR_SET_NO_NEW_PRIVS_ 38

/* the compiler may emit these for struct copies */
void *memcpy(void *d, const void *s, size_t n)
{
    char *dd = d;
    const char *ss = s;
    while (n--)
        *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, size_t n)
{
    char *dd = d;
    while (n--)
        *dd++ = (char)c;
    return d;
}

static void say(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    sc(NR_write, 2, (long)s, n, 0, 0);
}

static int same(const char *a, const char *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static const char *base(const char *p)
{
    const char *b = p;
    for (; *p; p++)
        if (*p == '/')
            b = p + 1;
    return b;
}

static int read_numbers(unsigned *nrs)
{
    char buf[1024];
#if defined(__x86_64__)
    long fd = sc(NR_open, (long)"/etc/vdevgen-enosys", 0, 0, 0, 0);
#else
    long fd = sc(NR_openat, -100, (long)"/etc/vdevgen-enosys", 0, 0, 0);
#endif
    if (fd < 0)
        return 0;
    long len = sc(NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0);
    sc(NR_close, fd, 0, 0, 0, 0);
    if (len <= 0)
        return 0;
    buf[len] = 0;
    int n = 0;
    unsigned v = 0;
    int in = 0;
    for (char *p = buf;; p++) {
        if (*p >= '0' && *p <= '9') {
            v = v * 10 + (unsigned)(*p - '0');
            in = 1;
        } else {
            if (in && n < MAXN)
                nrs[n++] = v;
            v = 0;
            in = 0;
            if (!*p)
                break;
        }
    }
    return n;
}

void cmain(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    unsigned nrs[MAXN];
    int n = read_numbers(nrs);

    /* load arch; other arch -> allow; load nr; one JEQ per number -> ENOSYS */
    struct sock_filter f[4 + MAXN + 2];
    int k = 0;
    f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0);
    f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (int i = 0; i < n; i++)     /* match: skip to the ENOSYS return after the ALLOW */
        f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nrs[i], (unsigned char)(n - i), 0);
    f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS_ERR);
    struct sock_fprog prog = { .len = (unsigned short)k, .filter = f };

    if (n > 0) {
        if (sc(NR_prctl, PR_SET_NO_NEW_PRIVS_, 1, 0, 0, 0) < 0 ||
            sc(NR_prctl, PR_SET_SECCOMP_, SECCOMP_MODE_FILTER, (long)&prog, 0, 0) < 0)
            say("vdevgen-enosys: could not install the seccomp filter\n");
    }

    if (same(base(argv[0]), "vdevgen-modprobe")) {
        argv[0] = "/sbin/modprobe";
        sc(NR_execve, (long)"/sbin/modprobe", (long)argv, (long)envp, 0, 0);
    } else if (argc > 1) {
        sc(NR_execve, (long)argv[1], (long)(argv + 1), (long)envp, 0, 0);
    }
    say("vdevgen-enosys: exec failed\n");
    sc(NR_exit, 127, 0, 0, 0, 0);
}
