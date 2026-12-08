/*
 * vdevgen-rtcalarm: exercise an RTC driver's alarm interrupt path from user
 * space, the way any RTC user does: read the time, set an alarm 2 s later
 * (RTC_WKALM_SET, enabled), wait for it on /dev/rtcN (the driver's interrupt
 * handler -> rtc_update_irq() -> read() returns), then disable it.
 *
 *   vdevgen-rtcalarm /dev/rtc1     prints "fired=1 data=0x..." or "fired=0 ..."
 *
 * Freestanding (no libc), like enosys.c: built by docker/scripts/mkinitrd.sh
 * with the builder's compiler for the guest architecture.
 */
#include <linux/rtc.h>
#include <linux/time.h>
#include <linux/poll.h>
#include <stddef.h>

#if defined(__x86_64__)
#define NR_read 0
#define NR_write 1
#define NR_open 2
#define NR_close 3
#define NR_ioctl 16
#define NR_exit 60
#define NR_ppoll 271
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
#define NR_ioctl 29
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_ppoll 73
#define NR_exit 93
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
#error "vdevgen-rtcalarm: unsupported architecture"
#endif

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

static void out(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    sc(NR_write, 1, (long)s, n, 0, 0);
}

static void outnum(long v)
{
    char b[24];
    int i = sizeof(b) - 1;
    int neg = v < 0;
    unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
    b[i] = 0;
    do {
        b[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u && i > 1);
    if (neg)
        b[--i] = '-';
    out(b + i);
}

static void outhex(unsigned long v)
{
    char b[19];
    int i = sizeof(b) - 1;
    b[i] = 0;
    do {
        b[--i] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v && i > 2);
    b[--i] = 'x';
    b[--i] = '0';
    out(b + i);
}

static void fail(const char *what, long err)
{
    out("fired=0 error=");
    out(what);
    out(":");
    outnum(err);
    out("\n");
    sc(NR_exit, 1, 0, 0, 0, 0);
}

void cmain(long *sp)
{
    char **argv = (char **)(sp + 1);
    const char *dev = sp[0] > 1 ? argv[1] : "/dev/rtc0";
    struct rtc_wkalrm al;
    struct rtc_time *t = &al.time;
    struct pollfd p;
    struct timespec ts = { 3, 0 };
    unsigned long data = 0;
    long fd, r;

#if defined(__x86_64__)
    fd = sc(NR_open, (long)dev, 0 /* O_RDONLY */, 0, 0, 0);
#else
    fd = sc(NR_openat, -100, (long)dev, 0, 0, 0);
#endif
    if (fd < 0)
        fail("open", fd);
    memset(&al, 0, sizeof(al));
    r = sc(NR_ioctl, fd, RTC_RD_TIME, (long)t, 0, 0);
    if (r < 0)
        fail("RTC_RD_TIME", r);
    t->tm_sec += 2;                     /* 2 s later; carry far enough for a test */
    if (t->tm_sec >= 60) {
        t->tm_sec -= 60;
        if (++t->tm_min >= 60) {
            t->tm_min = 0;
            if (++t->tm_hour >= 24)
                t->tm_hour = 0;         /* the day rolls: the alarm may not fire */
        }
    }
    al.enabled = 1;
    r = sc(NR_ioctl, fd, RTC_WKALM_SET, (long)&al, 0, 0);
    if (r < 0)
        fail("RTC_WKALM_SET", r);
    p.fd = (int)fd;
    p.events = POLLIN;
    p.revents = 0;
    r = sc(NR_ppoll, (long)&p, 1, (long)&ts, 0, 0);
    if (r > 0)
        r = sc(NR_read, fd, (long)&data, sizeof(data), 0, 0);
    sc(NR_ioctl, fd, RTC_AIE_OFF, 0, 0, 0);
    sc(NR_close, fd, 0, 0, 0, 0);
    out(r > 0 ? "fired=1 data=" : "fired=0 data=");
    outhex(data);
    out("\n");
    sc(NR_exit, 0, 0, 0, 0, 0);
}
