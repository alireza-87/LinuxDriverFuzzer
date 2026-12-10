/*
 * vdevgen-comedi: read a comedi board's inputs from user space the way comedi
 * programs do, with the COMEDI_INSN ioctl (no asynchronous command):
 *   - INSN_BITS on every digital input and DIO subdevice (the driver's insn_bits),
 *   - INSN_READ on analog input, counter and memory subdevices (insn_read,
 *     channels 0-3, one sample each).
 * Each call runs the driver's register reads synchronously. A plain read() of
 * /dev/comediN returns data only while an asynchronous command runs.
 *
 *   vdevgen-comedi /dev/comedi0
 *   READ subsystem=comedi dev=/dev/comedi0 bytes=12 results=0:di:ok,1:ai:2/4:err-110
 *
 * bytes: 4 for every sample / bit word the driver returned. results, per input
 * subdevice: "ok" or "<ok>/<tried>", then the first error (-errno) if any.
 *
 * Freestanding (no libc), like rtcalarm.c: built by docker/scripts/mkinitrd.sh
 * with the builder's compiler for the guest architecture. The ABI below is the
 * kernel's include/uapi/linux/comedi.h (copied: the builder's headers may not
 * have it).
 */
#include <linux/ioctl.h>
#include <stddef.h>

#if defined(__x86_64__)
#define NR_write 1
#define NR_open 2
#define NR_close 3
#define NR_ioctl 16
#define NR_exit 60
static long sc(long n, long a, long b, long c)
{
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
__asm__(".globl _start\n_start:\n xor %rbp,%rbp\n mov %rsp,%rdi\n and $-16,%rsp\n call cmain\n hlt\n");
#elif defined(__aarch64__)
#define NR_ioctl 29
#define NR_openat 56
#define NR_close 57
#define NR_write 64
#define NR_exit 93
static long sc(long n, long a, long b, long c)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
__asm__(".globl _start\n_start:\n mov x0, sp\n bl cmain\n");
#else
#error "vdevgen-comedi: unsupported architecture"
#endif

/* ---- include/uapi/linux/comedi.h ---- */
#define VD_COMEDI_NAMELEN 20
struct vd_comedi_devinfo {
    unsigned int version_code;
    unsigned int n_subdevs;
    char driver_name[VD_COMEDI_NAMELEN];
    char board_name[VD_COMEDI_NAMELEN];
    int read_subdevice;
    int write_subdevice;
    int unused[30];
};
struct vd_comedi_subdinfo {
    unsigned int type;
    unsigned int n_chan;
    unsigned int subd_flags;
    unsigned int timer_type;
    unsigned int len_chanlist;
    unsigned int maxdata;
    unsigned int flags;
    unsigned int range_type;
    unsigned int settling_time_0;
    unsigned int insn_bits_support;
    unsigned int unused[8];
};
struct vd_comedi_insn {
    unsigned int insn;
    unsigned int n;
    unsigned int *data;
    unsigned int subdev;
    unsigned int chanspec;
    unsigned int unused[3];
};
#define VD_CIO 'd'
#define VD_COMEDI_DEVINFO _IOR(VD_CIO, 1, struct vd_comedi_devinfo)
#define VD_COMEDI_SUBDINFO _IOR(VD_CIO, 2, struct vd_comedi_subdinfo)
#define VD_COMEDI_INSN _IOR(VD_CIO, 12, struct vd_comedi_insn)
#define VD_INSN_MASK_WRITE 0x8000000
#define VD_INSN_MASK_READ 0x4000000
#define VD_INSN_READ (0 | VD_INSN_MASK_READ)
#define VD_INSN_BITS (2 | VD_INSN_MASK_READ | VD_INSN_MASK_WRITE)
#define VD_CR_PACK(chan, rng, aref) ((((aref) & 0x3) << 24) | (((rng) & 0xff) << 16) | (chan))
/* enum comedi_subdevice_type */
enum { SUBD_UNUSED, SUBD_AI, SUBD_AO, SUBD_DI, SUBD_DO, SUBD_DIO, SUBD_COUNTER, SUBD_TIMER,
       SUBD_MEMORY, SUBD_CALIB, SUBD_PROC, SUBD_SERIAL, SUBD_PWM };
static const char *const tname[] = { "unused", "ai", "ao", "di", "do", "dio", "counter", "timer",
                                     "memory", "calib", "proc", "serial", "pwm" };

#define MAX_SUBDEVS 256
static struct vd_comedi_subdinfo subd[MAX_SUBDEVS];

void *memset(void *d, int c, size_t n)
{
    char *dd = d;
    while (n--)
        *dd++ = (char)c;
    return d;
}

/* the one output line, written at exit */
static char line[2048];
static size_t len;

static void put(const char *s)
{
    while (*s && len < sizeof(line) - 2)
        line[len++] = *s++;
}

static const char *num(long v)
{
    static char b[24];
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
    return b + i;
}

static void finish(int code)
{
    line[len++] = '\n';
    sc(NR_write, 1, (long)line, len);
    sc(NR_exit, code, 0, 0);
}

static long insn(long fd, unsigned int op, unsigned int s, unsigned int chan, unsigned int n,
                 unsigned int *data)
{
    struct vd_comedi_insn in;
    memset(&in, 0, sizeof(in));
    in.insn = op;
    in.n = n;
    in.data = data;
    in.subdev = s;
    in.chanspec = VD_CR_PACK(chan, 0, 0);
    return sc(NR_ioctl, fd, VD_COMEDI_INSN, (long)&in);
}

/* per-subdevice results, appended after bytes= */
static char res[1536];
static size_t rl;

static void rput(const char *s)
{
    while (*s && rl < sizeof(res) - 1)
        res[rl++] = *s++;
}

void cmain(long *sp)
{
    char **argv = (char **)(sp + 1);
    const char *dev = sp[0] > 1 ? argv[1] : "/dev/comedi0";
    struct vd_comedi_devinfo di;
    long fd, r, bytes = 0;
    unsigned int i;

    put("READ subsystem=comedi dev=");
    put(dev);
#if defined(__x86_64__)
    fd = sc(NR_open, (long)dev, 2 /* O_RDWR */, 0);
    if (fd < 0)
        fd = sc(NR_open, (long)dev, 0 /* O_RDONLY */, 0);
#else
    fd = sc(NR_openat, -100, (long)dev, 2);
    if (fd < 0)
        fd = sc(NR_openat, -100, (long)dev, 0);
#endif
    if (fd < 0) {
        put(" bytes=0 results=open:err");
        put(num(fd));
        finish(1);
    }
    memset(&di, 0, sizeof(di));
    r = sc(NR_ioctl, fd, VD_COMEDI_DEVINFO, (long)&di);
    if (r < 0 || di.n_subdevs > MAX_SUBDEVS) {
        put(" bytes=0 results=devinfo:err");
        put(num(r < 0 ? r : (long)di.n_subdevs));
        finish(1);
    }
    /* fills one entry per subdevice */
    r = di.n_subdevs ? sc(NR_ioctl, fd, VD_COMEDI_SUBDINFO, (long)subd) : 0;
    if (r < 0) {
        put(" bytes=0 results=subdinfo:err");
        put(num(r));
        finish(1);
    }
    for (i = 0; i < di.n_subdevs; i++) {
        unsigned int t = subd[i].type, ok = 0, tried = 0, c, nch;
        unsigned int data[2];
        long err = 0;

        if (t != SUBD_AI && t != SUBD_DI && t != SUBD_DIO && t != SUBD_COUNTER && t != SUBD_MEMORY)
            continue;
        if (t == SUBD_DI || t == SUBD_DIO) {
            /* data[0]: mask of outputs to change (none); data[1] returns the input bits */
            data[0] = 0;
            data[1] = 0;
            tried = 1;
            r = insn(fd, VD_INSN_BITS, i, 0, 2, data);
            if (r >= 0)
                ok = 1;
            else
                err = r;
        } else {
            nch = subd[i].n_chan < 4 ? subd[i].n_chan : 4;
            for (c = 0; c < nch; c++) {
                data[0] = 0;
                tried++;
                r = insn(fd, VD_INSN_READ, i, c, 1, data);
                if (r >= 0)
                    ok++;
                else if (!err)
                    err = r;
            }
        }
        bytes += 4L * ok;
        if (rl)
            rput(",");
        rput(num(i));
        rput(":");
        rput(t < sizeof(tname) / sizeof(tname[0]) ? tname[t] : "?");
        rput(":");
        if (ok == tried && !err) {
            rput("ok");
        } else {
            rput(num(ok));
            rput("/");
            rput(num(tried));
            if (err) {
                rput(":err");
                rput(num(err));
            }
        }
    }
    sc(NR_close, fd, 0, 0);
    res[rl] = 0;
    put(" bytes=");
    put(num(bytes));
    put(" results=");
    put(rl ? res : "no-input-subdevices");
    finish(0);
}
