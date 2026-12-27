// LD_PRELOAD library for tools/serial_test.py: adds modem lines, parity and breaks to a pseudo
// terminal, and records what a program does with the port.
//
//   gcc -shared -fPIC -O2 -o serial_shim.so serial_shim.c -ldl
//
// SERIAL_SHIM_PORT  device, all other files are left alone
// SERIAL_SHIM_LOG   events: "<time in us> <event> <value>"
// SERIAL_SHIM_DSR   state of DSR
#define _GNU_SOURCE
#include <asm/ioctls.h>
#include <asm/termbits.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define REAL(name) ({ static __typeof__(&name) f; if (!f) f = (__typeof__(&name))dlsym(RTLD_NEXT, #name); f; })
// not <sys/ioctl.h> and <termios.h>: they define struct termios differently
int ioctl(int, unsigned long, ...);
int tcsendbreak(int, int);
int tcsetattr(int, int, const void *);
int tcgetattr(int, void *);
unsigned cfgetospeed(const void *);
enum { DTR = 2, RTS = 4, CTS = 0x20, CAR = 0x40, DSR = 0x100, MGET = 0x5415, MBIS, MBIC, MSET, SBRK = 0x5427, CBRK = 0x5428, SBRKP = 0x5425, SBRKT = 0x5409 };

static int lines;
static unsigned parity, last_speed, last_parity = ~0u;

static int is_port(int fd) {
  static dev_t dev;
  struct stat s;
  if (!dev) {
    const char *p = getenv("SERIAL_SHIM_PORT");
    if (!p || stat(p, &s)) return 0;
    dev = s.st_rdev;
  }
  return fstat(fd, &s) == 0 && S_ISCHR(s.st_mode) && s.st_rdev == dev;
}

static void note(const char *event, const char *value) {
  static int fd = -1;
  if (fd < 0) fd = open(getenv("SERIAL_SHIM_LOG"), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  char b[9000];
  int n = snprintf(b, sizeof b, "%lld %s %s\n", t.tv_sec * 1000000LL + t.tv_nsec / 1000, event, value);
  syscall(SYS_write, fd, b, n);
}

static void set_lines(int new) {
  if ((new ^ lines) & DTR) note("DTR", new & DTR ? "1" : "0");
  if ((new ^ lines) & RTS) note("RTS", new & RTS ? "1" : "0");
  lines = new & (DTR | RTS);
}

static void line_config(unsigned speed, unsigned cflag) {
  parity = cflag & (PARENB | PARODD);
  if (speed == last_speed && parity == last_parity) return;
  last_speed = speed;
  last_parity = parity;
  char b[40];
  snprintf(b, sizeof b, "%u %s", speed, !(parity & PARENB) ? "none" : parity & PARODD ? "odd" : "even");
  note("BAUD", b);
}

int ioctl(int fd, unsigned long req, ...) {
  va_list ap;
  va_start(ap, req);
  void *arg = va_arg(ap, void *);
  va_end(ap);
  req &= 0xFFFFFFFF;
  if (!is_port(fd)) return REAL(ioctl)(fd, req, arg);
  switch (req) {
    case MGET: *(int *)arg = lines | (atoi(getenv("SERIAL_SHIM_DSR") ?: "1") ? DSR : 0); return 0;
    case MSET: set_lines(*(int *)arg); return 0;
    case MBIS: set_lines(lines | *(int *)arg); return 0;
    case MBIC: set_lines(lines & ~*(int *)arg); return 0;
    case SBRK: note("BREAK", "1"); return 0;
    case CBRK: note("BREAK", "0"); return 0;
    case SBRKP: case SBRKT: note("BREAK", "1"); return 0;
  }
  if (req == TCGETS2) {
    int r = REAL(ioctl)(fd, req, arg);
    ((struct termios2 *)arg)->c_cflag |= parity;
    return r;
  }
  if (req == TCSETS2 || req == TCSETSW2 || req == TCSETSF2) {
    struct termios2 t = *(struct termios2 *)arg;
    line_config(t.c_ospeed, t.c_cflag);
    t.c_cflag &= ~(PARENB | PARODD);
    return REAL(ioctl)(fd, req, &t);
  }
  return REAL(ioctl)(fd, req, arg);
}

int tcsendbreak(int fd, int duration) {
  if (!is_port(fd)) return REAL(tcsendbreak)(fd, duration);
  note("BREAK", "1");
  return 0;
}

// c_cflag is the third field of both the kernel's and the C library's struct termios
int tcgetattr(int fd, void *t) {
  int r = REAL(tcgetattr)(fd, t);
  if (!r && is_port(fd)) ((unsigned *)t)[2] |= parity;
  return r;
}

int tcsetattr(int fd, int how, const void *t) {
  if (!is_port(fd)) return REAL(tcsetattr)(fd, how, t);
  unsigned copy[32];
  memcpy(copy, t, 60);
  unsigned cflag = copy[2];
  copy[2] &= ~(PARENB | PARODD);
  int r = REAL(tcsetattr)(fd, how, copy);
  struct termios2 now;
  if (!r && !REAL(ioctl)(fd, TCGETS2, &now)) line_config(now.c_ospeed, cflag);
  return r;
}

ssize_t write(int fd, const void *data, size_t n) {
  if (n && n < 4000 && is_port(fd)) {
    char b[8001];
    for (size_t i = 0; i < n; i++) sprintf(b + 2 * i, "%02x", ((const unsigned char *)data)[i]);
    note("WRITE", b);
  }
  return REAL(write)(fd, data, n);
}
