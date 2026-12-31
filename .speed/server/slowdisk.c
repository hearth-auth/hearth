/* Makes a normal disk behave like a small cloud disk: each sync waits SYNC_US, plus the time that
   the bytes written since the last sync need at MBPS. One transfer at a time, as on one device.
   gcc -O2 -shared -fPIC -o slowdisk.so slowdisk.c -ldl -lpthread ; LD_PRELOAD=./slowdisk.so server */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/uio.h>
#define N 65536
static _Atomic long bytes[N];
static pthread_mutex_t disk = PTHREAD_MUTEX_INITIALIZER;
static double sync_us = 3300, mbps = 125;
static ssize_t (*w)(int, const void *, size_t);
static int (*fs)(int), (*fds)(int), (*cl)(int);
__attribute__((constructor)) static void init(void) {
  w = dlsym(RTLD_NEXT, "write"); fs = dlsym(RTLD_NEXT, "fsync");
  fds = dlsym(RTLD_NEXT, "fdatasync"); cl = dlsym(RTLD_NEXT, "close");
  if (getenv("SYNC_US")) sync_us = atof(getenv("SYNC_US"));
  if (getenv("MBPS")) mbps = atof(getenv("MBPS"));
}
ssize_t write(int fd, const void *b, size_t n) {
  ssize_t r = w(fd, b, n);
  if (r > 0 && fd >= 0 && fd < N) atomic_fetch_add(&bytes[fd], r);
  return r;
}
static void wait_for(int fd) {
  long n = fd >= 0 && fd < N ? atomic_exchange(&bytes[fd], 0) : 0;
  pthread_mutex_lock(&disk); usleep(n / mbps); pthread_mutex_unlock(&disk);
  usleep(sync_us);
}
int fsync(int fd) { wait_for(fd); return fs(fd); }
int fdatasync(int fd) { wait_for(fd); return fds(fd); }
int close(int fd) { if (fd >= 0 && fd < N) atomic_store(&bytes[fd], 0); return cl(fd); }
