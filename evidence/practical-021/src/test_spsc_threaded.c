/* Supplementary post-verification check (not part of verified output):
 * real producer/consumer threads under ThreadSanitizer. */
#include "spsc_ring.h"
#include <pthread.h>
#include <stdio.h>

#define N 200000
static int16_t storage[1024];
static spsc_ring_t ring;

static void *producer(void *arg) {
    (void)arg;
    for (int i = 0; i < N; i++)
        while (!spsc_push(&ring, (int16_t)(i & 0x7fff))) { }
    return NULL;
}

int main(void) {
    if (!spsc_init(&ring, storage, 1024)) return 2;
    pthread_t th;
    if (pthread_create(&th, NULL, producer, NULL) != 0) return 2;
    int ok = 1;
    for (int i = 0; i < N; i++) {
        int16_t v;
        while (!spsc_pop(&ring, &v)) { }
        if (v != (int16_t)(i & 0x7fff)) ok = 0;
    }
    pthread_join(th, NULL);
    printf(ok ? "RESULT PASS threaded_spsc_200k\n"
              : "RESULT FAIL threaded_spsc_200k\n");
    return ok ? 0 : 1;
}
