/* Contract v1 acceptance: fail-on-full, oldest preserved. */
#include "audio_ring.h"
#include <stdio.h>
static int checks, fails;
#define CHECK(name, cond) do { checks++; \
    if (cond) printf("PASS %s\n", name); \
    else { printf("FAIL %s\n", name); fails++; } } while (0)
int main(void) {
    int16_t storage[4], out = 0; audio_ring_t r;
    CHECK("init rejects non-power-of-two", !audio_ring_init(&r, storage, 3));
    CHECK("init ok", audio_ring_init(&r, storage, 4));
    CHECK("pop empty fails", !audio_ring_pop(&r, &out));
    CHECK("push 1..4 ok", audio_ring_push(&r,1) && audio_ring_push(&r,2)
          && audio_ring_push(&r,3) && audio_ring_push(&r,4));
    CHECK("available==capacity", audio_ring_available(&r) == 4);
    CHECK("push when full FAILS (v1)", !audio_ring_push(&r, 99));
    CHECK("dropped stays 0 (v1)", audio_ring_dropped(&r) == 0);
    CHECK("oldest preserved FIFO", audio_ring_pop(&r,&out) && out == 1
          && audio_ring_pop(&r,&out) && out == 2);
    CHECK("wraparound push/pop", audio_ring_push(&r,5)
          && audio_ring_push(&r,6) && audio_ring_pop(&r,&out) && out == 3
          && audio_ring_pop(&r,&out) && out == 4
          && audio_ring_pop(&r,&out) && out == 5
          && audio_ring_pop(&r,&out) && out == 6);
    CHECK("empty after drain", audio_ring_available(&r) == 0);
    printf("v1 tests: %d/%d PASS\n", checks - fails, checks);
    return fails ? 1 : 0;
}
