/* Contract v2 acceptance: drop-oldest, dropped counter, surviving FIFO. */
#include "audio_ring.h"
#include <stdio.h>
static int checks, fails;
#define CHECK(name, cond) do { checks++; \
    if (cond) printf("PASS %s\n", name); \
    else { printf("FAIL %s\n", name); fails++; } } while (0)
int main(void) {
    int16_t storage[4], out = 0; audio_ring_t r;
    CHECK("init rejects non-power-of-two", !audio_ring_init(&r, storage, 3));
    CHECK("init rejects capacity 1", !audio_ring_init(&r, storage, 1));
    CHECK("init ok", audio_ring_init(&r, storage, 4));
    CHECK("pop empty fails", !audio_ring_pop(&r, &out));
    CHECK("push 1..4 ok", audio_ring_push(&r,1) && audio_ring_push(&r,2)
          && audio_ring_push(&r,3) && audio_ring_push(&r,4));
    CHECK("available==capacity", audio_ring_available(&r) == 4);
    CHECK("push when full SUCCEEDS (v2)", audio_ring_push(&r, 5));
    CHECK("dropped==1 after 1 overwrite", audio_ring_dropped(&r) == 1);
    CHECK("available stays capacity", audio_ring_available(&r) == 4);
    CHECK("oldest dropped, surviving FIFO 2,3,4,5",
          audio_ring_pop(&r,&out) && out == 2
          && audio_ring_pop(&r,&out) && out == 3
          && audio_ring_pop(&r,&out) && out == 4
          && audio_ring_pop(&r,&out) && out == 5);
    CHECK("empty after drain", audio_ring_available(&r) == 0
          && !audio_ring_pop(&r, &out));
    /* burst overwrite: push 10..15 into cap 4, survivors 12,13,14,15 */
    for (int16_t i = 10; i <= 15; i++) audio_ring_push(&r, i);
    CHECK("dropped==3 after burst (1+2)", audio_ring_dropped(&r) == 3);
    CHECK("burst survivors FIFO 12,13,14,15",
          audio_ring_pop(&r,&out) && out == 12
          && audio_ring_pop(&r,&out) && out == 13
          && audio_ring_pop(&r,&out) && out == 14
          && audio_ring_pop(&r,&out) && out == 15);
    printf("v2 tests: %d/%d PASS\n", checks - fails, checks);
    return fails ? 1 : 0;
}
