#include "spsc_ring.h"
#include <stdio.h>

static int failures = 0;
#define CHECK(cond, name) do { \
    if (cond) { printf("PASS %s\n", name); } \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } \
} while (0)

int main(void) {
    int16_t storage[8];
    spsc_ring_t r;
    int16_t v = 0;

    CHECK(!spsc_init(&r, storage, 7), "reject_non_power_of_two_capacity");
    CHECK(!spsc_init(&r, NULL, 8), "reject_null_storage");
    CHECK(spsc_init(&r, storage, 8), "init_capacity_8");
    CHECK(spsc_capacity(&r) == 8 && spsc_available(&r) == 0, "empty_at_init");
    CHECK(!spsc_pop(&r, &v), "pop_empty_fails");

    for (int16_t i = 0; i < 8; i++)
        if (!spsc_push(&r, i)) { printf("FAIL fill_%d\n", i); failures++; }
    CHECK(spsc_available(&r) == 8, "full_capacity_usable");
    CHECK(!spsc_push(&r, 99), "push_full_fails_no_overwrite");

    bool fifo = true;
    for (int16_t i = 0; i < 8; i++)
        fifo = fifo && spsc_pop(&r, &v) && v == i;
    CHECK(fifo, "fifo_order_after_full");
    CHECK(!spsc_pop(&r, &v), "pop_empty_after_drain");

    /* Wraparound + interleaved producer/consumer, sequence-checked. */
    bool seq = true;
    int32_t produced = 0, consumed = 0;
    for (int round = 0; round < 100000 && seq; round++) {
        if (spsc_push(&r, (int16_t)(produced & 0x7fff))) produced++;
        if (spsc_pop(&r, &v)) {
            seq = (v == (int16_t)(consumed & 0x7fff));
            consumed++;
        }
    }
    while (spsc_pop(&r, &v)) {
        seq = seq && (v == (int16_t)(consumed & 0x7fff));
        consumed++;
    }
    CHECK(seq && produced == consumed && produced > 90000,
          "wraparound_interleaved_sequence_100k");

    printf(failures ? "RESULT FAIL failures=%d\n" : "RESULT PASS all tests\n",
           failures);
    return failures ? 1 : 0;
}
