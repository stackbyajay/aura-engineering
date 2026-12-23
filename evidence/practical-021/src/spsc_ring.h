/* SPSC ring buffer for int16 audio samples.
 * Single producer / single consumer, lock-free, no allocation after init.
 * Capacity must be a power of two; full capacity is usable because
 * head/tail are monotonic counters (full <=> head-tail == capacity).
 * Overflow policy: push fails, existing data is never overwritten. */
#ifndef SPSC_RING_H
#define SPSC_RING_H
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int16_t *buf;
    uint32_t mask; /* capacity - 1 */
    _Atomic uint32_t head; /* producer-owned: next write position */
    _Atomic uint32_t tail; /* consumer-owned: next read position */
} spsc_ring_t;

/* storage must hold capacity samples; capacity power of two, >= 2. */
bool spsc_init(spsc_ring_t *r, int16_t *storage, size_t capacity);
bool spsc_push(spsc_ring_t *r, int16_t sample); /* producer only */
bool spsc_pop(spsc_ring_t *r, int16_t *out);    /* consumer only */
uint32_t spsc_available(const spsc_ring_t *r);
uint32_t spsc_capacity(const spsc_ring_t *r);
#endif
