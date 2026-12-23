#include "spsc_ring.h"

bool spsc_init(spsc_ring_t *r, int16_t *storage, size_t capacity) {
    if (!r || !storage || capacity < 2 || (capacity & (capacity - 1)) != 0)
        return false;
    r->buf = storage;
    r->mask = (uint32_t)(capacity - 1);
    atomic_init(&r->head, 0);
    atomic_init(&r->tail, 0);
    return true;
}

bool spsc_push(spsc_ring_t *r, int16_t sample) {
    uint32_t head = atomic_load_explicit(&r->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
    if (head - tail > r->mask) /* head-tail == capacity: full */
        return false;
    r->buf[head & r->mask] = sample;
    atomic_store_explicit(&r->head, head + 1, memory_order_release);
    return true;
}

bool spsc_pop(spsc_ring_t *r, int16_t *out) {
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
    if (head == tail)
        return false;
    *out = r->buf[tail & r->mask];
    atomic_store_explicit(&r->tail, tail + 1, memory_order_release);
    return true;
}

uint32_t spsc_available(const spsc_ring_t *r) {
    uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
    return head - tail;
}

uint32_t spsc_capacity(const spsc_ring_t *r) { return r->mask + 1; }
