/* Contract v1: FAIL-ON-FULL. Push returns false when full;
 * unread data is never overwritten. */
#include "../audio_ring.h"
bool audio_ring_init(audio_ring_t *r, int16_t *storage, size_t capacity) {
    if (!r || !storage || capacity < 2 || (capacity & (capacity - 1)) != 0)
        return false;
    r->buf = storage; r->mask = capacity - 1;
    r->head = 0; r->count = 0; r->dropped = 0;
    return true;
}
bool audio_ring_push(audio_ring_t *r, int16_t sample) {
    if (!r || r->count > r->mask) return false; /* full */
    r->buf[r->head & r->mask] = sample;
    r->head++; r->count++;
    return true;
}
bool audio_ring_pop(audio_ring_t *r, int16_t *out) {
    if (!r || !out || r->count == 0) return false;
    *out = r->buf[(r->head - r->count) & r->mask];
    r->count--;
    return true;
}
size_t audio_ring_available(const audio_ring_t *r) { return r ? r->count : 0; }
uint64_t audio_ring_dropped(const audio_ring_t *r) { return r ? r->dropped : 0; }
