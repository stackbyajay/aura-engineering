/* Contract v2: DROP-OLDEST. Push always succeeds for a valid buffer,
 * overwriting the oldest unread sample; dropped counter increments. */
#include "../audio_ring.h"
bool audio_ring_init(audio_ring_t *r, int16_t *storage, size_t capacity) {
    if (!r || !storage || capacity < 2 || (capacity & (capacity - 1)) != 0)
        return false;
    r->buf = storage; r->mask = capacity - 1;
    r->head = 0; r->count = 0; r->dropped = 0;
    return true;
}
bool audio_ring_push(audio_ring_t *r, int16_t sample) {
    if (!r || !r->buf) return false;
    if (r->count > r->mask) { /* full: oldest sample is overwritten */
        r->dropped++;
    } else {
        r->count++;
    }
    r->buf[r->head & r->mask] = sample;
    r->head++;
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
