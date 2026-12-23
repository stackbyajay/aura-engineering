/* int16 audio ring buffer. Caller-serialised: single thread or
 * external lock; no thread-safety claim. No allocation after init.
 * Capacity power of two >= 2, full capacity usable. Overflow policy
 * differs by version: v1 fail-on-full, v2 drop-oldest (see .c). */
#ifndef AUDIO_RING_H
#define AUDIO_RING_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct {
    int16_t *buf;
    size_t mask;      /* capacity - 1 */
    size_t head;      /* monotonic next-write counter */
    size_t count;     /* samples currently stored */
    uint64_t dropped; /* samples overwritten (v2; always 0 in v1) */
} audio_ring_t;
bool audio_ring_init(audio_ring_t *r, int16_t *storage, size_t capacity);
bool audio_ring_push(audio_ring_t *r, int16_t sample);
bool audio_ring_pop(audio_ring_t *r, int16_t *out);
size_t audio_ring_available(const audio_ring_t *r);
uint64_t audio_ring_dropped(const audio_ring_t *r);
#endif
