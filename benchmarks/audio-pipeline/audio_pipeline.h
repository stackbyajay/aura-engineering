#ifndef AURA_AUDIO_PIPELINE_H
#define AURA_AUDIO_PIPELINE_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <pthread.h>
#define AP_SAMPLE_RATE 48000
#define AP_CHANNELS 2
#define AP_BLOCK_FRAMES 256
typedef struct { int16_t l, r; } ap_frame_t;
typedef struct {
  uint64_t produced, consumed, dropped, underruns, blocks_in, blocks_out;
  int32_t peak; uint64_t checksum;
} ap_telemetry_t;
typedef struct {
  ap_frame_t *buf; size_t cap, head, tail, count;
  pthread_mutex_t mu; pthread_cond_t not_empty, not_full;
  bool closed; ap_telemetry_t tel;
} ap_ring_t;
int ap_ring_init(ap_ring_t*, size_t capacity_frames);
void ap_ring_destroy(ap_ring_t*);
/* Non-blocking push of one block; excess frames dropped+counted. Returns accepted. */
size_t ap_ring_push(ap_ring_t*, const ap_frame_t*, size_t frames);
/* Blocking pop up to frames; returns 0 when closed and drained. */
size_t ap_ring_push_blocking(ap_ring_t*, const ap_frame_t*, size_t frames);
size_t ap_ring_pop(ap_ring_t*, ap_frame_t*, size_t frames);
void ap_ring_close(ap_ring_t*);
void ap_telemetry(const ap_ring_t*, ap_telemetry_t*);
/* Deterministic synthetic frame for sequence n (verifiable, no alloc). */
ap_frame_t ap_synth_frame(uint64_t n);
#endif
