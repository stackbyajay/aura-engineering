#include "audio_buf.h"

int audio_buf_init(audio_buf_t *buf, int16_t *storage, size_t capacity) {
    if (!buf || !storage || capacity == 0) {
        return -1;
    }
    buf->storage = storage;
    buf->capacity = capacity;
    buf->head = 0;
    buf->tail = 0;
    buf->count = 0;
    return 0;
}

size_t audio_buf_write(audio_buf_t *buf, const int16_t *data, size_t n) {
    if (!buf || !data || n == 0 || buf->capacity == 0) {
        return 0;
    }

    size_t free_space = buf->capacity - buf->count;
    if (n > free_space) {
        n = free_space;
    }

    for (size_t i = 0; i < n; i++) {
        buf->storage[buf->tail] = data[i];
        buf->tail = (buf->tail + 1) % buf->capacity;
    }
    buf->count += n;
    return n;
}

size_t audio_buf_read(audio_buf_t *buf, int16_t *data, size_t n) {
    if (!buf || !data || n == 0 || buf->capacity == 0) {
        return 0;
    }

    if (n > buf->count) {
        n = buf->count;
    }

    for (size_t i = 0; i < n; i++) {
        data[i] = buf->storage[buf->head];
        buf->head = (buf->head + 1) % buf->capacity;
    }
    buf->count -= n;
    return n;
}

size_t audio_buf_available(const audio_buf_t *buf) {
    if (!buf) {
        return 0;
    }
    return buf->count;
}

size_t audio_buf_free_space(const audio_buf_t *buf) {
    if (!buf) {
        return 0;
    }
    return buf->capacity - buf->count;
}

void audio_buf_reset(audio_buf_t *buf) {
    if (!buf) {
        return;
    }
    buf->head = 0;
    buf->tail = 0;
    buf->count = 0;
}
