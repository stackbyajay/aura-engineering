#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    int16_t *storage;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
} audio_buf_t;

int audio_buf_init(audio_buf_t *buf, int16_t *storage, size_t capacity);
size_t audio_buf_write(audio_buf_t *buf, const int16_t *data, size_t count);
size_t audio_buf_read(audio_buf_t *buf, int16_t *data, size_t count);
size_t audio_buf_available(const audio_buf_t *buf);
size_t audio_buf_free_space(const audio_buf_t *buf);
void audio_buf_reset(audio_buf_t *buf);

void audio_buf_print(int16_t *buf, size_t count);
