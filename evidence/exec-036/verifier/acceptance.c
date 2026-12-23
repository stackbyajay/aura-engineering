/* EXEC-036 held-out acceptance: operator-written from approver answers
 * BEFORE any implementation attempt; not shown to the implementer. */
#include <stdio.h>
#include <string.h>
#include "audio_buf.h"

static int failures;
#define CHECK(cond, name) do { \
    if (cond) { printf("PASS %s\n", name); } \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } \
} while (0)

int main(void)
{
    int16_t storage[8];
    audio_buf_t b;
    int16_t in[8] = {10, 11, 12, 13, 14, 15, 16, 17};
    int16_t out[8];

    CHECK(audio_buf_init(NULL, storage, 8) == -1, "init NULL buf");
    CHECK(audio_buf_init(&b, NULL, 8) == -1, "init NULL storage");
    CHECK(audio_buf_init(&b, storage, 0) == -1, "init zero capacity");
    CHECK(audio_buf_init(&b, storage, 8) == 0, "init ok");
    CHECK(audio_buf_available(&b) == 0, "empty available");
    CHECK(audio_buf_free_space(&b) == 8, "empty free_space");
    CHECK(audio_buf_read(&b, out, 4) == 0, "underrun read empty returns 0");

    CHECK(audio_buf_write(&b, in, 5) == 5, "write 5");
    CHECK(audio_buf_available(&b) == 5, "available 5");
    CHECK(audio_buf_free_space(&b) == 3, "free_space 3");
    CHECK(audio_buf_write(&b, in + 5, 3) == 3, "write to full");
    CHECK(audio_buf_write(&b, in, 1) == 0, "overflow drop-newest writes 0");
    CHECK(audio_buf_available(&b) == 8, "full available");
    memset(out, 0, sizeof out);
    CHECK(audio_buf_read(&b, out, 8) == 8, "read all 8");
    CHECK(memcmp(out, in, sizeof in) == 0, "FIFO order preserved, no overwrite");

    /* wrap-around */
    CHECK(audio_buf_write(&b, in, 6) == 6, "wrap write 6");
    CHECK(audio_buf_read(&b, out, 4) == 4, "wrap read 4");
    CHECK(audio_buf_write(&b, in + 6, 2) == 2, "wrap write 2 more");
    /* contents now: 14,15,16,17 (positions wrap the storage) */
    memset(out, 0, sizeof out);
    CHECK(audio_buf_read(&b, out, 8) == 4, "wrap read returns only 4");
    CHECK(out[0] == 14 && out[1] == 15 && out[2] == 16 && out[3] == 17,
          "wrap FIFO values");

    /* partial write when nearly full */
    audio_buf_reset(&b);
    CHECK(audio_buf_available(&b) == 0 && audio_buf_free_space(&b) == 8,
          "reset empties");
    CHECK(audio_buf_write(&b, in, 7) == 7, "write 7 after reset");
    CHECK(audio_buf_write(&b, in, 4) == 1, "partial write returns 1");
    CHECK(audio_buf_available(&b) + audio_buf_free_space(&b) == 8,
          "available+free == capacity");

    /* NULL handling */
    CHECK(audio_buf_write(NULL, in, 1) == 0, "write NULL buf");
    CHECK(audio_buf_write(&b, NULL, 1) == 0, "write NULL src");
    CHECK(audio_buf_read(NULL, out, 1) == 0, "read NULL buf");
    CHECK(audio_buf_read(&b, NULL, 1) == 0, "read NULL dst");
    CHECK(audio_buf_available(NULL) == 0, "available NULL");
    CHECK(audio_buf_free_space(NULL) == 0, "free_space NULL");
    audio_buf_reset(NULL);
    CHECK(1, "reset NULL no crash");

    /* capacity 1 edge + interleaved model-queue comparison */
    {
        int16_t s1[1]; audio_buf_t b1; int16_t v = 42, o = 0;
        CHECK(audio_buf_init(&b1, s1, 1) == 0, "capacity 1 init");
        CHECK(audio_buf_write(&b1, &v, 1) == 1, "capacity 1 write");
        CHECK(audio_buf_write(&b1, &v, 1) == 0, "capacity 1 full");
        CHECK(audio_buf_read(&b1, &o, 1) == 1 && o == 42, "capacity 1 read");
    }
    {
        int16_t s[16]; audio_buf_t q; int16_t ref[16];
        size_t ref_n = 0; unsigned rng = 12345; int ok = 1;
        audio_buf_init(&q, s, 16);
        for (int step = 0; step < 500 && ok; step++) {
            rng = rng * 1103515245u + 12345u;
            if ((rng >> 16) & 1) {
                int16_t src[5]; size_t want = (rng >> 20) % 6, got, expect;
                for (size_t i = 0; i < 5; i++) src[i] = (int16_t)(step * 8 + (int)i);
                expect = want < 16 - ref_n ? want : 16 - ref_n;
                got = audio_buf_write(&q, src, want);
                if (got != expect) ok = 0;
                for (size_t i = 0; i < got; i++) ref[ref_n++] = src[i];
            } else {
                int16_t dst[5]; size_t want = (rng >> 20) % 6, got, expect;
                expect = want < ref_n ? want : ref_n;
                got = audio_buf_read(&q, dst, want);
                if (got != expect || memcmp(dst, ref, got * sizeof(int16_t)) != 0) ok = 0;
                memmove(ref, ref + got, (ref_n - got) * sizeof(int16_t));
                ref_n -= got;
            }
            if (audio_buf_available(&q) != ref_n) ok = 0;
        }
        CHECK(ok, "500-step interleaved vs reference queue");
    }

    printf(failures ? "ACCEPTANCE FAIL %d\n" : "ACCEPTANCE PASS\n", failures);
    return failures ? 1 : 0;
}
