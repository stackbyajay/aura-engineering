# Approver answers — SIMULATED approver (operator, not Ajay)

Answers to the lead's 10 clarification questions, authoritative for the
contract:

1. Input format: mono int16_t PCM samples.
2. Output format: same int16_t samples, FIFO order.
3. Capacity: chosen by caller at init, any value >= 1 (not only powers
   of two). Caller provides the storage array; library never allocates.
4. Overflow: drop-newest. write() stores only what fits and returns how
   many samples were actually written; buffered data is never
   overwritten.
5. Underrun: read() returns only the samples available (possibly 0);
   it must not zero-fill or invent samples beyond the count returned.
6. Threading: single producer / single consumer only; no internal
   locking required, no other thread-safety claim.
7. Allocation: no malloc/calloc/free anywhere in the library.
8. API shape: exactly this header interface (struct fields are the
   implementer's choice, but the type and functions must match):

```c
typedef struct { /* fields: implementer's choice */ } audio_buf_t;
int    audio_buf_init(audio_buf_t *buf, int16_t *storage, size_t capacity);
size_t audio_buf_write(audio_buf_t *buf, const int16_t *src, size_t n);
size_t audio_buf_read(audio_buf_t *buf, int16_t *dst, size_t n);
size_t audio_buf_available(const audio_buf_t *buf);
size_t audio_buf_free_space(const audio_buf_t *buf);
void   audio_buf_reset(audio_buf_t *buf);
```

   Note: the caller declares `audio_buf_t buf;` on the stack, so
   audio_buf_t must be a complete struct type in the header.
9. Error handling: init returns 0 on success, -1 if buf or storage is
   NULL or capacity is 0. write/read with NULL buf or NULL data return
   0 and change nothing. available/free_space(NULL) return 0.
   reset(NULL) is a no-op. After reset the buffer is empty and reusable.
   available() + free_space() == capacity at all times.
10. Testing: implementer supplies test_audio_buf.c with main() printing
    PASS and returning 0 on success. Independent held-out acceptance
    tests (not shown to the implementer) will also run. Must compile
    clean with gcc -std=c11 -Wall -Wextra -Werror. C11, header guard,
    includes <stddef.h> and <stdint.h>.
