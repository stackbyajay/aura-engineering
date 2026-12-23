#include "audio_buf.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    int16_t storage[4];
    audio_buf_t buf;

    // Test init with NULL
    assert(audio_buf_init(NULL, storage, 4) == -1);
    assert(audio_buf_init(&buf, NULL, 4) == -1);
    assert(audio_buf_init(&buf, storage, 0) == -1);

    // Valid init
    assert(audio_buf_init(&buf, storage, 4) == 0);
    assert(audio_buf_available(&buf) == 0);
    assert(audio_buf_free_space(&buf) == 4);

    // Test write and read
    int16_t wdata[] = {1, 2, 3};
    size_t written = audio_buf_write(&buf, wdata, 3);
    assert(written == 3);
    assert(audio_buf_available(&buf) == 3);
    assert(audio_buf_free_space(&buf) == 1);

    int16_t rdata[3] = {0};
    size_t read_cnt = audio_buf_read(&buf, rdata, 3);
    assert(read_cnt == 3);
    assert(rdata[0] == 1);
    assert(rdata[1] == 2);
    assert(rdata[2] == 3);
    assert(audio_buf_available(&buf) == 0);
    assert(audio_buf_free_space(&buf) == 4);

    // Test wrap around and overflow (drop-newest)
    int16_t wdata2[] = {10, 20, 30, 40, 50};
    written = audio_buf_write(&buf, wdata2, 5); // Should only write 4
    assert(written == 4);
    assert(audio_buf_available(&buf) == 4);

    int16_t rdata2[4] = {0};
    read_cnt = audio_buf_read(&buf, rdata2, 4);
    assert(read_cnt == 4);
    assert(rdata2[0] == 10);
    assert(rdata2[1] == 20);
    assert(rdata2[2] == 30);
    assert(rdata2[3] == 40);

    // Test reset
    audio_buf_write(&buf, wdata, 3);
    audio_buf_reset(&buf);
    assert(audio_buf_available(&buf) == 0);
    assert(audio_buf_free_space(&buf) == 4);

    // Test NULL checks for operations
    assert(audio_buf_write(NULL, wdata, 3) == 0);
    assert(audio_buf_read(NULL, rdata, 3) == 0);
    assert(audio_buf_available(NULL) == 0);
    assert(audio_buf_free_space(NULL) == 0);
    audio_buf_reset(NULL); // Should not crash

    printf("PASS\n");
    return 0;
}
