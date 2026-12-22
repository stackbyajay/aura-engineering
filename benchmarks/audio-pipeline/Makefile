CC?=gcc
CFLAGS=-std=c11 -O2 -Wall -Wextra -Werror -pthread
all: audio_pipeline
audio_pipeline: main.c audio_pipeline.c audio_pipeline.h
	$(CC) $(CFLAGS) -o $@ main.c audio_pipeline.c
test: audio_pipeline
	./audio_pipeline --frames 1000000
	./audio_pipeline --frames 200000 --capacity 512 --overload
asan:
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined -o audio_pipeline_asan main.c audio_pipeline.c && ./audio_pipeline_asan --frames 200000
tsan:
	$(CC) $(CFLAGS) -g -fsanitize=thread -o audio_pipeline_tsan main.c audio_pipeline.c && setarch $$(uname -m) -R ./audio_pipeline_tsan --frames 200000 || ./audio_pipeline_tsan --frames 200000
defect-test:
	python3 defect_injection.py
perf-check:
	python3 defect_injection.py --perf-only
clean:
	rm -f audio_pipeline audio_pipeline_asan audio_pipeline_tsan
