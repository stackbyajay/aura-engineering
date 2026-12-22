#include "audio_pipeline.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef struct{ap_ring_t*r;uint64_t frames;int overload;} prod_t;
typedef struct{ap_ring_t*r;uint64_t errors,seen;int slow;} cons_t;
static void*producer(void*a){prod_t*p=a;ap_frame_t b[AP_BLOCK_FRAMES];uint64_t n=0;
 while(n<p->frames){size_t m=AP_BLOCK_FRAMES;if(p->frames-n<m)m=(size_t)(p->frames-n);
  for(size_t i=0;i<m;i++)b[i]=ap_synth_frame(n+i);
  if(p->overload){ap_ring_push(p->r,b,m);n+=m;}
  else{ap_ring_push_blocking(p->r,b,m);n+=m;}}
 ap_ring_close(p->r);return NULL;}
static void*consumer(void*a){cons_t*c=a;ap_frame_t b[AP_BLOCK_FRAMES];size_t got;
 while((got=ap_ring_pop(c->r,b,AP_BLOCK_FRAMES))>0){
  for(size_t i=0;i<got;i++){ap_frame_t e=ap_synth_frame(c->seen);
   if(b[i].l!=e.l||b[i].r!=e.r)c->errors++;
   c->seen++;}
  if(c->slow){struct timespec ts={0,2000000};nanosleep(&ts,NULL);}}
 return NULL;}
int main(int argc,char**argv){
 uint64_t frames=1000000; size_t cap=8192; int overload=0;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--frames")&&i+1<argc)frames=strtoull(argv[++i],NULL,10);
  else if(!strcmp(argv[i],"--capacity")&&i+1<argc)cap=strtoul(argv[++i],NULL,10);
  else if(!strcmp(argv[i],"--overload"))overload=1;
  else{fprintf(stderr,"usage: %s [--frames N] [--capacity N] [--overload]\n",argv[0]);return 2;}}
 ap_ring_t r; if(ap_ring_init(&r,cap)){fprintf(stderr,"init failed\n");return 1;}
 prod_t p={&r,frames,overload}; cons_t c={&r,0,0,overload};
 struct timespec t0,t1;clock_gettime(CLOCK_MONOTONIC,&t0);
 pthread_t pt,ct;pthread_create(&ct,NULL,consumer,&c);pthread_create(&pt,NULL,producer,&p);
 pthread_join(pt,NULL);pthread_join(ct,NULL);
 clock_gettime(CLOCK_MONOTONIC,&t1);
 double sec=(t1.tv_sec-t0.tv_sec)+(t1.tv_nsec-t0.tv_nsec)/1e9;
 ap_telemetry_t t;ap_telemetry(&r,&t);
 printf("frames=%llu produced=%llu consumed=%llu dropped=%llu underruns=%llu peak=%d checksum=%llu errors=%llu seen=%llu seconds=%.3f fps=%.0f realtime_x=%.1f\n",
  (unsigned long long)frames,(unsigned long long)t.produced,(unsigned long long)t.consumed,
  (unsigned long long)t.dropped,(unsigned long long)t.underruns,t.peak,
  (unsigned long long)t.checksum,(unsigned long long)c.errors,(unsigned long long)c.seen,
  sec,sec>0?c.seen/sec:0,sec>0?(c.seen/sec)/AP_SAMPLE_RATE:0);
 int ok = overload ? (t.produced+t.dropped>=frames && t.consumed==t.produced)
                   : (c.errors==0&&c.seen==frames&&t.dropped==0&&t.consumed==frames);
 /* overload: sequence check invalid after drops, errors expected; accounting is gate */
 printf("%s\n",ok?"PASS":"FAIL"); ap_ring_destroy(&r); return ok?0:1;}
