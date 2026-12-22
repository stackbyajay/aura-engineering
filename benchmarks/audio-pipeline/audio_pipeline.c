#include "audio_pipeline.h"
#include <stdlib.h>
#include <string.h>
int ap_ring_init(ap_ring_t*r,size_t cap){
 if(!r||cap<AP_BLOCK_FRAMES) return -1;
 r->buf=malloc(cap*sizeof(*r->buf)); if(!r->buf) return -1;
 r->cap=cap;r->head=r->tail=r->count=0;r->closed=false;memset(&r->tel,0,sizeof r->tel);
 pthread_mutex_init(&r->mu,NULL);pthread_cond_init(&r->not_empty,NULL);pthread_cond_init(&r->not_full,NULL);return 0;}
void ap_ring_destroy(ap_ring_t*r){if(!r)return;free(r->buf);r->buf=NULL;
 pthread_mutex_destroy(&r->mu);pthread_cond_destroy(&r->not_empty);pthread_cond_destroy(&r->not_full);}
size_t ap_ring_push(ap_ring_t*r,const ap_frame_t*in,size_t n){
 pthread_mutex_lock(&r->mu); size_t space=r->cap-r->count; size_t acc=n<space?n:space;
 for(size_t i=0;i<acc;i++){r->buf[r->tail]=in[i];r->tail=(r->tail+1)%r->cap;}
 r->count+=acc;r->tel.produced+=acc;r->tel.dropped+=(n-acc);r->tel.blocks_in++;
 if(acc)pthread_cond_signal(&r->not_empty);
 pthread_mutex_unlock(&r->mu);return acc;}
size_t ap_ring_pop(ap_ring_t*r,ap_frame_t*out,size_t n){
 pthread_mutex_lock(&r->mu);
 while(r->count==0&&!r->closed)pthread_cond_wait(&r->not_empty,&r->mu);
 if(r->count==0){pthread_mutex_unlock(&r->mu);return 0;}
 size_t take=n<r->count?n:r->count;
 for(size_t i=0;i<take;i++){out[i]=r->buf[r->head];r->head=(r->head+1)%r->cap;
  int32_t a=out[i].l<0?-out[i].l:out[i].l; if(a>r->tel.peak)r->tel.peak=a;
  r->tel.checksum=r->tel.checksum*1315423911u+(uint16_t)out[i].l*257u+(uint16_t)out[i].r;}
 r->count-=take;pthread_cond_signal(&r->not_full);r->tel.consumed+=take;r->tel.blocks_out++;
 if(take<n&&!r->closed)r->tel.underruns++;
 pthread_mutex_unlock(&r->mu);return take;}
void ap_ring_close(ap_ring_t*r){pthread_mutex_lock(&r->mu);r->closed=true;
 pthread_cond_broadcast(&r->not_empty);pthread_mutex_unlock(&r->mu);}
void ap_telemetry(const ap_ring_t*r,ap_telemetry_t*t){
 pthread_mutex_lock((pthread_mutex_t*)&r->mu);*t=r->tel;
 pthread_mutex_unlock((pthread_mutex_t*)&r->mu);}
ap_frame_t ap_synth_frame(uint64_t n){
 int16_t v=(int16_t)((n*37)%20001-10000); ap_frame_t f={v,(int16_t)-v}; return f;}

size_t ap_ring_push_blocking(ap_ring_t*r,const ap_frame_t*in,size_t n){
 pthread_mutex_lock(&r->mu);size_t off=0;
 while(off<n&&!r->closed){size_t space=r->cap-r->count;
  if(space==0){pthread_cond_wait(&r->not_full,&r->mu);continue;}
  size_t acc=(n-off)<space?(n-off):space;
  for(size_t i=0;i<acc;i++){r->buf[r->tail]=in[off+i];r->tail=(r->tail+1)%r->cap;}
  r->count+=acc;r->tel.produced+=acc;off+=acc;pthread_cond_signal(&r->not_empty);}
 r->tel.blocks_in++;pthread_mutex_unlock(&r->mu);return off;}
