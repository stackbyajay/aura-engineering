#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct { int *buf; size_t cap, r, w, c; } rb_t;
static bool rb_push(rb_t *b, int v){ if(b->c==b->cap) return false; b->buf[b->w]=v; b->w=(b->w+1)%b->cap; b->c++; return true; }
static bool rb_pop(rb_t *b, int *out){ if(!b->c) return false; *out=b->buf[b->r]; b->r=(b->r+1)%b->cap; b->c--; return true; }
int main(void){ int storage[3], v; rb_t b={storage,3,0,0,0};
 assert(rb_push(&b,1)&&rb_push(&b,2)&&rb_push(&b,3)&&!rb_push(&b,4));
 assert(rb_pop(&b,&v)&&v==1); assert(rb_push(&b,4));
 assert(rb_pop(&b,&v)&&v==2); assert(rb_pop(&b,&v)&&v==3); assert(rb_pop(&b,&v)&&v==4);
 assert(!rb_pop(&b,&v)); return 0; }
