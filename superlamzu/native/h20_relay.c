/* Both H20 configuration consumers dequeue into an 84-byte native stack
   frame. Only their type-5 branch is redirected here. */
#include <stdint.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef struct {
    u8 *length;
    u8 *stamp_lo, *stamp_hi;
    const u8 *limit;
    volatile const u32 *clock;
} Relay;

enum { WIDTH=4, CAPACITY=64, TIMEOUT_US=250000 };

/* Use the two former cursor pairs for the start timestamp. The original
   shared length is now the only cursor. Keep the native type-4 bytes intact. */
u32 h20_fragment(u8 *record, const Relay *r) {
    u32 mask;
    __asm__ volatile("mrs %0,primask\ncpsid i":"=r"(mask)::"memory");
    u8 *buf=r->length+1;
    const u32 now=*r->clock, seq=record[1]>>4, last=record[1]&8;
    u32 n=record[0]-1u, used=*r->length, result=0;
    if (!n || n>WIDTH || (!last && n!=WIDTH)) goto discard;
    if (seq==1) {
        used=0;
        r->stamp_lo[0]=now; r->stamp_lo[1]=now>>8;
        r->stamp_hi[0]=now>>16; r->stamp_hi[1]=now>>24;
    } else {
        const u32 start=r->stamp_lo[0] | (u32)r->stamp_lo[1]<<8 |
                        (u32)r->stamp_hi[0]<<16 | (u32)r->stamp_hi[1]<<24;
        if (!used || used>=CAPACITY || (used&3) || now-start>=TIMEOUT_US) goto discard;
        if (!last && seq==used/WIDTH) {
            for (u32 i=0;i<WIDTH;i++)
                if (record[2+i]!=buf[used-WIDTH+i]) goto discard;
            goto out;
        }
        if (seq!=((used/WIDTH+1)&15)) goto discard;
    }
    if (last) {
        const u32 remaining=(u8)(*r->limit-used);
        if (remaining && remaining<n) n=remaining;
    }
    for (u32 i=0;i<n;i++) buf[used+i]=record[i+2];
    used+=n;
    if (!last) {
        if (used==CAPACITY) goto discard;
        *r->length=used;
        goto out;
    }
    /* Preserve the native trimmed length for factory commands. SLZ1 must
       include every declared byte and at most one partial word of padding. */
    if (used<6) goto discard;
    if (buf[4]==1 && (buf[5]==0x16 || buf[5]==0x96)) {
        const u32 end=6u+buf[3];
        if (buf[2]!=2 || buf[3]<2 || used<end || used-end>=WIDTH) goto discard;
    }
    /* Publish from this consumer's private dequeue area, never from a
       buffer which another consumer can already be filling. */
    for (u32 i=0;i<used;i++) record[i]=buf[i];
    result=used;
discard:
    *r->length=0;
out:
    __asm__ volatile("msr primask,%0"::"r"(mask):"memory");
    return result;
}
