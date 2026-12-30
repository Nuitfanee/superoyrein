/* Freestanding Thumb work executed by the native configuration thread. */
#include <stdint.h>

typedef uint32_t u32;
typedef uint8_t u8;
typedef struct {
    u32 primary, stage, span;
#ifdef PONG_ZERO
    u32 ram_base, ram_end;
#else
    u32 sp, reset;
#endif
    u32 pid, radio, timer, grtc;
    u32 link, transport, wired;
    u32 radio_irq, timer_irq;
    u32 (*prepare)(u32);
    u32 (*commit)(u32, u32);
    u32 (*write)(u32, const void *, u32, u32);
    void *(*allocate)(u32);
    u32 (*hash)(const void *, u32, void *);
    const u32 *image_len;
    u32 capacity;
    void (*restart)(void);
    u32 minimum;
} Config;

enum { IDLE, ARMED, QUEUING, PENDING, ACTIVE };
enum { DATA=0xB0, ACK=0xB1, VERIFY=0xB3, INSTALL=0xB4, PING=0xB5, BEGIN=0xB6 };
enum { OK, BAD_STATE, BOUNDS, STORAGE, CRC_ERROR, VECTORS, CONFIRM, DENIED, SHA_ERROR };
enum { STRIDE=48, START_US=60000, ABORT_US=15000000, ARM_US=120000000 };
enum { FINAL_ACK_US=100000 };
enum { MOUSE_CAP_PAIRED_ARM=1u<<0, MOUSE_CAP_VARIABLE_LENGTH=1u<<1, MOUSE_CAP_UNIVERSAL=1u<<2 };
/* MODE, whitening, timing, power, TIFS, packet format, address and CRC. */
static const uint16_t radio_config[] = {
    0x500, 0x540, 0x704, 0x710, 0x714, 0xe20, 0xe28, 0xe2c, 0xe30,
    0xe34, 0xe38, 0xe44, 0xe48, 0xe4c
};
enum { RADIO_WORDS=sizeof radio_config / sizeof radio_config[0] };
typedef struct {
    /* The queue5 reply hook initializes these two words on acceptance. */
    volatile u32 mode;
    u32 last;
    u32 crc, cursor, channel, armed_at, armed_high, prev, verified, begun, pipe;
    u32 paired[RADIO_WORDS];
    u8 digest[32], previous[56], rx[64], ack[12];
    u32 aligned[12], workspace[88];
    u32 target_len;
} Session;

#define REG(a) (*(volatile u32 *)(uintptr_t)(a))
#define BYTE(a) (*(volatile u8 *)(uintptr_t)(a))
static void barrier(void) { __asm__ volatile("dsb sy":::"memory"); }
static u32 get32(const u8 *p) {
    return (u32)p[0] | (u32)p[1]<<8 | (u32)p[2]<<16 | (u32)p[3]<<24;
}
static void put32(u8 *p,u32 v) { for (int i=0;i<4;i++) p[i]=(u8)(v>>(8*i)); }
static u32 equal(const u8 *p,const u8 *q,u32 n) {
    for (u32 i=0;i<n;i++) if (p[i]!=q[i]) return 0;
    return 1;
}
static void copy(u8 *p,const u8 *q,u32 n) { for (u32 i=0;i<n;i++) p[i]=q[i]; }
static int valid_length(const Config *c,u32 n) {
    return !(n&15) && n>=c->minimum && n<=c->capacity;
}

#ifdef PONG_ZERO
static int valid_vectors(const Config *c,u32 n) {
    /* The stack grows down. Reset is a Thumb entry in the installed primary
       APP, after its two initial words, never in the staging slot or its tail. */
    const u32 sp=REG(c->stage), reset=REG(c->stage+4);
    const u32 start=reset & ~1u;
    return !(sp&7) && sp>c->ram_base && sp<=c->ram_end && (reset&1) &&
        start>=c->primary+8 && start-c->primary<n;
}
#endif

/* The nibble table keeps the APP check short enough for the watchdog. */
static u32 crc32(const u8 *p,u32 n) {
    static const u32 crc[16]={0,0x1db71064,0x3b6e20c8,0x26d930ac,0x76dc4190,
        0x6b6b51f4,0x4db26158,0x5005713c,0xedb88320,0xf00f9344,0xd6d6a3e8,
        0xcb61b38c,0x9b64c2b0,0x86d3d2d4,0xa00ae278,0xbdbdf21c};
    u32 c=~0u;
    while(n--) { c^=*p++; c=(c>>4)^crc[c&15]; c=(c>>4)^crc[c&15]; }
    return ~c;
}

/* Recompute from the saved reservation, not the incoming control packet.
   The aligned transfer scratch is idle until ENTER has been accepted. */
static u32 reservation_crc(Session *s) {
    u8 *p=(u8 *)s->aligned;
    p[0]=(u8)s->channel;
    put32(p+1,s->target_len);
    put32(p+5,s->crc);
    copy(p+9,s->digest,32);
    return crc32(p,41);
}

static u32 now_hi(const Config *c) {
    return REG(c->grtc+4) & 0xfffffu;
}
static int armed(const Config *c,Session *s) {
    if (!s || s->mode!=ARMED) return 0;
    u32 hi,lo,prev;
    do { prev=now_hi(c); lo=REG(c->grtc); hi=now_hi(c); } while(prev!=hi);
    if (((hi-s->armed_high) & 0xfffffu) != (lo<s->armed_at) || lo-s->armed_at>=ARM_US) {
        s->mode=IDLE;
        return 0;
    }
    return 1;
}
/* The normal link selects one paired TX/RX pipe. Snapshot before sending the
   ENTER reply: the search path can reprogram BASE1 and switch pipes in 60 ms. */
static int reserve_radio(const Config *c, Session *s) {
    u32 mask;
    __asm__ volatile("mrs %0,primask\ncpsid i":"=r"(mask)::"memory");
    u32 tx=REG(c->radio+0xe3c);
    int ready=BYTE(c->link) && BYTE(c->link+1) && tx<8 &&
        REG(c->radio+0xe40)==(1u<<tx) && (REG(c->radio+0xe20)&15)>=6;
    if (ready) {
        s->mode=QUEUING;
        s->pipe=tx;
        for (unsigned i=0;i<RADIO_WORDS;i++)
            s->paired[i]=REG(c->radio+radio_config[i]);
    }
    __asm__ volatile("msr primask,%0"::"r"(mask):"memory");
    return ready;
}

/* Native ingress already checked route provenance and actual report size. */
u32 ota_command(const Config *c,Session **owner,u8 *p) {
    const u32 action=p[8], size=p[3], route=p[2];
    u32 span=*c->image_len;
    const int wireless=route==2 && BYTE(c->transport)==1 && BYTE(c->wired)==0;
    const int wired=route==0 && BYTE(c->transport)==0 && BYTE(c->wired)==1;
    u32 info=0,result=OK;
    if (!valid_length(c,span) ||
        (!wired && !wireless) || p[6]!=0 || action>3 ||
        p[5]!=(action<2?0x96:0x16) ||
        (action<2 ? size!=4 : size!=(action==2?45:17)) || p[size+5]!=0x5a)
        return 0;
    if (action==0) {
        info=c->capacity|MOUSE_CAP_PAIRED_ARM|MOUSE_CAP_VARIABLE_LENGTH;
#ifdef PONG_ZERO
        info|=MOUSE_CAP_UNIVERSAL;
#endif
    } else if (action==1) info=crc32((const u8 *)c->primary,span);
    if (action>=2) {
        Session *s=*owner;
        const u32 channel=p[9], n=get32(p+10), crc=get32(p+14);
        if (!valid_length(c,n) || channel>80) result=BOUNDS;
        else if (action==2) {
            if (s && s->mode>=QUEUING) result=BAD_STATE;
            else {
                if (!s) {
                    s=c->allocate(sizeof *s);
                    if (s) { s->mode=IDLE; barrier(); *owner=s; }
                }
                if (!s) result=STORAGE;
                else {
                    s->target_len=span=n; s->crc=crc; s->channel=channel;
                    copy(s->digest,p+18,32);
                    info=reservation_crc(s);
                    u32 high;
                    do { high=now_hi(c); s->armed_at=REG(c->grtc); s->armed_high=now_hi(c); }
                    while(high!=s->armed_high);
                    s->mode=ARMED;
                }
            }
        } else if (!wireless || !armed(c,s) || n!=s->target_len ||
                   crc!=s->crc || channel!=s->channel ||
                   get32(p+18)!=reservation_crc(s)) result=DENIED;
        else if (!reserve_radio(c,s)) result=BAD_STATE;
        else if (c->prepare(c->span)) { s->mode=ARMED; result=STORAGE; }
        else {
            s->cursor=s->begun=s->verified=0; s->prev=256;
            span=n; info=crc;
        }
    }
    p[3]=16; p[9]=2; p[10]=result; p[11]=c->pid; p[12]=c->pid>>8;
    put32(p+13,span); put32(p+17,info); p[21]=0x5a;
    return 1;
}

/* Return 0 for silence, 1 for an answer, 2 for a terminal result. */
u32 ota_frame(const Config *c,Session *s,const u8 *b) {
    if (!s || s->mode!=ACTIVE || !b || b[0]<2 || b[0]>53) return 0;
    const u32 len=b[0],op=b[1],seq=b[2],target=s->target_len;
    if (!valid_length(c,target)) return 0;
    if (op!=BEGIN && op!=DATA && op!=VERIFY && op!=INSTALL && op!=PING) return 0;
    if (seq==s->prev)
        return equal(s->previous,b,len+1u) ? (s->ack[3]==0x80?2:1) : 0;
    if (s->prev<256 && seq!=((s->prev+1)&255)) return 0;
    u32 st=OK,info=0;
    switch(op) {
    case BEGIN:
        if (len!=10 || get32(b+3)!=target || get32(b+7)!=s->crc || s->begun) st=BOUNDS;
        else s->begun=1;
        break;
    case DATA: {
        u32 off=(u32)b[3]|(u32)b[4]<<8|(u32)b[5]<<16;
        info=off;
        if (!s->begun || s->verified) { st=BAD_STATE; break; }
        if (len!=53 || off!=s->cursor || off>=target) { st=BOUNDS; break; }
        const u32 n=target-off<STRIDE ? target-off : STRIDE;
        const u8 *staged=(const u8 *)(c->stage+off);
        if (!equal(staged,b+6,n)) {
            copy((u8 *)s->aligned,b+6,n);
            if (c->write(off,s->aligned,n,target) || !equal(staged,b+6,n)) { st=STORAGE; break; }
        }
        s->cursor+=n;
        break;
    }
    case VERIFY:
    case INSTALL:
        if ((op==VERIFY && len!=2) || (op==INSTALL && (len!=6 || get32(b+3)!=s->crc))) {
            st=CONFIRM; break;
        }
        if (!s->begun || s->cursor!=target || (op==INSTALL && !s->verified)) {
            st=BAD_STATE; break;
        }
        s->verified=0;
#ifdef PONG_ZERO
        if (!valid_vectors(c,target)) { st=VECTORS; break; }
#else
        if (REG(c->stage)!=c->sp || REG(c->stage+4)!=c->reset) { st=VECTORS; break; }
#endif
        info=crc32((const u8 *)c->stage,target);
        if (info!=s->crc) { st=CRC_ERROR; break; }
        if (!equal((u8 *)c->hash((const void *)c->stage,target,s->workspace),s->digest,32)) {
            st=SHA_ERROR; break;
        }
        s->verified=1;
        /* A matching running CRC alone cannot prove a same-image reinstall.
           Publish and read back the native copy request before the first ACK. */
        if (op==INSTALL) {
            u32 error=c->commit(c->span,target);
            st=error?STORAGE:0x80;
        }
        break;
    case PING:
        if (len!=2) st=BOUNDS;
        break;
    }
    s->prev=seq; copy(s->previous,b,len+1u);
    s->ack[0]=8; s->ack[1]=ACK; s->ack[2]=seq; s->ack[3]=st;
    s->ack[4]=s->verified?2:s->begun; put32(s->ack+5,info);
    /* A terminal result can only be replayed, never superseded by a new frame. */
    return (st==0x80 || st==CRC_ERROR || st==SHA_ERROR || st==VECTORS ||
            (op==INSTALL && st==STORAGE)) ? 2 : 1;
}

static void cold_reset(void) {
    barrier(); REG(0xe000ed0c)=0x05fa0004; barrier();
    for(;;) __asm__ volatile("wfe");
}
static void unpend(u32 irq) {
    const u32 bit=1u<<(irq%32);
    REG(0xe000e180+(irq/32)*4)=bit;
    REG(0xe000e280+(irq/32)*4)=bit;
}
static void receive(const Config *c,Session *s) {
    REG(c->radio+0xed0)=(u32)s->rx;
    barrier(); REG(c->radio+0x004)=1;
}
static void stop_radio(const Config *c) {
    REG(c->radio+0x400)=0;
    REG(c->radio+0x10)=1;
    for(u32 k=0;k<2000 && REG(c->radio+0x520);k++) {}
    if (REG(c->radio+0x520)) cold_reset();
    barrier();
}
void ota_take(const Config *c,Session *s) {
    u32 irqmask;
    __asm__ volatile("mrs %0,primask\ncpsid i":"=r"(irqmask)::"memory");
    /* Stock senders test the radio's enabled byte before any fast TX. */
    BYTE(c->link)=0;
    unpend(c->timer_irq); unpend(c->radio_irq);
    REG(c->timer+4)=1;
    REG(c->radio+0x490)=~0u; REG(c->radio+0x4b0)=~0u;
    REG(c->radio+0x400)=0;
    for (u32 o=0x100;o<=0x110;o+=4) REG(c->radio+o)=0;
    stop_radio(c);
    REG(c->radio+0x200)=0; REG(c->radio+0x20c)=0; REG(c->radio+0x218)=0;
    REG(c->radio+0x21c)=0; REG(c->radio+0x220)=0;
    for (unsigned i=0;i<RADIO_WORDS;i++)
        REG(c->radio+radio_config[i])=s->paired[i];
    REG(c->radio+0xe3c)=s->pipe;
    REG(c->radio+0xe40)=1u<<s->pipe;
    REG(c->radio+0x400)=1u|(1u<<19);
    REG(c->radio+0xe28)=(REG(c->radio+0xe28)&~255u)|53u;
    REG(c->radio+0x70c)&=~(1u<<31); REG(c->radio+0x708)=s->channel; REG(c->radio+0x7c)=1;
    s->mode=ACTIVE; s->last=REG(c->grtc); receive(c,s);
    __asm__ volatile("msr primask,%0"::"r"(irqmask):"memory");
}
/* Resume at the native protocol wait after it queued the ENTER reply. Keep
   kernel interrupts available to the target's serialized flash driver. */
void ota_worker(const Config *c,Session *s) {
    if (!s || s->mode!=PENDING) return;
    while(REG(c->grtc)-s->last<START_US) __asm__ volatile("wfe");
    ota_take(c,s);
    u32 sending=0,finishing=0;
    for (;;) {
        u32 tick=REG(c->grtc);
        if (finishing && tick-s->last>=FINAL_ACK_US) {
            stop_radio(c);
            s->mode=IDLE;
            if (s->ack[3]==0x80) c->restart();
            cold_reset();
        }
        if (tick-s->last>=ABORT_US) cold_reset();
        if (!REG(c->radio+0x220)) continue;
        REG(c->radio+0x220)=0;
        if (sending) {
            /* Local TX completion does not mean the receiver heard us.
               Start the fixed retry window only on the first terminal ACK. */
            if (sending==2) { finishing=1; s->last=tick; }
            sending=0; receive(c,s); continue;
        }
        if (REG(c->radio+0xe0c)==1 && REG(c->radio+0xe10)==s->pipe)
            sending=finishing ? equal(s->previous,s->rx,s->previous[0]+1u) : ota_frame(c,s,s->rx);
        if (!sending) { receive(c,s); continue; }
        if (!finishing) s->last=REG(c->grtc);
        while(REG(c->grtc)-tick<30u) {}
        REG(c->radio+0xed0)=(u32)s->ack; barrier();
        REG(c->radio)=1;
    }
}
