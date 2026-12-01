/* NetGuard experimental VM kernel: no host OS, disks, or real network access. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned int usize;
_Static_assert(sizeof(void*) == 4, "32-bit target required");

#define PAGE_SIZE 4096u
#define PAGE_COUNT 16u
static u8 pages[PAGE_COUNT][PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static u32 page_bits;
volatile u32 interrupt_count;
volatile u32 timer_ticks;
extern void timer_interrupt(void);
static u32 directory[1024] __attribute__((aligned(4096)));
static u32 identity_table[1024] __attribute__((aligned(4096)));
static u32 alias_table[1024] __attribute__((aligned(4096)));
extern void test_interrupt(void), interrupt_30(void), unexpected_interrupt(void);

static void out8(u16 port,u8 value){__asm__ volatile("outb %0,%1"::"a"(value),"Nd"(port));}
static u8 in8(u16 port){u8 v;__asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port));return v;}
static void serial_init(void){
    out8(0x3f9,0);out8(0x3fb,0x80);out8(0x3f8,1);out8(0x3f9,0);
    out8(0x3fb,3);out8(0x3fa,0xc7);out8(0x3fc,0x0b);
}
static void print(const char *s){
    for(;*s;s++){
        u32 tries=1000000;
        while(tries && !(in8(0x3fd)&0x20))tries--;
        if(!tries)return;
        out8(0x3f8,(u8)*s);
    }
}
static __attribute__((noreturn)) void finish(u8 code){
    /* QEMU-only debug exit. No host filesystem or network interface. */
    out8(0xf4,code);
    for(;;)__asm__ volatile("cli; hlt");
}
static void check(int ok,const char *message){
    if(!ok){print("FAIL ");print(message);print("\n");finish(0x20);}
    print("PASS ");print(message);print("\n");
}
static void *page_alloc(void){
    for(u32 i=0;i<PAGE_COUNT;i++){
        if(!(page_bits&(1u<<i))){
            page_bits|=1u<<i;
            for(u32 j=0;j<PAGE_SIZE;j++)pages[i][j]=0;
            return pages[i];
        }
    }
    return (void*)0;
}
static int page_free(void *p){
    usize a=(usize)p,base=(usize)&pages[0][0];
    if(a<base||a-base>=sizeof(pages)||(a-base)%PAGE_SIZE)return 0;
    u32 i=(a-base)/PAGE_SIZE;
    if(!(page_bits&(1u<<i)))return 0;
    page_bits&=~(1u<<i);return 1;
}
static void memory_test(void){
    void *allocated[PAGE_COUNT];
    for(u32 i=0;i<PAGE_COUNT;i++){
        allocated[i]=page_alloc();
        if(!allocated[i]||((usize)allocated[i]%PAGE_SIZE))finish(0x20);
        for(u32 j=0;j<i;j++)if(allocated[j]==allocated[i])finish(0x20);
    }
    check(!page_alloc(),"page arena exhaustion");
    check(!page_free((u8*)allocated[0]+1)&&!page_free((void*)0),"invalid page free rejected");
    ((u8*)allocated[0])[0]=0x42;
    check(page_free(allocated[0])&&!page_free(allocated[0]),"double free rejected");
    void *again=page_alloc();
    check(again==allocated[0]&&((u8*)again)[0]==0,"page reuse zeroed");
    for(u32 i=0;i<PAGE_COUNT;i++)if(!page_free(allocated[i]))finish(0x20);
    check(page_bits==0,"page arena released");
}
struct idt_gate{u16 low,selector;u8 zero,flags;u16 high;}__attribute__((packed));
struct idt_ptr{u16 limit;u32 base;}__attribute__((packed));
static struct idt_gate idt[256];
static void gate(u32 i,void (*fn)(void)){
    u32 a=(u32)fn;
    idt[i]=(struct idt_gate){(u16)a,0x08,0,0x8e,(u16)(a>>16)};
}
static void interrupts_init(void){
    /* Hardware interrupts remain masked. Only the software vector is tested. */
    out8(0x21,0xff);out8(0xa1,0xff);
    for(u32 i=0;i<256;i++)gate(i,unexpected_interrupt);
    gate(0x30,interrupt_30);
    struct idt_ptr p={(u16)(sizeof(idt)-1),(u32)idt};
    __asm__ volatile("lidt %0"::"m"(p):"memory");
}
static void paging_test(void){
    /* Small VM-only address space. Supervisor pages, no user processes. */
    check((u32)&pages[PAGE_COUNT-1][PAGE_SIZE-1]<0x400000u &&
        (u32)&alias_table[1023]<0x400000u &&
        (u32)&identity_table[1023]<0x400000u &&
        (u32)&directory[1023]<0x400000u,"paging structures within identity range");
    for(u32 i=0;i<1024;i++){
        directory[i]=0;alias_table[i]=0;
        identity_table[i]=i ? (i*PAGE_SIZE)|3u : 0;
    }
    directory[0]=(u32)identity_table|3u;
    directory[1]=(u32)alias_table|3u;
    u32 cr0;
    __asm__ volatile("mov %0,%%cr3"::"r"((u32)directory):"memory");
    __asm__ volatile("mov %%cr0,%0":"=r"(cr0));
    cr0|=0x80010000u;
    __asm__ volatile("mov %0,%%cr0"::"r"(cr0):"memory");
    __asm__ volatile("mov %%cr0,%0":"=r"(cr0));
    check((cr0&0x80010000u)==0x80010000u,"hardware paging enabled");
    check(identity_table[0]==0 && !(directory[0]&4u),"null page unmapped and supervisor mapping");
    volatile u32 *p=page_alloc();
    check(p!=0,"paging test page allocated");
    *p=0x1234abcdu;
    alias_table[0]=(u32)p|3u;
    u32 addr=0x400000u;
    __asm__ volatile("invlpg (%0)"::"r"(addr):"memory");
    volatile u32 *alias=(volatile u32*)addr;
    check(*alias==0x1234abcdu,"virtual alias read");
    *alias=0x2468ace0u;
    check(*p==0x2468ace0u,"virtual alias write");
    alias_table[0]=0;
    __asm__ volatile("invlpg (%0)"::"r"(addr):"memory");
    check(alias_table[0]==0&&page_free((void*)p),"alias unmapped and page released");
}
static void io_wait(void){out8(0x80,0);}
static void timer_test(void){
    /* Remap the legacy PIC away from CPU exceptions, then unmask only IRQ0. */
    gate(0x20,timer_interrupt);
    out8(0x20,0x11);io_wait();out8(0xa0,0x11);io_wait();
    out8(0x21,0x20);io_wait();out8(0xa1,0x28);io_wait();
    out8(0x21,4);io_wait();out8(0xa1,2);io_wait();
    out8(0x21,1);io_wait();out8(0xa1,1);io_wait();
    out8(0x21,0xff);out8(0xa1,0xff);
    timer_ticks=0;
    out8(0x43,0x36);out8(0x40,(u8)(11932u&0xffu));out8(0x40,(u8)(11932u>>8));
    out8(0x21,0xfe);
    __asm__ volatile("sti":::"memory");
    /* The external VM harness enforces a timeout if interrupts never arrive. */
    while(timer_ticks<3u)__asm__ volatile("hlt":::"memory");
    __asm__ volatile("cli":::"memory");
    out8(0x21,0xff);
    check(timer_ticks>=3u,"hardware PIT timer interrupts");
}
struct task{u32 remaining,steps;};
static void scheduler_test(void){
    /* Cooperative callbacks; no preemption, context switching, or isolation. */
    struct task tasks[3]={{3,0},{2,0},{1,0}};
    u32 executed=0;
    for(u32 round=0;round<3;round++)
        for(u32 i=0;i<3;i++)
            if(tasks[i].remaining){tasks[i].remaining--;tasks[i].steps++;executed++;}
    check(executed==6&&tasks[0].steps==3&&tasks[1].steps==2&&tasks[2].steps==1,
        "cooperative scheduler model");
}
void kernel_main(u32 magic,u32 boot_info){
    (void)boot_info;
    serial_init();
    print("NETGUARD VM KERNEL v0.2\n");
    check(magic==0x2badb002,"Multiboot entry");
    interrupts_init();
    test_interrupt();
    check(interrupt_count==1,"software interrupt dispatch");
    memory_test();
    paging_test();
    timer_test();
    scheduler_test();
    print("NETGUARD_VM_SELFTEST_OK\n");
    finish(0x10);
}
