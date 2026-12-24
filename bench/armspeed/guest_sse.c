/* guest.c's floating-point kernel again, compiled with SSE */
#define GUEST_SSE
#define K_FLOAT k_sse
#define G_XFORM g_xform_sse
#define _fltused fltused_sse
#define g_rand s_rand
#define g_init s_init
#define k_intloop s_intloop
#define k_copy s_copy
#define g_blit s_blit
#define k_blit s_kblit
#define g_leaf s_leaf
#define g_mid s_mid
#define g_fib s_fib
#define k_calls s_calls
#define m_add s_madd
#define m_mix s_mmix
#define m_cnt s_mcnt
#define k_virtual s_virtual
#define k_flags s_flags
#define k_unpack s_unpack
#include "guest.c"
