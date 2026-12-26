/*
 * dplay32: the DirectPlay a lifted game gets, in place of Windows' dplayx.dll.
 *
 * Windows' DirectPlay is an optional feature now, and where it is installed
 * its helper takes a session enumeration between two machines and never
 * answers. This is the part games use, over TCP: IDirectPlay2/3/4 in both
 * string flavours (A: char names, W: wide names), the lobby's address and
 * connection settings, DirectPlayEnumerateA and EnumConnections (one
 * service provider: TCP/IP), EnumSessions and Open, players, groups, their
 * names and data, the session description, Send/SendEx and Receive with
 * DirectPlay's system messages. First written for X-Wing vs. TIE Fighter
 * (xvt-recomp's src/runtime/dplay.c, the lobby path); EnumSessions, Open,
 * player data and wide names came with Galactic Battlegrounds.
 *
 * The session is a star over TCP: the host listens on PCRECOMP_DPLAY_PORT
 * (47700), each joiner connects to it, and the host relays. Each machine is
 * a node; a player's or group's DPID is node << 16 | n, so every node names
 * its own players without asking the host. The host keeps the table of
 * players and groups and tells every node of each change, which the game
 * sees as DirectPlay's system messages (DPSYS_CREATEPLAYERORGROUP and so on).
 * EnumSessions asks on UDP, same port: a broadcast on the LAN, 127.0.0.1,
 * the address the game gave (the lobby's DPAID_INet) and PCRECOMP_DPLAY_HOST;
 * a host answers with its session.
 *
 * Not here: host migration (the host leaving ends the session, as
 * DPSYS_SESSIONLOST), passwords, secure sessions, voice, chat messages,
 * group-in-group. A method no game has been seen to call logs itself and
 * returns DPERR_UNSUPPORTED. PCRECOMP_DPLOG=1 logs every call (to stderr, with
 * the rest of native32's log), and the events a "my friend can't find my game"
 * report needs: a search reaching the host, a connection reaching it, and
 * where a joiner looked.
 */
#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS   /* inet_ntoa, in the log lines */
#define _CRT_SECURE_NO_WARNINGS           /* getenv, strncpy */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dplay32.h"

#pragma comment(lib, "ws2_32.lib")

typedef DWORD DPID;
#define DP_OK                 0
#define DPERR_ALREADYINITIALIZED 0x88770005
#define DPERR_BUFFERTOOSMALL  0x8877001E
#define DPERR_INVALIDPLAYER   0x88770096
#define DPERR_NOCONNECTION    0x88770050
#define DPERR_NOSESSIONS      0x887700BC
#define DPERR_NOMESSAGES      0x887700BE
#define DPERR_NOTLOBBIED      0x8877042E
#define DPERR_UNSUPPORTED     0x80004001
#define DPERR_INVALIDPARAMS   0x80070057
#define DPERR_ACCESSDENIED    0x80070005

#define DPSYS_CREATEPLAYERORGROUP   0x0003
#define DPSYS_DESTROYPLAYERORGROUP  0x0005
#define DPSYS_ADDPLAYERTOGROUP      0x0007
#define DPSYS_DELETEPLAYERFROMGROUP 0x0021
#define DPSYS_SESSIONLOST           0x0031
#define DPSYS_SETPLAYERORGROUPDATA  0x0102
#define DPSYS_SETPLAYERORGROUPNAME  0x0103
#define DPSYS_SETSESSIONDESC        0x0104

#define DPRECEIVE_TOPLAYER   0x2
#define DPRECEIVE_FROMPLAYER 0x4
#define DPRECEIVE_PEEK       0x8
#define DPOPEN_JOIN          0x1
#define DPOPEN_CREATE        0x2
#define DPLCONNECTION_JOINSESSION 0x1
#define DPENUMPLAYERS_LOCAL  0x8
#define DPENUMPLAYERS_REMOTE 0x10
#define DPENUMPLAYERS_GROUP  0x20
#define DPENUMPLAYERS_SERVERPLAYER 0x100
#define DPENUMSESSIONS_AVAILABLE 0x1
#define DPENUMSESSIONS_ASYNC     0x10
#define DPENUMSESSIONS_STOPASYNC 0x20
#define DPESC_TIMEDOUT       0x1
#define DPSET_LOCAL          0x1
#define DPSESSION_NEWPLAYERSDISABLED 0x1
#define DPSESSION_JOINDISABLED       0x20
#define DPCONNECTION_DIRECTPLAY      0x1
#define DPPLAYER_LOCAL       0x8
#define DPPLAYER_SERVERPLAYER 0x100    /* CreatePlayer: the one that runs the session */

typedef struct { DWORD dwSize, dwFlags; void* shortName; void* longName; } DPNAME;
typedef struct {
    DWORD dwSize, dwFlags; GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers; void* name; void* password;
    DWORD r1, r2, u1, u2, u3, u4;
} DPSESSIONDESC2;
typedef struct {
    DWORD dwSize, dwFlags; DPSESSIONDESC2* lpSessionDesc; DPNAME* lpPlayerName;
    GUID guidSP; void* lpAddress; DWORD dwAddressSize;
} DPLCONNECTION;
typedef struct {
    DWORD dwSize, dwFlags, dwMaxBufferSize, dwMaxQueueSize, dwMaxPlayers,
          dwHundredBaud, dwLatency, dwMaxLocalPlayers, dwHeaderLength, dwTimeout;
} DPCAPS;

typedef BOOL (WINAPI *enum_players_cb)(DPID, DWORD, const DPNAME*, DWORD, void*);
typedef BOOL (WINAPI *enum_sessions_cb)(const DPSESSIONDESC2*, DWORD*, DWORD, void*);
typedef BOOL (WINAPI *enum_conn_cb)(const GUID*, void*, DWORD, const DPNAME*, DWORD, void*);
typedef BOOL (WINAPI *enum_sp_cb)(GUID*, char*, DWORD, DWORD, void*);

static const GUID kNull;
static const GUID kIPX       = { 0x685BC400, 0x9D2C, 0x11cf, { 0xa9, 0xcd, 0x00, 0xaa, 0x00, 0x68, 0x86, 0xe3 } };
static const GUID kTCPIP     = { 0x36E95EE0, 0x8577, 0x11cf, { 0x96, 0x0c, 0x00, 0x80, 0xc7, 0x53, 0x4e, 0x82 } };
static const GUID kTotalSize = { 0x1318f560, 0x912c, 0x11d0, { 0x9d, 0xaa, 0x00, 0xa0, 0xc9, 0x0a, 0x43, 0xcb } };
static const GUID kSP        = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c, 0x4e, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x5e } };
static const GUID kINet      = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c, 0x4e, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x5e } };
static const GUID kINetW     = { 0xe63232a0, 0x9dbf, 0x11d0, { 0x9c, 0xc1, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x5e } };
static const GUID kCLSID_DP  = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d, 0x97, 0x00, 0xa0, 0xc9, 0x0a, 0x43, 0xcb } };
static const GUID kCLSID_DPL = { 0x2fe8f810, 0xb2a5, 0x11d0, { 0xa7, 0x87, 0x00, 0x00, 0xf8, 0x03, 0xab, 0xfc } };
static const GUID kIID_DP2   = { 0x2b74f7c0, 0x9154, 0x11cf, { 0xa9, 0xcd, 0x00, 0xaa, 0x00, 0x68, 0x86, 0xe3 } };
static const GUID kIID_DP3   = { 0x133efe40, 0x32dc, 0x11d0, { 0x9c, 0xfb, 0x00, 0xa0, 0xc9, 0x0a, 0x43, 0xcb } };
static const GUID kIID_DP4   = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7, 0xa1, 0x00, 0x00, 0xf8, 0x03, 0xab, 0xfc } };
static const GUID kIID_DP1   = { 0x5454e9a0, 0xdb65, 0x11ce, { 0x92, 0x1c, 0x00, 0xaa, 0x00, 0x6c, 0x49, 0x72 } };

static int g_log = -1;
/* PCRECOMP_DPLOG set, and not 0 (=0 used to turn it on too). */
static int log_wanted(void) { const char* v = getenv("PCRECOMP_DPLOG"); return v && *v && strcmp(v, "0") != 0; }
#define LOG(...) do { if (g_log < 0) g_log = log_wanted(); \
                      if (g_log) fprintf(stderr, "[dplay] " __VA_ARGS__); } while (0)

static int dp_port(void) {
    static int port;
    if (!port) { const char* p = getenv("PCRECOMP_DPLAY_PORT"); port = p && atoi(p) > 0 ? atoi(p) : 47700; }
    return port;
}

/* ---- names: kept as the game gave them -------------------------------------
 * A W interface's names are wide strings, an A interface's char strings; each
 * is kept and sent as its bytes, up to its terminator, and handed back the
 * same way. Every machine in a session runs the same game, so both ends use
 * the same interface -- and a game that hands char strings to the W interface
 * (Galactic Battlegrounds does) gets its own bytes back, as from Windows'. */

#define NAMELEN 128   /* bytes: 63 wide characters or 127 chars, and a terminator */
static int g_wide;    /* the session was made through a W interface */

static void name_in(char* to, const void* from, int wide) {
    memset(to, 0, NAMELEN);
    if (!from) return;
    if (wide) { const WCHAR* w = (const WCHAR*)from; for (int i = 0; i < NAMELEN / 2 - 1 && w[i]; i++) ((WCHAR*)to)[i] = w[i]; }
    else strncpy(to, (const char*)from, NAMELEN - 2);
}
/* The name as the game reads it, into buf (NAMELEN bytes); its size. */
static DWORD name_out(void* buf, const char* name) {
    if (g_wide) { DWORD n = 0; while (n < NAMELEN / 2 - 1 && ((const WCHAR*)name)[n]) n++; memcpy(buf, name, 2 * n + 2); return 2 * n + 2; }
    memcpy(buf, name, strlen(name) + 1);
    return (DWORD)strlen(name) + 1;
}

/* ---- the session's state, shared by the game's thread and the network threads ---- */

#define MAXP 64
typedef struct {
    DPID id; int group; char name[NAMELEN]; DPID parent; HANDLE event;
    DPID members[MAXP]; int nmembers; uint8_t* data; DWORD dsize; int server;
} Player;
/* A queued message; a system message's pointer fields hold offset + 1 into
 * itself until Receive copies it out (sysmsg_fix). */
typedef struct Msg { struct Msg* next; DPID from, to; DWORD size; uint8_t data[1]; } Msg;

static CRITICAL_SECTION g_lock;
static int g_node;                 /* 1 the host, 2.. joiners; 0 no session */
static DWORD g_next = 1;           /* this node's next DPID */
static Player g_players[MAXP];
static int g_nplayers;
static Msg *g_head, *g_tail;
static DPSESSIONDESC2 g_sd;
static char g_session_name[NAMELEN];
static SOCKET g_up = INVALID_SOCKET;          /* a joiner's connection to the host */
static SOCKET g_down[16];                     /* the host's connections, by node - 2 */
static SOCKET g_listen = INVALID_SOCKET, g_udp = INVALID_SOCKET;
static DPLCONNECTION g_conn;                  /* the last SetConnectionSettings, deep-copied */
static DPSESSIONDESC2 g_conn_sd;
static DPNAME g_conn_name;
static char g_conn_short[NAMELEN], g_conn_long[NAMELEN], g_conn_sname[NAMELEN], g_conn_addr[NAMELEN];
static char g_init_addr[NAMELEN];             /* InitializeConnection's DPAID_INet */

static Player* find(DPID id) { for (int i = 0; i < g_nplayers; i++) if (g_players[i].id == id) return &g_players[i]; return NULL; }
static int node_of(DPID id) { return (int)(id >> 16); }

static void signal_local(DPID to) {
    for (int i = 0; i < g_nplayers; i++)
        if (g_players[i].event && !g_players[i].group && node_of(g_players[i].id) == g_node &&
            (!to || g_players[i].id == to)) SetEvent(g_players[i].event);
}
static void queue(DPID from, DPID to, const void* data, DWORD size) {
    Msg* m = (Msg*)malloc(sizeof *m + size);
    m->next = NULL, m->from = from, m->to = to, m->size = size;
    memcpy(m->data, data, size);
    if (g_tail) g_tail->next = m; else g_head = m;
    g_tail = m;
    signal_local(to);
}

/* ---- system messages: built with their strings and data after them ------ */

typedef struct { uint8_t b[sizeof(DPSESSIONDESC2) + 64 + 4 * NAMELEN + 4096]; DWORD n; } SysBuf;
static DWORD sb_add(SysBuf* s, const void* p, DWORD n) {   /* offset + 1, or 0 when nothing fits */
    if (!n || s->n + n > sizeof s->b) return 0;
    DWORD at = s->n;
    memcpy(s->b + at, p, n);
    s->n += (n + 3) & ~3u;
    return at + 1;
}
static DWORD sb_name(SysBuf* s, const char* name) {
    uint8_t t[2 * NAMELEN];
    return sb_add(s, t, name_out(t, name));
}
/* DPNAME at byte offset `at` of the message, pointing at the name. */
static void sb_dpname(SysBuf* s, DWORD at, const char* name) {
    DWORD v = sb_name(s, name);
    DWORD d[4] = { sizeof(DPNAME), 0, v, v };
    memcpy(s->b + at, d, sizeof d);
}
static void sys_create(const Player* p) {
    SysBuf s;
    DWORD m[12] = { DPSYS_CREATEPLAYERORGROUP, p->group ? 0u : 1u, p->id, g_sd.dwCurrentPlayers, 0, p->dsize };
    m[10] = p->parent;
    s.n = sizeof m;
    memcpy(s.b, m, sizeof m);
    sb_dpname(&s, 24, p->name);
    DWORD d = sb_add(&s, p->data, p->dsize);
    memcpy(s.b + 16, &d, 4);
    queue(0, 0, s.b, s.n);
}
static void sys_destroy(const Player* p) {
    SysBuf s;
    DWORD m[13] = { DPSYS_DESTROYPLAYERORGROUP, p->group ? 0u : 1u, p->id, 0, p->dsize, 0, p->dsize };
    m[11] = p->parent;
    s.n = sizeof m;
    memcpy(s.b, m, sizeof m);
    sb_dpname(&s, 28, p->name);
    DWORD d = sb_add(&s, p->data, p->dsize);
    memcpy(s.b + 12, &d, 4);
    memcpy(s.b + 20, &d, 4);
    queue(0, 0, s.b, s.n);
}
static void sys_setdata(const Player* p) {
    SysBuf s;
    DWORD m[5] = { DPSYS_SETPLAYERORGROUPDATA, p->group ? 0u : 1u, p->id, 0, p->dsize };
    s.n = sizeof m;
    memcpy(s.b, m, sizeof m);
    DWORD d = sb_add(&s, p->data, p->dsize);
    memcpy(s.b + 12, &d, 4);
    queue(0, 0, s.b, s.n);
}
static void sys_setname(const Player* p) {
    SysBuf s;
    DWORD m[7] = { DPSYS_SETPLAYERORGROUPNAME, p->group ? 0u : 1u, p->id };
    s.n = sizeof m;
    memcpy(s.b, m, sizeof m);
    sb_dpname(&s, 12, p->name);
    queue(0, 0, s.b, s.n);
}
static void sys_setdesc(void) {
    SysBuf s;
    DWORD type = DPSYS_SETSESSIONDESC;
    DPSESSIONDESC2 sd = g_sd;
    s.n = 4 + sizeof sd;
    sd.name = (void*)(uintptr_t)sb_name(&s, g_session_name);
    sd.password = NULL;
    memcpy(s.b, &type, 4);
    memcpy(s.b + 4, &sd, sizeof sd);
    queue(0, 0, s.b, s.n);
}
/* The pointer fields of a system message copied to buf: offsets made addresses. */
static void sysmsg_fix(uint8_t* buf, DWORD size) {
    static const struct { DWORD type; int at[4]; } k[] = {
        { DPSYS_CREATEPLAYERORGROUP,  { 16, 32, 36, -1 } },
        { DPSYS_DESTROYPLAYERORGROUP, { 12, 20, 36, 40 } },
        { DPSYS_SETPLAYERORGROUPDATA, { 12, -1 } },
        { DPSYS_SETPLAYERORGROUPNAME, { 20, 24, -1 } },
        { DPSYS_SETSESSIONDESC,       { 52, 56, -1 } },
    };
    DWORD type;
    if (size < 4) return;
    memcpy(&type, buf, 4);
    for (int i = 0; i < (int)(sizeof k / sizeof k[0]); i++) {
        if (k[i].type != type) continue;
        for (int j = 0; j < 4 && k[i].at[j] >= 0; j++) {
            DWORD v;
            if ((DWORD)k[i].at[j] + 4 > size) continue;
            memcpy(&v, buf + k[i].at[j], 4);
            uintptr_t a = v && v - 1 < size ? (uintptr_t)(buf + v - 1) : 0;
            memcpy(buf + k[i].at[j], &a, 4);
        }
    }
}

/* ---- the wire: [len][type][from][to] then the payload ---- */

enum { W_HELLO = 1, W_WELCOME, W_ADD, W_DEL, W_JOINGROUP, W_LEAVEGROUP, W_DATA, W_PDATA, W_PNAME, W_SDESC };
typedef struct { DWORD len, type, from, to; } Hdr;
/* The name never fills its last two bytes (name_in), and a build before the
 * server's player neither sets nor reads the last one, so it says which player
 * that is: old and new builds still meet. In `group`, which an old build reads
 * as yes or no, it would have made the player a group there. */
typedef struct { DPID id; DWORD group; DPID parent; char name[NAMELEN - 1]; uint8_t server; } WPlayer;
#define WIRE_MAX (1 << 20)

/* One message, whole, and one sender at a time: the host's reader threads
 * forward to a node while the game sends to it, and two threads' header and
 * payload interleaving on one connection garbled it. */
static void send_on(SOCKET s, DWORD type, DPID from, DPID to, const void* p, DWORD n) {
    static SRWLOCK one = SRWLOCK_INIT;
    if (s == INVALID_SOCKET) return;
    char* b = (char*)malloc(sizeof(Hdr) + n);
    Hdr h = { sizeof h + n, type, from, to };
    memcpy(b, &h, sizeof h);
    if (n) memcpy(b + sizeof h, p, n);
    AcquireSRWLockExclusive(&one);
    for (int sent = 0, r; sent < (int)h.len; sent += r)
        if ((r = send(s, b + sent, (int)h.len - sent, 0)) <= 0) break;
    ReleaseSRWLockExclusive(&one);
    free(b);
}
/* Out to every other node (the host), or up to the host (a joiner). */
static void broadcast(DWORD type, DPID from, DPID to, const void* p, DWORD n, int except_node) {
    if (g_node == 1) { for (int i = 0; i < 16; i++) if (i + 2 != except_node) send_on(g_down[i], type, from, to, p, n); }
    else send_on(g_up, type, from, to, p, n);
}
static int recv_all(SOCKET s, void* p, int n) {
    for (int got = 0; got < n; ) { int r = recv(s, (char*)p + got, n - got, 0); if (r <= 0) return 0; got += r; }
    return 1;
}

static void add_player(const WPlayer* w, int tell_game) {
    if (find(w->id) || g_nplayers == MAXP) return;
    Player* p = &g_players[g_nplayers++];
    memset(p, 0, sizeof *p);
    p->id = w->id, p->group = (int)w->group, p->server = w->server == 1, p->parent = w->parent;
    memcpy(p->name, w->name, sizeof w->name);
    if (!p->group) g_sd.dwCurrentPlayers++;
    if (tell_game) sys_create(p);
}
static void del_player(DPID id, int tell_game) {
    Player* p = find(id);
    if (!p) return;
    if (tell_game) sys_destroy(p);
    if (!p->group && g_sd.dwCurrentPlayers) g_sd.dwCurrentPlayers--;
    free(p->data);
    for (int i = 0; i < g_nplayers; i++)   /* out of every group too */
        for (int j = 0; j < g_players[i].nmembers; j++)
            if (g_players[i].members[j] == id) g_players[i].members[j--] = g_players[i].members[--g_players[i].nmembers];
    *p = g_players[--g_nplayers];
}
static void group_member(DPID group, DPID player, int add, int tell_game) {
    Player* g = find(group);
    if (!g) return;
    int i;
    for (i = 0; i < g->nmembers && g->members[i] != player; i++) ;
    if (add && i == g->nmembers && g->nmembers < MAXP) g->members[g->nmembers++] = player;
    if (!add && i < g->nmembers) g->members[i] = g->members[--g->nmembers];
    if (tell_game) {
        DWORD m[3] = { add ? DPSYS_ADDPLAYERTOGROUP : DPSYS_DELETEPLAYERFROMGROUP, group, player };
        queue(0, 0, m, sizeof m);
    }
}
static void set_data(Player* p, const void* data, DWORD n) {
    free(p->data);
    p->data = n ? (uint8_t*)malloc(n) : NULL;
    if (n) memcpy(p->data, data, n);
    p->dsize = n;
}
static void set_desc(const uint8_t* p, DWORD n) {   /* a W_SDESC payload: the desc, then the name */
    if (n < sizeof g_sd + NAMELEN) return;
    DWORD cur = g_sd.dwCurrentPlayers;
    memcpy(&g_sd, p, sizeof g_sd);
    memcpy(g_session_name, p + sizeof g_sd, NAMELEN);
    g_session_name[NAMELEN - 2] = g_session_name[NAMELEN - 1] = 0;
    g_sd.dwCurrentPlayers = cur, g_sd.name = g_session_name, g_sd.password = NULL;
}

/* A message for 'to' (a player, a group, or 0 for everyone) reaching this
 * node: the local players it is for get it. */
static void deliver(DPID from, DPID to, const void* data, DWORD n) {
    Player* g = to ? find(to) : NULL;
    for (int i = 0; i < g_nplayers; i++) {
        Player* p = &g_players[i];
        if (p->group || node_of(p->id) != g_node || p->id == from) continue;
        int mine = !to || p->id == to;
        for (int j = 0; g && g->group && j < g->nmembers && !mine; j++) mine = g->members[j] == p->id;
        if (mine) queue(from, p->id, data, n);
    }
}

static void handle(int from_node, Hdr* h, uint8_t* p) {
    DWORD n = h->len - sizeof *h;
    Player* pl;
    EnterCriticalSection(&g_lock);
    switch (h->type) {
    case W_ADD:   /* the player, then its data: the system message carries both */
        if (n >= sizeof(WPlayer) && !find(((WPlayer*)p)->id)) {
            add_player((WPlayer*)p, 0);
            if ((pl = find(((WPlayer*)p)->id))) {
                if (n > sizeof(WPlayer)) set_data(pl, p + sizeof(WPlayer), n - sizeof(WPlayer));
                sys_create(pl);
            }
        }
        break;
    case W_DEL: del_player(h->from, 1); break;
    case W_JOINGROUP: group_member(h->to, h->from, 1, 1); break;
    case W_LEAVEGROUP: group_member(h->to, h->from, 0, 1); break;
    case W_DATA: deliver(h->from, h->to, p, n); break;
    case W_PDATA: if ((pl = find(h->from))) { set_data(pl, p, n); if (!h->to) sys_setdata(pl); } break;
    case W_PNAME: if ((pl = find(h->from))) { memcpy(pl->name, p, n < NAMELEN ? n : NAMELEN); pl->name[NAMELEN - 2] = pl->name[NAMELEN - 1] = 0; sys_setname(pl); } break;
    case W_SDESC: set_desc(p, n); sys_setdesc(); break;
    }
    LeaveCriticalSection(&g_lock);
    /* The host passes on what it hears to the other nodes. */
    if (g_node == 1 && h->type != W_HELLO) broadcast(h->type, h->from, h->to, p, n, from_node);
}

static DWORD WINAPI reader(LPVOID arg) {
    int node = (int)(intptr_t)arg;
    SOCKET s = node ? g_down[node - 2] : g_up;
    uint8_t* b = (uint8_t*)malloc(WIRE_MAX);
    Hdr h;
    while (recv_all(s, &h, sizeof h) && h.len >= sizeof h && h.len - sizeof h <= WIRE_MAX && recv_all(s, b, (int)(h.len - sizeof h)))
        handle(node, &h, b);
    LOG("node %d disconnected\n", node ? node : 1);
    EnterCriticalSection(&g_lock);
    if (node) {   /* the host: that node's players are gone */
        g_down[node - 2] = INVALID_SOCKET;
        for (int i = g_nplayers - 1; i >= 0; i--)
            if (node_of(g_players[i].id) == node) {
                DPID id = g_players[i].id;
                del_player(id, 1);
                LeaveCriticalSection(&g_lock);
                broadcast(W_DEL, id, 0, NULL, 0, node);
                EnterCriticalSection(&g_lock);
                i = g_nplayers;   /* the table moved: start over */
            }
    } else if (g_up == s) {   /* a joiner: the session is over */
        DWORD lost = DPSYS_SESSIONLOST;
        queue(0, 0, &lost, sizeof lost);
    }
    LeaveCriticalSection(&g_lock);
    free(b);
    closesocket(s);
    return 0;
}

static WPlayer wplayer(const Player* p) {
    WPlayer w = { p->id, (DWORD)p->group, p->parent };
    memcpy(w.name, p->name, sizeof w.name);
    w.server = (uint8_t)p->server;
    return w;
}

/* The host takes joiners: each gets a node number, the session and the
 * table, then each player's data. */
static DWORD WINAPI listener(LPVOID arg) {
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    for (;;) {
        struct sockaddr_in peer;
        int pl = sizeof peer;
        SOCKET s = accept(ls, (struct sockaddr*)&peer, &pl);
        if (s == INVALID_SOCKET) return 0;
        LOG("a connection from %s\n", inet_ntoa(peer.sin_addr));
        BOOL yes = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&yes, sizeof yes);
        Hdr h;
        uint8_t name[NAMELEN];
        if (!recv_all(s, &h, sizeof h) || h.type != W_HELLO || h.len > sizeof h + sizeof name || !recv_all(s, name, (int)(h.len - sizeof h))) { closesocket(s); continue; }
        EnterCriticalSection(&g_lock);
        int i;
        for (i = 0; i < 16 && g_down[i] != INVALID_SOCKET; i++) ;
        if (i == 16 || (g_sd.dwFlags & (DPSESSION_JOINDISABLED | DPSESSION_NEWPLAYERSDISABLED)) ||
            g_sd.dwCurrentPlayers >= (g_sd.dwMaxPlayers ? g_sd.dwMaxPlayers : MAXP)) {
            LeaveCriticalSection(&g_lock); closesocket(s); LOG("turned a joiner away\n"); continue;
        }
        int node = i + 2;
        static uint8_t w[sizeof(DPSESSIONDESC2) + NAMELEN + MAXP * sizeof(WPlayer) + 4 + MAXP * MAXP * 8];
        DWORD n = 0;
        memcpy(w, &g_sd, sizeof g_sd), n += sizeof g_sd;
        memcpy(w + n, g_session_name, NAMELEN), n += NAMELEN;
        for (int j = 0; j < g_nplayers; j++) { WPlayer wp = wplayer(&g_players[j]); memcpy(w + n, &wp, sizeof wp), n += sizeof wp; }
        int nplayers = g_nplayers;
        DWORD gm = 0;   /* then each group's members: (group, player) pairs */
        for (int j = 0; j < g_nplayers; j++)
            for (int k = 0; k < g_players[j].nmembers; k++) { DPID pr[2] = { g_players[j].id, g_players[j].members[k] }; memcpy(w + n + 4 + gm * 8, pr, 8); gm++; }
        memcpy(w + n, &gm, 4), n += 4 + gm * 8;
        g_down[i] = s;
        send_on(s, W_WELCOME, (DWORD)node, (DWORD)nplayers, w, n);
        for (int j = 0; j < g_nplayers; j++)
            if (g_players[j].dsize) send_on(s, W_PDATA, g_players[j].id, 1 /* no system message */, g_players[j].data, g_players[j].dsize);
        LeaveCriticalSection(&g_lock);
        LOG("node %d joined (%.63s)\n", node, (char*)name);
        CloseHandle(CreateThread(NULL, 0, reader, (LPVOID)(intptr_t)node, 0, NULL));
    }
}

/* ---- finding sessions: a query on UDP, the hosts answer ---- */

typedef struct { char tag[4]; GUID app; } Query;
typedef struct { char tag[4]; DPSESSIONDESC2 sd; char name[NAMELEN]; DWORD port; } Answer;
static struct { DPSESSIONDESC2 sd; char name[NAMELEN]; struct sockaddr_in at; DWORD seen; } g_found[16];
static int g_nfound;

static DWORD WINAPI responder(LPVOID arg) {
    SOCKET u = (SOCKET)(uintptr_t)arg;
    for (;;) {
        Query q;
        struct sockaddr_in from;
        int fl = sizeof from;
        int r = recvfrom(u, (char*)&q, sizeof q, 0, (struct sockaddr*)&from, &fl);
        if (r < 0 && WSAGetLastError() != WSAEMSGSIZE && WSAGetLastError() != WSAECONNRESET) return 0;
        if (r != sizeof q || memcmp(q.tag, "PCRQ", 4)) continue;
        Answer a;
        memset(&a, 0, sizeof a);
        EnterCriticalSection(&g_lock);
        int mine = g_node == 1 && (IsEqualGUID(&q.app, &kNull) || IsEqualGUID(&q.app, &g_sd.guidApplication));
        memcpy(a.tag, "PCRA", 4);
        a.sd = g_sd, a.sd.name = a.sd.password = NULL;
        memcpy(a.name, g_session_name, NAMELEN);
        a.port = (DWORD)dp_port();
        LeaveCriticalSection(&g_lock);
        {   /* once per address: a search that reaches the host, and whether it was answered */
            static u_long seen[16];
            static int n;
            int k = 0;
            while (k < n && seen[k] != from.sin_addr.s_addr) k++;
            if (k == n) {
                if (n < 16) seen[n++] = from.sin_addr.s_addr;
                LOG("a player at %s is looking for games (%s)\n", inet_ntoa(from.sin_addr),
                    mine ? "answered" : g_node == 1 ? "another game's: not answered" : "not hosting: not answered");
            }
        }
        if (mine) sendto(u, (const char*)&a, sizeof a, 0, (struct sockaddr*)&from, fl);
    }
}

static void ask(SOCKET u, const Query* q, const char* host) {
    struct addrinfo hints = { 0 }, *ai = NULL;
    char port[8];
    hints.ai_family = AF_INET, hints.ai_socktype = SOCK_DGRAM;
    _snprintf(port, sizeof port, "%d", dp_port());
    int found = !getaddrinfo(host, port, &hints, &ai) && ai;
    {   /* once per address named (not the LAN broadcast or this machine): where a joiner looks */
        static char said[8][64];
        static int n;
        int k = 0;
        if (strcmp(host, "255.255.255.255") && strcmp(host, "127.0.0.1")) {
            while (k < n && strcmp(said[k], host)) k++;
            if (k == n) {
                if (n < 8) lstrcpynA(said[n++], host, sizeof said[0]);
                if (found) LOG("looking for games at %s, UDP port %s\n", host, port);
                else LOG("cannot look for games at %s: no such address\n", host);
            }
        }
    }
    if (!found) return;
    sendto(u, (const char*)q, sizeof *q, 0, ai->ai_addr, (int)ai->ai_addrlen);
    freeaddrinfo(ai);
}

/* One round: ask everywhere, gather answers for ms. */
static void find_sessions(const GUID* app, DWORD ms) {
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    BOOL yes = TRUE;
    Query q;
    memcpy(q.tag, "PCRQ", 4);
    q.app = app ? *app : kNull;
    setsockopt(u, SOL_SOCKET, SO_BROADCAST, (const char*)&yes, sizeof yes);
    ask(u, &q, "255.255.255.255");
    ask(u, &q, "127.0.0.1");
    if (g_init_addr[0]) ask(u, &q, g_init_addr);
    if (g_conn_addr[0]) ask(u, &q, g_conn_addr);
    const char* env = getenv("PCRECOMP_DPLAY_HOST");
    if (env) {
        char list[256], *ctx = NULL;
        lstrcpynA(list, env, sizeof list);
        for (char* t = strtok_s(list, ",; ", &ctx); t; t = strtok_s(NULL, ",; ", &ctx)) ask(u, &q, t);
    }
    DWORD end = GetTickCount() + ms;
    for (;;) {
        int left = (int)(end - GetTickCount());
        if (left <= 0) break;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(u, &rd);
        struct timeval tv = { left / 1000, (left % 1000) * 1000 };
        if (select(0, &rd, NULL, NULL, &tv) <= 0) break;
        Answer a;
        struct sockaddr_in from;
        int fl = sizeof from;
        if (recvfrom(u, (char*)&a, sizeof a, 0, (struct sockaddr*)&from, &fl) != sizeof a || memcmp(a.tag, "PCRA", 4)) continue;
        from.sin_port = htons((u_short)a.port);
        a.name[NAMELEN - 2] = a.name[NAMELEN - 1] = 0;
        EnterCriticalSection(&g_lock);
        int i;
        for (i = 0; i < g_nfound && !IsEqualGUID(&g_found[i].sd.guidInstance, &a.sd.guidInstance); i++) ;
        if (i < 16) {
            if (i == g_nfound) g_nfound++;
            g_found[i].sd = a.sd, g_found[i].at = from, g_found[i].seen = GetTickCount();
            memcpy(g_found[i].name, a.name, NAMELEN);
        }
        LeaveCriticalSection(&g_lock);
    }
    closesocket(u);
}

/* Asynchronous enumeration: asks every second while the game keeps it on. */
static volatile LONG g_async;
static GUID g_async_app;
static DWORD WINAPI async_finder(LPVOID unused) {
    (void)unused;
    while (g_async) find_sessions(&g_async_app, 1000);
    return 0;
}

static int net_up(void) {
    static int done;
    if (!done) {
        WSADATA w;
        WSAStartup(MAKEWORD(2, 2), &w);
        InitializeCriticalSection(&g_lock);
        for (int i = 0; i < 16; i++) g_down[i] = INVALID_SOCKET;
        done = 1;
    }
    return 1;
}

static HRESULT host_session(void) {
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { AF_INET, htons((u_short)dp_port()) };
    BOOL yes = TRUE;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof yes);
    if (bind(ls, (struct sockaddr*)&a, sizeof a) || listen(ls, 8)) { LOG("cannot listen on %d\n", dp_port()); closesocket(ls); return DPERR_NOCONNECTION; }
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    setsockopt(u, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof yes);
    if (bind(u, (struct sockaddr*)&a, sizeof a)) { LOG("cannot answer on UDP %d: joiners must name this machine\n", dp_port()); closesocket(u); u = INVALID_SOCKET; }
    for (int i = 0; i < 16; i++) g_down[i] = INVALID_SOCKET;
    g_node = 1, g_next = 1, g_listen = ls, g_udp = u;
    CloseHandle(CreateThread(NULL, 0, listener, (LPVOID)(uintptr_t)ls, 0, NULL));
    if (u != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, responder, (LPVOID)(uintptr_t)u, 0, NULL));
    LOG("hosting \"%s\" on port %d\n", g_session_name, dp_port());
    return DP_OK;
}

static HRESULT join_at(const struct sockaddr_in* at) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connect(s, (const struct sockaddr*)at, sizeof *at)) {
        LOG("no session at %s:%d\n", inet_ntoa(at->sin_addr), ntohs(at->sin_port)); closesocket(s); return DPERR_NOSESSIONS;
    }
    BOOL yes = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&yes, sizeof yes);
    send_on(s, W_HELLO, 0, 0, g_conn_short, sizeof g_conn_short);
    Hdr h;
    static uint8_t w[sizeof(DPSESSIONDESC2) + NAMELEN + MAXP * sizeof(WPlayer) + 4 + MAXP * MAXP * 8];
    if (!recv_all(s, &h, sizeof h) || h.type != W_WELCOME || h.len - sizeof h > sizeof w || !recv_all(s, w, (int)(h.len - sizeof h))) {
        LOG("the host at %s turned us away\n", inet_ntoa(at->sin_addr)); closesocket(s); return DPERR_NOSESSIONS;
    }
    EnterCriticalSection(&g_lock);
    g_node = (int)h.from, g_next = 1;
    memcpy(&g_sd, w, sizeof g_sd);
    memcpy(g_session_name, w + sizeof g_sd, NAMELEN);
    g_session_name[NAMELEN - 2] = g_session_name[NAMELEN - 1] = 0;
    g_sd.name = g_session_name, g_sd.password = NULL, g_sd.dwCurrentPlayers = 0;
    uint8_t* q = w + sizeof g_sd + NAMELEN;
    for (DWORD i = 0; i < h.to; i++, q += sizeof(WPlayer)) add_player((WPlayer*)q, 0);
    DWORD gm;
    memcpy(&gm, q, 4), q += 4;
    for (DWORD i = 0; i < gm; i++, q += 8) group_member(((DPID*)q)[0], ((DPID*)q)[1], 1, 0);
    g_up = s;
    LeaveCriticalSection(&g_lock);
    CloseHandle(CreateThread(NULL, 0, reader, (LPVOID)0, 0, NULL));
    LOG("joined \"%s\" at %s as node %d, %lu players\n", g_session_name, inet_ntoa(at->sin_addr), g_node, g_sd.dwCurrentPlayers);
    return DP_OK;
}

static HRESULT join_session(const char* ip) {
    struct addrinfo hints = { 0 }, *ai = NULL;
    char port[8];
    hints.ai_family = AF_INET, hints.ai_socktype = SOCK_STREAM;
    _snprintf(port, sizeof port, "%d", dp_port());
    if (getaddrinfo(ip, port, &hints, &ai) || !ai) { LOG("cannot resolve \"%s\"\n", ip); return DPERR_NOSESSIONS; }
    struct sockaddr_in at = *(struct sockaddr_in*)ai->ai_addr;
    freeaddrinfo(ai);
    return join_at(&at);
}

/* A GUID for a new session: unique enough on a LAN, no ole32 needed. */
static GUID new_guid(void) {
    static LONG n;
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    uint64_t x = (uint64_t)t.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ GetTickCount() ^ (uint64_t)InterlockedIncrement(&n) << 48;
    GUID g;
    for (int i = 0; i < 2; i++) {   /* splitmix64 */
        x += 0x9E3779B97F4A7C15ull;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z ^= z >> 31;
        memcpy((uint8_t*)&g + 8 * i, &z, 8);
    }
    return g;
}

/* ---- COM plumbing: one object per interface family, reference counts kept ---- */

typedef struct { void** vt; LONG refs; int wide; } Obj;

static Obj g_dpa, g_dpw, g_dp1;   /* the session object: IDirectPlay2-4 A and W, and IDirectPlay */

static HRESULT WINAPI o_qi(Obj* o, const GUID* iid, void** out) {
    LOG("QueryInterface {%08lX-%04X-%04X}\n", iid->Data1, iid->Data2, iid->Data3);
    if (o == &g_dpa || o == &g_dpw || o == &g_dp1)   /* the session: the interface asked for */
        o = IsEqualGUID(iid, &kIID_DP1) ? &g_dp1
          : IsEqualGUID(iid, &kIID_DP2) || IsEqualGUID(iid, &kIID_DP3) || IsEqualGUID(iid, &kIID_DP4) ? &g_dpw : &g_dpa;
    InterlockedIncrement(&o->refs);
    *out = o;
    return DP_OK;
}
static ULONG WINAPI o_addref(Obj* o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI o_release(Obj* o) { return (ULONG)InterlockedDecrement(&o->refs); }   /* objects live for the run */

/* Each unprovided method takes its own number of arguments: one stub per count. */
static void __stdcall unsup_log(int nargs) { fprintf(stderr, "[dplay] a method with %d arguments that is not provided\n", nargs); }
#define STUB(k) \
    static HRESULT __declspec(naked) unsup##k(void) { __asm push k __asm call unsup_log __asm mov eax, DPERR_UNSUPPORTED __asm ret ((k) * 4 + 4) }
STUB(1) STUB(2) STUB(3) STUB(4) STUB(5) STUB(6)

/* ---- DirectPlay addresses: { GUID type, DWORD size, data } chunks ---- */

static DWORD addr_put(uint8_t* b, DWORD at, const GUID* type, const void* data, DWORD n) {
    if (b) { memcpy(b + at, type, 16); memcpy(b + at + 16, &n, 4); memcpy(b + at + 20, data, n); }
    return at + 20 + n;
}
/* The DPAID_INet (or INetW) address in a chunk list, as ASCII. */
static void addr_inet(const uint8_t* b, DWORD n, char* out) {
    out[0] = 0;
    for (DWORD at = 0; b && at + 20 <= n; ) {
        DWORD sz;
        memcpy(&sz, b + at + 16, 4);
        if (at + 20 + sz > n) break;
        if (!memcmp(b + at, &kINet, 16)) lstrcpynA(out, (const char*)b + at + 20, (int)(sz < NAMELEN ? sz + 1 : NAMELEN));
        else if (!memcmp(b + at, &kINetW, 16)) WideCharToMultiByte(CP_ACP, 0, (const WCHAR*)(b + at + 20), (int)(sz / 2), out, NAMELEN - 1, NULL, NULL);
        at += 20 + sz;
    }
    out[NAMELEN - 1] = 0;
    char* z = strchr(out, 0);
    while (z > out && (z[-1] == 0 || z[-1] == ' ')) *--z = 0;
}
/* A whole address: the size, the service provider, then one chunk. */
static DWORD addr_make(uint8_t* b, const GUID* type, const void* data, DWORD n) {
    DWORD total = 24 + 36 + (type ? 20 + n : 0);
    DWORD at = addr_put(b, 0, &kTotalSize, &total, 4);
    at = addr_put(b, at, &kSP, &kTCPIP, 16);
    return type ? addr_put(b, at, type, data, n) : at;
}

/* ---- the lobby ---- */

static HRESULT WINAPI l_connect(Obj* o, DWORD flags, void** out, void* outer);
static HRESULT WINAPI l_create_address(Obj* o, const GUID* sp, const GUID* type, const void* data, DWORD size, void* addr, DWORD* addr_size) {
    DWORD need = addr_make(NULL, type, data, size);
    LOG("CreateAddress \"%.*s\" (%lu bytes, buffer %lu)\n", (int)size, (const char*)data, size, addr_size ? *addr_size : 0);
    (void)o; (void)sp;
    if (!addr_size) return DPERR_INVALIDPARAMS;
    if (!addr || *addr_size < need) { *addr_size = need; return DPERR_BUFFERTOOSMALL; }
    *addr_size = addr_make((uint8_t*)addr, type, data, size);
    return DP_OK;
}
/* EnumAddressTypes: the one service provider takes one address type, an INet host name.
   7th Level's NETGN (G-Nome) asks for it before it builds the address it connects with, and
   gives up on TCP/IP when the call fails. */
typedef BOOL (WINAPI* enum_address_type_cb)(const GUID* type, void* ctx, DWORD flags);
static HRESULT WINAPI l_enum_address_types(Obj* o, void* cb, const GUID* sp, void* ctx, DWORD flags) {
    (void)o; (void)sp; (void)flags;
    if (!cb) return DPERR_INVALIDPARAMS;
    LOG("EnumAddressTypes\n");
    ((enum_address_type_cb)cb)(&kINet, ctx, 0);
    return DP_OK;
}
static void copy_str(char* to, size_t n, const char* from) { to[0] = 0; if (from) { strncpy(to, from, n - 1); to[n - 1] = 0; } }
static HRESULT WINAPI l_set_connection(Obj* o, DWORD flags, DWORD app, const DPLCONNECTION* c) {
    (void)o; (void)flags; (void)app;
    if (!c) return DPERR_INVALIDPARAMS;
    net_up();
    g_conn = *c;
    if (c->lpSessionDesc) { g_conn_sd = *c->lpSessionDesc; copy_str(g_conn_sname, sizeof g_conn_sname, (const char*)c->lpSessionDesc->name); g_conn_sd.name = g_conn_sname; g_conn_sd.password = NULL; g_conn.lpSessionDesc = &g_conn_sd; }
    if (c->lpPlayerName) {
        g_conn_name = *c->lpPlayerName;
        copy_str(g_conn_short, sizeof g_conn_short, (const char*)c->lpPlayerName->shortName);
        copy_str(g_conn_long, sizeof g_conn_long, (const char*)c->lpPlayerName->longName);
        g_conn_name.shortName = g_conn_short, g_conn_name.longName = g_conn_long;
        g_conn.lpPlayerName = &g_conn_name;
    }
    addr_inet((const uint8_t*)c->lpAddress, c->lpAddress ? c->dwAddressSize : 0, g_conn_addr);
    g_conn.lpAddress = g_conn_addr, g_conn.dwAddressSize = (DWORD)strlen(g_conn_addr) + 1;
    LOG("SetConnectionSettings flags %08lX: %s \"%s\" max %lu, player \"%s\", address \"%s\"\n", c->dwFlags,
        c->dwFlags & DPLCONNECTION_JOINSESSION ? "join" : "create", g_conn_sname, g_conn_sd.dwMaxPlayers, g_conn_short, g_conn_addr);
    return DP_OK;
}
/* The settings back, as one block: the struct, then what it points to.
 * A game the lobby didn't start is told so. */
static HRESULT WINAPI l_get_connection(Obj* o, DWORD app, void* data, DWORD* size) {
    DWORD need = sizeof(DPLCONNECTION) + sizeof(DPSESSIONDESC2) + sizeof(DPNAME) + NAMELEN * 4;
    (void)o; (void)app;
    if (!size) return DPERR_INVALIDPARAMS;
    if (!g_conn.dwSize) { LOG("GetConnectionSettings: not lobbied\n"); return DPERR_NOTLOBBIED; }
    if (!data || *size < need) { *size = need; return DPERR_BUFFERTOOSMALL; }
    uint8_t* b = (uint8_t*)data;
    DPLCONNECTION* c = (DPLCONNECTION*)b;
    DPSESSIONDESC2* sd = (DPSESSIONDESC2*)(b + sizeof *c);
    DPNAME* nm = (DPNAME*)(sd + 1);
    char* s = (char*)(nm + 1);
    *c = g_conn, *sd = g_conn_sd, *nm = g_conn_name;
    memcpy(s, g_conn_sname, NAMELEN), memcpy(s + NAMELEN, g_conn_short, NAMELEN), memcpy(s + 2 * NAMELEN, g_conn_long, NAMELEN), memcpy(s + 3 * NAMELEN, g_conn_addr, NAMELEN);
    sd->name = s, nm->shortName = s + NAMELEN, nm->longName = s + 2 * NAMELEN;
    c->lpSessionDesc = sd, c->lpPlayerName = nm, c->lpAddress = s + 3 * NAMELEN;
    *size = need;
    LOG("GetConnectionSettings\n");
    return DP_OK;
}

static void* g_lobby_vt[] = {
    o_qi, o_addref, o_release,
    l_connect,          /* 3 Connect */
    l_create_address,   /* 4 CreateAddress */
    unsup4,             /* 5 EnumAddress(cb, addr, size, ctx) */
    l_enum_address_types, /* 6 EnumAddressTypes(cb, sp, ctx, flags) */
    unsup3,             /* 7 EnumLocalApplications(cb, ctx, flags) */
    l_get_connection,   /* 8 GetConnectionSettings */
    unsup5,             /* 9 ReceiveLobbyMessage */
    unsup4,             /* 10 RunApplication */
    unsup4,             /* 11 SendLobbyMessage */
    l_set_connection,   /* 12 SetConnectionSettings */
    unsup3,             /* 13 SetLobbyMessageEvent */
    unsup4,             /* 14 CreateCompoundAddress (IDirectPlayLobby2) */
    unsup4,             /* 15 ConnectEx (3) */
    unsup2,             /* 16 RegisterApplication */
    unsup2,             /* 17 UnregisterApplication */
    unsup2,             /* 18 WaitForConnectionSettings */
};
static Obj g_lobby = { g_lobby_vt, 1, 0 };

/* ---- the session: IDirectPlay2..4, A and W ---- */

static HRESULT WINAPI d_close(Obj* o) {
    (void)o;
    LOG("Close\n");
    if (!g_node) return DP_OK;
    EnterCriticalSection(&g_lock);
    for (int i = g_nplayers - 1; i >= 0; i--)
        if (node_of(g_players[i].id) == g_node) { DPID id = g_players[i].id; del_player(id, 0); broadcast(W_DEL, id, 0, NULL, 0, 0); }
    while (g_nplayers) del_player(g_players[0].id, 0);
    while (g_head) { Msg* m = g_head; g_head = m->next; free(m); }
    g_tail = NULL;
    SOCKET up = g_up, ls = g_listen, u = g_udp;
    g_up = g_listen = g_udp = INVALID_SOCKET;
    for (int i = 0; i < 16; i++) if (g_down[i] != INVALID_SOCKET) { shutdown(g_down[i], SD_BOTH); g_down[i] = INVALID_SOCKET; }
    g_node = 0;
    LeaveCriticalSection(&g_lock);
    if (up != INVALID_SOCKET) closesocket(up);
    if (ls != INVALID_SOCKET) closesocket(ls);
    if (u != INVALID_SOCKET) closesocket(u);
    return DP_OK;
}
static HRESULT create(Obj* o, DPID* id, const DPNAME* name, HANDLE ev, DPID parent, int group, int server, const void* data, DWORD size) {
    if (!id) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    WPlayer w = { (DPID)(g_node << 16 | g_next++), (DWORD)group, parent };
    if (name) { char n[NAMELEN]; name_in(n, name->shortName, o->wide); memcpy(w.name, n, sizeof w.name); }
    w.server = (uint8_t)server;
    add_player(&w, 0);
    Player* p = find(w.id);
    if (p) { p->event = ev; if (data && size) set_data(p, data, size); }
    LeaveCriticalSection(&g_lock);
    uint8_t* b = (uint8_t*)malloc(sizeof w + size);   /* the player and its data, in one */
    memcpy(b, &w, sizeof w);
    if (data && size) memcpy(b + sizeof w, data, size);
    broadcast(W_ADD, w.id, 0, b, sizeof w + (data ? size : 0), 0);
    free(b);
    *id = w.id;
    LOG("Create%s \"%s\"%s -> %08lX\n", group ? "Group" : "Player", w.name, server ? ", the server's" : "", w.id);
    return DP_OK;
}
static HRESULT WINAPI d_create_group(Obj* o, DPID* id, const DPNAME* name, void* data, DWORD size, DWORD flags) { (void)flags; return create(o, id, name, NULL, 0, 1, 0, data, size); }
static HRESULT WINAPI d_create_player(Obj* o, DPID* id, const DPNAME* name, HANDLE ev, void* data, DWORD size, DWORD flags) { return create(o, id, name, ev, 0, 0, (flags & DPPLAYER_SERVERPLAYER) != 0, data, size); }
static HRESULT WINAPI d_add_to_group(Obj* o, DPID group, DPID player) {
    (void)o;
    LOG("AddPlayerToGroup %08lX %08lX\n", group, player);
    EnterCriticalSection(&g_lock); group_member(group, player, 1, 0); LeaveCriticalSection(&g_lock);
    broadcast(W_JOINGROUP, player, group, NULL, 0, 0);
    return DP_OK;
}
static HRESULT WINAPI d_delete_from_group(Obj* o, DPID group, DPID player) {
    (void)o;
    LOG("DeletePlayerFromGroup %08lX %08lX\n", group, player);
    EnterCriticalSection(&g_lock); group_member(group, player, 0, 0); LeaveCriticalSection(&g_lock);
    broadcast(W_LEAVEGROUP, player, group, NULL, 0, 0);
    return DP_OK;
}
static HRESULT WINAPI d_destroy(Obj* o, DPID id) {
    (void)o;
    LOG("Destroy %08lX\n", id);
    EnterCriticalSection(&g_lock); del_player(id, 0); LeaveCriticalSection(&g_lock);
    broadcast(W_DEL, id, 0, NULL, 0, 0);
    return DP_OK;
}
/* The table, through the game's callback: copied out first, as the callback
 * may call back in. */
static HRESULT enum_players(DPID group, DWORD flags, enum_players_cb cb, void* ctx, int groups) {
    static Player list[MAXP];
    int n = 0;
    if (!cb) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    Player* g = group ? find(group) : NULL;
    for (int i = 0; i < g_nplayers; i++) {
        Player* p = &g_players[i];
        if (p->group != groups) continue;
        if (g) { int in = 0; for (int j = 0; j < g->nmembers; j++) in |= g->members[j] == p->id; if (!in) continue; }
        int local = node_of(p->id) == g_node;
        if ((flags & DPENUMPLAYERS_LOCAL && !local) || (flags & DPENUMPLAYERS_REMOTE && local)) continue;
        list[n++] = *p;
    }
    LeaveCriticalSection(&g_lock);
    LOG("Enum%s %08lX flags %08lX: %d\n", groups ? "Groups" : "Players", group, flags, n);
    for (int i = 0; i < n; i++) {
        uint8_t nb[2 * NAMELEN];
        name_out(nb, list[i].name);
        DPNAME nm = { sizeof nm, 0, nb, nb };
        DWORD f = node_of(list[i].id) == g_node ? DPENUMPLAYERS_LOCAL : DPENUMPLAYERS_REMOTE;
        if (list[i].server) f |= DPENUMPLAYERS_SERVERPLAYER;
        if (!cb(list[i].id, groups ? 0 : 1, &nm, f | (groups ? DPENUMPLAYERS_GROUP : 0), ctx)) break;
    }
    return DP_OK;
}
static HRESULT WINAPI d_enum_group_players(Obj* o, DPID g, GUID* inst, enum_players_cb cb, void* ctx, DWORD flags) { (void)o; (void)inst; return enum_players(g, flags, cb, ctx, 0); }
static HRESULT WINAPI d_enum_groups(Obj* o, GUID* inst, enum_players_cb cb, void* ctx, DWORD flags) { (void)o; (void)inst; return enum_players(0, flags, cb, ctx, 1); }
static HRESULT WINAPI d_enum_players(Obj* o, GUID* inst, enum_players_cb cb, void* ctx, DWORD flags) { (void)o; (void)inst; return enum_players(0, flags, cb, ctx, 0); }

/* The sessions found, through the game's callback; then "timed out", and
 * another round for as long as the callback asks (synchronous), or the
 * cache as it stands and the search left running (DPENUMSESSIONS_ASYNC). */
static HRESULT WINAPI d_enum_sessions(Obj* o, DPSESSIONDESC2* want, DWORD timeout, enum_sessions_cb cb, void* ctx, DWORD flags) {
    if (!cb && !(flags & DPENUMSESSIONS_STOPASYNC)) return DPERR_INVALIDPARAMS;
    net_up();
    g_wide = o->wide;
    if (flags & DPENUMSESSIONS_STOPASYNC) { InterlockedExchange(&g_async, 0); return DP_OK; }
    GUID app = want ? want->guidApplication : kNull;
    if (flags & DPENUMSESSIONS_ASYNC) {
        if (!InterlockedExchange(&g_async, 1)) { g_async_app = app; CloseHandle(CreateThread(NULL, 0, async_finder, NULL, 0, NULL)); Sleep(300); }
    }
    for (int round = 0; round < 10; round++) {
        if (!(flags & DPENUMSESSIONS_ASYNC)) {
            EnterCriticalSection(&g_lock); g_nfound = 0; LeaveCriticalSection(&g_lock);
            find_sessions(&app, timeout && timeout < 1500 ? timeout : 1500);
        }
        static struct { DPSESSIONDESC2 sd; char name[NAMELEN]; } list[16];
        int n = 0;
        EnterCriticalSection(&g_lock);
        for (int i = 0; i < g_nfound; i++) {
            if (GetTickCount() - g_found[i].seen > 5000) continue;   /* a host gone quiet */
            if ((flags & DPENUMSESSIONS_AVAILABLE) && (g_found[i].sd.dwFlags & (DPSESSION_JOINDISABLED | DPSESSION_NEWPLAYERSDISABLED))) continue;
            list[n].sd = g_found[i].sd;
            memcpy(list[n++].name, g_found[i].name, NAMELEN);
        }
        LeaveCriticalSection(&g_lock);
        LOG("EnumSessions flags %08lX: %d found\n", flags, n);
        for (int i = 0; i < n; i++) {
            uint8_t nb[2 * NAMELEN];
            DWORD t = timeout;
            name_out(nb, list[i].name);
            list[i].sd.dwSize = sizeof list[i].sd, list[i].sd.name = nb, list[i].sd.password = NULL;
            if (!cb(&list[i].sd, &t, 0, ctx)) return DP_OK;
        }
        DWORD t = timeout;
        if (!cb(NULL, &t, DPESC_TIMEDOUT, ctx) || (flags & DPENUMSESSIONS_ASYNC)) break;
    }
    return DP_OK;
}
static HRESULT WINAPI d_get_caps(Obj* o, DPCAPS* c, DWORD flags) {
    (void)o; (void)flags;
    if (!c) return DPERR_INVALIDPARAMS;
    DWORD sz = c->dwSize;
    memset(c, 0, sz < sizeof *c ? sz : sizeof *c);
    c->dwSize = sz, c->dwFlags = g_node == 1 ? 0x2 /* DPCAPS_ISHOST */ | 0x4 /* GUARANTEEDOPTIMIZED */ : 0x4, c->dwMaxBufferSize = 65000, c->dwMaxPlayers = MAXP;
    c->dwHundredBaud = 1000000, c->dwLatency = 20, c->dwMaxLocalPlayers = MAXP, c->dwTimeout = 5000;
    return DP_OK;
}
static HRESULT get_data(DPID id, void* data, DWORD* size) {
    if (!size) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    HRESULT hr = DPERR_INVALIDPLAYER;
    if (p) {
        hr = DP_OK;
        if (!data || *size < p->dsize) hr = p->dsize ? DPERR_BUFFERTOOSMALL : DP_OK;
        else if (p->dsize) memcpy(data, p->data, p->dsize);
        *size = p->dsize;
    }
    LeaveCriticalSection(&g_lock);
    return hr;
}
static HRESULT WINAPI d_get_data(Obj* o, DPID id, void* data, DWORD* size, DWORD flags) { (void)o; (void)flags; return get_data(id, data, size); }
static HRESULT WINAPI d_set_data(Obj* o, DPID id, void* data, DWORD size, DWORD flags) {
    (void)o;
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    if (p) set_data(p, data, size);
    LeaveCriticalSection(&g_lock);
    if (!p) return DPERR_INVALIDPLAYER;
    if (!(flags & DPSET_LOCAL)) broadcast(W_PDATA, id, 0, data, size, 0);
    LOG("SetData %08lX: %lu bytes\n", id, size);
    return DP_OK;
}
static HRESULT get_name(DPID id, void* data, DWORD* size) {
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    char name[NAMELEN];
    if (p) memcpy(name, p->name, sizeof name);
    LeaveCriticalSection(&g_lock);
    if (!p) return DPERR_INVALIDPLAYER;
    DWORD need = sizeof(DPNAME) + 2 * NAMELEN;
    if (!size) return DPERR_INVALIDPARAMS;
    if (!data || *size < need) { *size = need; return DPERR_BUFFERTOOSMALL; }
    DPNAME* nm = (DPNAME*)data;
    uint8_t* s = (uint8_t*)(nm + 1);
    name_out(s, name);
    nm->dwSize = sizeof *nm, nm->dwFlags = 0, nm->shortName = s, nm->longName = s;
    *size = need;
    return DP_OK;
}
static HRESULT WINAPI d_get_name(Obj* o, DPID id, void* data, DWORD* size) { (void)o; return get_name(id, data, size); }
static HRESULT WINAPI d_get_message_count(Obj* o, DPID id, DWORD* n) {
    DWORD c = 0;
    (void)o;
    EnterCriticalSection(&g_lock);
    for (Msg* m = g_head; m; m = m->next) c += !id || m->to == id || m->to == 0;
    LeaveCriticalSection(&g_lock);
    if (n) *n = c;
    return DP_OK;
}
static HRESULT WINAPI d_get_session_desc(Obj* o, void* data, DWORD* size) {
    DWORD need = sizeof(DPSESSIONDESC2) + 2 * NAMELEN;
    (void)o;
    if (!size) return DPERR_INVALIDPARAMS;
    if (!g_node) return DPERR_NOCONNECTION;
    if (!data || *size < need) { *size = need; return DPERR_BUFFERTOOSMALL; }
    DPSESSIONDESC2* sd = (DPSESSIONDESC2*)data;
    EnterCriticalSection(&g_lock);
    *sd = g_sd;
    name_out(sd + 1, g_session_name);
    LeaveCriticalSection(&g_lock);
    sd->name = sd + 1, sd->password = NULL;
    *size = need;
    return DP_OK;
}
static HRESULT WINAPI d_set_session_desc(Obj* o, const DPSESSIONDESC2* sd, DWORD flags) {
    (void)flags;
    if (!sd) return DPERR_INVALIDPARAMS;
    if (g_node != 1) return DPERR_ACCESSDENIED;
    uint8_t w[sizeof(DPSESSIONDESC2) + NAMELEN];
    EnterCriticalSection(&g_lock);
    DWORD cur = g_sd.dwCurrentPlayers;
    GUID inst = g_sd.guidInstance;
    g_sd = *sd, g_sd.dwCurrentPlayers = cur, g_sd.guidInstance = inst;
    name_in(g_session_name, sd->name, o->wide);
    g_sd.name = g_session_name, g_sd.password = NULL;
    memcpy(w, &g_sd, sizeof g_sd);
    memcpy(w + sizeof g_sd, g_session_name, NAMELEN);
    LeaveCriticalSection(&g_lock);
    broadcast(W_SDESC, 0, 0, w, sizeof w, 0);
    LOG("SetSessionDesc \"%s\" flags %08lX user %08lX %08lX %08lX %08lX\n", g_session_name, g_sd.dwFlags, g_sd.u1, g_sd.u2, g_sd.u3, g_sd.u4);
    return DP_OK;
}
static HRESULT WINAPI d_initialize(Obj* o, GUID* g) { (void)o; (void)g; return DPERR_ALREADYINITIALIZED; }
/* Open: make the session (DPOPEN_CREATE) or join one EnumSessions found. */
static HRESULT WINAPI d_open(Obj* o, DPSESSIONDESC2* sd, DWORD flags) {
    if (!sd) return DPERR_INVALIDPARAMS;
    net_up();
    g_wide = o->wide;
    if (g_node) return DPERR_ALREADYINITIALIZED;
    InterlockedExchange(&g_async, 0);
    if (flags & DPOPEN_CREATE) {
        EnterCriticalSection(&g_lock);
        g_sd = *sd, g_sd.dwSize = sizeof g_sd, g_sd.dwCurrentPlayers = 0, g_sd.guidInstance = new_guid();
        name_in(g_session_name, sd->name, o->wide);
        g_sd.name = g_session_name, g_sd.password = NULL;
        LeaveCriticalSection(&g_lock);
        HRESULT hr = host_session();
        LOG("Open create \"%s\" max %lu -> %08lX\n", g_session_name, g_sd.dwMaxPlayers, hr);
        return hr;
    }
    struct sockaddr_in at;
    int i;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < g_nfound && !IsEqualGUID(&g_found[i].sd.guidInstance, &sd->guidInstance); i++) ;
    if (i < g_nfound) at = g_found[i].at;
    LeaveCriticalSection(&g_lock);
    if (i == g_nfound) { LOG("Open join: no such session\n"); return DPERR_NOSESSIONS; }
    HRESULT hr = join_at(&at);
    LOG("Open join -> %08lX\n", hr);
    return hr;
}
static HRESULT WINAPI d_receive(Obj* o, DPID* from, DPID* to, DWORD flags, void* data, DWORD* size) {
    (void)o;
    if (!size) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    Msg *m, *prev = NULL;
    for (m = g_head; m; prev = m, m = m->next) {
        if (flags & DPRECEIVE_TOPLAYER && to && m->to != *to && m->to) continue;
        if (flags & DPRECEIVE_FROMPLAYER && from && m->from != *from) continue;
        break;
    }
    HRESULT hr = DPERR_NOMESSAGES;
    if (m) {
        if (!data || *size < m->size) { *size = m->size; hr = DPERR_BUFFERTOOSMALL; }
        else {
            memcpy(data, m->data, m->size);
            if (m->from == 0) sysmsg_fix((uint8_t*)data, m->size);
            *size = m->size;
            if (from) *from = m->from;
            if (to) *to = m->to;
            if (!(flags & DPRECEIVE_PEEK)) {
                if (prev) prev->next = m->next; else g_head = m->next;
                if (g_tail == m) g_tail = prev;
                if (g_log > 0 && m->from == 0) fprintf(stderr, "[dplay] system message %08lX\n", *(DWORD*)m->data);
                free(m);
            }
            hr = DP_OK;
        }
    }
    LeaveCriticalSection(&g_lock);
    return hr;
}
static HRESULT WINAPI d_send(Obj* o, DPID from, DPID to, DWORD flags, const void* data, DWORD size) {
    (void)o; (void)flags;
    if (!data && size) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    deliver(from, to, data, size);   /* the local players it is for */
    Player* t = to ? find(to) : NULL;
    int remote = !to || node_of(to) != g_node || (t && t->group);
    LeaveCriticalSection(&g_lock);
    /* Every other node that has one of the recipients (or all of them: the
     * host forwards, and each node keeps only what is for its own players). */
    if (remote) broadcast(W_DATA, from, to, data, size, 0);
    return DP_OK;
}
static HRESULT WINAPI d_send_ex(Obj* o, DPID from, DPID to, DWORD flags, const void* data, DWORD size,
                                DWORD priority, DWORD timeout, void* context, DWORD* msgid) {
    (void)priority; (void)timeout; (void)context;
    if (msgid) *msgid = 0;
    return d_send(o, from, to, flags, data, size);
}
/* Nothing waits to go out: sends are written to the socket at once. Waiting
 * to come in, for one player: the queue. */
static HRESULT WINAPI d_get_message_queue(Obj* o, DPID from, DPID to, DWORD flags, DWORD* nmsgs, DWORD* nbytes) {
    DWORD n = 0, b = 0;
    (void)o;
    if (flags & 0x2 /* DPMESSAGEQUEUE_RECEIVE */) {
        EnterCriticalSection(&g_lock);
        for (Msg* m = g_head; m; m = m->next)
            if ((!to || m->to == to || !m->to) && (!from || m->from == from)) n++, b += m->size;
        LeaveCriticalSection(&g_lock);
    }
    if (nmsgs) *nmsgs = n;
    if (nbytes) *nbytes = b;
    return DP_OK;
}
static HRESULT WINAPI d_cancel(Obj* o, DWORD a, DWORD b) { (void)o; (void)a; (void)b; return DP_OK; }
static HRESULT WINAPI d_cancel_priority(Obj* o, DWORD a, DWORD b, DWORD c) { (void)o; (void)a; (void)b; (void)c; return DP_OK; }
static HRESULT WINAPI d_get_player_caps(Obj* o, DPID id, DPCAPS* c, DWORD flags) { (void)id; return d_get_caps(o, c, flags); }
static HRESULT WINAPI d_set_name(Obj* o, DPID id, const DPNAME* name, DWORD flags) {
    char n[NAMELEN];
    (void)flags;
    name_in(n, name ? name->shortName : NULL, o->wide);
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    if (p) memcpy(p->name, n, NAMELEN);
    LeaveCriticalSection(&g_lock);
    if (!p) return DPERR_INVALIDPLAYER;
    broadcast(W_PNAME, id, 0, n, NAMELEN, 0);
    return DP_OK;
}
static HRESULT WINAPI d_get_flags(Obj* o, DPID id, DWORD* flags) {
    (void)o;
    if (!flags) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    *flags = p ? (node_of(id) == g_node ? DPPLAYER_LOCAL : 0) | (p->server ? DPPLAYER_SERVERPLAYER : 0) : 0;
    LeaveCriticalSection(&g_lock);
    return p ? DP_OK : DPERR_INVALIDPLAYER;
}

int dplay32_ipx;
/* EnumConnections: one, TCP/IP, or by IPX's name for a game that takes no other. The connection is a DirectPlay address
 * naming the service provider; InitializeConnection takes it back. */
static HRESULT WINAPI d_enum_connections(Obj* o, const GUID* app, enum_conn_cb cb, void* ctx, DWORD flags) {
    uint8_t addr[64], nb[2 * NAMELEN];
    (void)app;
    if (!cb) return DPERR_INVALIDPARAMS;
    if (flags && !(flags & DPCONNECTION_DIRECTPLAY)) return DP_OK;
    DWORD n = addr_make(addr, NULL, NULL, 0);
    int w = g_wide;
    g_wide = o->wide;
    name_out(nb, dplay32_ipx ? "Local network" : "Internet TCP/IP Connection For DirectPlay");
    g_wide = w;
    DPNAME nm = { sizeof nm, 0, nb, nb };
    LOG("EnumConnections\n");
    if (dplay32_ipx) cb(&kIPX, addr, n, &nm, DPCONNECTION_DIRECTPLAY, ctx);
    else cb(&kTCPIP, addr, n, &nm, DPCONNECTION_DIRECTPLAY, ctx);
    return DP_OK;
}
static HRESULT WINAPI d_initialize_connection(Obj* o, void* conn, DWORD flags) {
    (void)o; (void)flags;
    net_up();
    DWORD total = 0;
    if (conn && !memcmp(conn, &kTotalSize, 16)) memcpy(&total, (uint8_t*)conn + 20, 4);
    addr_inet((const uint8_t*)conn, total && total < 4096 ? total : 0, g_init_addr);
    LOG("InitializeConnection \"%s\"\n", g_init_addr);
    return g_node ? DPERR_ALREADYINITIALIZED : DP_OK;
}

static void* g_dp_vt[] = {
    o_qi, o_addref, o_release,
    d_add_to_group,        /* 3 */
    d_close,               /* 4 */
    d_create_group,        /* 5 */
    d_create_player,       /* 6 */
    d_delete_from_group,   /* 7 */
    d_destroy,             /* 8 DestroyGroup */
    d_destroy,             /* 9 DestroyPlayer */
    d_enum_group_players,  /* 10 */
    d_enum_groups,         /* 11 */
    d_enum_players,        /* 12 */
    d_enum_sessions,       /* 13 */
    d_get_caps,            /* 14 */
    d_get_data,            /* 15 GetGroupData */
    d_get_name,            /* 16 GetGroupName */
    d_get_message_count,   /* 17 */
    unsup3,                /* 18 GetPlayerAddress */
    d_get_player_caps,     /* 19 */
    d_get_data,            /* 20 GetPlayerData */
    d_get_name,            /* 21 GetPlayerName */
    d_get_session_desc,    /* 22 */
    d_initialize,          /* 23 */
    d_open,                /* 24 */
    d_receive,             /* 25 */
    d_send,                /* 26 */
    d_set_data,            /* 27 SetGroupData */
    d_set_name,            /* 28 SetGroupName */
    d_set_data,            /* 29 SetPlayerData */
    d_set_name,            /* 30 SetPlayerName */
    d_set_session_desc,    /* 31 */
    unsup2,                /* 32 AddGroupToGroup (IDirectPlay3) */
    unsup6,                /* 33 CreateGroupInGroup */
    unsup2,                /* 34 DeleteGroupFromGroup */
    d_enum_connections,    /* 35 */
    unsup5,                /* 36 EnumGroupsInGroup */
    unsup4,                /* 37 GetGroupConnectionSettings */
    d_initialize_connection, /* 38 */
    unsup4,                /* 39 SecureOpen */
    unsup4,                /* 40 SendChatMessage */
    unsup3,                /* 41 SetGroupConnectionSettings */
    unsup2,                /* 42 StartSession */
    d_get_flags,           /* 43 GetGroupFlags */
    unsup2,                /* 44 GetGroupParent */
    unsup4,                /* 45 GetPlayerAccount */
    d_get_flags,           /* 46 GetPlayerFlags */
    unsup2,                /* 47 GetGroupOwner (IDirectPlay4) */
    unsup2,                /* 48 SetGroupOwner */
    d_send_ex,             /* 49 */
    d_get_message_queue,   /* 50 */
    d_cancel,              /* 51 CancelMessage */
    d_cancel_priority,     /* 52 */
};
static Obj g_dpa = { g_dp_vt, 1, 0 }, g_dpw = { g_dp_vt, 1, 1 };

/* ---- the session as IDirectPlay (DirectX 3): what DirectPlayCreate gives ----
 * Names are two char strings (friendly, formal), player callbacks take them
 * so, and EnableNewPlayers closes the session to joiners; the rest are the
 * IDirectPlay2 methods with the same arguments. Galactic Battlegrounds asks
 * for it to shut the door when a game starts. */
typedef BOOL (WINAPI *enum_players1_cb)(DPID, char*, char*, DWORD, void*);

static HRESULT WINAPI v1_create_player(Obj* o, DPID* id, char* friendly, char* formal, HANDLE* ev) {
    DPNAME nm = { sizeof nm, 0, friendly, formal };
    (void)o;
    return create(&g_dpa, id, &nm, ev ? *ev : NULL, 0, 0, 0, NULL, 0);
}
static HRESULT WINAPI v1_create_group(Obj* o, DPID* id, char* friendly, char* formal) {
    DPNAME nm = { sizeof nm, 0, friendly, formal };
    (void)o;
    return create(&g_dpa, id, &nm, NULL, 0, 1, 0, NULL, 0);
}
static HRESULT WINAPI v1_enable_new_players(Obj* o, BOOL on) {
    (void)o;
    if (g_node != 1) return DP_OK;
    DPSESSIONDESC2 sd;
    uint8_t name[NAMELEN];
    EnterCriticalSection(&g_lock);
    sd = g_sd;
    memcpy(name, g_session_name, NAMELEN);
    LeaveCriticalSection(&g_lock);
    sd.dwFlags = on ? sd.dwFlags & ~(DWORD)(DPSESSION_NEWPLAYERSDISABLED | DPSESSION_JOINDISABLED)
                    : sd.dwFlags | DPSESSION_NEWPLAYERSDISABLED | DPSESSION_JOINDISABLED;
    sd.name = name;
    LOG("EnableNewPlayers %d\n", on);
    return d_set_session_desc(g_wide ? &g_dpw : &g_dpa, &sd, 0);   /* the name as it was kept */
}
static HRESULT v1_enum(DPID group, DWORD flags, enum_players1_cb cb, void* ctx, int groups) {
    static Player list[MAXP];
    int n = 0;
    if (!cb) return DPERR_INVALIDPARAMS;
    EnterCriticalSection(&g_lock);
    Player* g = group ? find(group) : NULL;
    for (int i = 0; i < g_nplayers; i++) {
        Player* p = &g_players[i];
        if (p->group != groups) continue;
        if (g) { int in = 0; for (int j = 0; j < g->nmembers; j++) in |= g->members[j] == p->id; if (!in) continue; }
        int local = node_of(p->id) == g_node;
        if ((flags & DPENUMPLAYERS_LOCAL && !local) || (flags & DPENUMPLAYERS_REMOTE && local)) continue;
        list[n++] = *p;
    }
    LeaveCriticalSection(&g_lock);
    for (int i = 0; i < n; i++)
        if (!cb(list[i].id, list[i].name, list[i].name, node_of(list[i].id) == g_node ? DPENUMPLAYERS_LOCAL : DPENUMPLAYERS_REMOTE, ctx)) break;
    return DP_OK;
}
static HRESULT WINAPI v1_enum_group_players(Obj* o, DPID g, enum_players1_cb cb, void* ctx, DWORD flags) { (void)o; return v1_enum(g, flags, cb, ctx, 0); }
static HRESULT WINAPI v1_enum_groups(Obj* o, DWORD session, enum_players1_cb cb, void* ctx, DWORD flags) { (void)o; (void)session; return v1_enum(0, flags, cb, ctx, 1); }
static HRESULT WINAPI v1_enum_players(Obj* o, DWORD session, enum_players1_cb cb, void* ctx, DWORD flags) { (void)o; (void)session; return v1_enum(0, flags, cb, ctx, 0); }
static HRESULT WINAPI v1_get_caps(Obj* o, DPCAPS* c) { return d_get_caps(o, c, 0); }
static HRESULT WINAPI v1_get_player_caps(Obj* o, DPID id, DPCAPS* c) { (void)id; return d_get_caps(o, c, 0); }
static HRESULT WINAPI v1_get_player_name(Obj* o, DPID id, char* f, DWORD* fn, char* l, DWORD* ln) {
    char name[NAMELEN];
    (void)o;
    EnterCriticalSection(&g_lock);
    Player* p = find(id);
    if (p) memcpy(name, p->name, NAMELEN);
    LeaveCriticalSection(&g_lock);
    if (!p) return DPERR_INVALIDPLAYER;
    DWORD need = (DWORD)strlen(name) + 1;
    HRESULT hr = DP_OK;
    if (fn) { if (!f || *fn < need) hr = DPERR_BUFFERTOOSMALL; else memcpy(f, name, need); *fn = need; }
    if (ln) { if (!l || *ln < need) hr = DPERR_BUFFERTOOSMALL; else memcpy(l, name, need); *ln = need; }
    return hr;
}
static HRESULT WINAPI v1_set_player_name(Obj* o, DPID id, char* friendly, char* formal) {
    DPNAME nm = { sizeof nm, 0, friendly, formal };
    (void)o;
    return d_set_name(&g_dpa, id, &nm, 0);
}
static HRESULT WINAPI v1_ok1(Obj* o, void* a) { (void)o; (void)a; return DP_OK; }

static void* g_dp1_vt[] = {
    o_qi, o_addref, o_release,
    d_add_to_group,          /* 3 AddPlayerToGroup */
    d_close,                 /* 4 Close */
    v1_create_player,        /* 5 CreatePlayer(&id, friendly, formal, &event) */
    v1_create_group,         /* 6 CreateGroup(&id, friendly, formal) */
    d_delete_from_group,     /* 7 DeletePlayerFromGroup */
    d_destroy,               /* 8 DestroyPlayer */
    d_destroy,               /* 9 DestroyGroup */
    v1_enable_new_players,   /* 10 EnableNewPlayers(on) */
    v1_enum_group_players,   /* 11 EnumGroupPlayers(group, cb, ctx, flags) */
    v1_enum_groups,          /* 12 EnumGroups(session, cb, ctx, flags) */
    v1_enum_players,         /* 13 EnumPlayers(session, cb, ctx, flags) */
    unsup5,                  /* 14 EnumSessions (DPSESSIONDESC, DirectX 3) */
    v1_get_caps,             /* 15 GetCaps(caps) */
    d_get_message_count,     /* 16 GetMessageCount(id, &n) */
    v1_get_player_caps,      /* 17 GetPlayerCaps(id, caps) */
    v1_get_player_name,      /* 18 GetPlayerName(id, friendly, &n, formal, &n) */
    v1_ok1,                  /* 19 Initialize(guid) */
    unsup1,                  /* 20 Open (DPSESSIONDESC, DirectX 3) */
    d_receive,               /* 21 Receive */
    v1_ok1,                  /* 22 SaveSession(name) */
    d_send,                  /* 23 Send */
    v1_set_player_name,      /* 24 SetPlayerName(id, friendly, formal) */
};
static Obj g_dp1 = { g_dp1_vt, 1, 0 };

static HRESULT WINAPI l_connect(Obj* o, DWORD flags, void** out, void* outer) {
    (void)o; (void)flags; (void)outer;
    if (!out) return DPERR_INVALIDPARAMS;
    net_up();
    if (g_node) { *out = &g_dpa; o_addref(&g_dpa); return DP_OK; }
    memset(&g_sd, 0, sizeof g_sd);
    copy_str(g_session_name, sizeof g_session_name, g_conn_sname);
    g_sd = g_conn_sd, g_sd.name = g_session_name, g_sd.dwCurrentPlayers = 0;
    if (!(g_conn.dwFlags & DPLCONNECTION_JOINSESSION)) g_sd.guidInstance = new_guid();
    HRESULT hr = g_conn.dwFlags & DPLCONNECTION_JOINSESSION ? join_session(g_conn_addr) : host_session();
    LOG("Connect -> %08lX\n", hr);
    if (hr) return hr;
    *out = &g_dpa;
    o_addref(&g_dpa);
    return DP_OK;
}

/* ---- entry points ---- */

/* DirectPlayCreate: the session object as IDirectPlay; QueryInterface hands
 * out the interface asked for. */
HRESULT dplay32_create(void** out) {
    if (!out) return DPERR_INVALIDPARAMS;
    net_up();
    *out = &g_dp1;
    o_addref(&g_dp1);
    LOG("DirectPlayCreate\n");
    return DP_OK;
}
HRESULT dplay32_create_iid(const GUID* iid, void** out) {
    if (!out) return DPERR_INVALIDPARAMS;
    net_up();
    LOG("CoCreateInstance(CLSID_DirectPlay)\n");
    return o_qi(&g_dpa, iid, out);
}
HRESULT dplay32_enumerate(void* callback, void* context) {
    GUID sp = kTCPIP;
    char name[] = "Internet TCP/IP Connection For DirectPlay";
    if (!callback) return DPERR_INVALIDPARAMS;
    LOG("DirectPlayEnumerateA\n");
    ((enum_sp_cb)callback)(&sp, name, 6, 0, context);
    return DP_OK;
}
HRESULT dplay32_lobby_create(void** out) {
    if (!out) return DPERR_INVALIDPARAMS;
    net_up();
    *out = &g_lobby;
    o_addref(&g_lobby);
    LOG("DirectPlayLobbyCreateA\n");
    return DP_OK;
}
int dplay32_is_clsid(const GUID* clsid) {
    return clsid && (IsEqualGUID(clsid, &kCLSID_DP) || IsEqualGUID(clsid, &kCLSID_DPL));
}
