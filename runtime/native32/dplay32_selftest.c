/*
 * dplay32 selftest: a host and a joiner on this machine, two processes,
 * through the interfaces a game calls. Build from an x86 prompt (vcvarsall
 * x86), or with clang-cl for i686:
 *
 *   cl /nologo dplay32_selftest.c dplay32.c ws2_32.lib
 *   dplay32_selftest.exe          (PASS, exit code 0)
 *   dplay32_selftest.exe OTHER    (the joiner is OTHER, another build of this test)
 *
 * The host makes a session (IDirectPlay4A: EnumConnections,
 * InitializeConnection, Open) with a player and its data, and starts itself
 * again as the joiner, which finds the session (EnumSessions), joins and makes
 * its own player. It passes when the joiner's player reaches the host as a
 * system message with its name and data, a message goes each way, and the
 * session description the host changes reaches the joiner -- which then no
 * longer finds the session, as the host has closed it (IDirectPlay's
 * EnableNewPlayers) -- and the joiner sees which player is the server's. PCRECOMP_DPLAY_PORT moves it off 47700.
 */
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "dplay32.h"

typedef DWORD DPID;
typedef struct { DWORD dwSize, dwFlags; void* shortName; void* longName; } DPNAME;
typedef struct {
    DWORD dwSize, dwFlags; GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers; void* name; void* password;
    DWORD r1, r2, u1, u2, u3, u4;
} DPSESSIONDESC2;

static const GUID kIID_DP4A = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7, 0xa1, 0x00, 0x00, 0xf8, 0x03, 0xab, 0xfc } };
static const GUID kIID_DP1  = { 0x5454e9a0, 0xdb65, 0x11ce, { 0x92, 0x1c, 0x00, 0xaa, 0x00, 0x6c, 0x49, 0x72 } };
static const GUID kApp      = { 0x7e57da7a, 0x1234, 0x4321, { 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87 } };

/* A method of a COM object, by its vtable slot. */
#define METHOD(o, slot, type) ((type)((*(void***)(o))[slot]))
typedef HRESULT (WINAPI *qi_t)(void*, const GUID*, void**);
typedef HRESULT (WINAPI *enumconn_t)(void*, const GUID*, void*, void*, DWORD);
typedef HRESULT (WINAPI *initconn_t)(void*, void*, DWORD);
typedef HRESULT (WINAPI *open_t)(void*, DPSESSIONDESC2*, DWORD);
typedef HRESULT (WINAPI *create_t)(void*, DPID*, DPNAME*, HANDLE, void*, DWORD, DWORD);
typedef HRESULT (WINAPI *enumsess_t)(void*, DPSESSIONDESC2*, DWORD, void*, void*, DWORD);
typedef HRESULT (WINAPI *enumplayers_t)(void*, const GUID*, void*, void*, DWORD);
typedef HRESULT (WINAPI *receive_t)(void*, DPID*, DPID*, DWORD, void*, DWORD*);
typedef HRESULT (WINAPI *send_t)(void*, DPID, DPID, DWORD, const void*, DWORD);
typedef HRESULT (WINAPI *getdesc_t)(void*, void*, DWORD*);
typedef HRESULT (WINAPI *setdesc_t)(void*, DPSESSIONDESC2*, DWORD);
typedef HRESULT (WINAPI *enable_t)(void*, BOOL);
typedef HRESULT (WINAPI *close_t)(void*);

static int fail(const char* what) { printf("FAIL: %s\n", what); return 1; }

static uint8_t g_conn[256];
static DWORD g_conn_n;
static DWORD g_conn_sp;
static BOOL WINAPI on_conn(const GUID* sp, void* conn, DWORD n, const DPNAME* name, DWORD flags, void* ctx) {
    (void)name; (void)flags; (void)ctx;
    g_conn_sp = sp->Data1;
    if (n <= sizeof g_conn) memcpy(g_conn, conn, g_conn_n = n);
    return FALSE;
}
static DPSESSIONDESC2 g_found;
static int g_nfound;
static BOOL WINAPI on_session(const DPSESSIONDESC2* sd, DWORD* timeout, DWORD flags, void* ctx) {
    (void)timeout; (void)ctx;
    if (flags & 1 /* DPESC_TIMEDOUT */) return FALSE;
    if (!strcmp((const char*)sd->name, "selftest")) { g_found = *sd; g_nfound++; }
    return TRUE;
}

static int g_servers;                /* players the session's owner made with DPPLAYER_SERVERPLAYER */
static BOOL WINAPI on_player(DPID id, DWORD type, const DPNAME* name, DWORD flags, void* ctx) {
    (void)id; (void)type; (void)ctx;
    if (flags & 0x100 /* DPENUMPLAYERS_SERVERPLAYER */) g_servers += !strcmp((const char*)name->shortName, "host") ? 1 : 100;
    return TRUE;
}

static void* start(void) {   /* the session object, on TCP/IP */
    void* dp = NULL;
    if (dplay32_create_iid(&kIID_DP4A, &dp) || !dp) return NULL;
    METHOD(dp, 35, enumconn_t)(dp, &kApp, (void*)on_conn, NULL, 0);
    if (g_conn_sp != 0x36E95EE0u) return NULL;             /* TCP/IP */
    dplay32_ipx = 1;                                       /* and the same LAN by IPX's name */
    METHOD(dp, 35, enumconn_t)(dp, &kApp, (void*)on_conn, NULL, 0);
    if (g_conn_sp != 0x685BC400u) return NULL;
    if (!g_conn_n || METHOD(dp, 38, initconn_t)(dp, g_conn, 0)) return NULL;
    return dp;
}

/* The next message within ms: 0 and its size in *n, or -1. */
static int next_msg(void* dp, DPID* from, void* buf, DWORD* n, DWORD ms) {
    DWORD end = GetTickCount() + ms, cap = *n;
    DPID to;
    while ((int)(end - GetTickCount()) > 0) {
        *n = cap;
        if (METHOD(dp, 25, receive_t)(dp, from, &to, 0, buf, n) == 0) return 0;
        Sleep(10);
    }
    return -1;
}

static int joiner(void) {
    void* dp = start();
    DPSESSIONDESC2 want = { sizeof want };
    DPID me, from;
    uint8_t buf[512];
    DWORD n;
    if (!dp) return fail("joiner: no DirectPlay");
    want.guidApplication = kApp;
    METHOD(dp, 13, enumsess_t)(dp, &want, 1000, (void*)on_session, NULL, 1 /* AVAILABLE */);
    if (!g_nfound) return fail("joiner: EnumSessions found no session");
    if (METHOD(dp, 24, open_t)(dp, &g_found, 1 /* DPOPEN_JOIN */)) return fail("joiner: Open join");
    DPNAME nm = { sizeof nm, 0, "joiner", "joiner" };
    if (METHOD(dp, 6, create_t)(dp, &me, &nm, NULL, "abc", 4, 0)) return fail("joiner: CreatePlayer");
    METHOD(dp, 12, enumplayers_t)(dp, NULL, (void*)on_player, NULL, 0);
    if (g_servers != 1) return fail("joiner: EnumPlayers does not say which player is the server's");
    for (;;) {   /* the ping, from the host's player */
        n = sizeof buf;
        if (next_msg(dp, &from, buf, &n, 10000)) return fail("joiner: no ping");
        if (from && n == 5 && !memcmp(buf, "ping", 5)) break;
    }
    METHOD(dp, 26, send_t)(dp, me, from, 0, "pong", 5);
    for (;;) {   /* the session's new description: dwUser1 = 42 */
        n = sizeof buf;
        if (next_msg(dp, &from, buf, &n, 10000)) return fail("joiner: no DPSYS_SETSESSIONDESC");
        if (!from && *(DWORD*)buf == 0x0104 && ((DPSESSIONDESC2*)(buf + 4))->u1 == 42) break;
    }
    for (int i = 0; i < 10; i++) {   /* closed: no longer offered */
        g_nfound = 0;
        METHOD(dp, 13, enumsess_t)(dp, &want, 500, (void*)on_session, NULL, 1);
        if (!g_nfound) break;
    }
    if (g_nfound) return fail("joiner: the session is still offered after EnableNewPlayers(FALSE)");
    METHOD(dp, 4, close_t)(dp);
    return 0;
}

/* The host's table as a joiner built before the server's player reads it off the
 * wire: its player is a player (such a build takes any other `group` for a
 * group), with its name; the server's mark is in the name's last byte, which
 * that build never reads. A build that meets old ones must keep this. */
static int old_build_reads(void) {
    struct { DWORD id, group, parent; char name[128]; } p;
    struct { DWORD len, type, from, to; } h = { sizeof h + 128, 1 /* W_HELLO */, 0, 0 };
    char skip[sizeof(DPSESSIONDESC2) + 128] = { 0 };   /* the session, its name; and our own, none */
    struct sockaddr_in a = { AF_INET };
    const char* port = getenv("PCRECOMP_DPLAY_PORT");
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_port = htons((u_short)(port ? atoi(port) : 47700)), a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ok = !connect(s, (struct sockaddr*)&a, sizeof a) && send(s, (char*)&h, sizeof h, 0) == sizeof h &&
             send(s, skip, 128, 0) == 128 && recv(s, (char*)&h, sizeof h, MSG_WAITALL) == sizeof h &&
             h.type == 2 /* W_WELCOME */ && h.to == 1 /* player */ && recv(s, skip, sizeof skip, MSG_WAITALL) == sizeof skip &&
             recv(s, (char*)&p, sizeof p, MSG_WAITALL) == sizeof p && p.group == 0 && !strcmp(p.name, "host") && p.name[127] == 1;
    closesocket(s);
    return ok;
}

static int host(const char* self) {
    void* dp = start();
    DPSESSIONDESC2 sd = { sizeof sd };
    DPID me, from, them = 0;
    uint8_t buf[512];
    DWORD n;
    if (!dp) return fail("host: no DirectPlay");
    sd.guidApplication = kApp, sd.dwMaxPlayers = 4, sd.name = "selftest";
    if (METHOD(dp, 24, open_t)(dp, &sd, 2 /* DPOPEN_CREATE */)) return fail("host: Open create (is the port taken?)");
    DPNAME nm = { sizeof nm, 0, "host", "host" };
    if (METHOD(dp, 6, create_t)(dp, &me, &nm, NULL, "hd", 3, 0x100 /* DPPLAYER_SERVERPLAYER */)) return fail("host: CreatePlayer");
    if (!old_build_reads()) return fail("host: an older build would not read the session's table");

    char cmd[MAX_PATH + 16];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    _snprintf(cmd, sizeof cmd, "\"%s\" join", self);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return fail("host: cannot start the joiner");

    for (;;) {   /* the joiner's player: its name and its data */
        n = sizeof buf;
        if (next_msg(dp, &from, buf, &n, 15000)) return fail("host: no DPSYS_CREATEPLAYERORGROUP");
        if (from || *(DWORD*)buf != 0x0003) continue;
        DWORD* m = (DWORD*)buf;
        const DPNAME* pn = (const DPNAME*)(buf + 24);
        if (!pn->shortName || strcmp((const char*)pn->shortName, "joiner")) return fail("host: the joiner's name");
        if (m[5] != 4 || !m[4] || memcmp((const void*)(uintptr_t)m[4], "abc", 4)) return fail("host: the joiner's data");
        them = m[2];
        break;
    }
    METHOD(dp, 26, send_t)(dp, me, them, 0, "ping", 5);
    for (;;) {
        n = sizeof buf;
        if (next_msg(dp, &from, buf, &n, 10000)) return fail("host: no pong");
        if (from == them && n == 5 && !memcmp(buf, "pong", 5)) break;
    }
    /* Close the door, then tell everyone: the joiner checks both. */
    void* dp1 = NULL;
    if (METHOD(dp, 0, qi_t)(dp, &kIID_DP1, &dp1) || !dp1) return fail("host: QueryInterface(IID_IDirectPlay)");
    METHOD(dp1, 10, enable_t)(dp1, FALSE);
    n = sizeof buf;
    if (METHOD(dp, 22, getdesc_t)(dp, buf, &n)) return fail("host: GetSessionDesc");
    ((DPSESSIONDESC2*)buf)->u1 = 42;
    if (METHOD(dp, 31, setdesc_t)(dp, (DPSESSIONDESC2*)buf, 0)) return fail("host: SetSessionDesc");

    DWORD code = 1;
    if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) { TerminateProcess(pi.hProcess, 1); return fail("host: the joiner did not finish"); }
    GetExitCodeProcess(pi.hProcess, &code);
    METHOD(dp, 4, close_t)(dp);
    if (code) return fail("host: the joiner failed (above)");
    printf("PASS: host and joiner met, players with names and data, messages both ways, session description, closed session\n");
    return 0;
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    return argc > 1 && !strcmp(argv[1], "join") ? joiner() : host(argc > 1 ? argv[1] : argv[0]);
}
