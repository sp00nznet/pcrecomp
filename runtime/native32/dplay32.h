/*
 * dplay32: a DirectPlay for lifted games, over TCP on the LAN (dplay32.c).
 *
 * A host binds the game's DirectPlay entry points to these instead of
 * Windows' dplayx.dll (which no longer finds sessions between machines):
 *
 *   DPLAYX.dll#1 DirectPlayCreate        -> dplay32_create
 *   DPLAYX.dll#2 DirectPlayEnumerateA    -> dplay32_enumerate
 *   DPLAYX.dll#4 DirectPlayLobbyCreateA  -> dplay32_lobby_create
 *   CoCreateInstance(CLSID_DirectPlay)   -> dplay32_create_iid
 *
 * Settings, from the environment: PCRECOMP_DPLAY_PORT (TCP and UDP, 47700),
 * PCRECOMP_DPLAY_HOST (comma-separated addresses a joiner asks besides the
 * LAN broadcast), PCRECOMP_DPLOG=1 (every call, and who searched and connected,
 * to stderr; unset or 0: off).
 */
#pragma once
#include <windows.h>

HRESULT dplay32_create(void** out);                                  /* IDirectPlay (QueryInterface 2/3/4, A or W) */
HRESULT dplay32_create_iid(const GUID* iid, void** out);             /* CoCreateInstance(CLSID_DirectPlay, iid) */
HRESULT dplay32_enumerate(void* callback, void* context);            /* DirectPlayEnumerateA: TCP/IP */
HRESULT dplay32_lobby_create(void** out);                            /* IDirectPlayLobbyA (2A, 3A) */
extern int dplay32_ipx;   /* 1: EnumConnections names IPX, for a game that takes only that (Test Drive 5); it is still TCP on the LAN */
int     dplay32_is_clsid(const GUID* clsid);                         /* CLSID_DirectPlay or CLSID_DirectPlayLobby */
