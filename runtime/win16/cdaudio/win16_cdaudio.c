/* win16_cdaudio.c - see win16_cdaudio.h. */
#include <windows.h>
#include <mmsystem.h>
#include <string.h>
#include "native32/native32.h"
#include "win16_cdaudio.h"

/* host/mmsystem.c, host/win16_impl.c */
extern MCIERROR (WINAPI *recomp_mci_command)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR);
extern MCIERROR (WINAPI *recomp_mci_string)(LPCSTR, LPSTR, UINT, HWND);
extern UINT recomp_mci_cd;
void recomp_sound_mute(int on);

/* mcicd32.c installs itself through this; here the guest's MCI calls leave by two pointers. */
void native32_redirect(const char *name, void *fn)
{
    if (!strcmp(name, "mciSendCommandA")) recomp_mci_command = fn;
    if (!strcmp(name, "mciSendStringA")) recomp_mci_string = fn;
}

int win16_cdaudio(const char *where)
{
    if (!native32_cdaudio(where)) return 0;
    recomp_mci_cd = NATIVE32_CD_ID;
    return 1;
}

/* ponytail: a real CD drive is not muted; send it MCI_SET_AUDIO when someone plays from one. */
void win16_sound_mute(int on)
{
    native32_cdaudio_mute(on);
    recomp_sound_mute(on);
}
