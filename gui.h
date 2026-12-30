#ifndef VORLOCK_GUI_H
#define VORLOCK_GUI_H

#include "common.h"
#include "stream_io.h"

#define WM_VL_PROGRESS  (WM_APP + 101)
#define WM_VL_COMPLETE  (WM_APP + 102)

#define IDC_EDIT_PATH       1001
#define IDC_BTN_BROWSE      1002
#define IDC_EDIT_PASS       1003
#define IDC_BTN_SHOW_PASS   1004
#define IDC_CHK_SHRED       1005
#define IDC_BTN_ENCRYPT     1006
#define IDC_BTN_DECRYPT     1007
#define IDC_BTN_REKEY       1008
#define IDC_BTN_CANCEL      1009
#define IDC_STATIC_STATUS   1011

typedef struct {
    HWND     hwndMain;
    HWND     hwndOverlay;      // Translucent "Drop it like it's hot!" drag overlay
    HWND     hwndEditPath;
    HWND     hwndBtnBrowse;
    HWND     hwndEditPass;
    HWND     hwndBtnShowPass;
    HWND     hwndChkShred;
    HWND     hwndBtnEncrypt;
    HWND     hwndBtnDecrypt;
    HWND     hwndBtnRekey;
    HWND     hwndBtnCancel;
    HWND     hwndStatus;

    HFONT    hFontTitle;
    HFONT    hFontOverlay;
    HFONT    hFontBody;
    HFONT    hFontBold;
    HFONT    hFontMono;
    HBRUSH   hBrushBg;
    HBRUSH   hBrushCard;
    HBRUSH   hBrushInput;

    HANDLE   hWorkerThread;
    volatile LONG cancelRequested;
    int      progressPermille;
    bool     isBusy;
    bool     passwordVisible;
} VlGuiState;

int vl_gui_run(HINSTANCE hInstance, int nCmdShow, const wchar_t* initial_file);

#endif // VORLOCK_GUI_H
