#include "gui.h"
#include "envelope.h"
#include "sec_mem.h"
#include <commdlg.h>
#include <dwmapi.h>
#include <ole2.h>
#include <shellapi.h>
#include <wchar.h>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

#define COL_BG          RGB(13, 17, 23)
#define COL_CARD        RGB(22, 28, 38)
#define COL_INPUT       RGB(16, 21, 29)
#define COL_BORDER      RGB(45, 56, 74)
#define COL_TEXT        RGB(240, 246, 252)
#define COL_MUTED       RGB(139, 154, 175)
#define COL_ACCENT      RGB(2, 132, 199)
#define COL_ACCENT_HOV  RGB(56, 189, 248)
#define COL_DANGER      RGB(185, 28, 28)

typedef struct {
    VlGuiState* gui;
    VlOpMode    mode;
    wchar_t     path[MAX_PATH * 2];
    wchar_t     password[512];
    bool        shred;
} VlWorkerParams;

static VlGuiState* g_gui = NULL;

static DWORD WINAPI sound_thread_proc(LPVOID lpParam) {
    int pattern = (int)(INT_PTR)lpParam;
    if (pattern == 1) {
        Beep(420, 32); Sleep(16);
        Beep(560, 32); Sleep(16);
        Beep(740, 45); Sleep(14);
        Beep(1046, 75);
    } else if (pattern == 2) {
        Beep(523, 40); Sleep(14);
        Beep(784, 70);
    }
    return 0;
}

static void play_mech_sound(int pattern) {
    HANDLE h = CreateThread(NULL, 0, sound_thread_proc, (LPVOID)(INT_PTR)pattern, 0, NULL);
    if (h) CloseHandle(h);
}

static void set_status_text(VlGuiState* gui, const wchar_t* msg) {
    if (gui && gui->hwndStatus) SetWindowTextW(gui->hwndStatus, msg);
}

static void set_progress_permille(VlGuiState* gui, int val) {
    if (!gui) return;
    if (val < 0) val = 0;
    if (val > 1000) val = 1000;
    gui->progressPermille = val;
    RECT rcClient;
    GetClientRect(gui->hwndMain, &rcClient);
    RECT rcBar = { 24, rcClient.bottom - 52, rcClient.right - 24, rcClient.bottom - 40 };
    InvalidateRect(gui->hwndMain, &rcBar, FALSE);
}

static void set_ui_busy(VlGuiState* gui, bool busy) {
    gui->isBusy = busy;
    EnableWindow(gui->hwndEditPath, !busy);
    EnableWindow(gui->hwndBtnBrowse, !busy);
    EnableWindow(gui->hwndEditPass, !busy);
    EnableWindow(gui->hwndBtnShowPass, !busy);
    EnableWindow(gui->hwndChkShred, !busy);
    EnableWindow(gui->hwndBtnEncrypt, !busy);
    EnableWindow(gui->hwndBtnDecrypt, !busy);
    EnableWindow(gui->hwndBtnRekey, !busy);
    EnableWindow(gui->hwndBtnCancel, busy);
    InvalidateRect(gui->hwndMain, NULL, FALSE);
}

static void show_drag_overlay(VlGuiState* gui, bool show) {
    if (!gui || !gui->hwndOverlay) return;
    if (show && !gui->isBusy) {
        RECT rc;
        GetWindowRect(gui->hwndMain, &rc);
        SetWindowPos(gui->hwndOverlay, HWND_TOPMOST,
                     rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
                     SWP_NOACTIVATE | SWP_SHOWWINDOW);
    } else {
        ShowWindow(gui->hwndOverlay, SW_HIDE);
    }
}

// Translucent Overlay Window Proc ("Drop it like it's hot!")
static LRESULT CALLBACK overlay_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_PAINT && g_gui) {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);

        HBRUSH hBg = CreateSolidBrush(RGB(10, 18, 30));
        FillRect(hdc, &rc, hBg);
        DeleteObject(hBg);

        RECT rcInner = { 18, 18, rc.right - 18, rc.bottom - 18 };
        HPEN hPen = CreatePen(PS_DASH, 2, COL_ACCENT_HOV);
        HBRUSH hNullBr = (HBRUSH)GetStockObject(NULL_BRUSH);
        HGDIOBJ oldPen = SelectObject(hdc, hPen);
        HGDIOBJ oldBr  = SelectObject(hdc, hNullBr);
        RoundRect(hdc, rcInner.left, rcInner.top, rcInner.right, rcInner.bottom, 18, 18);
        SelectObject(hdc, oldPen);
        SelectObject(hdc, oldBr);
        DeleteObject(hPen);

        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, g_gui->hFontOverlay);
        SetTextColor(hdc, COL_ACCENT_HOV);
        DrawTextW(hdc, L"Drop it like it's hot!", -1, &rcInner, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// Minimal COM IDropTarget so hovering a file shows the translucent overlay immediately
typedef struct {
    IDropTarget iface;
    LONG refCount;
    VlGuiState* gui;
} VlDropTarget;

static HRESULT STDMETHODCALLTYPE dt_QueryInterface(IDropTarget* This, REFIID riid, void** ppv) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE dt_AddRef(IDropTarget* This) {
    VlDropTarget* dt = (VlDropTarget*)This;
    return (ULONG)InterlockedIncrement(&dt->refCount);
}

static ULONG STDMETHODCALLTYPE dt_Release(IDropTarget* This) {
    VlDropTarget* dt = (VlDropTarget*)This;
    ULONG count = (ULONG)InterlockedDecrement(&dt->refCount);
    if (count == 0) HeapFree(GetProcessHeap(), 0, dt);
    return count;
}

static HRESULT STDMETHODCALLTYPE dt_DragEnter(IDropTarget* This, IDataObject* pDataObj,
                                              DWORD grfKeyState, POINTL pt, DWORD* pdwEffect) {
    (void)pDataObj; (void)grfKeyState; (void)pt;
    VlDropTarget* dt = (VlDropTarget*)This;
    if (dt->gui->isBusy) {
        *pdwEffect = DROPEFFECT_NONE;
        return S_OK;
    }
    *pdwEffect = DROPEFFECT_COPY;
    show_drag_overlay(dt->gui, true);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE dt_DragOver(IDropTarget* This, DWORD grfKeyState,
                                             POINTL pt, DWORD* pdwEffect) {
    (void)grfKeyState; (void)pt;
    VlDropTarget* dt = (VlDropTarget*)This;
    *pdwEffect = dt->gui->isBusy ? DROPEFFECT_NONE : DROPEFFECT_COPY;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE dt_DragLeave(IDropTarget* This) {
    VlDropTarget* dt = (VlDropTarget*)This;
    show_drag_overlay(dt->gui, false);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE dt_Drop(IDropTarget* This, IDataObject* pDataObj,
                                         DWORD grfKeyState, POINTL pt, DWORD* pdwEffect) {
    (void)grfKeyState; (void)pt;
    VlDropTarget* dt = (VlDropTarget*)This;
    show_drag_overlay(dt->gui, false);

    if (dt->gui->isBusy || !pDataObj) {
        *pdwEffect = DROPEFFECT_NONE;
        return S_OK;
    }

    FORMATETC fmt = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM stg = {0};
    if (SUCCEEDED(pDataObj->lpVtbl->GetData(pDataObj, &fmt, &stg))) {
        HDROP hDrop = (HDROP)GlobalLock(stg.hGlobal);
        if (hDrop) {
            wchar_t dropped[MAX_PATH * 2] = {0};
            if (DragQueryFileW(hDrop, 0, dropped, _countof(dropped)) > 0) {
                SetWindowTextW(dt->gui->hwndEditPath, dropped);
                set_progress_permille(dt->gui, 0);
                set_status_text(dt->gui, L"Hot drop received! Ready to lock or unlock.");
            }
            GlobalUnlock(stg.hGlobal);
        }
        ReleaseStgMedium(&stg);
    }

    *pdwEffect = DROPEFFECT_COPY;
    return S_OK;
}

static IDropTargetVtbl g_dtVtbl = {
    dt_QueryInterface, dt_AddRef, dt_Release,
    dt_DragEnter, dt_DragOver, dt_DragLeave, dt_Drop
};
static bool worker_progress_cb(uint64_t done, uint64_t total, void* user_data) {
    VlGuiState* gui = (VlGuiState*)user_data;
    if (!gui) return false;

    if (InterlockedCompareExchange(&gui->cancelRequested, 0, 0) != 0) {
        return false;
    }

    int permille = (total > 0) ? (int)((done * 1000ULL) / total) : 1000;
    PostMessageW(gui->hwndMain, WM_VL_PROGRESS, (WPARAM)permille, 0);
    return true;
}

static DWORD WINAPI worker_thread_proc(LPVOID lpParam) {
    VlWorkerParams* wp = (VlWorkerParams*)lpParam;
    VlGuiState* gui = wp->gui;

    VlStreamJob job = {0};
    job.input_path     = wp->path;
    job.output_path    = NULL;
    job.password       = wp->password;
    job.kdf_iterations = VL_DEFAULT_ITERS;
    job.shred_original = wp->shred;
    job.on_progress    = worker_progress_cb;
    job.user_data      = gui;

    VlStatus st = (wp->mode == VL_OP_ENCRYPT)
        ? vl_stream_encrypt_file(&job)
        : vl_stream_decrypt_file(&job);

    SecureZeroMemory(wp->password, sizeof(wp->password));
    HeapFree(GetProcessHeap(), 0, wp);

    PostMessageW(gui->hwndMain, WM_VL_COMPLETE, (WPARAM)st, 0);
    return 0;
}

static void start_crypto_job(VlGuiState* gui, VlOpMode mode) {
    if (gui->isBusy) return;

    wchar_t pathBuf[MAX_PATH * 2] = {0};
    GetWindowTextW(gui->hwndEditPath, pathBuf, _countof(pathBuf));
    if (pathBuf[0] == L'\0') {
        set_status_text(gui, L"Pick a file first — or drag and drop one onto the window.");
        return;
    }

    DWORD attrs = GetFileAttributesW(pathBuf);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        set_status_text(gui, L"Invalid file path (folders must be zipped first).");
        return;
    }

    VlWorkerParams* wp = (VlWorkerParams*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(VlWorkerParams));
    if (!wp) return;

    GetWindowTextW(gui->hwndEditPass, wp->password, _countof(wp->password));
    if (wp->password[0] == L'\0') {
        HeapFree(GetProcessHeap(), 0, wp);
        set_status_text(gui, L"Enter a master password.");
        SetFocus(gui->hwndEditPass);
        return;
    }

    wp->gui   = gui;
    wp->mode  = mode;
    wp->shred = (SendMessageW(gui->hwndChkShred, BM_GETCHECK, 0, 0) == BST_CHECKED);
    wcscpy_s(wp->path, _countof(wp->path), pathBuf);

    InterlockedExchange(&gui->cancelRequested, 0);
    set_progress_permille(gui, 0);
    set_ui_busy(gui, true);
    set_status_text(gui, (mode == VL_OP_ENCRYPT) ? L"Sealing with AES-256-GCM..." : L"Unsealing & verifying GCM tag...");

    gui->hWorkerThread = CreateThread(NULL, 0, worker_thread_proc, wp, 0, NULL);
    if (!gui->hWorkerThread) {
        SecureZeroMemory(wp->password, sizeof(wp->password));
        HeapFree(GetProcessHeap(), 0, wp);
        set_ui_busy(gui, false);
        set_status_text(gui, L"Failed to spawn worker thread.");
    }
}

typedef struct {
    wchar_t oldPass[512];
    wchar_t newPass[512];
    bool    submitted;
} VlRekeyPrompt;

static LRESULT CALLBACK rekey_dlg_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static VlRekeyPrompt* s_prompt = NULL;

    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW* cs = (CREATESTRUCTW*)lParam;
            s_prompt = (VlRekeyPrompt*)cs->lpCreateParams;

            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

            CreateWindowW(L"STATIC", L"Current Password:", WS_CHILD | WS_VISIBLE,
                          20, 18, 280, 20, hwnd, NULL, NULL, NULL);
            CreateWindowExW(0, L"EDIT", L"",
                            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL,
                            20, 40, 300, 26, hwnd, (HMENU)201, NULL, NULL);

            CreateWindowW(L"STATIC", L"New Password:", WS_CHILD | WS_VISIBLE,
                          20, 78, 280, 20, hwnd, NULL, NULL, NULL);
            CreateWindowExW(0, L"EDIT", L"",
                            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL,
                            20, 100, 300, 26, hwnd, (HMENU)202, NULL, NULL);

            CreateWindowW(L"BUTTON", L"Rotate Key", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                          130, 142, 95, 30, hwnd, (HMENU)IDOK, NULL, NULL);
            CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE,
                          235, 142, 85, 30, hwnd, (HMENU)IDCANCEL, NULL, NULL);
            return 0;
        }
        case WM_COMMAND: {
            WORD id = LOWORD(wParam);
            if (id == IDOK && s_prompt) {
                GetDlgItemTextW(hwnd, 201, s_prompt->oldPass, _countof(s_prompt->oldPass));
                GetDlgItemTextW(hwnd, 202, s_prompt->newPass, _countof(s_prompt->newPass));
                s_prompt->submitted = true;
                DestroyWindow(hwnd);
            } else if (id == IDCANCEL) {
                DestroyWindow(hwnd);
            }
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void handle_rekey_action(VlGuiState* gui) {
    wchar_t pathBuf[MAX_PATH * 2] = {0};
    GetWindowTextW(gui->hwndEditPath, pathBuf, _countof(pathBuf));
    if (pathBuf[0] == L'\0') {
        set_status_text(gui, L"Pick a .vlock archive first to rotate its key.");
        return;
    }

    VlEnvelopeHeader hdr;
    VlStatus inspectSt = vl_envelope_inspect(pathBuf, &hdr);
    if (inspectSt != VL_OK) {
        set_status_text(gui, vl_status_str(inspectSt));
        return;
    }

    WNDCLASSW wc = {0};
    wc.lpfnWndProc   = rekey_dlg_proc;
    wc.hInstance     = GetModuleHandleW(NULL);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"VORlockRekeyDlg";
    RegisterClassW(&wc);

    VlRekeyPrompt prompt = {0};
    HWND hDlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"VORlockRekeyDlg", L"VORlock - Rotate Vault Key",
                                WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                CW_USEDEFAULT, CW_USEDEFAULT, 355, 220,
                                gui->hwndMain, NULL, wc.hInstance, &prompt);

    RECT rcParent, rcDlg;
    GetWindowRect(gui->hwndMain, &rcParent);
    GetWindowRect(hDlg, &rcDlg);
    int x = rcParent.left + ((rcParent.right - rcParent.left) - (rcDlg.right - rcDlg.left)) / 2;
    int y = rcParent.top + ((rcParent.bottom - rcParent.top) - (rcDlg.bottom - rcDlg.top)) / 2;
    SetWindowPos(hDlg, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);

    EnableWindow(gui->hwndMain, FALSE);
    MSG msg;
    while (IsWindow(hDlg) && GetMessageW(&msg, NULL, 0, 0)) {
        if (!IsDialogMessageW(hDlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(gui->hwndMain, TRUE);
    SetForegroundWindow(gui->hwndMain);

    if (prompt.submitted) {
        if (prompt.oldPass[0] == L'\0' || prompt.newPass[0] == L'\0') {
            set_status_text(gui, L"Both current and new passwords are required.");
        } else {
            VlStatus st = vl_envelope_rekey(pathBuf, prompt.oldPass, prompt.newPass, 0);
            if (st == VL_OK) {
                SetWindowTextW(gui->hwndEditPass, prompt.newPass);
                play_mech_sound(1);
                set_progress_permille(gui, 1000);
                set_status_text(gui, L"Key rotated! Mechanical tumbler locked with new password.");
            } else {
                set_status_text(gui, vl_status_str(st));
            }
        }
    }

    SecureZeroMemory(&prompt, sizeof(prompt));
}

static void browse_for_file(VlGuiState* gui) {
    wchar_t fileBuf[MAX_PATH * 2] = {0};
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = gui->hwndMain;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0VORlock Archives (*.vlock)\0*.vlock\0";
    ofn.lpstrFile   = fileBuf;
    ofn.nMaxFile    = _countof(fileBuf);
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&ofn)) {
        SetWindowTextW(gui->hwndEditPath, fileBuf);
        InvalidateRect(gui->hwndMain, NULL, FALSE);
        set_status_text(gui, L"Target file ready.");
    }
}

static void draw_owner_button(LPDRAWITEMSTRUCT dis, VlGuiState* gui) {
    RECT rc = dis->rcItem;

    // Paint parent background first so corners outside the rounded pill are 100% seamless
    FillRect(dis->hDC, &rc, gui->hBrushBg);

    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool pressed  = (dis->itemState & ODS_SELECTED) != 0;

    COLORREF bg     = COL_CARD;
    COLORREF border = COL_BORDER;
    COLORREF fg     = disabled ? COL_MUTED : COL_TEXT;

    if (!disabled) {
        if (dis->CtlID == IDC_BTN_ENCRYPT) {
            bg     = pressed ? RGB(3, 105, 161) : COL_ACCENT;
            border = COL_ACCENT_HOV;
        } else if (dis->CtlID == IDC_BTN_CANCEL) {
            bg     = pressed ? RGB(153, 27, 27) : COL_DANGER;
            border = RGB(239, 68, 68);
        } else if (pressed) {
            bg = RGB(36, 45, 60);
        }
    }

    HBRUSH  hBr   = CreateSolidBrush(bg);
    HPEN    hPn   = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBr = SelectObject(dis->hDC, hBr);
    HGDIOBJ oldPn = SelectObject(dis->hDC, hPn);

    // Smooth 14px pill-rounded corners
    RoundRect(dis->hDC, rc.left, rc.top, rc.right - 1, rc.bottom - 1, 14, 14);

    SelectObject(dis->hDC, oldBr);
    SelectObject(dis->hDC, oldPn);
    DeleteObject(hBr);
    DeleteObject(hPn);

    wchar_t text[64] = {0};
    GetWindowTextW(dis->hwndItem, text, _countof(text));

    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, fg);
    SelectObject(dis->hDC, (dis->CtlID == IDC_BTN_ENCRYPT) ? gui->hFontBold : gui->hFontBody);
    DrawTextW(dis->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}
static void layout_controls(VlGuiState* gui, int w, int h) {
    if (!gui || !gui->hwndEditPath) return;

    int pad   = 24;
    int btnW  = 88;
    int gap   = 10;
    int inputW = w - (pad * 2) - btnW - gap;
    if (inputW < 140) inputW = 140;

    // Row 1: Pick File input + Browse button
    MoveWindow(gui->hwndEditPath,  pad, 88, inputW, 30, TRUE);
    MoveWindow(gui->hwndBtnBrowse, pad + inputW + gap, 88, btnW, 30, TRUE);

    // Row 2: Master Password input + Show/Hide button
    MoveWindow(gui->hwndEditPass,    pad, 154, inputW, 30, TRUE);
    MoveWindow(gui->hwndBtnShowPass, pad + inputW + gap, 154, btnW, 30, TRUE);

    // Row 3: Shred checkbox
    MoveWindow(gui->hwndChkShred, pad, 196, w - (pad * 2), 22, TRUE);

    // Row 4: 4 responsive action buttons across the width
    int totalBtnArea = w - (pad * 2) - (gap * 3);
    int b1 = (totalBtnArea * 30) / 100;
    int b2 = (totalBtnArea * 23) / 100;
    int b3 = (totalBtnArea * 25) / 100;
    int b4 = totalBtnArea - (b1 + b2 + b3);

    int x = pad;
    MoveWindow(gui->hwndBtnEncrypt, x, 234, b1, 36, TRUE); x += b1 + gap;
    MoveWindow(gui->hwndBtnDecrypt, x, 234, b2, 36, TRUE); x += b2 + gap;
    MoveWindow(gui->hwndBtnRekey,   x, 234, b3, 36, TRUE); x += b3 + gap;
    MoveWindow(gui->hwndBtnCancel,  x, 234, b4, 36, TRUE);

    // Bottom: Status text pinned below sleek loader bar
    MoveWindow(gui->hwndStatus, pad, h - 32, w - (pad * 2), 22, TRUE);
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    VlGuiState* gui = g_gui;

    switch (msg) {
        case WM_CREATE: {
            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

            gui->hFontTitle   = CreateFontW(22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            gui->hFontOverlay = CreateFontW(28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            gui->hFontBold    = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            gui->hFontBody    = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            gui->hFontMono    = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

            gui->hBrushBg    = CreateSolidBrush(COL_BG);
            gui->hBrushCard  = CreateSolidBrush(COL_CARD);
            gui->hBrushInput = CreateSolidBrush(COL_INPUT);

            gui->hwndEditPath = CreateWindowExW(0, L"EDIT", L"",
                                                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                                24, 88, 360, 30, hwnd, (HMENU)IDC_EDIT_PATH, NULL, NULL);
            gui->hwndBtnBrowse = CreateWindowW(L"BUTTON", L"Browse",
                                               WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                               394, 88, 88, 30, hwnd, (HMENU)IDC_BTN_BROWSE, NULL, NULL);

            gui->hwndEditPass = CreateWindowExW(0, L"EDIT", L"",
                                                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL,
                                                24, 154, 360, 30, hwnd, (HMENU)IDC_EDIT_PASS, NULL, NULL);
            gui->hwndBtnShowPass = CreateWindowW(L"BUTTON", L"Show",
                                                 WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                                 394, 154, 88, 30, hwnd, (HMENU)IDC_BTN_SHOW_PASS, NULL, NULL);

            gui->hwndChkShred = CreateWindowW(L"BUTTON", L"3-Pass Shred original file after locking",
                                              WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                              24, 196, 340, 22, hwnd, (HMENU)IDC_CHK_SHRED, NULL, NULL);

            gui->hwndBtnEncrypt = CreateWindowW(L"BUTTON", L"Lock (.vlock)",
                                                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                                24, 234, 130, 36, hwnd, (HMENU)IDC_BTN_ENCRYPT, NULL, NULL);
            gui->hwndBtnDecrypt = CreateWindowW(L"BUTTON", L"Unlock",
                                                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                                164, 234, 100, 36, hwnd, (HMENU)IDC_BTN_DECRYPT, NULL, NULL);
            gui->hwndBtnRekey   = CreateWindowW(L"BUTTON", L"Rotate Key",
                                                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                                274, 234, 110, 36, hwnd, (HMENU)IDC_BTN_REKEY, NULL, NULL);
            gui->hwndBtnCancel  = CreateWindowW(L"BUTTON", L"Cancel",
                                                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_DISABLED,
                                                394, 234, 88, 36, hwnd, (HMENU)IDC_BTN_CANCEL, NULL, NULL);

            gui->hwndStatus = CreateWindowW(L"STATIC", L"Ready.",
                                            WS_CHILD | WS_VISIBLE | SS_LEFT,
                                            24, 308, 460, 22, hwnd, (HMENU)IDC_STATIC_STATUS, NULL, NULL);

            SendMessageW(gui->hwndEditPath, WM_SETFONT, (WPARAM)gui->hFontMono, TRUE);
            SendMessageW(gui->hwndEditPass, WM_SETFONT, (WPARAM)gui->hFontMono, TRUE);
            SendMessageW(gui->hwndChkShred, WM_SETFONT, (WPARAM)gui->hFontBody, TRUE);
            SendMessageW(gui->hwndStatus,   WM_SETFONT, (WPARAM)gui->hFontBody, TRUE);

            // Register OLE IDropTarget for hover overlay detection
            VlDropTarget* dt = (VlDropTarget*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(VlDropTarget));
            if (dt) {
                dt->iface.lpVtbl = &g_dtVtbl;
                dt->refCount     = 1;
                dt->gui          = gui;
                RegisterDragDrop(hwnd, (LPDROPTARGET)dt);
                dt->iface.lpVtbl->Release((LPDROPTARGET)dt);
            }
            return 0;
        }

        case WM_GETMINMAXINFO: {
            MINMAXINFO* mmi = (MINMAXINFO*)lParam;
            mmi->ptMinTrackSize.x = 460;
            mmi->ptMinTrackSize.y = 375;
            return 0;
        }

        case WM_SIZE: {
            int w = LOWORD(lParam);
            int h = HIWORD(lParam);
            layout_controls(gui, w, h);
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, gui->hBrushBg);

            SetBkMode(hdc, TRANSPARENT);

            // Header
            SelectObject(hdc, gui->hFontTitle);
            SetTextColor(hdc, COL_TEXT);
            TextOutW(hdc, 24, 18, L"VORlock", 7);

            SelectObject(hdc, gui->hFontBody);
            SetTextColor(hdc, COL_ACCENT_HOV);
            TextOutW(hdc, 110, 23, L"AES-256-GCM Vault", 17);

            // Clean home screen labels ("Pick File" only)
            SetTextColor(hdc, COL_MUTED);
            TextOutW(hdc, 24, 66, L"Pick File:", 10);
            TextOutW(hdc, 24, 132, L"Master Password:", 16);

            // Sleek 8px Slim Glowing Loader Bar pinned dynamically above status
            RECT rcTrack    = { 24, rc.bottom - 52, rc.right - 24, rc.bottom - 44 };
            HBRUSH hTrackBr = CreateSolidBrush(COL_CARD);
            HPEN   hTrackPn = CreatePen(PS_SOLID, 1, COL_BORDER);
            HGDIOBJ oldBr   = SelectObject(hdc, hTrackBr);
            HGDIOBJ oldPen  = SelectObject(hdc, hTrackPn);
            RoundRect(hdc, rcTrack.left, rcTrack.top, rcTrack.right, rcTrack.bottom, 6, 6);
            SelectObject(hdc, oldBr);
            SelectObject(hdc, oldPen);
            DeleteObject(hTrackBr);
            DeleteObject(hTrackPn);

            if (gui->progressPermille > 0) {
                int fullW = rcTrack.right - rcTrack.left;
                int fillW = (fullW * gui->progressPermille) / 1000;
                if (fillW < 8) fillW = 8;
                RECT rcFill    = { rcTrack.left, rcTrack.top, rcTrack.left + fillW, rcTrack.bottom };
                HBRUSH hFillBr = CreateSolidBrush(COL_ACCENT_HOV);
                HPEN   hFillPn = CreatePen(PS_SOLID, 1, COL_ACCENT_HOV);
                oldBr  = SelectObject(hdc, hFillBr);
                oldPen = SelectObject(hdc, hFillPn);
                RoundRect(hdc, rcFill.left, rcFill.top, rcFill.right, rcFill.bottom, 6, 6);
                SelectObject(hdc, oldBr);
                SelectObject(hdc, oldPen);
                DeleteObject(hFillBr);
                DeleteObject(hFillPn);
            }

            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wParam;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, ((HWND)lParam == gui->hwndStatus) ? COL_TEXT : COL_MUTED);
            return (LRESULT)gui->hBrushBg;
        }

        case WM_CTLCOLOREDIT: {
            HDC hdc = (HDC)wParam;
            SetBkColor(hdc, COL_INPUT);
            SetTextColor(hdc, COL_TEXT);
            return (LRESULT)gui->hBrushInput;
        }

        case WM_DRAWITEM: {
            draw_owner_button((LPDRAWITEMSTRUCT)lParam, gui);
            return TRUE;
        }

        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case IDC_BTN_BROWSE:
                    browse_for_file(gui);
                    break;
                case IDC_BTN_SHOW_PASS:
                    gui->passwordVisible = !gui->passwordVisible;
                    SendMessageW(gui->hwndEditPass, EM_SETPASSWORDCHAR,
                                 gui->passwordVisible ? 0 : L'*', 0);
                    SetWindowTextW(gui->hwndBtnShowPass, gui->passwordVisible ? L"Hide" : L"Show");
                    InvalidateRect(gui->hwndEditPass, NULL, TRUE);
                    break;
                case IDC_BTN_ENCRYPT:
                    start_crypto_job(gui, VL_OP_ENCRYPT);
                    break;
                case IDC_BTN_DECRYPT:
                    start_crypto_job(gui, VL_OP_DECRYPT);
                    break;
                case IDC_BTN_REKEY:
                    handle_rekey_action(gui);
                    break;
                case IDC_BTN_CANCEL:
                    if (gui->isBusy) {
                        InterlockedExchange(&gui->cancelRequested, 1);
                        set_status_text(gui, L"Cancelling and rolling back...");
                    }
                    break;
            }
            return 0;
        }

        case WM_VL_PROGRESS: {
            set_progress_permille(gui, (int)wParam);
            return 0;
        }

        case WM_VL_COMPLETE: {
            if (gui->hWorkerThread) {
                CloseHandle(gui->hWorkerThread);
                gui->hWorkerThread = NULL;
            }
            VlStatus st = (VlStatus)wParam;
            set_ui_busy(gui, false);

            if (st == VL_OK) {
                set_progress_permille(gui, 1000);
                play_mech_sound(2);
                set_status_text(gui, L"Done! Integrity verified with AES-256-GCM.");
            } else {
                set_progress_permille(gui, 0);
                set_status_text(gui, vl_status_str(st));
            }
            return 0;
        }

        case WM_DESTROY: {
            RevokeDragDrop(hwnd);

            wchar_t blank[512] = {0};
            SetWindowTextW(gui->hwndEditPass, blank);

            if (gui->hwndOverlay)  DestroyWindow(gui->hwndOverlay);
            if (gui->hFontTitle)   DeleteObject(gui->hFontTitle);
            if (gui->hFontOverlay) DeleteObject(gui->hFontOverlay);
            if (gui->hFontBold)    DeleteObject(gui->hFontBold);
            if (gui->hFontBody)    DeleteObject(gui->hFontBody);
            if (gui->hFontMono)    DeleteObject(gui->hFontMono);
            if (gui->hBrushBg)     DeleteObject(gui->hBrushBg);
            if (gui->hBrushCard)   DeleteObject(gui->hBrushCard);
            if (gui->hBrushInput)  DeleteObject(gui->hBrushInput);
            PostQuitMessage(0);
            return 0;
        }
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int vl_gui_run(HINSTANCE hInstance, int nCmdShow, const wchar_t* initial_file) {
    OleInitialize(NULL);

    VlGuiState state = {0};
    g_gui = &state;

    WNDCLASSEXW wc = {0};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = main_wnd_proc;
    wc.hInstance     = hInstance;
    wc.hIcon         = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hIconSm       = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"VORlockMainWindow";
    RegisterClassExW(&wc);

    // Register translucent overlay window class
    WNDCLASSEXW wcOv = {0};
    wcOv.cbSize        = sizeof(wcOv);
    wcOv.lpfnWndProc   = overlay_wnd_proc;
    wcOv.hInstance     = hInstance;
    wcOv.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    wcOv.lpszClassName = L"VORlockDragOverlay";
    RegisterClassExW(&wcOv);

    // Resizable window style (WS_THICKFRAME + WS_MAXIMIZEBOX)
    DWORD style = WS_OVERLAPPEDWINDOW;
    RECT rc = { 0, 0, 520, 345 };
    AdjustWindowRect(&rc, style, FALSE);

    state.hwndMain = CreateWindowExW(0, L"VORlockMainWindow", L"VORlock",
                                     style, CW_USEDEFAULT, CW_USEDEFAULT,
                                     rc.right - rc.left, rc.bottom - rc.top,
                                     NULL, NULL, hInstance, NULL);
    if (!state.hwndMain) {
        OleUninitialize();
        return 1;
    }

    // Create translucent layered overlay (click-through WS_EX_TRANSPARENT so drop passes straight to main window)
    state.hwndOverlay = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                                        L"VORlockDragOverlay", L"",
                                        WS_POPUP,
                                        0, 0, 520, 345,
                                        state.hwndMain, NULL, hInstance, NULL);
    if (state.hwndOverlay) {
        SetLayeredWindowAttributes(state.hwndOverlay, 0, 215, LWA_ALPHA);
    }

    if (initial_file && initial_file[0] != L'\0') {
        SetWindowTextW(state.hwndEditPath, initial_file);
    }

    ShowWindow(state.hwndMain, nCmdShow);
    UpdateWindow(state.hwndMain);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        if (!IsDialogMessageW(state.hwndMain, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    OleUninitialize();
    return (int)msg.wParam;
}
