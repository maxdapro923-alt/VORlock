#include "common.h"
#include "gui.h"
#include "stream_io.h"
#include "envelope.h"
#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>

static int run_cli_mode(int argc, wchar_t** argv) {
    // Usage:
    //   VORlock.exe -e <file> -p <password> [-o <out>] [--shred]
    //   VORlock.exe -d <file> -p <password> [-o <out>]
    //   VORlock.exe -r <file> -p <old_pass> -n <new_pass>
    const wchar_t* modeFlag = argv[1];
    const wchar_t* inFile   = argv[2];
    const wchar_t* outFile  = NULL;
    const wchar_t* pass     = NULL;
    const wchar_t* newPass  = NULL;
    bool shred              = false;

    for (int i = 3; i < argc; i++) {
        if (wcscmp(argv[i], L"-p") == 0 && i + 1 < argc) {
            pass = argv[++i];
        } else if (wcscmp(argv[i], L"-n") == 0 && i + 1 < argc) {
            newPass = argv[++i];
        } else if (wcscmp(argv[i], L"-o") == 0 && i + 1 < argc) {
            outFile = argv[++i];
        } else if (wcscmp(argv[i], L"--shred") == 0) {
            shred = true;
        }
    }

    if (!pass) {
        MessageBoxW(NULL, L"CLI Mode requires -p <password>.", L"VORlock", MB_ICONERROR);
        return 1;
    }

    VlStatus st = VL_ERR_INVALID_ARG;
    if (wcscmp(modeFlag, L"-e") == 0) {
        VlStreamJob job = { inFile, outFile, pass, VL_DEFAULT_ITERS, shred, NULL, NULL };
        st = vl_stream_encrypt_file(&job);
    } else if (wcscmp(modeFlag, L"-d") == 0) {
        VlStreamJob job = { inFile, outFile, pass, 0, false, NULL, NULL };
        st = vl_stream_decrypt_file(&job);
    } else if (wcscmp(modeFlag, L"-r") == 0 && newPass) {
        st = vl_envelope_rekey(inFile, pass, newPass, 0);
    }

    if (st != VL_OK) {
        MessageBoxW(NULL, vl_status_str(st), L"VORlock Error", MB_ICONERROR);
        return 1;
    }

    return 0;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    // If invoked with CLI flags (-e, -d, -r), run headless
    if (argv && argc >= 3 &&
        (wcscmp(argv[1], L"-e") == 0 || wcscmp(argv[1], L"-d") == 0 || wcscmp(argv[1], L"-r") == 0)) {
        int rc = run_cli_mode(argc, argv);
        LocalFree(argv);
        return rc;
    }

    // If a single file path was passed (e.g., drag onto VORlock.exe), prefill it in the GUI
    const wchar_t* initialFile = (argv && argc == 2) ? argv[1] : NULL;
    int exitCode = vl_gui_run(hInstance, nCmdShow, initialFile);

    if (argv) LocalFree(argv);
    return exitCode;
}
