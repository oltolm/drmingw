/*
 * Copyright 2013-2014 Jose Fonseca
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */


#include "tap.h"
#include "apps/wine.h"
#include "test_mgwhelp.h"

#include <assert.h>
#include <stdlib.h>
#include <wchar.h>

#include <windows.h>
#include <dbghelp.h>
#include <shlwapi.h>


static bool
comparePath(const char *s1, const char *s2)
{
    if (strcmp(s1, s2) == 0) {
        return true;
    }

    s1 = PathFindFileNameA(s1);
    s2 = PathFindFileNameA(s2);

    return strcmp(s1, s2) == 0;
}


static BOOL
g_bStripped = FALSE;


static void
checkSym(HANDLE hProcess,
         PVOID pvSymbol,
         const char *szSymbolName,
         DWORD64 dwExpectDisplacement)
{
    bool ok;

    DWORD64 dwAddr = (DWORD64)(UINT_PTR)pvSymbol;

    // Test SymFromAddr
    DWORD64 Displacement = -1;
    struct {
        SYMBOL_INFO Symbol;
        CHAR Name[256];
    } s;
    memset(&s, 0, sizeof s);
    s.Symbol.SizeOfStruct = sizeof s.Symbol;
    s.Symbol.MaxNameLen = sizeof s.Symbol.Name + sizeof s.Name;
    ok = SymFromAddr(hProcess, dwAddr, &Displacement, &s.Symbol);
    test_line(ok, "SymFromAddr(&%s)", szSymbolName);
    if (!ok) {
        test_diagnostic_last_error();
    } else {
        if (!g_bStripped) {
            ok = strcmp(s.Symbol.Name, szSymbolName) == 0;
        } else {
            // XXX: ignore differences due to demangling
            ok = strncmp(szSymbolName, s.Symbol.Name, strlen(szSymbolName)) == 0;
        }
        test_line(ok, "SymFromAddr(&%s).Name", szSymbolName);
        if (!ok) {
            test_diagnostic("Name = \"%s\" != \"%s\"",
                            s.Symbol.Name, szSymbolName);
        }
        ok = s.Symbol.NameLen == strlen(s.Symbol.Name);
        test_line(ok, "SymFromAddr(&%s).NameLen", szSymbolName);
        if (!ok) {
            test_diagnostic("NameLen = %lu != %u",
                            s.Symbol.NameLen, (unsigned)strlen(s.Symbol.Name));
        }
        ok = Displacement == dwExpectDisplacement;
        test_line(ok, "SymFromAddr(&%s).Displacement", szSymbolName);
        if (!ok) {
            test_diagnostic("Displacement = %I64x != %I64x",
                            Displacement, dwExpectDisplacement);
        }
        ok = s.Symbol.Address == dwAddr - Displacement;
        test_line(ok, "SymFromAddr(&%s).Address", szSymbolName);
        if (!ok) {
            test_diagnostic("Address = %I64x != %I64x",
                            s.Symbol.Address, dwAddr - Displacement);
        }
        // DbgHelp leaves ModBase 0 for symbols derived from DLL exports
        ok = (s.Symbol.Flags & SYMFLAG_EXPORT) ||
             (s.Symbol.ModBase != 0 && s.Symbol.ModBase <= s.Symbol.Address);
        test_line(ok, "SymFromAddr(&%s).ModBase", szSymbolName);
        if (!ok) {
            test_diagnostic("ModBase = %I64x", s.Symbol.ModBase);
        }
    }
}


static void
checkSymLine(HANDLE hProcess,
             PVOID pvSymbol,
             const char *szSymbolName,
             const char *szFileName,
             DWORD dwLineNumber,
             DWORD64 dwExpectDisplacement,
             DWORD64 dwExpectLineDisplacement)
{
    bool ok;

    DWORD64 dwAddr = (DWORD64)(UINT_PTR)pvSymbol;

    checkSym(hProcess, pvSymbol, szSymbolName, dwExpectDisplacement);

    if (g_bStripped) {
        // Don't check line nos
        return;
    }

    // Test SymGetLineFromAddr64
    DWORD dwDisplacement;
    IMAGEHLP_LINE64 Line;
    ZeroMemory(&Line, sizeof Line);
    Line.SizeOfStruct = sizeof Line;
    ok = SymGetLineFromAddr64(hProcess, dwAddr, &dwDisplacement, &Line);
    test_line(ok, "SymGetLineFromAddr64(&%s)", szSymbolName);
    if (!ok) {
        test_diagnostic_last_error();
    } else {
        ok = comparePath(Line.FileName, szFileName);
        test_line(ok, "SymGetLineFromAddr64(&%s).FileName", szSymbolName);
        if (!ok) {
            test_diagnostic("FileName = \"%s\" != \"%s\"",
                            Line.FileName, szFileName);
        }
        ok = Line.LineNumber == dwLineNumber;
        test_line(ok, "SymGetLineFromAddr64(&%s).LineNumber", szSymbolName);
        if (Line.LineNumber != dwLineNumber) {
            test_diagnostic("LineNumber = %lu != %lu",
                            Line.LineNumber, dwLineNumber);
        }
        ok = dwDisplacement == dwExpectLineDisplacement;
        test_line(ok, "SymGetLineFromAddr64(&%s).Displacement", szSymbolName);
        if (!ok) {
            test_diagnostic("Displacement = %lx != %I64x",
                            dwDisplacement, dwExpectLineDisplacement);
        }
        ok = Line.Address == dwAddr - dwDisplacement;
        test_line(ok, "SymGetLineFromAddr64(&%s).Address", szSymbolName);
        if (!ok) {
            test_diagnostic("Address = %I64x != %I64x",
                            Line.Address, dwAddr - dwDisplacement);
        }
    }
}


static void
    __attribute__ ((noinline))
checkCaller(HANDLE hProcess,
            PVOID pvCaller,
            const char *szSymbolName,
            const char *szFileName,
            DWORD dwLineNumber)
{
    void *addr = __builtin_return_address(0);
    DWORD64 displacement = (DWORD64)addr - (DWORD64)pvCaller;
    checkSymLine(hProcess, addr, szSymbolName, szFileName, dwLineNumber, displacement, 0);
}


static void
checkExport(HANDLE hProcess,
            const char *szModuleName,
            const char *szSymbolName)
{
    HMODULE hModule = GetModuleHandleA(szModuleName);
    const PVOID pvSymbol = (PVOID)GetProcAddress(hModule, szSymbolName);
    checkSym(hProcess, pvSymbol, szSymbolName, 0);
}


// The mangled name of test_mgwhelp_ns::export_c(int), from
// test_mgwhelp_export_cxx.cpp
#define MANGLED_EXPORT_C "_ZN15test_mgwhelp_ns8export_cEi"


static void
checkUnDecorate(const char *szDecoratedName, DWORD Flags, const char *szExpected)
{
    char szName[256];
    memset(szName, 'x', sizeof szName);
    DWORD dwRet = UnDecorateSymbolName(szDecoratedName, szName, sizeof szName, Flags);
    bool ok = dwRet == strlen(szExpected) && memchr(szName, 0, sizeof szName) &&
              strcmp(szName, szExpected) == 0;
    test_line(ok, "UnDecorateSymbolName(\"%s\", 0x%lx)", szDecoratedName, Flags);
    if (!ok) {
        test_diagnostic("\"%.*s\" (%lu) != \"%s\"", (int)sizeof szName, szName, dwRet,
                        szExpected);
    }

    wchar_t szDecoratedNameW[256];
    MultiByteToWideChar(CP_ACP, 0, szDecoratedName, -1, szDecoratedNameW, _countof(szDecoratedNameW));
    wchar_t szNameW[256];
    wmemset(szNameW, L'x', _countof(szNameW));
    dwRet = UnDecorateSymbolNameW(szDecoratedNameW, szNameW, _countof(szNameW), Flags);
    char szNameA[256] = "";
    bool terminated = wmemchr(szNameW, 0, _countof(szNameW)) != NULL;
    if (terminated) {
        WideCharToMultiByte(CP_ACP, 0, szNameW, -1, szNameA, sizeof szNameA, NULL, NULL);
    }
    ok = dwRet == strlen(szExpected) && terminated && strcmp(szNameA, szExpected) == 0;
    test_line(ok, "UnDecorateSymbolNameW(\"%s\", 0x%lx)", szDecoratedName, Flags);
    if (!ok) {
        test_diagnostic("\"%s\" (%lu) != \"%s\"", szNameA, dwRet, szExpected);
    }
}


// Load a module through the ANSI entry point.
static void
loadModule(HANDLE hProcess, HMODULE hModule)
{
    char szImageName[MAX_PATH];
    GetModuleFileNameA(hModule, szImageName, _countof(szImageName));
    DWORD64 BaseOfDll = (DWORD64)(UINT_PTR)hModule;
    DWORD64 dwRet = SymLoadModuleEx(hProcess, NULL, szImageName, NULL, BaseOfDll, 0, NULL, 0);
    bool ok = dwRet == BaseOfDll;
    test_line(ok, "SymLoadModuleEx(\"%s\")", szImageName);
    if (!ok) {
        test_diagnostic("SymLoadModuleEx() = 0x%llx (expected 0x%llx)",
                        (unsigned long long)dwRet, (unsigned long long)BaseOfDll);
        test_diagnostic_last_error();
    }
}



static const DWORD foo_line = __LINE__; static int foo(int a, int b) {
    return a * b;
}


/*
 * GNU ld sorts .text$* sections by name, after all .text sections, so the
 * code of interleaved_b(), from test_mgwhelp_b.cpp, lands in between
 * interleaved_a1() and interleaved_a3().  This compilation unit's address
 * range therefore covers interleaved_b(), and its line table has a sequence
 * for each of its sections, which lookups must not confuse.
 *
 * Furthermore, the sequences are in the order the sections are first used
 * here, so interleaved_a3() is defined first, so that its sequence comes
 * before interleaved_a1()'s, and the gap between the end of the .text
 * sequence and the start of interleaved_a3()'s spans interleaved_a1().
 *
 * https://github.com/jrfonseca/drmingw/pull/95
 * https://github.com/jrfonseca/drmingw/pull/97
 */

static const DWORD interleaved_a3_line = __LINE__; __attribute__((section(".text$a3"), noinline)) static int interleaved_a3(int x) {
    return x * 7;
}

static const DWORD interleaved_a1_line = __LINE__; __attribute__((section(".text$a1"), noinline)) static int interleaved_a1(int x) {
    return x * 3;
}


#define LINE_BARRIER rand();


// mingw-w64's dbghelp.h doesn't declare the inline frame functions
EXTERN_C DWORD WINAPI
SymAddrIncludeInlineTrace(HANDLE hProcess, DWORD64 Address);

EXTERN_C BOOL WINAPI
SymQueryInlineTrace(HANDLE hProcess,
                    DWORD64 StartAddress,
                    DWORD StartContext,
                    DWORD64 StartRetAddress,
                    DWORD64 CurAddress,
                    LPDWORD CurContext,
                    LPDWORD CurFrameIndex);

EXTERN_C BOOL WINAPI
SymFromInlineContext(HANDLE hProcess,
                     DWORD64 Address,
                     ULONG InlineContext,
                     PDWORD64 Displacement,
                     PSYMBOL_INFO Symbol);

EXTERN_C BOOL WINAPI
SymGetLineFromInlineContext(HANDLE hProcess,
                            DWORD64 dwAddr,
                            ULONG InlineContext,
                            DWORD64 qwModuleBaseAddress,
                            PDWORD pdwDisplacement,
                            PIMAGEHLP_LINE64 Line);


static void
    __attribute__ ((noinline))
checkInlined(HANDLE hProcess,
             const char *szInlinedName,
             DWORD dwInlinedLine,
             const char *szCallerName,
             DWORD dwCallerLine)
{
    bool ok;

    if (g_bStripped) {
        return;
    }

    // Point inside the call instruction, which belongs to the inlined function
    DWORD64 dwAddr = (DWORD64)(UINT_PTR)__builtin_return_address(0) - 1;

    DWORD dwInlineCount = SymAddrIncludeInlineTrace(hProcess, dwAddr);
    test_line(dwInlineCount == 1, "SymAddrIncludeInlineTrace(&%s)", szInlinedName);
    if (dwInlineCount != 1) {
        test_diagnostic("InlineCount = %lu != 1", dwInlineCount);
        return;
    }

    DWORD dwContext = 0;
    DWORD dwFrameIndex = ~0UL;
    ok = SymQueryInlineTrace(hProcess, dwAddr, 0, dwAddr, dwAddr, &dwContext, &dwFrameIndex);
    test_line(ok && dwFrameIndex == 0, "SymQueryInlineTrace(&%s)", szInlinedName);
    if (!ok) {
        test_diagnostic_last_error();
        return;
    }

    DWORD64 Displacement = -1;
    struct {
        SYMBOL_INFO Symbol;
        CHAR Name[256];
    } s;
    memset(&s, 0, sizeof s);
    s.Symbol.SizeOfStruct = sizeof s.Symbol;
    s.Symbol.MaxNameLen = sizeof s.Symbol.Name + sizeof s.Name;
    ok = SymFromInlineContext(hProcess, dwAddr, dwContext, &Displacement, &s.Symbol);
    test_line(ok && strcmp(s.Symbol.Name, szInlinedName) == 0,
              "SymFromInlineContext(&%s).Name", szInlinedName);
    if (ok && strcmp(s.Symbol.Name, szInlinedName) != 0) {
        test_diagnostic("Name = \"%s\" != \"%s\"", s.Symbol.Name, szInlinedName);
    }

    DWORD dwDisplacement;
    IMAGEHLP_LINE64 Line;
    ZeroMemory(&Line, sizeof Line);
    Line.SizeOfStruct = sizeof Line;
    ok = SymGetLineFromInlineContext(hProcess, dwAddr, dwContext, 0, &dwDisplacement, &Line);
    test_line(ok && Line.LineNumber == dwInlinedLine,
              "SymGetLineFromInlineContext(&%s).LineNumber", szInlinedName);
    if (ok && Line.LineNumber != dwInlinedLine) {
        test_diagnostic("LineNumber = %lu != %lu", Line.LineNumber, dwInlinedLine);
    }

    // The physical frame is the caller, at the call site of the inlined function
    memset(&s, 0, sizeof s);
    s.Symbol.SizeOfStruct = sizeof s.Symbol;
    s.Symbol.MaxNameLen = sizeof s.Symbol.Name + sizeof s.Name;
    ok = SymFromAddr(hProcess, dwAddr, &Displacement, &s.Symbol);
    test_line(ok && strcmp(s.Symbol.Name, szCallerName) == 0,
              "SymFromAddr(&%s).Name", szInlinedName);
    if (ok && strcmp(s.Symbol.Name, szCallerName) != 0) {
        test_diagnostic("Name = \"%s\" != \"%s\"", s.Symbol.Name, szCallerName);
    }

    ZeroMemory(&Line, sizeof Line);
    Line.SizeOfStruct = sizeof Line;
    ok = SymGetLineFromAddr64(hProcess, dwAddr, &dwDisplacement, &Line);
    test_line(ok && Line.LineNumber == dwCallerLine,
              "SymGetLineFromAddr64(&%s).LineNumber", szInlinedName);
    if (ok && Line.LineNumber != dwCallerLine) {
        test_diagnostic("LineNumber = %lu != %lu", Line.LineNumber, dwCallerLine);
    }
}


static void
checkMalformed(HANDLE hProcess, const char *szName, const void *pData, DWORD cbData)
{
    char szPath[MAX_PATH];
    GetTempPathA(sizeof szPath, szPath);
    strcat(szPath, szName);
    HANDLE hFile = CreateFileA(szPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD cbWritten;
    WriteFile(hFile, pData, cbData, &cbWritten, NULL);
    CloseHandle(hFile);

    // Neither must crash
    const DWORD64 BaseOfDll = 0x10000000;
    SymLoadModuleEx(hProcess, NULL, szPath, NULL, BaseOfDll, 0x10000, NULL, 0);
    struct {
        SYMBOL_INFO Symbol;
        CHAR Name[256];
    } s;
    memset(&s, 0, sizeof s);
    s.Symbol.SizeOfStruct = sizeof s.Symbol;
    s.Symbol.MaxNameLen = sizeof s.Symbol.Name + sizeof s.Name;
    DWORD64 Displacement = 0;
    SymFromAddr(hProcess, BaseOfDll + 0x1000, &Displacement, &s.Symbol);
    SymUnloadModule64(hProcess, BaseOfDll);

    DeleteFileA(szPath);
    test_line(true, "SymLoadModuleEx(\"%s\")", szName);
}


static const DWORD inlined_line = __LINE__ + 4;
static inline __attribute__ ((always_inline)) void
inlined(HANDLE hProcess, DWORD dwCallerLine)
{
    checkInlined(hProcess, "inlined", inlined_line, "main", dwCallerLine);
}


int
main(int argc, char **argv)
{
    HANDLE hProcess = GetCurrentProcess();
    bool ok;

    if (strstr(argv[0], "test_mgwhelp_stripped")) {
        g_bStripped = TRUE;
    }

    HMODULE hMgwHelpDll = GetModuleHandleA("mgwhelp.dll");
    if (!hMgwHelpDll) {
        test_line(false, "GetModuleHandleA(\"mgwhelp.dll\")");
    } else {
        test_line(GetProcAddress(hMgwHelpDll, "SymInitialize") != NULL, "GetProcAddress(\"SymInitialize\")");
        test_line(GetProcAddress(hMgwHelpDll, "SymInitialize@12") == NULL, "!GetProcAddress(\"SymInitialize\")");
        test_line(GetProcAddress(hMgwHelpDll, "EnumDirTree") != NULL, "GetProcAddress(\"EnumDirTree\")");
        test_line(GetProcAddress(hMgwHelpDll, "EnumDirTree@24") == NULL, "!GetProcAddress(\"EnumDirTree\")");
        test_line(GetProcAddress(hMgwHelpDll, "SymGetOptions") != NULL, "GetProcAddress(\"SymGetOptions\")");
        test_line(GetProcAddress(hMgwHelpDll, "SymGetOptions@0") == NULL, "!GetProcAddress(\"SymGetOptions\")");
    }

    // Names demangled by mgwhelp, and passed through to DbgHelp
    checkUnDecorate("_Z3fooi", 0, "foo(int)");
    checkUnDecorate("main", 0, "main");

    // Don't invade the process, but load the modules we look up in ourselves,
    // so that every lookup below uses the modules that MgwSymLoadModuleEx
    // registered.
    ok = SymInitialize(hProcess, "", FALSE);
    test_line(ok, "SymInitialize()");
    if (!ok) {
        test_diagnostic_last_error();
    } {
        loadModule(hProcess, GetModuleHandleA(NULL));
        loadModule(hProcess, GetModuleHandleA("kernel32"));

        checkSymLine(hProcess, (PVOID)&foo, "foo", __FILE__, foo_line, 0, 0);

        // A name too long for the buffer is cut short, and terminated
        {
            struct {
                SYMBOL_INFO Symbol;
                CHAR Name[8];
            } s;
            memset(&s, 'X', sizeof s);
            s.Symbol.SizeOfStruct = sizeof s.Symbol;
            s.Symbol.MaxNameLen = 3;
            DWORD64 Displacement = 0;
            ok = SymFromAddr(hProcess, (DWORD64)(UINT_PTR)&foo, &Displacement, &s.Symbol);
            ok = ok && strcmp(s.Symbol.Name, "fo") == 0 && s.Symbol.NameLen == 2;
            test_line(ok, "SymFromAddr(&foo) with MaxNameLen = 3");
        }

        checkSymLine(hProcess, (PVOID)&interleaved_a1, "interleaved_a1", __FILE__, interleaved_a1_line, 0, 0);
        checkSymLine(hProcess, (PVOID)&interleaved_b, "interleaved_b", "test_mgwhelp_b.cpp", interleaved_b_line, 0, 0);
        checkSymLine(hProcess, (PVOID)&interleaved_a3, "interleaved_a3", __FILE__, interleaved_a3_line, 0, 0);

        checkCaller(hProcess, (PVOID)&main, "main", __FILE__, __LINE__); LINE_BARRIER

        inlined(hProcess, __LINE__); LINE_BARRIER

        // Test DbgHelp fallback
        // XXX: Doesn't work reliably on Wine
        if (!insideWine()) {
            checkExport(hProcess, "kernel32", "Sleep");
        }

        // Test the fallback to the nearest preceding DLL export, with a DLL
        // without symbols, which DbgHelp doesn't know about, as the process
        // wasn't invaded, so that neither can name addresses within it.
        HMODULE hExportDll = LoadLibraryA("test_mgwhelp_export.dll");
        test_line(hExportDll != NULL, "LoadLibraryA(\"test_mgwhelp_export.dll\")");
        if (!hExportDll) {
            test_diagnostic_last_error();
        } else {
            PBYTE pExport = (PBYTE)GetProcAddress(hExportDll, "test_mgwhelp_export_b");
            test_line(pExport != NULL, "GetProcAddress(\"test_mgwhelp_export_b\")");
            if (pExport) {
                checkSym(hProcess, pExport + 1, "test_mgwhelp_export_b", 1);
            }

            // A C++ export, whose name gets demangled
            pExport = (PBYTE)GetProcAddress(hExportDll, MANGLED_EXPORT_C);
            test_line(pExport != NULL, "GetProcAddress(\"" MANGLED_EXPORT_C "\")");
            if (pExport) {
                checkSym(hProcess, pExport + 1, "test_mgwhelp_ns::export_c", 1);
            }
            FreeLibrary(hExportDll);
        }

        checkUnDecorate(MANGLED_EXPORT_C, UNDNAME_COMPLETE, "test_mgwhelp_ns::export_c(int)");
        checkUnDecorate(MANGLED_EXPORT_C, UNDNAME_NAME_ONLY, "test_mgwhelp_ns::export_c");
        checkUnDecorate(MANGLED_EXPORT_C, UNDNAME_NO_ARGUMENTS, "test_mgwhelp_ns::export_c");

        // Heap memory is in no module
        {
            void *pHeap = malloc(16);
            struct {
                SYMBOL_INFO Symbol;
                CHAR Name[256];
            } s;
            memset(&s, 0, sizeof s);
            s.Symbol.SizeOfStruct = sizeof s.Symbol;
            s.Symbol.MaxNameLen = sizeof s.Symbol.Name + sizeof s.Name;
            DWORD64 Displacement = 0;
            ok = SymFromAddr(hProcess, (DWORD64)(UINT_PTR)pHeap, &Displacement, &s.Symbol);
            test_line(!ok, "!SymFromAddr(heap)");
            free(pHeap);
        }

        // Malformed images must be rejected, not read past their end
        {
            char szExe[MAX_PATH];
            GetModuleFileNameA(NULL, szExe, sizeof szExe);
            static BYTE truncated[1024];
            DWORD cbTruncated = 0;
            HANDLE hExe = CreateFileA(szExe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                      0, NULL);
            ReadFile(hExe, truncated, sizeof truncated, &cbTruncated, NULL);
            CloseHandle(hExe);

            static BYTE garbage[64];
            memset(garbage, 0xff, sizeof garbage);
            garbage[0] = 'M';
            garbage[1] = 'Z';

            checkMalformed(hProcess, "test_mgwhelp_truncated.dll", truncated, cbTruncated);
            checkMalformed(hProcess, "test_mgwhelp_garbage.dll", garbage, sizeof garbage);
        }

        // Unloading must drop mgwhelp's copy of the module, which is then
        // reopened on the next lookup.
        DWORD64 BaseOfExe = (DWORD64)(UINT_PTR)GetModuleHandleA(NULL);
        ok = SymUnloadModule64(hProcess, BaseOfExe);
        test_line(ok, "SymUnloadModule64()");
        if (!ok) {
            test_diagnostic_last_error();
        }
        checkSym(hProcess, (PVOID)&foo, "foo", 0);

        ok = SymCleanup(hProcess);
        test_line(ok, "SymCleanup()");
        if (!ok) {
            test_diagnostic_last_error();
        }
    }

    test_exit();
}
