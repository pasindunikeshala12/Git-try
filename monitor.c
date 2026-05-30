#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <psapi.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "Ws2_32.lib")

#define WATCH_ROOT L"C:\\Users"
#define NETWORK_SCAN_INTERVAL_MS 3000
#define EVENT_MATCH_WINDOW_MS 30000
#define MAX_EVENTS 512

static volatile LONG g_running = 1;
static CRITICAL_SECTION g_lock;

typedef struct {
    DWORD pid;
    wchar_t filePath[MAX_PATH];
    uint64_t fileSize;
    FILETIME timestamp;
} FileEvent;

typedef struct {
    DWORD pid;
    wchar_t processName[MAX_PATH];
    char remoteAddress[64];
    uint16_t remotePort;
    FILETIME timestamp;
} NetEvent;

static FileEvent g_fileEvents[MAX_EVENTS];
static size_t g_fileEventCount = 0;
static NetEvent g_netEvents[MAX_EVENTS];
static size_t g_netEventCount = 0;

static BOOL WINAPI consoleHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT ||
        ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_LOGOFF_EVENT ||
        ctrlType == CTRL_SHUTDOWN_EVENT) {
        InterlockedExchange(&g_running, 0);
        return TRUE;
    }
    return FALSE;
}

static void formatTimestamp(const FILETIME *ft, wchar_t *out, size_t outChars) {
    SYSTEMTIME st;
    FileTimeToSystemTime(ft, &st);
    swprintf(out, outChars, L"%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
}

static uint64_t fileTimeToMs(const FILETIME *ft) {
    return ((uint64_t)ft->dwHighDateTime << 32 | ft->dwLowDateTime) / 10000ULL;
}

static void addFileEvent(const wchar_t *path, uint64_t size) {
    FILETIME now;
    GetSystemTimeAsFileTime(&now);

    EnterCriticalSection(&g_lock);
    if (g_fileEventCount < MAX_EVENTS) {
        FileEvent *evt = &g_fileEvents[g_fileEventCount++];
        evt->pid = 0;
        wcsncpy(evt->filePath, path, MAX_PATH - 1);
        evt->filePath[MAX_PATH - 1] = L'\0';
        evt->fileSize = size;
        evt->timestamp = now;
    }
    LeaveCriticalSection(&g_lock);
}

static void addNetEvent(DWORD pid, const wchar_t *processName, const char *address, uint16_t port) {
    FILETIME now;
    GetSystemTimeAsFileTime(&now);

    EnterCriticalSection(&g_lock);
    if (g_netEventCount < MAX_EVENTS) {
        NetEvent *evt = &g_netEvents[g_netEventCount++];
        evt->pid = pid;
        wcsncpy(evt->processName, processName, MAX_PATH - 1);
        evt->processName[MAX_PATH - 1] = L'\0';
        strncpy(evt->remoteAddress, address, sizeof(evt->remoteAddress) - 1);
        evt->remoteAddress[sizeof(evt->remoteAddress) - 1] = '\0';
        evt->remotePort = port;
        evt->timestamp = now;
    }
    LeaveCriticalSection(&g_lock);
}

static void pruneOldEvents(void) {
    uint64_t nowMs;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    nowMs = fileTimeToMs(&now);

    EnterCriticalSection(&g_lock);
    size_t i = 0;
    for (size_t j = 0; j < g_fileEventCount; ++j) {
        if (nowMs - fileTimeToMs(&g_fileEvents[j].timestamp) <= EVENT_MATCH_WINDOW_MS) {
            if (i != j) g_fileEvents[i] = g_fileEvents[j];
            ++i;
        }
    }
    g_fileEventCount = i;

    i = 0;
    for (size_t j = 0; j < g_netEventCount; ++j) {
        if (nowMs - fileTimeToMs(&g_netEvents[j].timestamp) <= EVENT_MATCH_WINDOW_MS) {
            if (i != j) g_netEvents[i] = g_netEvents[j];
            ++i;
        }
    }
    g_netEventCount = i;
    LeaveCriticalSection(&g_lock);
}

static void printUploadMatch(const FileEvent *fe, const NetEvent *ne) {
    wchar_t timeBuf[64];
    formatTimestamp(&fe->timestamp, timeBuf, ARRAYSIZE(timeBuf));

    wprintf(L"[UPLOAD] %s\n", timeBuf);
    wprintf(L"  Application : %s\n", ne->processName);
    wprintf(L"  Remote IP   : %S:%u\n", ne->remoteAddress, ne->remotePort);
    wprintf(L"  File        : %s\n", fe->filePath);
    wprintf(L"  Size        : %llu bytes\n", (unsigned long long)fe->fileSize);
    wprintf(L"------------------------------------------------------------\n");
}

static BOOL isInternetRemoteAddress(DWORD addr) {
    if (addr == INADDR_LOOPBACK) return FALSE;
    if ((addr & 0xff000000) == 0x0a000000) return FALSE;
    if ((addr & 0xfff00000) == 0xac100000) return FALSE;
    if ((addr & 0xffff0000) == 0xc0a80000) return FALSE;
    return TRUE;
}

static void queryNetworkConnections(void) {
    DWORD size = 0;
    DWORD result = GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (result != ERROR_INSUFFICIENT_BUFFER) return;

    MIB_TCPTABLE_OWNER_PID *tcpTable = (MIB_TCPTABLE_OWNER_PID *)malloc(size);
    if (!tcpTable) return;

    result = GetExtendedTcpTable(tcpTable, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (result == NO_ERROR) {
        for (DWORD i = 0; i < tcpTable->dwNumEntries; ++i) {
            MIB_TCPROW_OWNER_PID *row = &tcpTable->table[i];
            if (row->dwState != MIB_TCP_STATE_ESTAB) continue;
            if (!isInternetRemoteAddress(ntohl(row->dwRemoteAddr))) continue;

            wchar_t processName[MAX_PATH] = L"Unknown";
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, row->dwOwningPid);
            if (proc) {
                DWORD len = MAX_PATH;
                if (!QueryFullProcessImageNameW(proc, 0, processName, &len)) {
                    GetModuleBaseNameW(proc, NULL, processName, MAX_PATH);
                }
                CloseHandle(proc);
            }

            char remoteStr[64] = "";
            struct in_addr addr;
            addr.S_un.S_addr = row->dwRemoteAddr;
            inet_ntop(AF_INET, &addr, remoteStr, sizeof(remoteStr));
            uint16_t remotePort = ntohs((uint16_t)row->dwRemotePort);

            addNetEvent(row->dwOwningPid, processName, remoteStr, remotePort);

            EnterCriticalSection(&g_lock);
            for (size_t j = 0; j < g_fileEventCount; ++j) {
                if (g_fileEvents[j].pid == row->dwOwningPid || g_fileEvents[j].pid == 0) {
                    printUploadMatch(&g_fileEvents[j], &g_netEvents[g_netEventCount - 1]);
                }
            }
            LeaveCriticalSection(&g_lock);
        }
    }

    free(tcpTable);
}

static DWORD WINAPI networkThread(LPVOID param) {
    UNREFERENCED_PARAMETER(param);
    while (InterlockedCompareExchange(&g_running, 1, 1)) {
        queryNetworkConnections();
        pruneOldEvents();
        Sleep(NETWORK_SCAN_INTERVAL_MS);
    }
    return 0;
}

static void handleFileNotify(FILE_NOTIFY_INFORMATION *info, const wchar_t *basePath) {
    wchar_t filename[MAX_PATH];
    int length = info->FileNameLength / sizeof(wchar_t);
    if (length <= 0 || length >= MAX_PATH) return;

    wcsncpy_s(filename, ARRAYSIZE(filename), info->FileName, length);
    filename[length] = L'\0';

    wchar_t fullPath[MAX_PATH];
    swprintf(fullPath, ARRAYSIZE(fullPath), L"%s\\%s", basePath, filename);

    if (info->Action == FILE_ACTION_ADDED ||
        info->Action == FILE_ACTION_MODIFIED ||
        info->Action == FILE_ACTION_RENAMED_NEW_NAME) {
        WIN32_FILE_ATTRIBUTE_DATA attr;
        if (GetFileAttributesExW(fullPath, GetFileExInfoStandard, &attr)) {
            uint64_t size = ((uint64_t)attr.nFileSizeHigh << 32) | attr.nFileSizeLow;
            if (!(attr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && size > 0) {
                addFileEvent(fullPath, size);
            }
        }
    }
}

static DWORD WINAPI fileMonitorThread(LPVOID param) {
    UNREFERENCED_PARAMETER(param);
    HANDLE dirHandle = CreateFileW(
        WATCH_ROOT,
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        NULL);

    if (dirHandle == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"Unable to open watch root %s (error %lu)\n", WATCH_ROOT, GetLastError());
        return 1;
    }

    const DWORD bufferSize = 64 * 1024;
    BYTE *buffer = (BYTE *)malloc(bufferSize);
    if (!buffer) {
        CloseHandle(dirHandle);
        return 1;
    }

    OVERLAPPED overlapped = {0};
    HANDLE events[2] = { CreateEvent(NULL, TRUE, FALSE, NULL), dirHandle };
    overlapped.hEvent = events[0];

    while (InterlockedCompareExchange(&g_running, 1, 1)) {
        DWORD bytesReturned = 0;
        if (!ReadDirectoryChangesW(
                dirHandle,
                buffer,
                bufferSize,
                TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                &bytesReturned,
                &overlapped,
                NULL)) {
            break;
        }

        DWORD waitStatus = WaitForSingleObject(events[0], 2000);
        if (waitStatus == WAIT_OBJECT_0) {
            if (!GetOverlappedResult(dirHandle, &overlapped, &bytesReturned, FALSE)) {
                break;
            }

            FILE_NOTIFY_INFORMATION *info = (FILE_NOTIFY_INFORMATION *)buffer;
            while (info) {
                handleFileNotify(info, WATCH_ROOT);
                if (info->NextEntryOffset == 0) break;
                info = (FILE_NOTIFY_INFORMATION *)((BYTE *)info + info->NextEntryOffset);
            }
            ResetEvent(events[0]);
        }
    }

    free(buffer);
    CloseHandle(events[0]);
    CloseHandle(dirHandle);
    return 0;
}

int main(void) {
    if (!SetConsoleCtrlHandler(consoleHandler, TRUE)) {
        fwprintf(stderr, L"Unable to install console handler\n");
        return 1;
    }

    InitializeCriticalSection(&g_lock);

    wprintf(L"Windows upload monitor started. Watching %s\n", WATCH_ROOT);
    wprintf(L"Press Ctrl+C to stop.\n");
    wprintf(L"------------------------------------------------------------\n");

    HANDLE threads[2];
    threads[0] = CreateThread(NULL, 0, fileMonitorThread, NULL, 0, NULL);
    threads[1] = CreateThread(NULL, 0, networkThread, NULL, 0, NULL);

    WaitForMultipleObjects(2, threads, TRUE, INFINITE);

    for (int i = 0; i < 2; ++i) {
        if (threads[i]) CloseHandle(threads[i]);
    }

    DeleteCriticalSection(&g_lock);
    wprintf(L"Monitor stopped.\n");
    return 0;
}
