



#pragma once

#include <windows.h>
#include <iostream>
#include <exception>
#include <io.h>
#include <strsafe.h>

#define THROWS(EXCEPTION)
#define INOUT

#define HEAP_SIZE_MAX_UNLIMITED 0

#define HEAP_SIZE_MAX    134'217'728  // 128 MiB
#define HEAP_SIZE_INIT       262'144  // 256 KiB
#define CHUNK_SIZE_INIT       32'768  //  32 KiB
#define CHUNK_SIZE_STEP       32'768  //  32 KiB

#define NONE 0



class Logger
{
private:
    HANDLE heap;

    WCHAR* messageBuffer;
    UINT32 messageBufferCapacity;

    WCHAR* logBuffer;
    UINT32 logBufferCapacity;

    WCHAR* logBufferPtr;
    UINT32 logBufferFreeCapacity;

public:
    Logger()
    {
        this->heap = HeapCreate(NONE, HEAP_SIZE_INIT, HEAP_SIZE_MAX_UNLIMITED);

        this->messageBuffer         = (WCHAR*) HeapAlloc(this->heap, NONE, CHUNK_SIZE_INIT);
        this->messageBufferCapacity = CHUNK_SIZE_INIT;

        this->logBuffer         = (WCHAR*) HeapAlloc(this->heap, NONE, CHUNK_SIZE_INIT);
        this->logBufferCapacity = CHUNK_SIZE_INIT;

        this->logBufferPtr          = this->logBuffer;
        this->logBufferFreeCapacity = this->logBufferCapacity;
    }

    ~Logger()
    {
        HeapFree(this->heap, 0, this->logBuffer);
        HeapFree(this->heap, 0, this->messageBuffer);

        HeapDestroy(this->heap);
    }

public:
    VOID log(IN CONST WCHAR* fmtStr, IN ...) THROWS(std::exception)
    {
        va_list args;
        va_start(args, fmtStr);

        this->log(fmtStr, args) THROWS(std::exception);

        va_end(args);
    }

    VOID log(IN CONST WCHAR* fmtStr, IN va_list args) THROWS(std::exception)
    {
        if (this->logBufferPtr == this->logBuffer)
        {
            while (*fmtStr == '\n') fmtStr++;
        }

        vswprintf(this->messageBuffer, this->messageBufferCapacity, fmtStr, args);

        CONST WCHAR* message       = this->messageBuffer;
        CONST UINT32 messageLength = lstrlenW(this->messageBuffer);
        CONST UINT32 messageSize   = (messageLength + 1) * sizeof(WCHAR);

        while (messageSize > this->logBufferFreeCapacity)
        {
            enlarge() THROWS(std::exception);
        }

        memcpy(this->logBufferPtr, message, messageSize);

        this->logBufferPtr          += messageLength;
        this->logBufferFreeCapacity -= messageSize;

        UINT32 fmtStrLastCharIndex = lstrlenW(fmtStr) - 1;
        if (fmtStr[fmtStrLastCharIndex] != L'\n' &&
            fmtStr[fmtStrLastCharIndex] != L' ')
        {
            this->log(L"\n") THROWS(std::exception);
        }
    }

    VOID logError(IN CONST WCHAR* fmtStr, IN ...) THROWS(std::exception)
    {
        va_list args;
        va_start(args, fmtStr);

        this->logError(fmtStr, args) THROWS(std::exception);

        va_end(args);
    }

    VOID logError(IN CONST WCHAR* fmtStr, IN va_list args) THROWS(std::exception)
    {
        this->log(fmtStr, args) THROWS(std::exception);

        UINT32 errorCode = GetLastError();

        this->log(L"   Error %d:  ", errorCode) THROWS(std::exception);

        CONST WCHAR* errorMsg = NULL;
        UINT32 errorMsgLength = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL,
            errorCode,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPWSTR) &errorMsg,
            0,
            NULL
        );
        if (errorMsg == NULL || errorMsgLength == 0)
        {
            errorMsg       = L"Unknown Error";
            errorMsgLength = 13;
        }

        UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

        while (errorMsgSize > this->logBufferFreeCapacity)
        {
            enlarge() THROWS(std::exception);
        }

        memcpy(this->logBufferPtr, errorMsg, errorMsgSize);

        this->logBufferPtr          += errorMsgLength;
        this->logBufferFreeCapacity -= errorMsgSize;

        LocalFree((VOID*) errorMsg);

        this->log(L"\n") THROWS(std::exception);
    }

    VOID writeToFile(IN CONST WCHAR* logFilePathName, IN BOOL overwrite) CONST THROWS(std::exception)
    {
        HANDLE logFile = CreateFileW(
            logFilePathName,                            // FileName
            GENERIC_WRITE,                              // DesiredAccess        Flags: GENERIC_READ, GENERIC_WRITE
            NONE,                                       // ShareMode            Flags: FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE
            NULL,                                       // SecurityAttributes
            overwrite ? CREATE_ALWAYS : CREATE_NEW,     // CreationDisposition  Flags: CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS, TRUNCATE_EXISTING
            FILE_ATTRIBUTE_NORMAL,                      // FlagsAndAttributes
            NULL);                                      // TemplateFile

        if (logFile == INVALID_HANDLE_VALUE)
        {
            UINT32 errorCode = GetLastError();

            CONST WCHAR* errorMsg = NULL;
            UINT32 errorMsgLength = FormatMessageW(
                FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                NULL,
                errorCode,
                MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                (LPWSTR) &errorMsg,
                0,
                NULL
            );
            if (errorMsg == NULL || errorMsgLength == 0)
            {
                errorMsg       = L"Unknown Error";
                errorMsgLength = 13;
            }

            UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

            CHAR exceptionFormatStr[] = "Could not create log file %ls (Error: 0x%08X) \n    %ls";
            UINT32 exceptionMsgSize = snprintf(NULL, 0, exceptionFormatStr, logFilePathName, errorCode, errorMsg) + sizeof(CHAR);
            CHAR* exceptionMsg = (CHAR*) alloca(exceptionMsgSize);
            snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, logFilePathName, errorCode, errorMsg);

            LocalFree((VOID*) errorMsg);

            throw std::exception(exceptionMsg);
        }

        this->writeToStream(logFile) THROWS(std::exception);

        CloseHandle(logFile);
    }

    VOID writeToStream(IN HANDLE stream) CONST THROWS(std::exception)
    {
        BOOL status = FALSE;

        INT32 size   = (INT32) (((BYTE*) this->logBufferPtr) - ((BYTE*) this->logBuffer));
        INT32 length = (INT32) (this->logBufferPtr - this->logBuffer);

        DWORD mode;
        if (GetConsoleMode(stream, &mode))
        {
            UINT32 wcharsWritten = 0;
            status = WriteConsoleW(stream, this->logBuffer, (DWORD) length, (DWORD*) &wcharsWritten, NULL);
            if (!status || wcharsWritten < length)
            {
                status = false;
            }
        }
        else
        {
            UINT32 bytesWritten = 0;
            status = WriteFile(stream, (VOID*) this->logBuffer, (DWORD) size, (DWORD*) &bytesWritten, NULL);
            if (!status || bytesWritten < size)
            {
                status = false;
            }
        }

        if (!status)
        {
            UINT32 errorCode = GetLastError();

            CONST WCHAR* errorMsg = NULL;
            UINT32 errorMsgLength = FormatMessageW(
                FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                NULL,
                errorCode,
                MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                (LPWSTR)&errorMsg,
                0,
                NULL
            );
            if (errorMsg == NULL || errorMsgLength == 0)
            {
                errorMsg = L"Unknown Error";
                errorMsgLength = 13;
            }

            UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

            CHAR exceptionFormatStr[] = "Could not write log messages (Error: 0x%08X) \n    %ls";
            UINT32 exceptionMsgSize = snprintf(NULL, 0, exceptionFormatStr, errorCode, errorMsg) + sizeof(CHAR);
            CHAR* exceptionMsg = (CHAR*) alloca(exceptionMsgSize);
            snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, errorCode, errorMsg);

            LocalFree((VOID*)errorMsg);

            throw std::exception(exceptionMsg);
        }

    }

private:
    VOID enlarge() THROWS(std::exception)
    {
        BYTE*  oldBuffer   = (BYTE*) this->logBuffer;
        UINT32 oldCapacity = this->logBufferCapacity;
        UINT32 newCapacity = oldCapacity + CHUNK_SIZE_STEP;

        BYTE*  oldPtr          = (BYTE*) this->logBufferPtr;
        UINT32 oldFreeCapacity = this->logBufferFreeCapacity;
        UINT32 newFreeCapacity = logBufferFreeCapacity + CHUNK_SIZE_STEP;

        UINT32 offset = ((UINT64) oldPtr) - ((UINT64) oldBuffer);

        BYTE* newBuffer = (BYTE*) HeapReAlloc(this->heap, NONE, oldBuffer, newCapacity);
        if (newBuffer == NULL)
        {
            throw std::exception("log message heap buffer too small");
        }

        BYTE* newPtr    = newBuffer + offset;

        this->logBuffer             = (WCHAR*) newBuffer;
        this->logBufferCapacity     = newCapacity;
        this->logBufferPtr          = (WCHAR*) newPtr;
        this->logBufferFreeCapacity = newFreeCapacity;
    }
};



enum TimeFormat : UINT8
{
    TIME_FORMAT_TIMESTAMP_WIN  = 0,  // TIMESTAMP_WIN  = 0
    TIME_FORMAT_TIMESTAMP_UNIX = 1,  // TIMESTAMP_UNIX = 1
    TIME_FORMAT_RFC3339        = 2,  // RFC3339        = 2

    __TIME_FORMAT_MAX
};

static CONST UINT8 TIME_FORMAT_STR_MAP_MAX = __TIME_FORMAT_MAX;
static CONST CHAR* TIME_FORMAT_STR_MAP[__TIME_FORMAT_MAX] =
{
    "TIMESTAMP_WIN",       // TIMESTAMP_WIN  = 0
    "TIMESTAMP_UNIX",      // TIMESTAMP_UNIX = 1
    "RFC3339"              // RFC3339        = 2
};

static CONST UINT8  TIME_FORMAT_WSTR_MAP_MAX = __TIME_FORMAT_MAX;
static CONST WCHAR* TIME_FORMAT_WSTR_MAP[__TIME_FORMAT_MAX] =
{
    L"TIMESTAMP_WIN",      // TIMESTAMP_WIN  = 0
    L"TIMESTAMP_UNIX",     // TIMESTAMP_UNIX = 1
    L"RFC3339"             // RFC3339        = 2
};

extern TimeFormat globalLogTimeFormat;

inline UINT64 getUnixMicrosecondTimestampFromWinTimestamp(IN UINT64 winTimestamp)
{
    // Windows Timestamp FILETIME (100 ns) --> UNIX Timestamp (1 �s)
    UINT64 winTimestampInMicroseconds = winTimestamp / 10;

    // Epoche from 01.01.1601 0:00:00 UTC (Windows Timestamp)
    //        to   01.01.1970 0:00:00 UTC (UNIX Timestamp)
    UINT64 unixTimestamp = winTimestampInMicroseconds - 11644473600000000ULL;

    return unixTimestamp;
}

inline VOID unixMicrosecondTimestampToRFC3339WString(UINT64 unixMicrosecondTimestamp, OUT WCHAR* buffer, IN UINT8 bufferSize) THROWS(std::exception)
{
    // sizeof( L"YYYY-MM-DDTHH:MM:SS.ffffffZ" + L'\0' )  =  31 wchars  =  62 bytes
    if (buffer == NULL || bufferSize < 62)
        throw std::exception("Could not convert UNIX timestamp to RFC3330 string: string buffer too small.");

    UINT64 sec  = unixMicrosecondTimestamp / 1000000ULL;
    UINT32 usec = unixMicrosecondTimestamp % 1000000ULL;

    struct tm datetime;

    errno_t status = gmtime_s(&datetime, ((CONST INT64*) &sec));
    if (status != 0)
        throw std::exception("Could not convert UNIX timestamp to RFC3330 string: invalid timestamp.");

    wsprintfW(buffer,
              L"%04d-%02d-%02dT%02d:%02d:%02d.%06uZ",
              datetime.tm_year + 1900,
              datetime.tm_mon + 1,
              datetime.tm_mday,
              datetime.tm_hour,
              datetime.tm_min,
              datetime.tm_sec,
              usec);
}

inline VOID winTimestampToRFC3339WString(IN CONST UINT64 winTimestamp, OUT WCHAR* buffer, IN UINT8 bufferSize) THROWS(std::exception)
{
    // sizeof( L"YYYY-MM-DDTHH:MM:SS.ffffffZ" + L'\0' )  =  31 wchars  =  62 bytes
    if (buffer == NULL || bufferSize < 62)
        throw std::exception("Could not convert Windows timestamp to RFC3330 string: string buffer too small.");

    UINT32 usec = (winTimestamp / 10ULL) % 1000000ULL;

    SYSTEMTIME datetime;

    BOOL status = FileTimeToSystemTime((CONST FILETIME*) &winTimestamp, &datetime);
    if (!status)
        throw std::exception("Could not convert Windows timestamp to RFC3330 string: invalid timestamp.");

    // RFC3339 formatieren: YYYY-MM-DDTHH:MM:SSZ
    wsprintfW(buffer,
              L"%04u-%02u-%02uT%02u:%02u:%02u.%06uZ",
              datetime.wYear,
              datetime.wMonth,
              datetime.wDay,
              datetime.wHour,
              datetime.wMinute,
              datetime.wSecond,
              usec);
}

inline VOID adjustTimeFormat(INOUT UINT64& timestampBefore, OUT WCHAR* timestampBeforeStr, IN UINT8 timestampBeforeStrSize,
                             INOUT UINT64& timestampAfter,  OUT WCHAR* timestampAfterStr,  IN UINT8 timestampAfterStrSize)
                             THROWS(std::exception)
{
    if (globalLogTimeFormat == TIME_FORMAT_TIMESTAMP_WIN)
    {
        StringCbPrintfW(timestampBeforeStr, timestampBeforeStrSize, L"%llu", timestampBefore);
        StringCbPrintfW(timestampAfterStr,  timestampAfterStrSize,  L"%llu", timestampAfter);
    }
    else if (globalLogTimeFormat == TIME_FORMAT_TIMESTAMP_UNIX)
    {
        timestampBefore = getUnixMicrosecondTimestampFromWinTimestamp(timestampBefore);
        timestampAfter  = getUnixMicrosecondTimestampFromWinTimestamp(timestampAfter);
        StringCbPrintfW(timestampBeforeStr, timestampBeforeStrSize, L"%llu", timestampBefore);
        StringCbPrintfW(timestampAfterStr,  timestampAfterStrSize,  L"%llu", timestampAfter);
    }
    else if (globalLogTimeFormat == TIME_FORMAT_RFC3339)
    {
        winTimestampToRFC3339WString(timestampBefore, timestampBeforeStr, timestampBeforeStrSize) THROWS(std::exception);
        winTimestampToRFC3339WString(timestampAfter,  timestampAfterStr,  timestampAfterStrSize)  THROWS(std::exception);
    }
    else
    {
        throw std::exception("Invalid time format");
    }
}



inline UINT16 getEscapedStringLength(IN CONST WCHAR* str)
{
    UINT8  backslashCount = 0;
    UINT16 length = 0;
    while (str[length] != L'\0')
    {
        if (str[length] == L'\\')
            backslashCount++;
        length++;
    }
    return length + backslashCount;
}

inline VOID getEscapedString(IN CONST WCHAR* str, OUT WCHAR* escapedStr)
{
    UINT16 srcIndex  = 0;
    UINT16 destIndex = 0;
    while (str[srcIndex] != L'\0')
    {
        if (str[srcIndex] == L'\\')
        {
            escapedStr[destIndex] = L'\\';
            destIndex++;
        }
        escapedStr[destIndex] = str[srcIndex];
        destIndex++;
        srcIndex++;
    }
    escapedStr[destIndex] = L'\0';
}



extern Logger logger;
extern Logger eventLogger;

extern UINT32 logIndex;
extern UINT32 eventLogIndex;

inline UINT32 getNextLogIndex()
{
    logIndex++;
    return logIndex;
}

inline UINT32 getNextEventLogIndex()
{
    eventLogIndex++;
    return eventLogIndex;
}

