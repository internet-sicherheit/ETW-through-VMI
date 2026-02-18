



#include "regaccess.h"

#include <iostream>

#include "logger.h"
#include "etwprovider.h"



#include <map>

std::map<HKEY, CONST WCHAR*> regKeyHandleFullPathNameMap;

static VOID mapRegKeyFullPathName(IN HKEY hKey, IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName)
{
    WCHAR* regKeyFullPathNameStored = (WCHAR*)malloc((lstrlenW(regKeyPathName) + 1 + lstrlenW(getRootRegKeyWStr(rootRegKey)) + 1) * sizeof(WCHAR));
    WCHAR* regKeyFullPathNameStoredPtr = regKeyFullPathNameStored;
    regKeyFullPathNameStoredPtr += wsprintfW(regKeyFullPathNameStoredPtr, L"%ls", getRootRegKeyWStr(rootRegKey));
    regKeyFullPathNameStoredPtr += wsprintfW(regKeyFullPathNameStoredPtr, L"\\");
    regKeyFullPathNameStoredPtr += wsprintfW(regKeyFullPathNameStoredPtr, L"%ls", regKeyPathName);
    regKeyHandleFullPathNameMap[hKey] = regKeyFullPathNameStored;
}

static VOID unmapRegKeyFullPathName(IN HKEY hKey)
{
    CONST WCHAR* regKeyFullPathNameStored = regKeyHandleFullPathNameMap.at(hKey);
    regKeyHandleFullPathNameMap.erase(hKey);

    free((VOID*)regKeyFullPathNameStored);
}

static CONST WCHAR* getRegKeyFullPathName(IN HKEY hKey)
{
    return regKeyHandleFullPathNameMap.at(hKey);
}



#define ETW_EVENT_ID_CREATE_KEY        1
#define ETW_EVENT_ID_DELETE_KEY        3
#define ETW_EVENT_ID_OPEN_KEY          2
#define ETW_EVENT_ID_CLOSE_KEY        13
#define ETW_EVENT_ID_QUERY_KEY         4
#define ETW_EVENT_ID_SET_VALUE_KEY     5
#define ETW_EVENT_ID_QUERY_VALUE_KEY   7
#define ETW_EVENT_ID_DELETE_VALUE_KEY  6



static VOID logPossibleEvent(IN CONST WCHAR* timestampBeforeStr, IN CONST WCHAR* timestampAfterStr, IN CONST WCHAR* actionType,
                             IN UINT16 eventTypeID, IN CONST WCHAR* eventTypeName, IN BOOL optional,
                             IN CONST WCHAR* eventAttribute1Name = NULL, IN CONST WCHAR* eventAttribute1Value1 = NULL, IN CONST WCHAR* eventAttribute1Value2 = NULL,
                             IN BOOL eventAttribute1Missing = FALSE,
                             IN CONST WCHAR* eventAttribute2Name = NULL, IN CONST WCHAR* eventAttribute2Value1 = NULL, IN CONST WCHAR* eventAttribute2Value2 = NULL,
                             IN BOOL eventAttribute2Missing = FALSE)
                             THROWS(std::exception)
{
    if (eventAttribute1Name != NULL && eventAttribute2Name != NULL)
    {
        WCHAR* eventAttribute1Value1Escaped = NULL;
        WCHAR* eventAttribute1Value2Escaped = NULL;
        WCHAR* eventAttribute2Value1Escaped = NULL;
        WCHAR* eventAttribute2Value2Escaped = NULL;

        if (eventAttribute1Value1 != NULL)
        {
            eventAttribute1Value1Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute1Value1) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute1Value1, eventAttribute1Value1Escaped);
        }
        if (eventAttribute1Value2 != NULL)
        {
            eventAttribute1Value2Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute1Value2) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute1Value2, eventAttribute1Value2Escaped);
        }
        if (eventAttribute2Value1 != NULL)
        {
            eventAttribute2Value1Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute2Value1) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute2Value1, eventAttribute2Value1Escaped);
        }
        if (eventAttribute2Value2 != NULL)
        {
            eventAttribute2Value2Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute2Value2) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute2Value2, eventAttribute2Value2Escaped);
        }

        eventLogger.log(
            L"{"
                L"\"Index\": %d, "
                L"\"PID\": %lu, "
                L"\"TID\": %lu, "
                L"\"TimeWindow\": {"
                    L"\"From\": \"%ls\", "
                    L"\"To\": \"%ls\""
                L"}, "
                L"\"ActionIndex\": %d, "
                L"\"ActionType\": \"%ls\", "
                L"\"ProviderClassGUID\": \"70eb4f03-c1de-4f73-a051-33d13d5413bd\", "
                L"\"ProviderClassName\": \"Microsoft-Windows-Kernel-Registry\", "
                L"\"EventTypeID\": %d, "
                L"\"EventTypeName\": \"%ls\", "
                L"\"Optional\": %ls, "
                L"\"Payload\": {"
                    L"\"%ls\": \"%ls%ls%ls%ls\", "
                    L"\"%ls\": \"%ls%ls%ls%ls\""
                L"}"
            L"}",
            getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
            logIndex, actionType,
            eventTypeID, eventTypeName, optional ? L"true" : L"false",
            eventAttribute1Name, eventAttribute1Value1 != NULL ? eventAttribute1Value1Escaped : L"",
                                 eventAttribute1Value2 != NULL ? L"\\\\" : L"",
                                 eventAttribute1Value2 != NULL ? eventAttribute1Value2Escaped : L"",
                                 eventAttribute1Missing ? L" (missing)" : L"",
            eventAttribute2Name, eventAttribute2Value1 != NULL ? eventAttribute2Value1Escaped : L"",
                                 eventAttribute2Value2 != NULL ? L"\\\\" : L"",
                                 eventAttribute2Value2 != NULL ? eventAttribute2Value2Escaped : L"",
                                 eventAttribute2Missing ? L" (missing)" : L"")
            THROWS(std::exception);
    }
    else if (eventAttribute1Name != NULL)
    {
        WCHAR* eventAttribute1Value1Escaped = NULL;
        WCHAR* eventAttribute1Value2Escaped = NULL;

        if (eventAttribute1Value1)
        {
            eventAttribute1Value1Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute1Value1) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute1Value1, eventAttribute1Value1Escaped);
        }
        if (eventAttribute1Value2)
        {
            eventAttribute1Value2Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttribute1Value2) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttribute1Value2, eventAttribute1Value2Escaped);
        }

        eventLogger.log(
            L"{"
                L"\"Index\": %d, "
                L"\"PID\": %lu, "
                L"\"TID\": %lu, "
                L"\"TimeWindow\": {"
                    L"\"From\": \"%ls\", "
                    L"\"To\": \"%ls\""
                L"}, "
                L"\"ActionIndex\": %d, "
                L"\"ActionType\": \"%ls\", "
                L"\"ProviderClassGUID\": \"70eb4f03-c1de-4f73-a051-33d13d5413bd\", "
                L"\"ProviderClassName\": \"Microsoft-Windows-Kernel-Registry\", "
                L"\"EventTypeID\": %d, "
                L"\"EventTypeName\": \"%ls\", "
                L"\"Optional\": %ls, "
                L"\"Payload\": {"
                    L"\"%ls\": \"%ls%ls%ls%ls\""
                L"}"
            L"}",
            getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
            logIndex, actionType,
            eventTypeID, eventTypeName, optional ? L"true" : L"false",
            eventAttribute1Name, eventAttribute1Value1 != NULL ? eventAttribute1Value1Escaped : L"",
                                 eventAttribute1Value2 != NULL ? L"\\\\" : L"",
                                 eventAttribute1Value2 != NULL ? eventAttribute1Value2Escaped : L"",
                                 eventAttribute1Missing ? L" (missing)" : L"")
            THROWS(std::exception);
    }
    else
    {
        eventLogger.log(
            L"{"
                L"\"Index\": %d, "
                L"\"PID\": %lu, "
                L"\"TID\": %lu, "
                L"\"TimeWindow\": {"
                    L"\"From\": \"%ls\", "
                    L"\"To\": \"%ls\""
                L"}, "
                L"\"ActionIndex\": %d, "
                L"\"ActionType\": \"%ls\", "
                L"\"ProviderClassGUID\": \"70eb4f03-c1de-4f73-a051-33d13d5413bd\", "
                L"\"ProviderClassName\": \"Microsoft-Windows-Kernel-Registry\", "
                L"\"EventTypeID\": %d, "
                L"\"EventTypeName\": \"%ls\", "
                L"\"Optional\": %ls"
            L"}",
            getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
            logIndex, actionType,
            eventTypeID, eventTypeName, optional ? L"true" : L"false")
            THROWS(std::exception);
    }
}



BOOL createRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, OUT HKEY* hKey) THROWS(std::exception)
{
    // ( task_0OpenKey )
    //
    // task_0QueryKey     KeyName:  ("HKEY_LOCAL_USER")
    // task_0CreateKey    BaseName: ("HKEY_LOCAL_USER")    RelativeName: "Software\\XXX\\EtwStim1_0000"
    //
    // ( task_0QueryKey )
    // ( task_0CreateKey )
    // ( task_0QueryKey )
    // ( task_0CreateKey )
    // ( task_0CloseKey )
    // ( task_0QueryKey )
    // ( task_0CreateKey )
    // ( task_0CloseKey )
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    DWORD disposition = 0;
    REGSAM securityAccessMask = KEY_WRITE | KEY_READ;

    etwProvider.signalActionStart(logIndex + 1, L"CreateRegKey", L"create new registry key / open new registry key",
                                  L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegCreateKeyExW(rootRegKey, regKeyPathName, NONE, NULL, REG_OPTION_NON_VOLATILE, securityAccessMask, NULL, hKey, &disposition);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS || *hKey == INVALID_HANDLE_VALUE)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] create new registry key / open new registry key   %3u: %ls\\%ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hKey, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                        THROWS(std::exception);
        return FALSE;
    }

    if (disposition == REG_CREATED_NEW_KEY)
    {
        logger.log(L"%5u   %ls to %ls   [   OK   ] create new registry key / open new registry key   %3u: %ls\\%ls",
                   getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hKey, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                   THROWS(std::exception);
    }
    else if (disposition == REG_OPENED_EXISTING_KEY)
    {
        logger.log(L"%5u   %ls to %ls   [   OK   ] create new registry key / open new registry key   %3u: %S\\%S",
                   getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hKey, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                   THROWS(std::exception);
    }

    UINT8  baseKeyPathNameLength = wcslen(regKeyPathName) + 1;
    UINT8  baseKeyPathNameSize   = baseKeyPathNameLength * sizeof(WCHAR);
    WCHAR* baseKeyPathName       = (WCHAR*) alloca(baseKeyPathNameSize);
    memcpy(baseKeyPathName, regKeyPathName, baseKeyPathNameSize);
    WCHAR* baseKeyPathNamePtr    = baseKeyPathName + baseKeyPathNameLength;
    while (*baseKeyPathNamePtr != L'\\' && baseKeyPathNamePtr > baseKeyPathName) baseKeyPathNamePtr--;
    *baseKeyPathNamePtr = L'\0';

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_QUERY_KEY,  L"OpenKey",   TRUE,  L"KeyName",      getRootRegKeyWStr(rootRegKey), L"", TRUE)  THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_QUERY_KEY,  L"QueryKey",  FALSE, L"KeyName",      getRootRegKeyWStr(rootRegKey), L"", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CREATE_KEY, L"CreateKey", FALSE, L"BaseName",     getRootRegKeyWStr(rootRegKey), L"", TRUE,
                                                                                                                           L"RelativeName", regKeyPathName,                L"", FALSE) THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_QUERY_KEY,  L"QueryKey",  TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CREATE_KEY, L"CreateKey", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_QUERY_KEY,  L"QueryKey",  TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CREATE_KEY, L"CreateKey", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CLOSE_KEY,  L"CloseKey",  TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_QUERY_KEY,  L"QueryKey",  TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CREATE_KEY, L"CreateKey", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateRegKey", ETW_EVENT_ID_CLOSE_KEY,  L"CloseKey",  TRUE)  THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"CreateRegKey", L"create new registry key / open new registry key",
                                L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                THROWS(std::exception);

    mapRegKeyFullPathName(*hKey, rootRegKey, regKeyPathName);
    return TRUE;
}


BOOL deleteRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, IN BOOL recursive) THROWS(std::exception)
{
    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    if (recursive)
    {
        etwProvider.signalActionStart(logIndex + 1, L"DeleteRegKey", L"delete existing registry key",
                                      L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                      THROWS(std::exception);

        GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

        /* RegDeleteTree is available since Windows Vista / Server 2008 */
        status = RegDeleteTreeW(rootRegKey, regKeyPathName);

        GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

        adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                         timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                         THROWS(std::exception);

        if (status != ERROR_SUCCESS)
        {
            logger.logError(L"%5u   %ls to %ls   [ FAILED ] delete existing registry key (recursive)          %ls\\%ls",
                            getNextLogIndex(), timestampBeforeStr, timestampAfterStr, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                            THROWS(std::exception);
            return FALSE;
        }

        logger.log(L"%5u   %ls to %ls   [   OK   ] delete existing registry key (recursive)          %ls\\%ls",
                   getNextLogIndex(), timestampBeforeStr, timestampAfterStr, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                   THROWS(std::exception);

        // ETW reporting

        etwProvider.signalActionEnd(logIndex, L"DeleteRegKey", L"delete existing registry key",
                                    L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                    THROWS(std::exception);
    }
    else
    {
        // task_0QueryKey     KeyName:  ("HKEY_LOCAL_USER")
        // task_0OpenKey      BaseName: ("HKEY_LOCAL_USER")                                       RelativeName: "Software\\XXX\\EtwStim2_0000"
        //
        // task_0DeleteKey    KeyName:  ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim2_0000")
        //
        // task_0CloseKey     KeyName:  ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim2_0000")
        //
        // determined on Windows 10 Pro 22H2 Build 19045.2006

        etwProvider.signalActionStart(logIndex + 1, L"DeleteRegKey", L"delete existing registry key",
                                      L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                      THROWS(std::exception);

        GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

        status = RegDeleteKeyW(rootRegKey, regKeyPathName);

        GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

        adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                         timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                         THROWS(std::exception);

        if (status != ERROR_SUCCESS)
        {
            logger.logError(L"%5u   %ls to %ls   [ FAILED ] delete existing registry key                      %ls\\%ls",
                            getNextLogIndex(), timestampBeforeStr, timestampAfterStr, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                            THROWS(std::exception);
            return FALSE;
        }

        logger.log(L"%5u   %ls to %ls   [   OK   ] delete existing registry key                      %ls\\%ls",
                   getNextLogIndex(), timestampBeforeStr, timestampAfterStr, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                   THROWS(std::exception);

        UINT8  baseKeyPathNameLength = wcslen(regKeyPathName) + 1;
        UINT8  baseKeyPathNameSize   = baseKeyPathNameLength * sizeof(WCHAR);
        WCHAR* baseKeyPathName       = (WCHAR*) alloca(baseKeyPathNameSize);
        memcpy(baseKeyPathName, regKeyPathName, baseKeyPathNameSize);
        WCHAR* baseKeyPathNamePtr    = baseKeyPathName + baseKeyPathNameLength;
        while (*baseKeyPathNamePtr != L'\\' && baseKeyPathNamePtr > baseKeyPathName) baseKeyPathNamePtr--;
        *baseKeyPathNamePtr = L'\0';

        logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteRegKey", ETW_EVENT_ID_QUERY_KEY,  L"QueryKey",  FALSE, L"KeyName",      getRootRegKeyWStr(rootRegKey), L"",            TRUE)  THROWS(std:exception);
        logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteRegKey", ETW_EVENT_ID_OPEN_KEY,   L"OpenKey",   FALSE, L"BaseName",     getRootRegKeyWStr(rootRegKey), L"",            TRUE,
                                                                                                                               L"RelativeName", regKeyPathName,                L"",            FALSE) THROWS(std:exception);
        logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteRegKey", ETW_EVENT_ID_DELETE_KEY, L"DeleteKey", FALSE, L"KeyName",      getRootRegKeyWStr(rootRegKey), regKeyPathName, TRUE)  THROWS(std:exception);
        logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteRegKey", ETW_EVENT_ID_CLOSE_KEY,  L"CloseKey",  FALSE, L"CloseKey",     getRootRegKeyWStr(rootRegKey), regKeyPathName, TRUE)  THROWS(std:exception);

        etwProvider.signalActionEnd(logIndex, L"DeleteRegKey", L"delete existing registry key",
                                    L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                    THROWS(std::exception);
    }
    return TRUE;
}


BOOL renameRegKey(IN HKEY hKey, IN CONST WCHAR* regKeyPathName, IN CONST WCHAR* newRegKeyName) THROWS(std::exception)
{
    // task_0QueryKey    KeyName:  "HKEY_LOCAL_USER\\Software\\XXX"
    // task_0OpenKey     BaseName: "HKEY_LOCAL_USER\\Software\\XXX"                     RelativeName: "EtwStim1_0002"
    // task_0CloseKey    KeyName:  ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0002")
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"RenameRegKey", L"rename existing registry key",
                                  L"RegKeyPathName", getRegKeyFullPathName(hKey), L"RegKeyName", regKeyPathName, L"NewRegKeyName", newRegKeyName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    /* RegRenameKey is available since Windows 10, Version 1709 */
    status = RegRenameKey(hKey, regKeyPathName, newRegKeyName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] rename existing registry key                      %3u: %ls\\ %ls -> %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regKeyPathName, newRegKeyName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] rename existing registry key                      %3u: %ls\\ %ls -> %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regKeyPathName, newRegKeyName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameRegKey", ETW_EVENT_ID_QUERY_KEY, L"QueryKey", FALSE, L"KeyName",      getRegKeyFullPathName(hKey), L"",            FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameRegKey", ETW_EVENT_ID_OPEN_KEY,  L"OpenKey",  FALSE, L"BaseName",     getRegKeyFullPathName(hKey), L"",            FALSE,
                                                                                                                         L"RelativeName", regKeyPathName,              L"",            FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameRegKey", ETW_EVENT_ID_CLOSE_KEY, L"CloseKey", FALSE, L"KeyName",      getRegKeyFullPathName(hKey), regKeyPathName, TRUE)  THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"RenameRegKey", L"rename existing registry key",
                                L"RegKeyPathName", getRegKeyFullPathName(hKey), L"RegKeyName", regKeyPathName, L"NewRegKeyName", newRegKeyName)
                                THROWS(std::exception);

    return TRUE;
}


BOOL openRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, OUT HKEY* hKey) THROWS(std::exception)
{
    // task_0QueryKey    KeyName:  ("HKEY_LOCAL_USER")
    // task_0OpenKey     BaseName: ("HKEY_LOCAL_USER")    RelativeName: "Software\\XXX\\EtwStim1_0000"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    REGSAM securityAccessMask = KEY_WRITE | KEY_READ;

    etwProvider.signalActionStart(logIndex + 1, L"OpenRegKey", L"open existing registry key",
                                  L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegOpenKeyExW(rootRegKey, regKeyPathName, NONE, securityAccessMask, hKey);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS || *hKey == INVALID_HANDLE_VALUE)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] open existing registry key                        %3u: %ls\\%ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hKey, getRootRegKeyWStr(rootRegKey), regKeyPathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] open existing registry key                        %3u: %ls\\%ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hKey, getRootRegKeyWStr(rootRegKey), regKeyPathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenRegKey", ETW_EVENT_ID_QUERY_KEY, L"QueryKey", FALSE, L"KeyName",      getRootRegKeyWStr(rootRegKey), L"", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenRegKey", ETW_EVENT_ID_OPEN_KEY,  L"OpenKey",  FALSE, L"BaseName",     getRootRegKeyWStr(rootRegKey), L"", FALSE,
                                                                                                                       L"RelativeName", regKeyPathName,                L"", TRUE)  THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"OpenRegKey", L"open existing registry key",
                                L"RootRegKey", getRootRegKeyWStr(rootRegKey), L"RegKeyPathName", regKeyPathName)
                                THROWS(std::exception);

    mapRegKeyFullPathName(*hKey, rootRegKey, regKeyPathName);
    return TRUE;
}


BOOL closeRegKey(IN HKEY hKey) THROWS(std::exception)
{
    // task_0CloseKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"CloseRegKey", L"close opened registry key",
                                  L"RegKeyPathName", getRegKeyFullPathName(hKey))
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegCloseKey(hKey);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] close opened registry key                         %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey))
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] close opened registry key                         %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey))
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CloseRegKey", ETW_EVENT_ID_CLOSE_KEY, L"CloseKey", FALSE, L"KeyName", getRegKeyFullPathName(hKey), L"", TRUE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"CloseRegKey", L"close opened registry key",
                                L"RegKeyPathName", getRegKeyFullPathName(hKey))
                                THROWS(std::exception);

    unmapRegKeyFullPathName(hKey);
    return TRUE;
}




BOOL setStrRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, IN CONST WCHAR* value) THROWS(std::exception)
{
    // task_0SetValueKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")    ValueName: "stimStrVal0000"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    DWORD dataSize = (DWORD) ((wcslen(value) + 1) * sizeof(WCHAR));

    etwProvider.signalActionStart(logIndex + 1, L"SetStrRegVal", L"set string registry value",
                                  L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegSetValueExW(hKey, regValName, NONE, REG_SZ, (CONST BYTE*) value, dataSize);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] set string registry value                         %3u: %ls\\ %16ls : REG_SZ     :=  \"%ls\"",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, value)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] set string registry value                         %3u: %ls\\ %16ls : REG_SZ     :=  \"%ls\"",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, value)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"SetStrRegVal", ETW_EVENT_ID_SET_VALUE_KEY, L"SetValueKey", FALSE, L"KeyName",   getRegKeyFullPathName(hKey), L"", TRUE,
                                                                                                                                L"ValueName", regValName,                  L"", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"SetStrRegVal", L"set string registry value",
                                L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                THROWS(std::exception);

    return TRUE;
}


BOOL setDwRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, IN DWORD value) THROWS(std::exception)
{
    // task_0SetValueKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")    ValueName: "stimDwVal0000"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"SetDwRegVal", L"set DWORD registry value",
                                  L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegSetValueExW(hKey, regValName, NONE, REG_DWORD, (CONST BYTE*) &value, sizeof(DWORD));

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] set DWORD registry value                         %3u: %16ls\\ %ls : REG_DWORD  :=  %08X",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, value)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] set DWORD registry value                         %3u: %ls\\ %16ls : REG_DWORD  :=  %08X",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, value)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"SetDwRegVal", ETW_EVENT_ID_SET_VALUE_KEY, L"SetValueKey", FALSE, L"KeyName",   getRegKeyFullPathName(hKey), L"", TRUE,
                                                                                                                               L"ValueName", regValName,                  L"", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"SetDwRegVal", L"set DWORD registry value",
                                L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                THROWS(std::exception);

    return TRUE;
}


BOOL getStrRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, OUT WCHAR* valueBuffer, IN UINT32 valueBufferSize) THROWS(std::exception)
{
    // task_0QueryValueKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")    ValueName: "stimStrVal0000"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"GetStrRegVal", L"get string registry value",
                                  L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    DWORD  type;
    UINT32 readBytes = valueBufferSize;
    status = RegGetValueW(hKey, NULL, regValName, RRF_RT_REG_SZ, &type, (BYTE*) valueBuffer, (DWORD*) &readBytes);
    valueBuffer[readBytes - 1] = L'\0';

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS || type != REG_SZ) {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] get string registry value                         %3u: %ls\\ %16ls : REG_STR    =  \"%ls\"",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, valueBuffer)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] get string registry value                         %3u: %ls\\ %16ls : REG_STR    =  \"%ls\"",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, valueBuffer)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"GetStrRegVal", ETW_EVENT_ID_QUERY_VALUE_KEY, L"QueryValueKey", FALSE, L"KeyName",   getRegKeyFullPathName(hKey), L"", TRUE,
                                                                                                                                    L"ValueName", regValName,                  L"", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"GetStrRegVal", L"get string registry value",
                                L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                THROWS(std::exception);

    return TRUE;
}


BOOL getDwRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, OUT DWORD* value) THROWS(std::exception)
{
    // task_0QueryValueKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")    ValueName: "stimStrVal0000"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"GetDwRegVal", L"get DWORD registry value",
                                  L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    DWORD  type;
    UINT32 readBytes = sizeof(DWORD);
    status = RegGetValueW(hKey, NULL, regValName, RRF_RT_REG_DWORD, &type, (BYTE*) value, (DWORD*) &readBytes);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS || type != REG_DWORD) {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] get DWORD registry value                         %3u: %ls\\ %16ls : REG_DWORD  =  %08X",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, *value)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] get DWORD registry value                         %3u: %ls\\ %16ls : REG_DWORD  =  %08X",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName, *value)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"GetDwRegVal", ETW_EVENT_ID_QUERY_VALUE_KEY, L"QueryValueKey", FALSE, L"KeyName",   getRegKeyFullPathName(hKey), L"", TRUE,
                                                                                                                                   L"ValueName", regValName,                  L"", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"GetDwRegVal", L"get DWORD registry value",
                                L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                THROWS(std::exception);

    return TRUE;
}


BOOL deleteRegVal(IN HKEY hKey, IN CONST WCHAR* regValName) THROWS(std::exception)
{
    // task_0DeleteValueKey    KeyName: ("HKEY_LOCAL_USER\\Software\\XXX\\EtwStim1_0000")    ValueName: "stimStrVal0000"

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    LSTATUS status;

    etwProvider.signalActionStart(logIndex + 1, L"DeleteRegVal", L"delete registry value",
                                  L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                  THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RegDeleteValueW(hKey, regValName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (status != ERROR_SUCCESS)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] delete registry value                             %3u: %ls\\ %16ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] delete registry value                             %3u: %ls\\ %16ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hKey, getRegKeyFullPathName(hKey), regValName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteRegVal", ETW_EVENT_ID_DELETE_VALUE_KEY, L"DeleteValueKey", FALSE, L"KeyName",   getRegKeyFullPathName(hKey), L"", TRUE,
                                                                                                                                      L"ValueName", regValName,                  L"", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"DeleteRegVal", L"delete registry value",
                                L"RegKeyPathNme", getRegKeyFullPathName(hKey), L"RegValueName", regValName)
                                THROWS(std::exception);

    return TRUE;
}
