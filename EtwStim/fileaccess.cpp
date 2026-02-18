



#include "fileaccess.h"

#include <shlwapi.h>
#include <iostream>

#include "logger.h"
#include "etwprovider.h"



#include <map>

std::map<HANDLE, CONST WCHAR*> fileHandleNameMap;

static VOID mapFilePathName(IN HANDLE hFile, IN CONST WCHAR* filePathName)
{
    WCHAR* filePathNameStored = (WCHAR*) malloc((lstrlenW(filePathName) + 1) * sizeof(WCHAR));
    lstrcpyW(filePathNameStored, filePathName);
    fileHandleNameMap[hFile] = filePathNameStored;
}

static VOID unmapFilePathName(IN HANDLE hFile)
{
    CONST WCHAR* filePathNameStored = fileHandleNameMap.at(hFile);
    fileHandleNameMap.erase(hFile);

    free((VOID*) filePathNameStored);
}

static CONST WCHAR* getFilePathName(IN HANDLE hFile)
{
    return fileHandleNameMap.at(hFile);
}



#define ETW_EVENT_ID_NAME_CREATE          10
#define ETW_EVENT_ID_NAME_DELETE          11
#define ETW_EVENT_ID_CREATE_V1            12
#define ETW_EVENT_ID_CLEANUP_V1           13
#define ETW_EVENT_ID_CLOSE_V1             14
#define ETW_EVENT_ID_READ_V1              15
#define ETW_EVENT_ID_WRITE_V1             16
#define ETW_EVENT_ID_SET_DELETE_V1        18
#define ETW_EVENT_ID_RENAME_V1            19
#define ETW_EVENT_ID_QUERY_INFORMATION_V1 22
#define ETW_EVENT_ID_FSCTL_V1             23
#define ETW_EVENT_ID_OPERATION_END        24
#define ETW_EVENT_ID_DELETE_PATH_V1       26
#define ETW_EVENT_ID_RENAME_PATH_V1       27
#define ETW_EVENT_ID_CREATE_NEW_FILE_V1   30
#define ETW_EVENT_ID_QUERY_SECURITY_V1    32
#define ETW_EVENT_ID_QUERY_EA_V1          34



static VOID logPossibleEvent(IN CONST WCHAR* timestampBeforeStr, IN CONST WCHAR* timestampAfterStr, IN CONST WCHAR* actionType,
                             IN UINT16 eventTypeID, IN CONST WCHAR* eventTypeName, IN BOOL optional,
                             IN CONST WCHAR* eventAttributeName1 = NULL, IN CONST WCHAR* eventAttributeValue1 = NULL)
                             THROWS(std::exception)
{
    if (eventAttributeName1 != NULL)
    {
        WCHAR* eventAttributeValue1Escaped = NULL;

        if (eventAttributeValue1 != NULL)
        {
            eventAttributeValue1Escaped = (WCHAR*) alloca((getEscapedStringLength(eventAttributeValue1) + 1) * sizeof(WCHAR));
            getEscapedString(eventAttributeValue1, eventAttributeValue1Escaped);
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
            L"\"ProviderClassGUID\": \"edd08927-9cc4-4e65-b970-c2560fb5c289\", "
            L"\"ProviderClassName\": \"Microsoft-Windows-Kernel-File\", "
            L"\"EventTypeID\": %d, "
            L"\"EventTypeName\": \"%ls\", "
            L"\"Optional\": %ls, "
            L"\"Payload\": {"
            L"\"%ls\": \"%ls\""
            L"}"
            L"}",
            getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
            logIndex, actionType,
            eventTypeID, eventTypeName, optional ? L"true" : L"false",
            eventAttributeName1, eventAttributeValue1 != NULL ? eventAttributeValue1Escaped : L"")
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
                L"\"ProviderClassGUID\": \"edd08927-9cc4-4e65-b970-c2560fb5c289\", "
                L"\"ProviderClassName\": \"Microsoft-Windows-Kernel-File\", "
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



/* Create a new file (returns TRUE on success) */
BOOL createFile(IN CONST WCHAR* filePathName, OUT HANDLE* hFile) THROWS(std::exception)
{
    // Create_V1           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\YYY_0000"
    // ( Read_V1 )
    // ( OperationEnd )
    // OperationEnd
    // CreateNewFile_V1    FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim1_0001.bin"
    // NameCreate          FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim1_0001.bin"
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    etwProvider.signalActionStart(logIndex + 1, L"CreateFile", L"create new file / open new file", L"FilePathName", filePathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    *hFile = CreateFileW(
        filePathName,                      // FileName
        NONE,                              // DesiredAccess        Flags: GENERIC_READ, GENERIC_WRITE
        NONE,                              // ShareMode            Flags: FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE
        NULL,                              // SecurityAttributes
        CREATE_NEW,                        // CreationDisposition  Flags: CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS, TRUNCATE_EXISTING
        FILE_ATTRIBUTE_NORMAL,             // FlagsAndAttributes
        NULL);                             // TemplateFile

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (*hFile == INVALID_HANDLE_VALUE)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] create new file / open new file                   %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hFile, filePathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] create new file / open new file                   %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hFile, filePathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_CREATE_V1,          L"Create_V1",        FALSE, L"FileName", filePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_READ_V1,            L"Read_V1",          TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_CREATE_NEW_FILE_V1, L"CreateNewFile_V1", FALSE, L"FileName", filePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateFile", ETW_EVENT_ID_NAME_CREATE,        L"NameCreate",       FALSE, L"FileName", filePathName) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"CreateFile", L"create new file / open new file", L"FilePathName", filePathName) THROWS(std::exception);

    mapFilePathName(*hFile, filePathName);
    return TRUE;
}

/* Delete a file (returns TRUE on success) */
BOOL deleteFile(IN CONST WCHAR* filePathName) THROWS(std::exception)
{
    // Create_V1          FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\SISrEpyH_0000\\EtwStim2_0000.etwstim"
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    //
    // SetDelete_V1
    // DeletePath_V1      FilePath: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\SISrEpyH_0000\\EtwStim2_0000.etwstim"
    // OperationEnd
    //
    // Cleanup_V1
    // ( Read_V1 )
    // ( OperationEnd )
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status = false;

    etwProvider.signalActionStart(logIndex + 1, L"DeleteFile", L"delete existing file", L"FilePathName", filePathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = DeleteFileW(filePathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status) {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] delete existing file                              %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] delete existing file                              %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", filePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_SET_DELETE_V1,        L"SetDelete_V1",        FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_DELETE_PATH_V1,       L"DeletePath_V1",       FALSE, L"FilePath", filePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_READ_V1,              L"Read_V1",             TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"DeleteFile", L"delete existing file", L"FilePathName", filePathName) THROWS(std::exception);

    return TRUE;
}

/* Rename a file (returns TRUE on success) */
BOOL renameFile(IN CONST WCHAR* filePathName, IN CONST WCHAR* newFileName) THROWS(std::exception)
{
    // Create_V1           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\YYY_0000"
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    //
    // Create_V1           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\"
    // OperationEnd
    // Rename_V1
    // RenamePath_V1       FilePath: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim3_0000.stim"
    // OperationEnd
    // NameDelete          FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim1_0000.bin"
    // NameCreate          FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim3_0000.stim"
    // ( QueryInformation_V1 )
    // ( OperationEnd )
    //
    // Cleanup_V1
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // Cleanup_V1
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    WCHAR  newFilePathName[1024] = { 0 };
    WCHAR* newFilePathNamePtr = (WCHAR*) &newFilePathName;
    newFilePathNamePtr += wsprintfW(newFilePathNamePtr, L"%ls", filePathName);
    while (*newFilePathNamePtr != '\\') newFilePathNamePtr--;
    newFilePathNamePtr += wsprintfW(newFilePathNamePtr + 1, L"%ls", newFileName);

    etwProvider.signalActionStart(logIndex + 1, L"RenameFile", L"rename existing file", L"FilePathName", filePathName, L"NewFileName", newFileName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = MoveFileW(filePathName, newFilePathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] rename existing file                              %ls  ->  %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName, newFileName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] rename existing file                              %ls  ->  %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName, newFileName)
               THROWS(std::exception);

    UINT8  targetDirPathLength = wcslen(newFilePathName) + 1;
    UINT8  targetDirPathSize   = targetDirPathLength * sizeof(WCHAR);
    WCHAR* targetDirPath       = (WCHAR*) alloca(targetDirPathSize);
    memcpy(targetDirPath, newFilePathName, targetDirPathSize);
    WCHAR* targetDirPathPtr    = targetDirPath + targetDirPathLength;
    while (*targetDirPathPtr != L'\\' && targetDirPathPtr > targetDirPath) targetDirPathPtr--;
    targetDirPathPtr++;
    *targetDirPathPtr = L'\0';

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", filePathName)    THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", targetDirPath)   THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_RENAME_V1,            L"Rename_V1",           FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_RENAME_PATH_V1,       L"RenamePath_V1",       FALSE, L"FilePath", newFilePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_NAME_DELETE,          L"NameDelete",          FALSE, L"FileName", filePathName)    THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_NAME_CREATE,          L"NameCreate",          FALSE, L"FileName", newFilePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)                                THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                                THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"RenameFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"RenameFile", L"rename existing file", L"FilePathName", filePathName, L"NewFileName", newFileName) THROWS(std::exception);

    return TRUE;
}

/* Move a file (returns TRUE on success) */
BOOL moveFile(IN CONST WCHAR* filePathName, IN CONST WCHAR* newFilePathName) THROWS(std::exception)
{
    // Create_V1            FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim3_0001.stim"
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    //
    // Create_V1            FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\YYY_0000\\"
    // OperationEnd
    // Rename_V1
    // RenamePath_V1        FilePath: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\YYY_0000\\EtwStim2_0001.etwstim"
    // OperationEnd
    // NameDelete           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000\\EtwStim3_0001.stim"
    // NameCreate           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\YYY_0000\\EtwStim2_0001.etwstim"
    // ( QueryInformation_V1 )
    // ( OperationEnd )
    //
    // Cleanup_V1
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // Cleanup_V1
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    etwProvider.signalActionStart(logIndex + 1, L"MoveFile", L"move existing file", L"SrcFilePathName", filePathName, L"DestFilePathName", newFilePathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = MoveFileW(filePathName, newFilePathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] move existing file                                %ls  ->  %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName, newFilePathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] move existing file                                %ls  ->  %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, filePathName, newFilePathName)
               THROWS(std::exception);

    UINT8  targetDirPathLength = wcslen(newFilePathName) + 1;
    UINT8  targetDirPathSize   = targetDirPathLength * sizeof(WCHAR);
    WCHAR* targetDirPath       = (WCHAR*) alloca(targetDirPathSize);
    memcpy(targetDirPath, newFilePathName, targetDirPathSize);
    WCHAR* targetDirPathPtr    = targetDirPath + targetDirPathLength;
    while (*targetDirPathPtr != L'\\' && targetDirPathPtr > targetDirPath) targetDirPathPtr--;
    targetDirPathPtr++;
    *targetDirPathPtr = L'\0';

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", filePathName)    THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", targetDirPath)   THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_RENAME_V1,            L"Rename_V1",           FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_RENAME_PATH_V1,       L"RenamePath_V1",       FALSE, L"FilePath", newFilePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_NAME_DELETE,          L"NameDelete",          FALSE, L"FileName", filePathName)    THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_NAME_CREATE,          L"NameCreate",          FALSE, L"FileName", newFilePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)                                THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                                THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                               THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"MoveFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                               THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"MoveFile", L"move existing file", L"SrcFilePathName", filePathName, L"DestFilePathName", newFilePathName) THROWS(std::exception);

    return TRUE;
}

/* Open an existing file (returns TRUE on success) */
BOOL openFile(IN CONST WCHAR* filePathName, OUT HANDLE* hFile) THROWS(std::exception)
{
    // Create_V1           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\SISrEpyH_0000"
    // OperationEnd
    //                              | enter/leave dir
    // [ ( QueryInformation_V1 ) ]  | [ QuerySecurity_V1 ]
    // [ ( OperationEnd ) ]         | [ OperationEnd ]
    // [ ( QueryInformation_V1 ) ]  | [ FSCTL_V1 ]
    // [ ( OperationEnd ) ]         | [ OperationEnd ]
    // [ ( QueryInformation_V1 ) ]  | [ QueryEA_V1 ]
    // [ ( OperationEnd ) ]         | [ OperationEnd ]
    //                              | [ QuerySecurity_V1 ]
    //                              | [ OperationEnd ]
    //                              | [ FSCTL_V1 ]
    //                              | [ OperationEnd ]
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    etwProvider.signalActionStart(logIndex + 1, L"OpenFile", L"open existing file", L"FilePathName", filePathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    *hFile = CreateFileW(
        filePathName,                      // FileName
        GENERIC_READ | GENERIC_WRITE,      // DesiredAccess        Flags: GENERIC_READ, GENERIC_WRITE
        NONE,                              // ShareMode            Flags: FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE
        NULL,                              // SecurityAttributes
        OPEN_EXISTING,                     // CreationDisposition  Flags: CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS, TRUNCATE_EXISTING
        FILE_ATTRIBUTE_NORMAL,             // FlagsAndAttributes
        NULL);                             // TemplateFile

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (*hFile == INVALID_HANDLE_VALUE)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] open existing file                                %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hFile, filePathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] open existing file                                %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, *hFile, filePathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", filePathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                            THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_SECURITY_V1,    L"QuerySecurity_V1",    TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_FSCTL_V1,             L"FSCTL_V1",            TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_EA_V1,          L"QueryEA_V1",          TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_QUERY_SECURITY_V1,    L"QuerySecurity_V1",    TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_FSCTL_V1,             L"FSCTL_V1",            TRUE)                             THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"OpenFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                             THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"OpenFile", L"open existing file", L"FilePathName", filePathName) THROWS(std::exception);

    mapFilePathName(*hFile, filePathName);
    return TRUE;
}

/* Close an opened file (returns TRUE on success) */
BOOL closeFile(IN HANDLE hFile) THROWS(std::exception)
{
    // Cleanup_V1
    // OperationEnd
    // ( Close_V1 )
    // ( OperationEnd )
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    etwProvider.signalActionStart(logIndex + 1, L"CloseFile", L"close opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = CloseHandle(hFile);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] close opened file                                 %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] close opened file                                 %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CloseFile", ETW_EVENT_ID_CLEANUP_V1,    L"Cleanup_V1",   FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CloseFile", ETW_EVENT_ID_OPERATION_END, L"OperationEnd", FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CloseFile", ETW_EVENT_ID_CLOSE_V1,      L"Close_V1",     TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CloseFile", ETW_EVENT_ID_OPERATION_END, L"OperationEnd", TRUE)  THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"CloseFile", L"close opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    unmapFilePathName(hFile);
    return TRUE;
}

/* Write into a file (returns TRUE on success) */
BOOL writeFile(IN HANDLE hFile, IN CONST BYTE* content, IN UINT32 contentLength) THROWS(std::exception)
{
    // Write_V1
    // OperationEnd
    //
    // ( QueryInformation_V1 )
    // ( OperationEnd )
    // ( QuerySecurity_V1 )
    // ( OperationEnd )
    // ( QuerySecurity_V1 )
    // ( OperationEnd )
    // ( FSCTL_V1 )
    // ( OperationEnd )
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status = false;

    etwProvider.signalActionStart(logIndex + 1, L"WriteFile", L"write into opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    DWORD written = 0;
    status = WriteFile(hFile, content, contentLength, &written, NULL);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status || written != contentLength)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] write into opened file                            %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] write into opened file                            %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_WRITE_V1,             L"Write_V1",            FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_QUERY_SECURITY_V1,    L"QuerySecurity_V1",    TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_QUERY_SECURITY_V1,    L"QuerySecurity_V1",    TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_FSCTL_V1,             L"FSCTL_V1",            TRUE)  THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"WriteFile", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)  THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"WriteFile", L"write into opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    return TRUE;
}

/* Read from a file (returns TRUE on success) */
BOOL readFile(IN HANDLE hFile, OUT BYTE* buffer, IN UINT32 numberOfBytes) THROWS(std::exception)
{
    // Read_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status = FALSE;

    etwProvider.signalActionStart(logIndex + 1, L"ReadFile", L"read from opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    DWORD bytesRead = 0;
    status = ReadFile(hFile, buffer, numberOfBytes, &bytesRead, NULL);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status || bytesRead != numberOfBytes)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] read from opened file                             %3u: %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] read from opened file                             %3u: %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, hFile, getFilePathName(hFile))
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"ReadFile", ETW_EVENT_ID_READ_V1,       L"Read_V1",      FALSE) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"ReadFile", ETW_EVENT_ID_OPERATION_END, L"OperationEnd", FALSE) THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"ReadFile", L"read from opened file", L"FilePathName", getFilePathName(hFile)) THROWS(std::exception);

    return TRUE;
}



/* Create a directory (returns TRUE on success) */
BOOL createDir(IN CONST WCHAR* dirPathName) THROWS(std::exception)
{
    // Create_V1           FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000"
    // ( Read_V1 )
    // ( OperationEnd )
    // OperationEnd
    // CreateNewFile_V1    FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XXX_0000"
    // NameCreate          FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\XX_0000"
    //
    // Cleanup_V1
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    etwProvider.signalActionStart(logIndex + 1, L"CreateDir", L"create new dir", L"DirPathName", dirPathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = CreateDirectoryW(dirPathName, NULL);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] create new dir                                    %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] create new dir                                    %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_CREATE_V1,          L"Create_V1",        FALSE, L"FileName", dirPathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_READ_V1,            L"Read_V1",          TRUE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     TRUE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_CREATE_NEW_FILE_V1, L"CreateNewFile_V1", FALSE, L"FileName", dirPathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_NAME_CREATE,        L"NameCreate",       FALSE, L"FileName", dirPathName) THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_CLEANUP_V1,         L"Cleanup_V1",       FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_CLOSE_V1,           L"Close_V1",         FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"CreateDir", ETW_EVENT_ID_OPERATION_END,      L"OperationEnd",     FALSE)                           THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"CreateDir", L"create new dir", L"DirPathName", dirPathName) THROWS(std::exception);

    return TRUE;
}

/* Delete an empty directory (returns TRUE on success) */
BOOL deleteDir(IN CONST WCHAR* dirPathName) THROWS(std::exception)
{
    // Create_V1            FileName: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\SISrEpyH_0001"
    // OperationEnd
    // QueryInformation_V1
    // OperationEnd
    //
    // SetDelete_V1
    // DeletePath_V1        FilePath: "\\Device\\HarddiskVolume2\\EtwStim\\workload\\SISrEpyH_0001"
    // OperationEnd
    //
    // Cleanup_V1
    // ( OperationEnd )
    // ( Close_V1 )
    // ( OperationEnd )
    // OperationEnd
    // Close_V1
    // OperationEnd
    //
    // determined on Windows 10 Pro 22H2 Build 19045.2006

    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    etwProvider.signalActionStart(logIndex + 1, L"DeleteDir", L"delete existing dir", L"DirPathName", dirPathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = RemoveDirectoryW(dirPathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] delete existing dir                               %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] delete existing dir                               %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName)
               THROWS(std::exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_CREATE_V1,            L"Create_V1",           FALSE, L"FileName", dirPathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_QUERY_INFORMATION_V1, L"QueryInformation_V1", FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                           THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_SET_DELETE_V1,        L"SetDelete_V1",        FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_DELETE_PATH_V1,       L"DeletePath_V1",       FALSE, L"FilePath", dirPathName) THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                           THROWS(std:exception);

    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_CLEANUP_V1,           L"Cleanup_V1",          FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            TRUE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        TRUE)                            THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_CLOSE_V1,             L"Close_V1",            FALSE)                           THROWS(std:exception);
    logPossibleEvent(timestampBeforeStr, timestampAfterStr, L"DeleteDir", ETW_EVENT_ID_OPERATION_END,        L"OperationEnd",        FALSE)                           THROWS(std:exception);

    etwProvider.signalActionEnd(logIndex, L"DeleteDir", L"delete existing dir", L"DirPathName", dirPathName) THROWS(std::exception);

    return TRUE;
}

/* Rename a directory (returns TRUE on success) */
BOOL renameDir(IN CONST WCHAR* dirPathName, IN CONST WCHAR* newDirName) THROWS(std::exception)
{
    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    WCHAR newDirPathName[1024] = { 0 };
    WCHAR* newDirPathNamePtr = (WCHAR*)&newDirPathName;
    newDirPathNamePtr = lstrcatW(newDirPathNamePtr, dirPathName);
    while (*newDirPathNamePtr != '\\') newDirPathNamePtr--;
    newDirPathNamePtr = lstrcatW(newDirPathName, newDirName);

    etwProvider.signalActionStart(logIndex + 1, L"rename existing dir", L"DirPathName", dirPathName, L"NewDirName", newDirName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = MoveFileW(dirPathName, newDirPathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] rename existing dir                               %ls -> %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName, newDirName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] rename existing dir                               %ls -> %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName, newDirName)
               THROWS(std::exception);

    // ETW reporting

    etwProvider.signalActionEnd(logIndex, L"rename existing dir", L"DirPathName", dirPathName, L"NewDirName", newDirName) THROWS(std::exception);

    return TRUE;
}

/* Move a directory (returns TRUE on success) */
BOOL moveDir(IN CONST WCHAR* dirPathName, IN CONST WCHAR* newDirPathName) THROWS(std::exception)
{
    UINT64 timestampBefore = 0;
    UINT64 timestampAfter  = 0;
    WCHAR  timestampBeforeStr[31];
    WCHAR  timestampAfterStr[31];

    BOOL status;

    etwProvider.signalActionStart(logIndex + 1, L"move existing dir", L"SrcDirPathName", dirPathName, L"DestDirPathName", newDirPathName) THROWS(std::exception);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampBefore);

    status = MoveFileW(dirPathName, newDirPathName);

    GetSystemTimePreciseAsFileTime((FILETIME*) &timestampAfter);

    adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
                     timestampAfter,  timestampAfterStr,  sizeof(timestampAfterStr))
                     THROWS(std::exception);

    if (!status)
    {
        logger.logError(L"%5u   %ls to %ls   [ FAILED ] move existing dir                                 %ls -> %ls",
                        getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName, newDirPathName)
                        THROWS(std::exception);
        return FALSE;
    }

    logger.log(L"%5u   %ls to %ls   [   OK   ] move existing dir                                 %ls -> %ls",
               getNextLogIndex(), timestampBeforeStr, timestampAfterStr, dirPathName, newDirPathName)
               THROWS(std::exception);

    // ETW reporting

    etwProvider.signalActionEnd(logIndex, L"move existing dir", L"SrcDirPathName", dirPathName, L"DestDirPathName", newDirPathName) THROWS(std::exception);

    return TRUE;
}



BOOL dirExists(IN CONST WCHAR* dirPathName)
{
    DWORD attr = GetFileAttributesW(dirPathName);

    if (attr == INVALID_FILE_ATTRIBUTES)
        return FALSE;

    return (attr & FILE_ATTRIBUTE_DIRECTORY) > 0;
}

VOID deleteDirContentRecursive(IN CONST WCHAR* dirPathName) THROWS(std::exception)
{
    WIN32_FIND_DATA findData;
    HANDLE hFind;
    WCHAR searchPath[MAX_PATH];
    WCHAR fullPath  [MAX_PATH];

    // geneate a search path by using wildcard
    swprintf(searchPath, MAX_PATH, L"%ls\\*", dirPathName);

    hFind = FindFirstFileW(searchPath, &findData);
    if (hFind == INVALID_HANDLE_VALUE)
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
            errorMsg = L"Unknown Error";
            errorMsgLength = 13;
        }

        UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

        CHAR   exceptionFormatStr[] = "Could not delete the content of directory %ls (Error: 0x%08X) \n    %ls";
        UINT32 exceptionMsgSize     = snprintf(NULL, 0, exceptionFormatStr, dirPathName, errorCode, errorMsg) + sizeof(CHAR);
        CHAR*  exceptionMsg         = (CHAR*) alloca(exceptionMsgSize);
        snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, dirPathName, errorCode, errorMsg);

        LocalFree((VOID*) errorMsg);

        throw std::exception(exceptionMsg);
    }

    BOOL hasNext = TRUE;
    do
    {
        // skip "." and ".." entries
        if (wcscmp(findData.cFileName, L"." ) == 0 ||
            wcscmp(findData.cFileName, L"..") == 0)
        {
            hasNext = FindNextFileW(hFind, &findData);
            continue;
        }

        swprintf(fullPath, MAX_PATH, L"%ls\\%ls", dirPathName, findData.cFileName);

        if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) > 0)
        {
            deleteDirContentRecursive(fullPath) THROWS(std::exception);
            RemoveDirectoryW(fullPath);
        }
        else
        {
            // if write protection is enabled, remove it
            SetFileAttributesW(fullPath, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(fullPath);
        }
        hasNext = FindNextFileW(hFind, &findData);
    }
    while (hasNext);

    FindClose(hFind);
}

VOID createDirPath(IN CONST WCHAR* dirPath) THROWS(std::exception)
{
    BOOL status;
    WCHAR  dirPathTmp[MAX_PATH];
    WCHAR* pDirPathTmp = NULL;

    wcsncpy_s(dirPathTmp, dirPath, MAX_PATH);
    dirPathTmp[MAX_PATH - 1] = L'\0';

    pDirPathTmp = dirPathTmp;

    if (wcslen(pDirPathTmp) >= 2 && pDirPathTmp[1] == L':')
    {
        pDirPathTmp += 3;
    }
    else
    {
        CHAR   errorMsg[]           = "The given path is not an absolute path.";
        CHAR   exceptionFormatStr[] = "Could not create the workload directory %ls \n    %ls";
        UINT32 exceptionMsgSize     = snprintf(NULL, 0, exceptionFormatStr, dirPathTmp, errorMsg) + sizeof(CHAR);
        CHAR*  exceptionMsg         = (CHAR*) alloca(exceptionMsgSize);
        snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, dirPathTmp, errorMsg);

        LocalFree((VOID*) errorMsg);

        throw std::exception(exceptionMsg);
    }

    while(*pDirPathTmp != L'\0')
    {
        if (*pDirPathTmp == L'\\')
        {
            *pDirPathTmp = L'\0';
            if (!dirExists(dirPathTmp))
            {
                status = CreateDirectoryW(dirPathTmp, NULL);

                if (!status)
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
                        errorMsg = L"Unknown Error";
                        errorMsgLength = 13;
                    }

                    UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

                    CHAR   exceptionFormatStr[] = "Could not create the workload directory %ls (Error: 0x%08X) \n    %ls";
                    UINT32 exceptionMsgSize     = snprintf(NULL, 0, exceptionFormatStr, dirPathTmp, errorCode, errorMsg) + sizeof(CHAR);
                    CHAR* exceptionMsg          = (CHAR*) alloca(exceptionMsgSize);
                    snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, dirPathTmp, errorCode, errorMsg);

                    LocalFree((VOID*) errorMsg);

                    throw std::exception(exceptionMsg);
                }
            }
            *pDirPathTmp = L'\\';
        }
        pDirPathTmp++;
    }
    if (!dirExists(dirPathTmp))
    {
        status = CreateDirectoryW(dirPathTmp, NULL);

        if (!status)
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
                errorMsg = L"Unknown Error";
                errorMsgLength = 13;
            }

            UINT32 errorMsgSize = (errorMsgLength + 1) * sizeof(WCHAR);

            CHAR   exceptionFormatStr[] = "Could not create the workload directory %ls (Error: 0x%08X) \n    %ls";
            UINT32 exceptionMsgSize     = snprintf(NULL, 0, exceptionFormatStr, dirPathTmp, errorCode, errorMsg) + sizeof(CHAR);
            CHAR* exceptionMsg          = (CHAR*) alloca(exceptionMsgSize);
            snprintf(exceptionMsg, exceptionMsgSize, exceptionFormatStr, dirPathTmp, errorCode, errorMsg);

            LocalFree((VOID*) errorMsg);

            throw std::exception(exceptionMsg);
        }
    }
}



/* Enumerate a directory (returns TRUE on success) */
BOOL enumDir(IN CONST WCHAR* dirPathName) THROWS(std::exception)
{
    WIN32_FIND_DATAW ffd;

    HANDLE hFind = FindFirstFileW(dirPathName, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        fwprintf(stderr, L"Keine Dateien gefunden oder Fehler: %u\n", err);
        return FALSE;
    }

    BOOL hasNext;
    do
    {
        // Skip "." and ".."
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0)
            continue;

        wprintf(L"%s", ffd.cFileName);

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        {
            wprintf(L"  <DIR>\n");
        }
        else
        {
            ULARGE_INTEGER size;
            size.LowPart = ffd.nFileSizeLow;
            size.HighPart = ffd.nFileSizeHigh;
            wprintf(L"  %llu bytes\n", (UINT64)size.QuadPart);
        }

        hasNext = FindNextFileW(hFind, &ffd);
    }
    while (hasNext);

    FindClose(hFind);
}




