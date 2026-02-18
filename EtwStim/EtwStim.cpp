



#include <iostream>

#include "fileaccess.h"
#include "regaccess.h"
#include "logger.h"
#include "argparse.h"
#include "etwprovider.h"

CONST CHAR* HELP_TEXT =
"\n"
"  EtwStim \n"
"\n"
"  EtwStim is a software that performs various deterministic workloads and logs them neatly. \n"
"  The workloads can be used as clean ground truth for the occurrence of deterministic \n"
"  sequences of ETW events. \n"
"\n"
"\n"
"  Logfiles                                                                                                          \n"
"                                                                                                                    \n"
"    -l     --logfile       <str[80]:logFilePath>  [ <str[32]:logFileNamePrefix>  [ <str[8]:logFileNameSuffix> ] ]   \n"
"                           \"C:\\EtwStim\"             \"EtwStim\"                      \".log\"                    \n"
"                                                                                                                    \n"
"    -el    --eventlogfile  <str[80]:logFilePath>  [ <str[32]:logFileNamePrefix>  [ <str[8]:logFileNameSuffix> ] ]   \n"
"                           \"C:\\EtwStim\"             \"EtwStimEvents\"                \".jsonl\"                  \n"
"                                                                                                                    \n"
"    -tf    --time-format   <enum:timeFormat>                                                                        \n"
"                           TIMESTAMP_WIN            TIMESTAMP_WIN   Windows timestamp                               \n"
"                                                                    (number of 100 ns since 01.01.1601 0:00:00 UTC) \n"
"                                                    TIMESTAMP_UNIX  UNIX �s timestamp                               \n"
"                                                                    (number of �s since 01.01.1970 0:00:00 UTC)     \n"
"                                                    RFC3339         YYYY-MM-DDTHH:MM:SS.ffffffZ                     \n"
"                                                                                                                    \n"
"    -le    --log-etwstim-events                                                                                     \n"
"               enable reporting ETWStim events (default)                                                            \n"
"    -nle   --no-log-etwstim-events                                                                                  \n"
"               disable reporting ETWStim event                                                                      \n"
"\n"
"\n"
"  Workload                             \n"
"                                       \n"
"    -c     --cycles  <int:cycles>      \n"
"                     4                 \n"
"                                       \n"
"    -d     --delay   <int:delayInMs>   \n"
"                     1                 \n"
"\n"
"\n"
"  File Workload                                                             \n"
"                                                                            \n"
"    -fwl   --file-workload                                                  \n"
"               enable performing registry workload (default)                \n"
"    -nfwl  --no-file-workload                                               \n"
"               disable performing registry workload                         \n"
"                                                                            \n"
"    -nd    --number-of-dirs   <int:numOfDirs>                               \n"
"                              10                                            \n"
"                                                                            \n"
"    -nf    --number-of-files  <int:numOfFiles>                              \n"
"                              10                                            \n"
"                                                                            \n"
"    -dp    --dir-path   <str[256]:dirPath>                                  \n"
"                        \"C:\\EtwStim\\workload\"                           \n"
"                                                                            \n"
"    -dn    --dir-name   <str[32]:dirNamePrefix1>  <str[32]:dirNamePrefix2>  \n"
"                        \"XXX_\"               \"YYY_\"           \n"
"                                                                            \n"
"    -fn    --file-name  <str[32]:fileNamePrefix1>  <str[8]:fileNameSuffix1>  <str[32]:fileNamePrefix2>  <str[8]:fileNameSuffix2>  <str[32]:fileNamePrefix3>  <str[8]:fileNameSuffix3>  \n"
"                        \"EtwStim1\"                 \".bin\"                    \"EtwStim2\"                 \".etwstim\"                \"EtwStim3\"                 \".stim\"       \n"
"\n"
"\n"
"  Registry Workload                                                                        \n"
"                                                                                           \n"
"    -rwl   --registry-workload                                                             \n"
"               enable performing registry workload (default)                               \n"
"    -nrwl  --no-registry-workload                                                          \n"
"               disable performing registry workload                                        \n"
"                                                                                           \n"
"    -nrk   --number-of-registry-keys          <int:numOfRegKeys>                           \n"
"                                              10                                           \n"
"                                                                                           \n"
"    -nrvs  --number-of-registry-values-str    <int:numOfRegValsStr>                        \n"
"                                              10                                           \n"
"                                                                                           \n"
"    -nrvd  --number-of-registry-values-dword  <int:numOfRegValsDw>                         \n"
"                                              10                                           \n"
"                                                                                           \n"
"    -rkr   --regkey-root         <enum:rootRegKey>                                         \n"
"                                 HKEY_CURRENT_USER      HKEY_CLASSES_ROOT                  \n"
"                                                        HKEY_CURRENT_USER                  \n"
"                                                        HKEY_LOCAL_MACHINE                 \n"
"                                                        HKEY_USERS                         \n"
"                                                        HKEY_CURRENT_CONFIG                \n"
"                                                                                           \n"
"    -rkp   --regkey-path         <str[256]:regKeyPath>                                     \n"
"                                 \"Software\\XXX\"                                    \n"
"                                                                                           \n"
"    -rkn   --regkey-name         <str[32]:regKeyNamePrefix1>  <str[32]:regKeyNamePrefix2>  \n"
"                                 \"EtwStim1_\"                  \"EtwStim2_\"              \n"
"                                                                                           \n"
"    -rvns  --regval-name-str     <str[32]:regValNamePrefixStr>                             \n"
"                                 \"stimStrVal\"                                            \n"
"                                                                                           \n"
"    -rvnd  --regval-name-dword   <str[32]:regVarNamePrefixDw>                              \n"
"                                 \"stimDwVal\"                                             \n"
"                                                                                           \n"
"    -rvc   --regval-content-str  <str[512]:regValContentPrefixStr>                         \n"
"                                 \"XXX_\"                                             \n"
"\n"
"\n";



typedef UINT32 STATUS;

#define THROWS(E, ...)

#define EXCEPTION UINT8
#define EXCEPTION_API_CALL_FAILED      (UINT8) 1
#define EXCEPTION_CONTENT_CHECK_FAILED (UINT8) 2




VOID log(IN CONST WCHAR* logFilePathName,      IN CONST WCHAR* logFilePathNameDate,
         IN CONST WCHAR* eventLogFilePathName, IN CONST WCHAR* eventLogFilePathNameDate);

VOID fileWorkloads(IN       UINT16 workloadCycle, IN CONST WCHAR* dirPath,
                   IN       UINT16 numOfDirs,     IN CONST WCHAR* dirBaseName1,  IN CONST WCHAR* dirBaseName2,
                   IN       UINT16 numOfFiles,    IN CONST WCHAR* fileBaseName1, IN CONST WCHAR* fileBaseName2, IN CONST WCHAR* fileBaseName3,
                   IN CONST WCHAR* fileSuffix1,   IN CONST WCHAR* fileSuffix2,   IN CONST WCHAR* fileSuffix3,
                   IN       UINT32 delay)
                   THROWS(EXCEPTION, std::exception);

VOID regWorkloads(IN UINT16 workloadCycle,   IN       HKEY   rootRegKey,        IN CONST WCHAR* regKeyPath,
                  IN UINT16 numOfRegKeys,    IN CONST WCHAR* regKeyBaseName1,   IN CONST WCHAR* regKeyBaseName2,
                  IN UINT16 numOfStrRegVals, IN CONST WCHAR* strRegValBaseName, IN CONST WCHAR* contentStrBase,
                  IN UINT16 numOfDwRegVals,  IN CONST WCHAR* dwRegValBaseName,
                  IN UINT32 delay)
                  THROWS(EXCEPTION, std::exception);




STATUS main(IN INT32 argc, IN CONST CHAR** argv)
{
    CONST WCHAR* logFilePath       = L"C:\\EtwStim";    // max length: 80
    CONST WCHAR* logFileNamePrefix = L"EtwStim";        // max length: 32
    CONST WCHAR* logFileNameSuffix = L".log";           // max length:  8

    CONST WCHAR* eventLogFilePath       = L"C:\\EtwStim";    // max length: 80
    CONST WCHAR* eventLogFileNamePrefix = L"EtwStimEvents";  // max length: 32
    CONST WCHAR* eventLogFileNameSuffix = L".jsonl";         // max length:  8

    TimeFormat logTimeFormat = TIME_FORMAT_TIMESTAMP_WIN;

    BOOL logEtwstimEvents = TRUE;

    UINT16 cycles = 4;
    UINT32 delay  = 1;

    BOOL   performFileWorkload = TRUE;
    UINT16 numOfFiles          = 10;
    UINT16 numOfDirs           = 10;

    CONST WCHAR* dirPath       = L"C:\\EtwStim\\workload";  // max length: 256
    CONST WCHAR* dirBaseName1  = L"XXX_";              // max length:  32
    CONST WCHAR* dirBaseName2  = L"YYY_";              // max length:  32
    CONST WCHAR* fileBaseName1 = L"EtwStim1_";              // max length:  32
    CONST WCHAR* fileBaseName2 = L"EtwStim2_";              // max length:  32
    CONST WCHAR* fileBaseName3 = L"EtwStim3_";              // max length:  32
    CONST WCHAR* fileSuffix1   = L".bin";                   // max length:   8
    CONST WCHAR* fileSuffix2   = L".etwstim";               // max length:   8
    CONST WCHAR* fileSuffix3   = L".stim";                  // max length:   8

    BOOL   performRegWorkload = TRUE;
    UINT16 numOfRegKeys       = 10;
    UINT16 numOfStrRegVals    = 10;
    UINT16 numOfDwRegVals     = 10;

    HKEY         rootRegKey        = HKEY_CURRENT_USER;
    CONST WCHAR* regKeyPath        = L"Software\\XXX";     // max length: 256
    CONST WCHAR* regKeyBaseName1   = L"EtwStim1_";              // max length:  32
    CONST WCHAR* regKeyBaseName2   = L"EtwStim2_";              // max length:  32
    CONST WCHAR* strRegValBaseName = L"stimStrVal";             // max length:  32
    CONST WCHAR* dwRegValBaseName  = L"stimDwVal";              // max length:  32
    CONST WCHAR* contentStrBase    = L"XXX_";              // max length: 512


    try
    {
        BOOL printHelpText = cliOptionExists(argv, argc, "-h", "--help", true) THROWS(std::exception);
        if (printHelpText)
        {
            fprintf(stdout, "%s", HELP_TEXT);
            return EXIT_SUCCESS;
        }

        logFilePath       = getCliOptionWStr(argv, argc, "-l", "--logfile", false, 0, true,  80, logFilePath)       THROWS(std::exception);
        logFileNamePrefix = getCliOptionWStr(argv, argc, "-l", "--logfile", false, 1, false, 32, logFileNamePrefix) THROWS(std::exception);
        logFileNameSuffix = getCliOptionWStr(argv, argc, "-l", "--logfile", false, 2, false,  8, logFileNameSuffix) THROWS(std::exception);

        eventLogFilePath       = getCliOptionWStr(argv, argc, "-el", "--eventlogfile", false, 0, true,  80, eventLogFilePath)       THROWS(std::exception);
        eventLogFileNamePrefix = getCliOptionWStr(argv, argc, "-el", "--eventlogfile", false, 1, false, 32, eventLogFileNamePrefix) THROWS(std::exception);
        eventLogFileNameSuffix = getCliOptionWStr(argv, argc, "-el", "--eventlogfile", false, 2, false, 8,  eventLogFileNameSuffix) THROWS(std::exception);

        logTimeFormat = (TimeFormat) getCliOptionMapIndex(argv, argc, "-tf", "--time-format", false, 0, true,
                                                          TIME_FORMAT_STR_MAP, TIME_FORMAT_STR_MAP_MAX, logTimeFormat)
                                                          THROWS(std::exception);

        logEtwstimEvents = getCliOptionBool(argv, argc, "-le", "--log-etwstim-events", "-nle", "--no-log-etwstim-events", false, logEtwstimEvents) THROWS(std::exception);

        cycles = (UINT16) getCliOptionInt(argv, argc, "-c", "--cycles", false, 0, true, cycles) THROWS(std::exception);
        delay  = (UINT32) getCliOptionInt(argv, argc, "-d", "--delay",  false, 0, true, delay)  THROWS(std::exception);

        performFileWorkload = getCliOptionBool(argv, argc, "-fwl", "--file-workload", "-nfwl", "--no-file-workload", false, performFileWorkload) THROWS(std::exception);
        numOfFiles          = (UINT16) getCliOptionInt(argv, argc, "-nf", "--number-of-files", false, 0, true, numOfFiles) THROWS(std::exception);
        numOfDirs           = (UINT16) getCliOptionInt(argv, argc, "-nd", "--number-of-dirs",  false, 0, true, numOfDirs)  THROWS(std::exception);

        dirPath       = getCliOptionWStr(argv, argc, "-dp", "--dir-path",  false, 0, true, 256, dirPath)       THROWS(std::exception);
        dirBaseName1  = getCliOptionWStr(argv, argc, "-dn", "--dir-name",  false, 0, true,  32, dirBaseName1)  THROWS(std::exception);
        dirBaseName2  = getCliOptionWStr(argv, argc, "-dn", "--dir-name",  false, 1, true,  32, dirBaseName2)  THROWS(std::exception);
        fileBaseName1 = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 0, true,  32, fileBaseName1) THROWS(std::exception);
        fileBaseName2 = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 2, true,  32, fileBaseName2) THROWS(std::exception);
        fileBaseName3 = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 4, true,  32, fileBaseName3) THROWS(std::exception);
        fileSuffix1   = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 1, true,   8, fileSuffix1)   THROWS(std::exception);
        fileSuffix2   = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 3, true,   8, fileSuffix2)   THROWS(std::exception);
        fileSuffix3   = getCliOptionWStr(argv, argc, "-fn", "--file-name", false, 5, true,   8, fileSuffix3)   THROWS(std::exception);

        performRegWorkload = getCliOptionBool(argv, argc, "-rwl", "--registry-workload", "-nrwl", "--no-registry-workload", false, performRegWorkload) THROWS(std::exception);
        numOfRegKeys       = (UINT16) getCliOptionInt(argv, argc, "-nrk", "--number-of-registry-keys",          false, 0, true, numOfRegKeys)    THROWS(std::exception);
        numOfStrRegVals    = (UINT16) getCliOptionInt(argv, argc, "-nrvs", "--number-of-registry-values-str",   false, 0, true, numOfStrRegVals) THROWS(std::exception);
        numOfDwRegVals     = (UINT16) getCliOptionInt(argv, argc, "-nrvd", "--number-of-registry-values-dword", false, 0, true, numOfDwRegVals)  THROWS(std::exception);

        rootRegKey        = getHKeyFromRootRegKeyIndex(getCliOptionMapIndex(argv, argc, "-rrk", "--regkey-root", false, 0, true,
                                                                            ROOT_REG_KEY_STR_MAP, ROOT_REG_KEY_STR_MAP_MAX,
                                                                            getRootRegKeyIndexFromHKey(rootRegKey)))
                                                                            THROWS(std::exception);
        regKeyPath        = getCliOptionWStr(argv, argc, "-rkp",  "--regkey-path",        false, 0, true, 256, regKeyPath)        THROWS(std::exception);
        regKeyBaseName1   = getCliOptionWStr(argv, argc, "-rkn",  "--regkey-name",        false, 0, true,  32, regKeyBaseName1)   THROWS(std::exception);
        regKeyBaseName2   = getCliOptionWStr(argv, argc, "-rkn",  "--regkey-name",        false, 1, true,  32, regKeyBaseName2)   THROWS(std::exception);
        strRegValBaseName = getCliOptionWStr(argv, argc, "-rvns", "--regval-name-str",    false, 0, true,  32, strRegValBaseName) THROWS(std::exception);
        dwRegValBaseName  = getCliOptionWStr(argv, argc, "-rvnd", "--regval-name-dword",  false, 0, true,  32, dwRegValBaseName)  THROWS(std::exception);
        contentStrBase    = getCliOptionWStr(argv, argc, "-rvc",  "--regval-content-str", false, 0, true, 512, contentStrBase)    THROWS(std::exception);
    }
    catch (CONST std::exception& caughtException)
    {
        fprintf(stderr, "\nInvalid CLI arguments\n\n%s\n\n", caughtException.what());
        return EXIT_FAILURE;
    }


    globalLogTimeFormat = logTimeFormat;

    etwProvider.setWetherEventsShouldBeLogged(logEtwstimEvents);


    SYSTEMTIME currentDateTime;
    GetLocalTime(&currentDateTime);
    WCHAR logFilePathNameDate[128];
    WCHAR eventLogFilePathNameDate[128];
    wsprintfW(logFilePathNameDate,
              L"%ls\\%ls_%04d-%02d-%02d_%02d-%02d-%02d%ls",
              logFilePath, logFileNamePrefix,
              currentDateTime.wYear, currentDateTime.wMonth, currentDateTime.wDay,
              currentDateTime.wHour, currentDateTime.wMinute, currentDateTime.wSecond,
              logFileNameSuffix);
    wsprintfW(eventLogFilePathNameDate,
              L"%ls\\%ls_%04d-%02d-%02d_%02d-%02d-%02d%ls",
              eventLogFilePath, eventLogFileNamePrefix,
              currentDateTime.wYear, currentDateTime.wMonth, currentDateTime.wDay,
              currentDateTime.wHour, currentDateTime.wMinute, currentDateTime.wSecond,
              eventLogFileNameSuffix);
    WCHAR logFilePathName[128];
    WCHAR eventLogFilePathName[128];
    wsprintfW(logFilePathName,
              L"%ls\\%ls%ls",
              logFilePath, logFileNamePrefix, logFileNameSuffix);
    wsprintfW(eventLogFilePathName,
              L"%ls\\%ls%ls",
              eventLogFilePath, eventLogFileNamePrefix, eventLogFileNameSuffix);


    fprintf(stdout, "\nEnvironment Preparation ...\n");

    try
    {
        if (dirExists(dirPath))
        {
            deleteDirContentRecursive(dirPath) THROWS(std::exception);
        }
        else
        {
            createDirPath(dirPath) THROWS(std::exception);
        }
    }
    catch (std::exception& caughtException)
    {
        fprintf(stderr, "\nError while preparing environment\n\n%s\n\n", caughtException.what());
        return EXIT_FAILURE;
    }


    fprintf(stdout, "\nWorkload ...\n");

    try
    {
        try
        {
            logger.log(L"Performing workload on thread %lu of process %lu\n", GetCurrentThreadId(), GetCurrentProcessId()) THROWS(std::exception);

            for (UINT16 n = 0; n < cycles; n++)
            {
                if (performFileWorkload)
                {
                    etwProvider.signalWorkloadStart(n, L"Filesystem Workload") THROWS(std::exception);
                    fileWorkloads(n,           dirPath,
                                  numOfDirs,   dirBaseName1,  dirBaseName2,
                                  numOfFiles,  fileBaseName1, fileBaseName2, fileBaseName3,
                                  fileSuffix1, fileSuffix2,   fileSuffix3,
                                  delay)
                                  THROWS(EXCEPTION, std::exception);
                    etwProvider.signalWorkloadEnd(n, L"Filesystem Workload") THROWS(std::exception);
                }

                if (performRegWorkload)
                {
                    etwProvider.signalWorkloadStart(n, L"Registry Workload") THROWS(std::exception);
                    regWorkloads(n,               rootRegKey,        regKeyPath,
                                 numOfRegKeys,    regKeyBaseName1,   regKeyBaseName2,
                                 numOfStrRegVals, strRegValBaseName, contentStrBase,
                                 numOfDwRegVals,  dwRegValBaseName,
                                 delay)
                                 THROWS(EXCEPTION, std::exception);
                    etwProvider.signalWorkloadEnd(n, L"Registry Workload") THROWS(std::exception);
                }
            }
        }
        catch (EXCEPTION caughtException)
        {
            fprintf(stdout, "\n\n");
            log(logFilePathName, logFilePathNameDate, eventLogFilePathName, eventLogFilePathNameDate) THROWS(std::exception);

            fprintf(stderr, "\n\nperforming workload failed\n\n");
            return EXIT_FAILURE;
        }
    }
    catch (std::exception& caughtException)
    {
        fprintf(stderr, "\n\n%s\n\n", caughtException.what());
        return EXIT_FAILURE;
    }

    fprintf(stdout, "\n\n");
    log(logFilePathName, logFilePathNameDate, eventLogFilePathName, eventLogFilePathNameDate);

    fprintf(stdout, "\n\nperforming workload successful\n\n");
    return EXIT_SUCCESS;
}


VOID log(IN CONST WCHAR* logFilePathName,      IN CONST WCHAR* logFilePathNameDate,
         IN CONST WCHAR* eventLogFilePathName, IN CONST WCHAR* eventLogFilePathNameDate)
{
    try
    {
        logger.writeToFile(logFilePathNameDate, false) THROWS(std::exception);
        logger.writeToFile(logFilePathName,     true)  THROWS(std::exception);

        eventLogger.writeToFile(eventLogFilePathNameDate, false) THROWS(std::exception);
        eventLogger.writeToFile(eventLogFilePathName,     true)  THROWS(std::exception);
    }
    catch (CONST std::exception& caughtException)
    {
        fprintf(stderr, "%s\n\n", caughtException.what());
    }

    try
    {
        HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
        logger.writeToStream(hStdout) THROWS(std::exception);
    }
    catch (CONST std::exception& caughtException)
    {
        fprintf(stderr, "%s\n\n", caughtException.what());
    }
}


VOID fileWorkloads(IN       UINT16 workloadCycle, IN CONST WCHAR* dirPath,
                   IN       UINT16 numOfDirs,     IN CONST WCHAR* dirBaseName1,  IN CONST WCHAR* dirBaseName2,
                   IN       UINT16 numOfFiles,    IN CONST WCHAR* fileBaseName1, IN CONST WCHAR* fileBaseName2, IN CONST WCHAR* fileBaseName3,
                   IN CONST WCHAR* fileSuffix1,   IN CONST WCHAR* fileSuffix2,   IN CONST WCHAR* fileSuffix3,
                   IN       UINT32 delay)
                   THROWS(EXCEPTION, std::exception)
{
    BOOL status;

    WCHAR buffer1[1024];
    WCHAR buffer2[1024];
    BYTE  contentBuffer[1024];

    logger.log(L"\n\n\n\n\n"
               L"Filesystem Workload\n"
               L"===================\n")
               THROWS(std::exception);

    // create directories
    logger.log(L"\n\ncreate cycle directory\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create cycle directory") THROWS(std::exception);
    {
        WCHAR* dirPathName1    = (WCHAR*) &buffer1;
        WCHAR* dirPathNamePtr1 = (WCHAR*) &buffer1;
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirPath);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"cycle_");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", workloadCycle);

        status = createDir(dirPathName1) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"create cycle directory") THROWS(std::exception);

    // create directories
    logger.log(L"\n\ncreate directories\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        WCHAR* dirPathName1    = (WCHAR*) &buffer1;
        WCHAR* dirPathNamePtr1 = (WCHAR*) &buffer1;
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirPath);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"cycle_");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", workloadCycle);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirBaseName1);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", i);

        status = createDir(dirPathName1) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"create directories") THROWS(std::exception);

    // create files
    logger.log(L"\n\ncreate files\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create files") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            HANDLE hFile;

            WCHAR* filePathName1    = (WCHAR*) &buffer1;
            WCHAR* filePathNamePtr1 = (WCHAR*) &buffer1;
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirPath);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"cycle_");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", workloadCycle);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", i);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", j);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileSuffix1);

            status = createFile(filePathName1, &hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            status = closeFile(hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }
    }
    etwProvider.signalWorkloadStepEnd(L"create files") THROWS(std::exception);

    // write into files
    logger.log(L"\n\nwrite into files\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"write into files") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            HANDLE hFile;

            WCHAR* filePathName1    = (WCHAR*) &buffer1;
            WCHAR* filePathNamePtr1 = (WCHAR*) &buffer1;
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirPath);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"cycle_");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", workloadCycle);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", i);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", j);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileSuffix1);

            memset(&contentBuffer, j, 1024);

            status = openFile(filePathName1, &hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            status = writeFile(hFile, contentBuffer, 1024) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            status = closeFile(hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }
    }
    etwProvider.signalWorkloadStepEnd(L"write into files");

    // rename files
    logger.log(L"\n\nrename files\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"rename files") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            WCHAR* filePathName1    = (WCHAR*) &buffer1;
            WCHAR* filePathNamePtr1 = (WCHAR*) &buffer1;
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirPath);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"cycle_");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", workloadCycle);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", i);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", j);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileSuffix1);

            WCHAR* newFileName    = (WCHAR*) &buffer2;
            WCHAR* newFileNamePtr = (WCHAR*) &buffer2;
            newFileNamePtr += wsprintfW(newFileNamePtr, L"%ls", fileBaseName3);
            newFileNamePtr += wsprintfW(newFileNamePtr, L"%04d", j);
            newFileNamePtr += wsprintfW(newFileNamePtr, L"%ls", fileSuffix3);

            status = renameFile(filePathName1, newFileName) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }
    }
    etwProvider.signalWorkloadStepEnd(L"rename files") THROWS(std::exception);

    // create target directories
    logger.log(L"\n\ncreate target directories\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create target directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        WCHAR* dirPathName2    = (WCHAR*) &buffer2;
        WCHAR* dirPathNamePtr2 = (WCHAR*) &buffer2;
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%ls", dirPath);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"\\");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"cycle_");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%04d", workloadCycle);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"\\");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%ls", dirBaseName2);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%04d", i);

        status = createDir(dirPathName2) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"create target directories") THROWS(std::exception);

    // move files to target directories
    logger.log(L"\n\nmove files to target directories\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"move files to target directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            WCHAR* filePathName1    = (WCHAR*) &buffer1;
            WCHAR* filePathNamePtr1 = (WCHAR*) &buffer1;
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirPath);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"cycle_");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", workloadCycle);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", dirBaseName1);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", i);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"\\");
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileBaseName3);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%04d", j);
            filePathNamePtr1 += wsprintfW(filePathNamePtr1, L"%ls", fileSuffix3);

            WCHAR* filePathName2    = (WCHAR*) &buffer2;
            WCHAR* filePathNamePtr2 = (WCHAR*) &buffer2;
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirPath);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"cycle_");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", workloadCycle);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", i);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", j);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileSuffix2);

            status = moveFile(filePathName1, filePathName2) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }
    }
    etwProvider.signalWorkloadStepEnd(L"move files to target directories") THROWS(std::exception);

    // read from files located in target directories
    logger.log(L"\n\nread from files located in target directories\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"read from files located in target directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            HANDLE hFile;

            WCHAR* filePathName2    = (WCHAR*) &buffer2;
            WCHAR* filePathNamePtr2 = (WCHAR*) &buffer2;
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirPath);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"cycle_");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", workloadCycle);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", i);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", j);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileSuffix2);

            status = openFile(filePathName2, &hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            status = readFile(hFile, contentBuffer, 1024) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            status = closeFile(hFile) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            for (UINT16 c = 0; c < 1024; c++)
            {
                if (contentBuffer[c] != j) throw EXCEPTION_CONTENT_CHECK_FAILED;
            }
        }
    }
    etwProvider.signalWorkloadStepEnd(L"read from files located in target directories") THROWS(std::exception);

    // delete files located in target directories
    logger.log(L"\n\ndelete files located in target directories\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete files located in target directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        logger.log(L"\n") THROWS(std::exception);
        for (UINT16 j = 0; j < numOfFiles; j++)
        {
            WCHAR* filePathName2    = (WCHAR*) &buffer2;
            WCHAR* filePathNamePtr2 = (WCHAR*) &buffer2;
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirPath);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"cycle_");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", workloadCycle);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", dirBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", i);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"\\");
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileBaseName2);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%04d", j);
            filePathNamePtr2 += wsprintfW(filePathNamePtr2, L"%ls", fileSuffix2);

            status = deleteFile(filePathName2) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }
    }
    etwProvider.signalWorkloadStepEnd(L"delete files located in target directories") THROWS(std::exception);

    // delete target directories
    logger.log(L"\n\ndelete target directories\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete target directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        WCHAR* dirPathName2    = (WCHAR*) &buffer2;
        WCHAR* dirPathNamePtr2 = (WCHAR*) &buffer2;
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%ls", dirPath);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"\\");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"cycle_");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%04d", workloadCycle);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"\\");
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%ls", dirBaseName2);
        dirPathNamePtr2 += wsprintfW(dirPathNamePtr2, L"%04d", i);

        status = deleteDir(dirPathName2) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete target directories") THROWS(std::exception);

    // delete directories
    logger.log(L"\n\ndelete directories\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete directories") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfDirs; i++)
    {
        WCHAR* dirPathName1    = (WCHAR*) &buffer1;
        WCHAR* dirPathNamePtr1 = (WCHAR*) &buffer1;
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirPath);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"cycle_");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", workloadCycle);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirBaseName1);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", i);

        status = deleteDir(dirPathName1) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete directories") THROWS(std::exception);

    // delete cycle directory
    logger.log(L"\n\ndelete cycle directory\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete cycle directory") THROWS(std::exception);
    {
        WCHAR* dirPathName1    = (WCHAR*) &buffer1;
        WCHAR* dirPathNamePtr1 = (WCHAR*) &buffer1;
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%ls", dirPath);
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"\\");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"cycle_");
        dirPathNamePtr1 += wsprintfW(dirPathNamePtr1, L"%04d", workloadCycle);

        status = deleteDir(dirPathName1) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete cycle directory") THROWS(std::exception);
}


VOID regWorkloads(IN UINT16 workloadCycle,   IN       HKEY   rootRegKey,        IN CONST WCHAR* regKeyPath,
                  IN UINT16 numOfRegKeys,    IN CONST WCHAR* regKeyBaseName1,   IN CONST WCHAR* regKeyBaseName2,
                  IN UINT16 numOfStrRegVals, IN CONST WCHAR* strRegValBaseName, IN CONST WCHAR* contentStrBase,
                  IN UINT16 numOfDwRegVals,  IN CONST WCHAR* dwRegValBaseName,
                  IN UINT32 delay)
                  THROWS(EXCEPTION, std::exception)
{
    BOOL status;

    WCHAR buffer1[1024];
    WCHAR buffer2[1024];
    WCHAR buffer3[1024];

    logger.log(L"\n\n\n\n\n"
               L"Registry Workload\n"
               L"=================\n")
               THROWS(std::exception);

    // create cycle registry key
    logger.log(L"\n\ncreate cycle registry key\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create cycle registry key") THROWS(std::exception);
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);

        status = createRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"create cycle registry key") THROWS(std::exception);

    // create registry keys
    logger.log(L"\n\ncreate registry keys\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"create registry keys") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyBaseName1);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", i);

        status = createRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"create registry keys") THROWS(std::exception);

    // set registry values
    logger.log(L"\n\nset registry values\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"set registry values") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyBaseName1);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", i);

        logger.log(L"\n") THROWS(std::exception);

        status = openRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        for (UINT16 j = 0; j < numOfStrRegVals; j++)
        {
            WCHAR* strRegValName    = (WCHAR*) &buffer2;
            WCHAR* strRegValNamePtr = (WCHAR*) &buffer2;
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%ls", strRegValBaseName);
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%04d", j);

            WCHAR* valueStr    = (WCHAR*) &buffer3;
            WCHAR* valueStrPtr = (WCHAR*) &buffer3;
            valueStrPtr += wsprintfW(valueStrPtr, L"%ls", contentStrBase);
            valueStrPtr += wsprintfW(valueStrPtr, L"%04d", j);

            status = setStrRegVal(hKey, strRegValName, valueStr) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }

        for (UINT16 j = 0; j < numOfDwRegVals; j++)
        {
            WCHAR* dwRegValName    = (WCHAR*) &buffer2;
            WCHAR* dwRegValNamePtr = (WCHAR*) &buffer2;
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%ls", dwRegValBaseName);
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%04d", j);

            status = setDwRegVal(hKey, dwRegValName, (DWORD) j) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"set registry values") THROWS(std::exception);

    // rename registry keys
    logger.log(L"\n\nrename registry keys\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"rename registry keys") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);

        WCHAR* regKeyName    = (WCHAR*) &buffer2;
        WCHAR* regKeyNamePtr = (WCHAR*) &buffer2;
        regKeyNamePtr += wsprintfW(regKeyNamePtr, L"%ls", regKeyBaseName1);
        regKeyNamePtr += wsprintfW(regKeyNamePtr, L"%04d", i);

        WCHAR* newRegKeyName    = (WCHAR*) &buffer3;
        WCHAR* newRegKeyNamePtr = (WCHAR*) &buffer3;
        newRegKeyNamePtr += wsprintfW(newRegKeyNamePtr, L"%ls", regKeyBaseName2);
        newRegKeyNamePtr += wsprintfW(newRegKeyNamePtr, L"%04d", i);

        status = openRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        status = renameRegKey(hKey, regKeyName, newRegKeyName) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"rename registry keys") THROWS(std::exception);

    // get registry values
    logger.log(L"\n\nget registry values\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"get registry values") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyBaseName2);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", i);

        logger.log(L"\n") THROWS(std::exception);

        status = openRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        for (UINT16 j = 0; j < numOfStrRegVals; j++)
        {
            WCHAR* strRegValName    = (WCHAR*) &buffer2;
            WCHAR* strRegValNamePtr = (WCHAR*) &buffer2;
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%ls", strRegValBaseName);
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%04d", j);

            WCHAR* targetValueStr    = (WCHAR*)&buffer3;
            WCHAR* targetValueStrPtr = (WCHAR*)&buffer3;
            targetValueStrPtr += wsprintfW(targetValueStrPtr, L"%ls", contentStrBase);
            targetValueStrPtr += wsprintfW(targetValueStrPtr, L"%04d", j);

            WCHAR* actualValueStr[100];
            status = getStrRegVal(hKey, strRegValName, (WCHAR*) &actualValueStr, 99) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            if (lstrcmpW(targetValueStr, (WCHAR*)&actualValueStr) != 0) throw EXCEPTION_CONTENT_CHECK_FAILED;
        }

        for (UINT16 j = 0; j < numOfDwRegVals; j++)
        {
            WCHAR* dwRegValName    = (WCHAR*) &buffer2;
            WCHAR* dwRegValNamePtr = (WCHAR*) &buffer2;
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%ls", dwRegValBaseName);
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%04d", j);

            DWORD value = 0xFFFF'FFFF;
            status = getDwRegVal(hKey, dwRegValName, &value) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);

            if (value != j) throw EXCEPTION_CONTENT_CHECK_FAILED;
        }

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"get registry values") THROWS(std::exception);

    // delete registry values
    logger.log(L"\n\ndelete registry values\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete registry values") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        HKEY hKey;

        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyBaseName2);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", i);

        logger.log(L"\n") THROWS(std::exception);

        status = openRegKey(rootRegKey, regKeyPathName, &hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);

        for (UINT16 j = 0; j < numOfStrRegVals; j++)
        {
            WCHAR* strRegValName    = (WCHAR*) &buffer2;
            WCHAR* strRegValNamePtr = (WCHAR*) &buffer2;
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%ls", strRegValBaseName);
            strRegValNamePtr += wsprintfW(strRegValNamePtr, L"%04d", j);

            status = deleteRegVal(hKey, strRegValName) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }

        for (UINT16 j = 0; j < numOfDwRegVals; j++)
        {
            WCHAR* dwRegValName    = (WCHAR*) &buffer2;
            WCHAR* dwRegValNamePtr = (WCHAR*) &buffer2;
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%ls", dwRegValBaseName);
            dwRegValNamePtr += wsprintfW(dwRegValNamePtr, L"%04d", j);

            status = deleteRegVal(hKey, dwRegValName) THROWS(std::exception);
            if (!status) throw EXCEPTION_API_CALL_FAILED;
            Sleep(delay);
        }

        status = closeRegKey(hKey) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete registry values") THROWS(std::exception);

    // delete registry keys
    logger.log(L"\n\ndelete registry keys\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete registry keys") THROWS(std::exception);
    for (UINT16 i = 0; i < numOfRegKeys; i++)
    {
        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyBaseName2);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", i);

        status = deleteRegKey(rootRegKey, regKeyPathName, false) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete registry keys") THROWS(std::exception);

    // delete cycle registry key
    logger.log(L"\n\ndelete cycle registry key\n\n") THROWS(std::exception);
    etwProvider.signalWorkloadStepStart(L"delete cycle registry key") THROWS(std::exception);
    {
        WCHAR* regKeyPathName    = (WCHAR*) &buffer1;
        WCHAR* regKeyPathNamePtr = (WCHAR*) &buffer1;
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%ls", regKeyPath);
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"\\");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"cycle_");
        regKeyPathNamePtr += wsprintfW(regKeyPathNamePtr, L"%04d", workloadCycle);

        status = deleteRegKey(rootRegKey, regKeyPathName, false) THROWS(std::exception);
        if (!status) throw EXCEPTION_API_CALL_FAILED;
        Sleep(delay);
    }
    etwProvider.signalWorkloadStepEnd(L"delete cycle registry key") THROWS(std::exception);
}



