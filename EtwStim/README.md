# ETWStim

ETWStim is a software that performs various deterministic workloads and logs them neatly. \
The workloads can be used as clean ground truth for the occurrence of deterministic
sequences of ETW events.

## Install ETW Provider Class

ETWStim comes with it's own custom ETW provider class "ETWStim" (C9C3587D-6B1A-4B37-A48C-A8F3C4BD4031). \
ETWStim includes a ETW provider of this provider class that signals starts and ends of performing the workloads, special workload steps or actions.

To use it, you have to install the provider class:
1. Download the [EtwProviderClass.zip](/uploads/5f472f9241ba08d7faf11ece418ace71/EtwProviderClass.zip) archive.
2. Unzip this archive.
3. Copy the contents to C:\ETWStim\EtwProviderClass.
4. Start CMD with administrator privileges.
5. Run C:\ETWStim\EtwProviderClass\installManifest.

## Usage

```
  ETWStim [options]


  Logfiles

    -l      --logfile       <str[80]:logFilePath>  [ <str[32]:logFileNamePrefix>  [ <str[8]:logFileNameSuffix> ] ]
                            "C:\ETWStim"             "ETWStim"                      ".log"

    -el     --eventlogfile  <str[80]:logFilePath>  [ <str[32]:logFileNamePrefix>  [ <str[8]:logFileNameSuffix> ] ]
                            "C:\ETWStim"             "ETWStimEvents"                ".log"

    -tf     --time-format   <enum:timeFormat>
                            TIMESTAMP_WIN        TIMESTAMP_WIN   Windows timestamp
                                                                 (number of 100 ns since 01.01.1601 0:00:00 UTC)
                                                 TIMESTAMP_UNIX  UNIX µs timestamp
                                                                 (number of µs since 01.01.1970 0:00:00 UTC)
                                                 RFC3339         YYYY-MM-DDTHH:MM:SS.ffffffZ

    -le    --log-etwstim-events
               enable reporting ETWStim events (default)
    -nle   --no-log-etwstim-events
               disable reporting ETWStim event


  Workload

    -c      --cycles  <int:cycles>
                      4

    -d      --delay   <int:delayInMs>
                      1


  File Workload

    -fwl   --file-workload
               enable performing registry workload (default)
    -nfwl  --no-file-workload
               disable performing registry workload

    -nd    --number-of-dirs   <int:numOfDirs>
                              10

    -nf    --number-of-files  <int:numOfFiles>
                              10

    -dp    --dir-path   <str[256]:dirPath>
                        "C:\ETWStim\workload"

    -dn    --dir-name   <str[32]:dirNamePrefix1>  <str[32]:dirNamePrefix2>
                        "XXX_"               "YYY_"

    -fn    --file-name  <str[32]:fileNamePrefix1>  <str[8]:fileNameSuffix1>  <str[32]:fileNamePrefix2>  <str[8]:fileNameSuffix2>  <str[32]:fileNamePrefix3>  <str[8]:fileNameSuffix3>
                        "EtwStim1"                 ".bin"                    "EtwStim2"                 ".etwstim"                "EtwStim3"                 ".stim"


  Registry Workload

    -rwl   --registry-workload
               enable performing registry workload (default)
    -nrwl  --no-registry-workload
               disable performing registry workload

    -nrk   --number-of-registry-keys          <int:numOfRegKeys>
                                              10

    -nrvs  --number-of-registry-values-str    <int:numOfRegValsStr>
                                              10

    -nrvd  --number-of-registry-values-dword  <int:numOfRegValsDw>
                                              10

    -rkr   --regkey-root         <enum:rootRegKey>
                                 HKEY_CURRENT_USER      HKEY_CLASSES_ROOT
                                                        HKEY_CURRENT_USER
                                                        HKEY_LOCAL_MACHINE
                                                        HKEY_USERS
                                                        HKEY_CURRENT_CONFIG

    -rkp   --regkey-path         <str[256]:regKeyPath>
                                 "Software\XXX"

    -rkn   --regkey-name         <str[32]:regKeyNamePrefix1>  <str[32]:regKeyNamePrefix2>
                                 "EtwStim1_"                  "EtwStim2_"

    -rvns  --regval-name-str     <str[32]:regValNamePrefixStr>
                                 "stimStrVal"

    -rvnd  --regval-name-dword   <str[32]:regVarNamePrefixDw>
                                 "stimDwVal"

    -rvc   --regval-content-str  <str[512]:regValContentPrefixStr>
                                 "XXX_"
```

## Output

### `EtwStim.log`

```
Filesystem Workload
===================


create directories

    1   2697037140 to 2697039492   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0000
    2   2697189145 to 2697192475   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0001
    3   2697339130 to 2697341031   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0002
    4   2697500381 to 2697503440   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0003
    5   2697658662 to 2697662180   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0004
    6   2697809437 to 2697810973   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0005
    7   2697962898 to 2697964612   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0006
    8   2698111647 to 2698113032   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0007
    9   2698262606 to 2698264326   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0008
   10   2698422785 to 2698424815   [   OK   ] create new dir                                    C:\EtwStim\workload\XXX_0009


create files

   11   2698582747 to 2698585792   [   OK   ] create new file / open new file                   264: C:\EtwStim\workload\XXX_0000\EtwStim1_0000.bin
   12   2698742510 to 2698743181   [   OK   ] close opened file                                 264: C:\EtwStim\workload\XXX_0000\EtwStim1_0000.bin
   13   2698903567 to 2698905498   [   OK   ] create new file / open new file                   248: C:\EtwStim\workload\XXX_0000\EtwStim1_0001.bin
   14   2699063937 to 2699064691   [   OK   ] close opened file                                 248: C:\EtwStim\workload\XXX_0000\EtwStim1_0001.bin
   15   2699217919 to 2699221490   [   OK   ] create new file / open new file                   260: C:\EtwStim\workload\XXX_0000\EtwStim1_0002.bin
   16   2699375417 to 2699375944   [   OK   ] close opened file                                 260: C:\EtwStim\workload\XXX_0000\EtwStim1_0002.bin
   17   2699533127 to 2699536462   [   OK   ] create new file / open new file                   268: C:\EtwStim\workload\XXX_0000\EtwStim1_0003.bin
   18   2699683138 to 2699683774   [   OK   ] close opened file                                 268: C:\EtwStim\workload\XXX_0000\EtwStim1_0003.bin
   19   2699843645 to 2699846348   [   OK   ] create new file / open new file                   252: C:\EtwStim\workload\XXX_0000\EtwStim1_0004.bin
   20   2700003131 to 2700003775   [   OK   ] close opened file                                 252: C:\EtwStim\workload\XXX_0000\EtwStim1_0004.bin
   21   2700153951 to 2700156144   [   OK   ] create new file / open new file                   260: C:\EtwStim\workload\XXX_0000\EtwStim1_0005.bin
   22   2700313422 to 2700314018   [   OK   ] close opened file                                 260: C:\EtwStim\workload\XXX_0000\EtwStim1_0005.bin
   23   2700474795 to 2700477580   [   OK   ] create new file / open new file                   272: C:\EtwStim\workload\XXX_0000\EtwStim1_0006.bin
   24   2700635818 to 2700636430   [   OK   ] close opened file                                 272: C:\EtwStim\workload\XXX_0000\EtwStim1_0006.bin
   25   2700790125 to 2700797126   [   OK   ] create new file / open new file                   264: C:\EtwStim\workload\XXX_0000\EtwStim1_0007.bin
   26   2700947653 to 2700948519   [   OK   ] close opened file                                 264: C:\EtwStim\workload\XXX_0000\EtwStim1_0007.bin
   27   2701098460 to 2701100801   [   OK   ] create new file / open new file                   252: C:\EtwStim\workload\XXX_0000\EtwStim1_0008.bin
   28   2701257923 to 2701258677   [   OK   ] close opened file                                 252: C:\EtwStim\workload\XXX_0000\EtwStim1_0008.bin
   29   2701407585 to 2701409390   [   OK   ] create new file / open new file                   256: C:\EtwStim\workload\XXX_0000\EtwStim1_0009.bin
   30   2701568171 to 2701568654   [   OK   ] close opened file                                 256: C:\EtwStim\workload\XXX_0000\EtwStim1_0009.bin

   ...
```

### `EtwStimEvents.jsonl`

```
{"Index": 1, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0000"}}
{"Index": 2, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 3, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 4, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 5, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 6, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0000"}}
{"Index": 7, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0000"}}
{"Index": 8, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 9, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 10, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 11, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 12, "Timestamp": 2697037140, "ActionIndex": 1, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 13, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0001"}}
{"Index": 14, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 15, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 16, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 17, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 18, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0001"}}
{"Index": 19, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0001"}}
{"Index": 20, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 21, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 22, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 23, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 24, "Timestamp": 2697189145, "ActionIndex": 2, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 25, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0002"}}
{"Index": 26, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 27, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 28, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 29, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 30, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0002"}}
{"Index": 31, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0002"}}
{"Index": 32, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 33, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 34, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 35, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 36, "Timestamp": 2697339130, "ActionIndex": 3, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 37, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0003"}}
{"Index": 38, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 39, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 40, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 41, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 42, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0003"}}
{"Index": 43, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0003"}}
{"Index": 44, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 45, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 46, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 47, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 48, "Timestamp": 2697500381, "ActionIndex": 4, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 49, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0004"}}
{"Index": 50, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 51, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 52, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 53, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 54, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0004"}}
{"Index": 55, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0004"}}
{"Index": 56, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 57, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 58, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 59, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 60, "Timestamp": 2697658662, "ActionIndex": 5, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 61, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0005"}}
{"Index": 62, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 63, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 64, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 65, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 66, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0005"}}
{"Index": 67, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0005"}}
{"Index": 68, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 69, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 70, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 71, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 72, "Timestamp": 2697809437, "ActionIndex": 6, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 73, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\EtwStim\workload\XXX_0006"}}
{"Index": 74, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 75, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 76, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 77, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 78, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0006"}}
{"Index": 79, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0006"}}
{"Index": 80, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 81, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 82, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 83, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 84, "Timestamp": 2697962898, "ActionIndex": 7, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 85, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0007"}}
{"Index": 86, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 87, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 88, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 89, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 90, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0007"}}
{"Index": 91, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0007"}}
{"Index": 92, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 93, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 94, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 95, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 96, "Timestamp": 2698111647, "ActionIndex": 8, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 97, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0008"}}
{"Index": 98, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}
{"Index": 99, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": true}
{"Index": 100, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 101, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 102, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 30, "EventTypeName": "CreateNewFile_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0008"}}
{"Index": 103, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 10, "EventTypeName": "NameCreate", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0008"}}
{"Index": 104, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 13, "EventTypeName": "Cleanup_V1", "Optional": false}
{"Index": 105, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 106, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 107, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 14, "EventTypeName": "Close_V1", "Optional": false}
{"Index": 108, "Timestamp": 2698262606, "ActionIndex": 9, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 24, "EventTypeName": "OperationEnd", "Optional": false}
{"Index": 109, "Timestamp": 2698422785, "ActionIndex": 10, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 12, "EventTypeName": "Create_V1", "Optional": false, "Payload": {"FileName": "C:\ETWStim\workload\XXX_0009"}}
{"Index": 110, "Timestamp": 2698422785, "ActionIndex": 10, "ActionType": "CreateDir", "ProviderClassGUID": "edd08927-9cc4-4e65-b970-c2560fb5c289", "ProviderClassName": "Microsoft-Windows-Kernel-File", "EventTypeID": 15, "EventTypeName": "Read_V1", "Optional": true}

...
```
