# HypErSIS DRAKVUF YaraScanner Plugin



## CLI

activate the plugin
```
-a yarascanner
```

### specify YARA rules for scanning
```
--yarascanner-rule <path to rule file>
                YARA rule file

--yarascanner-ruleset <path to directory>
                Directory with YARA rule files (traversed recursivly)

--yarascanner-automaton <path to automaton>
                Pre compiled YARA automaton
```
### demand scanning (immediate scanning)
```
--yarascanner-pid <list with pids>
                PIDs of one or multiple processes whose
                virtual address spaces will be scanned
                If this option is not used, the address spaces of all
                processes will be scanned.
                This option is used for immediate scanning and has no
                effect if any syscall trigger is used.
                (comma seperated list without spaces)
                example: 354,7896,6234,125

(--yarascanner-procnames <list with process names>)

(--yarascanner-scan-all)
```
### triggered scanning
```
--yarascanner-syscall-trigger <list with syscall names>
                If this option is used, the yarascanner scans the address space
                of the process that triggers one of the given syscalls
                (triggered scanning).
                Otherwise all specified processes (--yarascanner-pid) will
                be scanned now (immediate scanning).
                (comma seperated list without spaces)
                example: NtTerminateProcess,KeDelayExecutionThread,KiDeliverApc

--yarascanner-include-pids <list with pids>
                When a process triggers one of the specified system call traps
                it will only be scanned if it is in this list.
                This option is used for triggered scanning and has no
                effect if no syscall trap is specified (immediate scanning).
                (comma seperated list without spaces)
                example: 354,7896,6234,125

--yarascanner-exclude-pids <list with pids>
                When a process triggers one of the specified system call traps
                it will only be scanned if it is not in this list.
                This option is used for triggered scanning and has no
                effect if no syscall trap is specified (immediate scanning).
                (comma seperated list without spaces)
                example: 354,7896,6234,125

(--yarascanner-include-procnames <list with process names>)

(--yarascanner-exclude-procnames <list with process names>)

--yarascanner-pid <list with pids>
                PIDs of one or multiple processes whose
                virtual address spaces will be scanned
                If this option is not used, the address spaces of all
                processes will be scanned.
                This option is used for immediate scanning and has no
                effect if any syscall trigger is used.
                (comma seperated list without spaces)
                example: 354,7896,6234,125

(--yarascanner-procnames <list with process names>)

(--yarascanner-scan-all)
```
### filter memory regions that should be scanned
```
--yarascanner-permission-filter <permissions>
                Permission filter:
                Only scann memory regions with specified permissions
                syntax: "rwx" "-w-" "r-x" "--x" "rw-"

(--yarascanner-type-filter <list with types>)

(--yarascanner-size-filter <size>)
```
### dump memory on match
```
(--yarascanner-dump-proc <filename>)

(--yarascanner-dump-mem-region <filename>)

(--yarascanner-dump-always)
```
### control the output
```
--yarascanner-json-pretty
                Enables pretty printing for JSON output (scan results) on stdout.

--yarascanner-txt-file <path to output file>
                optional output file for TXT output (scan results)

--yarascanner-json-file <path to output file>
                optional output file for JSON output (scan results)

--yarascanner-json-file <path to output file>
                Enables pretty printing for JSON output (scan results) on specified
                JSON output file.
```

## How to use

### demand scanning
Scan all address spaces of all guest processes now. \
The scan will be performed immediately (VCPUs will not be stopped).
```
-a yarascanner
--yarascanner-rule <path to rule file>
```
DRAKVUF will end after the scan is finished. \
Do not use this scan mode in parallel with other activated plugins.

Scan the address spaces of processes 2568, 423, 715 now.
```
-a yarascanner
--yarascanner-rule <path to rule file>
--yarascanner-pid 2568,423,715
```

### triggered scanning

Scan the process which invokes the systemcalls NtCreateProcess or NtTerminateProcess. \
The scan will be performed at the invokation time (causing VCPU will be stopped).
```
-a yarascanner
--yarascanner-rule <path to rule file>
--yarascanner-syscall-trigger NtCreateProcess,NtTerminateProcess
```
After the scan is finished, the execution returns to DRAKVUF event loop. \
You can use this scan mode in parallel with other activated plugins.

#### process filter for triggered scanning

Scan the processes 256, 859 and 4123 when they invoke the systemcalls NtCreateProcess or NtTerminateProcess. \
Only the process that invokes the systemcall will be scanned.
But it has to be one of the three specified processes.
```
-a yarascanner
--yarascanner-rule <path to rule file>
--yarascanner-syscall-trigger NtCreateProcess,NtTerminateProcess
--yarascanner-include-pids 256,859,4123
```

Scan the process which invokes the systemcalls NtCreateProcess or NtTerminateProcess,
but exclude the processes 456 and 3227. \
Only the process that invokes the systemcall will be scanned.
But it must not be excluded.
```
-a yarascanner
--yarascanner-rule <path to rule file>
--yarascanner-syscall-trigger NtCreateProcess,NtTerminateProcess
--yarascanner-exclude-pids 456,3227
```

## How it works

pseudo code
```
main(rule | ruleset | preCompiledAutomaton, opt pidList, opt procIncludeList | procExcludeList, opt memRegionFilterConditions):

    automaton = createYaraAutomaton(rule | ruleset | preCompiledAutomaton)

    scanner = craeteYaraScanner(automaton)

    if triggeredScanning:
        setupSyscallTrigger(scanner, cbScanTrigger)
        exit to DRAKVUF event loop

    else if demandScanning:
        if pidList not specified:
            put all PIDs to pidList
        for each pid in pidList:
            scanProcessAddressSpace(scanner, pid)
        exit DRAKVUF



cbScanTrigger(scanner, pid):

    if procIncludeList exist and pid not in procIncludeList:
        exit to DRAKVUF event loop
    else if procExcludeList exist and pid in procExcludeList:
        exit to DRAKVUF event loop

    scanProcessAddressSpace(scanner, pid)



scanProcessAddressSpace(scanner, pid):

    vadList = traverseVadTree(pid)

    filterWhichShouldScan(vadList, memRegionFilterConditions)

    matches = scanMemoryBlocks(scanner, vadList)

    print(matches)
```


### How it realy works

```
main(rule | ruleset | preCompiledAutomaton, opt pidList, opt procIncludeList | procExcludeList, opt memRegionFilterConditions):

    automaton = createYaraAutomaton(rule | ruleset | preCompiledAutomaton)

    scanner = craeteYaraScanner(automaton)

    if triggeredScanning:
        setupSyscallTrigger(scanner, cbScanTrigger)
        exit to DRAKVUF event loop

    else if demandScanning:
        if pidList not specified:
            put all PIDs to pidList
        for each pid in pidList:
            scanProcessAddressSpace(scanner, pid)
        exit DRAKVUF



cbScanTrigger(scanner, pid):

    if procIncludeList exist and pid not in procIncludeList:
        exit to DRAKVUF event loop
    else if procExcludeList exist and pid in procExcludeList:
        exit to DRAKVUF event loop

    scanProcessAddressSpace(scanner, pid)



scanProcessAddressSpace(scanner, pid):

    traverseVadTree(pid, cbVadNodeVisited)

    scanMemoryBlocks(scanner, cbGetNextBlock, cbScanEventReceived)

    print(matches)



cbVadNodeVisited(vadNode):

    if vadNode fulfill memRegionFilterConditions:
        vadNode.markToScan()

    add vadNode to vadList



cbGetNextBlock() -> (ptr, size):

    if currentPage == None:
        while (currentVadNode == None or notToScan):
            currentVadNode = get next vadNode from vadList
            if and currentVadNode is vadList.last:
                return None

        currentPages = mmapMemRegion(currentVadNode)
        // mmapMemRegion performs multiple mmap operations for
        // all pages of the MemRegion and returns a list
        // with pointers (null if the page is not present)

        currentPage = currentPages.firstPage

    else:
        unmap(currentPage)


    while currentPage is not present:
        if currentPage == currentPages.lastPage
            if currentVadNode is vadList.last:
                return None
            while (currentVadNode == notToScan):
                currentVadNode = get next vadNode from vadList
                if and currentVadNode is vadList.last:
                    return None

            currentPages = mmapMemRegion(currentVadNode)
            // mmapMemRegion performs multiple mmap operations for
            // all pages of the MemRegion and returns a list
            // with pointers (null if the page is not present)

            currentPage = currentPages.firstPage

        currentPage++


    return (currentPage.ptr, 4KiB)



cbScanEventReceived(eventMsg):

    case eventMsg is RULE_MATCHED:
        add match to matchlist

    case eventMsg is RULE_NOT_MATCHED:
        pass

    case eventMsg is SCAN_FINISHED:
        print(matchList)
```

## used VMI capabilities

- for scanning
  - process list enumeration
    - read virtual memory
  - VAD tree traversal
    - read virtual memory
  - yara scan of a memory region
    - map part of guest virtual address space into host virtaul address space
- scan on syscall invokation
  - set breakpoints in guest virtual address space
    - Alt2pm (hide guest manipulation)
  - read VCPU register
  - read virtual memory
