/**
 * HypErSIS DRAKVUF YaraScan Plugin
 *
 * This DRAKVUF plugin was created in the HypErSIS reseach project.
 *
 * @author Alexander Schmitz  (schmitz@internet-sicherheit.de)
 * @author Artur Leinweber    (leinweber@internet-sicherheit.de)
 *
 * @copyright Institut für Internet-Sicherheit, Westfälische Hochschule
 *
 * @ref https://threatlab.if-is.net/hypersis
 *
 * HypErSIS DRAKVUF is a fork of the origin DRAKVUF VMI solution
 * by Tamas K Lengyel (github.com/tklengyel/drakvuf)
 */



#include "yaramatch.h"



/**
 * Default constructor needed to use YaraMatch as template type in C++ std collections (list, map, set, etc.)
 */
YaraMatch::YaraMatch() = default;


/**
 * Constructor of YaraScan instance.
 *
 * @param[in]  ruleIndex    index of the corresponding YARA rule inside YARA automaton
 * @param[in]  rule         pointer to the corresponding YARA rule instance
 * @param[in]  scanContext  pointer to the corresponding YaraScanContext
 *                          (contains information about the match including the findings)
 */
YaraMatch::YaraMatch(IN UINT32 ruleIndex, IN YaraRule* rule, IN YaraScanContext* scanContext)
{
    this->ruleIndex    = ruleIndex;
    this->ruleName     = rule->identifier;
    this->yaraFilename = rule->ns->name;

    this->rule = rule;

    YaraSearchPattern* searchPatternList  = scanContext->rules->strings_table;
    UINT32             searchPatternCount = scanContext->rules->num_strings;
    YaraFindingList* findingList = scanContext->matches;
    for (UINT32 i = 0; i < searchPatternCount; i++)
    {
        YaraSearchPattern* searchPattern = searchPatternList + i;
        if (searchPattern->rule_idx == this->ruleIndex)
        {
            this->findings[i] = YaraFindings{searchPattern, findingList[i]};
        }
    }
}


/**
 * Does a debug print of this YaraMatch instance.
 *
 * @param[in]  currrentProcess     index of process that was currently scanned
 * @param[in]  processCount        number of all processes that were or will be scanned
 * @param[in]  currentPid          PID of process that was currently scanned
 * @param[in]  currentProcessName  name of the process that was currently scanned
 * @param[in]  memoryRegionList    list of memory regions of the process that was currently scanned
 */
void YaraMatch::printDebug(
    IN UINT16 currentProcess, IN UINT16 processCount,
    IN UINT32 currentPid, IN const CStr currentProcessName,
    IN const ArrayList<MemoryRegion>& memoryRegionList
) const
{
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) MATCH for YARA rule %04d %s in address space of process %d (%s)\n",
                currentProcess, processCount, currentPid, currentProcessName,
                this->ruleIndex,
                this->ruleName,
                currentPid,
                currentProcessName);

    for (Map<UINT32,YaraFindings>::const_iterator iter = this->findings.begin(); iter != this->findings.end(); iter++)
    {
        if (iter->second.findings.count == 0)
        {
            continue;
        }

        YaraSearchPattern* searchPattern = iter->second.searchPattern;
        CStr searchPatternName = searchPattern->identifier;
        CppStr searchPatternStr((CStr) searchPattern->string, searchPattern->length);

        PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s)     SEARCH PATTERN %s  \"%s\" \n",
                    currentProcess, processCount, currentPid, currentProcessName,
                    searchPatternName,
                    searchPatternStr.c_str());

        UINT32 memoryRegionIndex = 0;
        YaraFinding* finding = iter->second.findings.head;
        for (UINT32 i = 0; i < (UINT32) iter->second.findings.count; i++)
        {
            while (memoryRegionList[memoryRegionIndex].endAddr < (GuestVirtAddr64) finding->base &&
                   memoryRegionIndex < memoryRegionList.size())
            {
                memoryRegionIndex++;
            }

            CppStr findingStr;
            YaraFindingType findingType;
            if (finding->data_length >= 2 && finding->data[1] == '\0')
            {
                std::wstring_convert<std::codecvt_utf8_utf16<CHAR16>,CHAR16> convert;
                CppStr16 findingStr16(reinterpret_cast<CStr16>(finding->data), finding->data_length / 2);
                findingStr = convert.to_bytes(findingStr16);
                findingType = ((findingStr.length() * 2) < (UINT64) finding->data_length)
                                ? YARA_FINDING_BINARY
                                : YARA_FINDING_STR16;
            }
            else if (finding->data_length > 0)
            {
                findingStr = CppStr((CStr) finding->data, finding->data_length);
                findingType = (findingStr.length() < (UINT64) finding->data_length)
                                ? YARA_FINDING_BINARY
                                : YARA_FINDING_STR8;
            }

            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s)         "
                        "FINDING   %6s \"%s\"   at %016lX   in memory region %04d  %s  %s\n",
                        currentProcess, processCount, currentPid, currentProcessName,
                        yaraFindingTypeToString(findingType),
                        findingStr.c_str(),
                        finding->base + finding->offset,
                        memoryRegionIndex,
                        memRegionTypeToFormattedString(memoryRegionList[memoryRegionIndex].type).c_str(),
                        memoryRegionList[memoryRegionIndex].fileName.c_str());

            finding = finding->next;
        }
    }
}



/**
 * Does a output print of this YaraMatch instance (DRAKVUF resulting output).
 *
 * @param[in]  currentProcess  index of process that was currently scanned
 * @param[in]  processCount    number of all processes that were or will be scanned
 *
 * @param[in]  scanTime       time when the scan was started
 * @param[in]  scanOnTrigger  boolean that specifies whether the scan was caused by a trigger or
 *                            a demand request from DRAKVUF user on host
 *
 * @param[in]  scannedProcessID                  PID of the process that was currently scanned
 * @param[in]  scannedProcessName                name of the process that was currently scanned
 * @param[in]  scannedProcessExecutableFilename  filename of the executable of the process that
 *                                               was currently scanned
 * @param[in]  scannedProcessParentPID           PID of the parent process (PPID) of the process
 *                                               that was currently scanned
 * @param[in]  scannedProcessUserID              ID of the user context (Session ID) of the process
 *                                               that was currently scanned
 * @param[in]  scannedProcessMemoryRegionList    list with memory regions of the process that was
 *                                               currently scanned
 *
 * @param[in,ign]  triggerTime                       time when the causing trap triggered
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  syscallName                       name of the hooked syscall which invocation
 *                                                   causing the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingThreadID                   TID of the thread that triggered the trap and
 *                                                   caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingProcessID                  PID of the process whose thread triggered the trap
 *                                                   and caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingProcessName                name of the process whose thread triggered the trap
 *                                                   and caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingProcessExecutableFilename  filename of the executable of the process whose thread
 *                                                   triggered the trap and caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingProcessParentPID           PID of the parent process (PPID) of the process whose
 *                                                   thread triggered the trap and caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 * @param[in,ign]  causingUserID                     ID of the user context (Session ID) of the process
 *                                                   whose thread triggered the trap and caused the scan
 *                                                   (will be ignored if scanOnTrigger=false)
 *
 * @param[in]  yaraRuleKind  enum that specifies the kind of YARA automaton (one rule, ruleset, automaton)
 * @param[in]  yaraRulePath  path/filename of YARA rule file (one rule),
 *                           path/dirname of directory with YARA rule files (ruleset) or
 *                           path/filename of binary YARA automaton file (automaton)
 *
 * @param[in]  outputFormat          OutputFormat enum that specifies which how the DRAKVUF stdout output should be
 *                                   formatted
 * @param[in,opt]  txtStream         optional additional output file stream formatted in TXT
 * @param[in,opt]  jsonStream        optional additional output file stream formatted in JSON
 * @param[in,ign]  jsonStdoutPretty  boolean value that specifies whether JSON formatted DRAKVUF stdout stream
 *                                   should be prety printed
 *                                   (will be ignored if outputFormat!=JSON)
 * @param[in,ign]  jsonStreamPretty  boolean value that specifies whether the optinal additional JSON file stream
 *                                   should be prety printed
 *                                   (will be ignored if jsonStreamPrety==NULL)
 */
void YaraMatch::print(
    IN UINT16 currentProcess, IN UINT16 processCount,
    IN TIME64 scanTime, IN bool scanOnTrigger,
    IN UINT32 scannedProcessID, IN const CStr scannedProcessName,
    IN const CStr scannedProcessExecutableFilename,
    IN UINT32 scannedProcessParentPID, IN SINT64 scannedProcessUserID,
    IN const ArrayList<MemoryRegion>& scannedProcessMemoryRegionList,
    IN IGN TIME64 triggerTime, IN IGN const CStr syscallName,
    IN IGN UINT32 causingThreadID,
    IN IGN UINT32 causingProcessID, IN IGN const CStr causingProcessName,
    IN IGN const CStr causingProcessExecutableFilename,
    IN IGN UINT32 causingProcessParentPID, IN IGN SINT64 causingUserID,
    IN YaraRuleKind yaraRuleKind, const CStr yaraRulePath,
    IN OutputFormat outputFormat, IN OPT FILE* txtStream, IN OPT FILE* jsonStream,
    IN IGN bool jsonStdoutPretty, IN IGN bool jsonStreamPretty
) const
{
    if (verbose)
    {
        this->printDebug(currentProcess, processCount,
                         scannedProcessID, scannedProcessName,
                         scannedProcessMemoryRegionList);
    }

    JsonObj* jsonMatchObj      = nullptr;
    JsonObj* jsonPatternsArray = nullptr;

    if (outputFormat == OutputFormat::OUTPUT_TXT || outputFormat == OutputFormat::OUTPUT_DEFAULT)
    {
        fprintf(stdout, "[YaraScanner] MATCH for YARA rule %04d %s in address space of process %d (%s)\n",
                this->ruleIndex,
                this->ruleName,
                scannedProcessID,
                scannedProcessName);
        fprintf(stdout, "[YaraScanner]   - timestamp:   %016lu\n", scanTime);
        fprintf(stdout, "[YaraScanner]   - YARA rule:   %s\n",     this->ruleName);
        fprintf(stdout, "[YaraScanner]   - YARA file:   %s\n",     this->yaraFilename);
        fprintf(stdout, "[YaraScanner]   - PID:         %d\n",     scannedProcessID);
        fprintf(stdout, "[YaraScanner]   - executable:  %s\n",     scannedProcessExecutableFilename);
        fprintf(stdout, "[YaraScanner]   - parent PID:  %d\n",     scannedProcessParentPID);
        fprintf(stdout, "[YaraScanner]   - user ID:     %ld\n",    scannedProcessUserID);

        if (scanOnTrigger)
        {
            fprintf(stdout, "[YaraScanner] TRIGGERED on systemcall %s by thread %d of process %d (%s)\n",
                    syscallName,
                    causingThreadID,
                    causingProcessID,
                    causingProcessName);
            fprintf(stdout, "[YaraScanner]   - timestamp:   %016lu\n", scanTime);
            fprintf(stdout, "[YaraScanner]   - syscall:     %s\n",     syscallName);
            fprintf(stdout, "[YaraScanner]   - TID:         %d\n",     causingThreadID);
            fprintf(stdout, "[YaraScanner]   - PID:         %d\n",     causingProcessID);
            fprintf(stdout, "[YaraScanner]   - executable:  %s\n",     causingProcessExecutableFilename);
            fprintf(stdout, "[YaraScanner]   - parent PID:  %d\n",     causingProcessParentPID);
            fprintf(stdout, "[YaraScanner]   - user ID:     %ld\n",    causingUserID);
        }

        fprintf(stdout, "[YaraScanner] FINDINGS \n");
    }
    if (txtStream != nullptr)
    {
        fprintf(txtStream, "[YaraScanner] MATCH for YARA rule %04d %s in address space of process %d (%s)\n",
                this->ruleIndex,
                this->ruleName,
                scannedProcessID,
                scannedProcessName);
        fprintf(txtStream, "[YaraScanner]   - timestamp:   %016lu\n", scanTime);
        fprintf(txtStream, "[YaraScanner]   - YARA rule:   %s\n",     this->ruleName);
        fprintf(txtStream, "[YaraScanner]   - YARA file:   %s\n",     this->yaraFilename);
        fprintf(txtStream, "[YaraScanner]   - PID:         %d\n",     scannedProcessID);
        fprintf(txtStream, "[YaraScanner]   - executable:  %s\n",     scannedProcessExecutableFilename);
        fprintf(txtStream, "[YaraScanner]   - parent PID:  %d\n",     scannedProcessParentPID);
        fprintf(txtStream, "[YaraScanner]   - user ID:     %ld\n",    scannedProcessUserID);

        if (scanOnTrigger)
        {
            fprintf(txtStream, "[YaraScanner] TRIGGERED on systemcall %s by thread %d of process %d (%s)\n",
                    syscallName,
                    causingThreadID,
                    causingProcessID,
                    causingProcessName);
            fprintf(txtStream, "[YaraScanner]   - timestamp:   %016lu\n", scanTime);
            fprintf(txtStream, "[YaraScanner]   - syscall:     %s\n",     syscallName);
            fprintf(txtStream, "[YaraScanner]   - TID:         %d\n",     causingThreadID);
            fprintf(txtStream, "[YaraScanner]   - PID:         %d\n",     causingProcessID);
            fprintf(txtStream, "[YaraScanner]   - executable:  %s\n",     causingProcessExecutableFilename);
            fprintf(txtStream, "[YaraScanner]   - parent PID:  %d\n",     causingProcessParentPID);
            fprintf(txtStream, "[YaraScanner]   - user ID:     %ld\n",    causingUserID);
        }

        fprintf(txtStream, "[YaraScanner] FINDINGS \n");
    }
    if (outputFormat == OutputFormat::OUTPUT_JSON || jsonStream != nullptr)
    {
        jsonMatchObj = json_object_new_object();

        JsonObj* jsonRuleObj = json_object_new_object();
        json_object_object_add(jsonMatchObj, "yaraRule", jsonRuleObj);

        // idea: dump full EPROCESS struct

        json_object_object_add(jsonRuleObj, "id",       json_object_new_int(this->ruleIndex));
        json_object_object_add(jsonRuleObj, "name",     json_object_new_string(this->ruleName));
        json_object_object_add(jsonRuleObj, "filename", json_object_new_string(this->yaraFilename));

        JsonObj* jsonTargetObj = json_object_new_object();
        json_object_object_add(jsonMatchObj, "target", jsonTargetObj);

        json_object_object_add(jsonTargetObj, "type",         json_object_new_string("PROCESS_ADDRESS_SPACE"));
        json_object_object_add(jsonTargetObj, "pid",          json_object_new_int   (scannedProcessID));
        json_object_object_add(jsonTargetObj, "name",         json_object_new_string(scannedProcessName));
        json_object_object_add(jsonTargetObj, "executable",   json_object_new_string(scannedProcessExecutableFilename));
        json_object_object_add(jsonTargetObj, "parentPid",    json_object_new_int   (scannedProcessParentPID));
        json_object_object_add(jsonTargetObj, "userID",       json_object_new_int64 (scannedProcessUserID));

        if (scanOnTrigger)
        {
            JsonObj* jsonTriggerObj = json_object_new_object();
            json_object_object_add(jsonMatchObj, "trigger", jsonTriggerObj);

            json_object_object_add(jsonTriggerObj, "syscall",                  json_object_new_string(syscallName));
            json_object_object_add(jsonTriggerObj, "triggerTime",              json_object_new_uint64(triggerTime));
            json_object_object_add(jsonTriggerObj, "causingThreadID",          json_object_new_int   (causingThreadID));
            json_object_object_add(jsonTriggerObj, "causingProcessID",         json_object_new_int   (causingProcessID));
            json_object_object_add(jsonTriggerObj, "causingProcessName",       json_object_new_string(causingProcessName));
            json_object_object_add(jsonTriggerObj, "causingProcessExecutable", json_object_new_string(causingProcessExecutableFilename));
            json_object_object_add(jsonTriggerObj, "causingProcessParentPID",  json_object_new_int   (causingProcessParentPID));
            json_object_object_add(jsonTriggerObj, "causingUserID",            json_object_new_int64 (causingUserID));
        }

        JsonObj* jsonScanObj = json_object_new_object();
        json_object_object_add(jsonMatchObj, "scan", jsonScanObj);

        json_object_object_add(jsonScanObj, "type",          json_object_new_string(scanOnTrigger
                                                                                    ? "TRIGGER_CONTROLLED_SCAN"
                                                                                    : "HOST_INSTRUCTED_SCAN"));
        json_object_object_add(jsonScanObj, "scanTime",      json_object_new_int   (scanTime));
        if (yaraRuleKind == YaraRuleKind::YARA_SINGLE_RULE)
        {
            json_object_object_add(jsonScanObj, "yaraRuleFile",  json_object_new_string(yaraRulePath));
        }
        else if (yaraRuleKind == YaraRuleKind::YARA_RULESET)
        {
            json_object_object_add(jsonScanObj, "yaraRuleDir",   json_object_new_string(yaraRulePath));
        }
        else if (yaraRuleKind == YaraRuleKind::YARA_AUTOMATON)
        {
            json_object_object_add(jsonScanObj, "yaraAutomaton", json_object_new_string(yaraRulePath));
        }

        jsonPatternsArray = json_object_new_array();
        json_object_object_add(jsonMatchObj, "patterns", jsonPatternsArray);
    }


    for (Map<UINT32,YaraFindings>::const_iterator iter = this->findings.begin();
         iter != this->findings.end();
         iter++)
    {
        if (iter->second.findings.count == 0)
        {
            continue;
        }

        JsonObj* jsonFindingsArray = nullptr;

        YaraSearchPattern* searchPattern = iter->second.searchPattern;
        CStr searchPatternName = searchPattern->identifier;
        CppStr searchPatternStr((CStr) searchPattern->string, searchPattern->length);

        if (outputFormat == OutputFormat::OUTPUT_TXT || outputFormat == OutputFormat::OUTPUT_DEFAULT)
        {
            fprintf(stdout, "[YaraScanner]     SEARCH PATTERN %s  \"%s\" \n",
                    searchPatternName,
                    searchPatternStr.c_str());
        }
        if (txtStream != nullptr)
        {
            fprintf(txtStream, "[YaraScanner]     SEARCH PATTERN %s  \"%s\" \n",
                    searchPatternName,
                    searchPatternStr.c_str());
        }
        if (outputFormat == OutputFormat::OUTPUT_JSON || jsonStream != nullptr)
        {
            JsonObj* jsonPatternObj = json_object_new_object();
            json_object_array_add(jsonPatternsArray, jsonPatternObj);

            json_object_object_add(jsonPatternObj, "name",    json_object_new_string(searchPatternName));
            json_object_object_add(jsonPatternObj, "pattern", json_object_new_string(searchPatternStr.c_str()));

            jsonFindingsArray = json_object_new_array();
            json_object_object_add(jsonPatternObj, "findings", jsonFindingsArray);
        }

        const ArrayList<MemoryRegion>& memoryRegionList = scannedProcessMemoryRegionList;
        UINT32 memoryRegionIndex = 0;
        YaraFinding* finding = iter->second.findings.head;
        bool nextMemoryRegion = true;
        for (UINT32 i = 0; i < (UINT32) iter->second.findings.count; i++)
        {
            while (memoryRegionList[memoryRegionIndex].endAddr < (GuestVirtAddr64) finding->base &&
                   memoryRegionIndex < memoryRegionList.size())
            {
                memoryRegionIndex++;
                nextMemoryRegion = true;
            }

            if (nextMemoryRegion)
            {
                if (outputFormat == OutputFormat::OUTPUT_TXT || outputFormat == OutputFormat::OUTPUT_DEFAULT)
                {
                    fprintf(stdout, "[YaraScanner]         MEMORY REGION %04d  %016lX  %s  %s\n",
                    memoryRegionIndex,
                    memoryRegionList[memoryRegionIndex].startAddr,
                    memRegionTypeToString(memoryRegionList[memoryRegionIndex].type).c_str(),
                    memoryRegionList[memoryRegionIndex].fileName.c_str());
                }
                if (txtStream != nullptr)
                {
                    fprintf(txtStream, "[YaraScanner]         MEMORY REGION %04d  %016lX  %s  %s\n",
                    memoryRegionIndex,
                    memoryRegionList[memoryRegionIndex].startAddr,
                    memRegionTypeToString(memoryRegionList[memoryRegionIndex].type).c_str(),
                    memoryRegionList[memoryRegionIndex].fileName.c_str());
                }
                nextMemoryRegion = false;
            }

            CppStr findingStr;
            YaraFindingType findingType;
            if (finding->data_length >= 2 && finding->data[1] == '\0')
            {
                std::wstring_convert<std::codecvt_utf8_utf16<CHAR16>,CHAR16> convert;
                CppStr16 findingStr16(reinterpret_cast<CStr16>(finding->data), finding->data_length / 2);
                findingStr = convert.to_bytes(findingStr16);
                findingType = ((findingStr.length() * 2) < (UINT64) finding->data_length)
                                ? YARA_FINDING_BINARY
                                : YARA_FINDING_STR16;
            }
            else if (finding->data_length > 0)
            {
                findingStr = CppStr((CStr) finding->data, finding->data_length);
                findingType = (findingStr.length() < (UINT64) finding->data_length)
                                ? YARA_FINDING_BINARY
                                : YARA_FINDING_STR8;
            }

            if (outputFormat == OutputFormat::OUTPUT_TXT || outputFormat == OutputFormat::OUTPUT_DEFAULT)
            {
                fprintf(stdout, "[YaraScanner]             FINDING at 0x%016lX   %6s \"%s\" %s\n",
                       finding->base + finding->offset,
                       yaraFindingTypeToString(findingType),
                       (findingType == YARA_FINDING_STR8 || findingType == YARA_FINDING_STR16)
                            ? findingStr.c_str()
                            : "",
                       getHexDump(finding->data, finding->data_length).c_str());
            }
            if (txtStream != nullptr)
            {
                fprintf(txtStream, "[YaraScanner]             FINDING at 0x%016lX   %6s \"%s\" %s\n",
                       finding->base + finding->offset,
                       yaraFindingTypeToString(findingType),
                       (findingType == YARA_FINDING_STR8 || findingType == YARA_FINDING_STR16)
                            ? findingStr.c_str()
                            : "",
                       getHexDump(finding->data, finding->data_length).c_str());
            }
            if (outputFormat == OutputFormat::OUTPUT_JSON || jsonStream != nullptr)
            {
                JsonObj* jsonFindingObj = json_object_new_object();
                json_object_array_add(jsonFindingsArray, jsonFindingObj);

                json_object_object_add(jsonFindingObj, "virtualAddress", json_object_new_uint64(finding->base + finding->offset));
                json_object_object_add(jsonFindingObj, "pageNumber",     json_object_new_uint64(finding->base / 4096));
                json_object_object_add(jsonFindingObj, "pageBaseVA",     json_object_new_uint64(finding->base));
                json_object_object_add(jsonFindingObj, "pageOffset",     json_object_new_uint64(finding->offset));
                json_object_object_add(jsonFindingObj, "size",           json_object_new_uint64(finding->data_length));
                json_object_object_add(jsonFindingObj, "dataType",       json_object_new_string(yaraFindingTypeToString(findingType)));
                if (findingType == YARA_FINDING_STR8 || findingType == YARA_FINDING_STR16)
                {
                    json_object_object_add(jsonFindingObj, "string",         json_object_new_string(findingStr.c_str()));
                }
                json_object_object_add(jsonFindingObj, "hexDump",        json_object_new_string(getHexDump(finding->data, finding->data_length).c_str()));

                JsonObj* jsonMemoryRegionObj = json_object_new_object();
                json_object_object_add(jsonFindingObj, "memoryRegion", jsonMemoryRegionObj);

                json_object_object_add(jsonMemoryRegionObj, "id",                     json_object_new_int(memoryRegionIndex));
                json_object_object_add(jsonMemoryRegionObj, "type",                   json_object_new_string(memRegionTypeToString(memoryRegionList[memoryRegionIndex].type).c_str()));
                json_object_object_add(jsonMemoryRegionObj, "startAddress",           json_object_new_uint64(memoryRegionList[memoryRegionIndex].startAddr));
                json_object_object_add(jsonMemoryRegionObj, "endAddress",             json_object_new_uint64(memoryRegionList[memoryRegionIndex].endAddr));
                json_object_object_add(jsonMemoryRegionObj, "size",                   json_object_new_uint64(memoryRegionList[memoryRegionIndex].size));
                json_object_object_add(jsonMemoryRegionObj, "startPageNumber",        json_object_new_uint64(memoryRegionList[memoryRegionIndex].startPageNumber));
                json_object_object_add(jsonMemoryRegionObj, "endPageNumber",          json_object_new_uint64(memoryRegionList[memoryRegionIndex].endPageNumber));
                json_object_object_add(jsonMemoryRegionObj, "pageCount",              json_object_new_uint64(memoryRegionList[memoryRegionIndex].pageCount));
                json_object_object_add(jsonMemoryRegionObj, "isOriginallyReadable",   json_object_new_boolean(memoryRegionList[memoryRegionIndex].isReadable));
                json_object_object_add(jsonMemoryRegionObj, "isOriginallyWriteable",  json_object_new_boolean(memoryRegionList[memoryRegionIndex].isWriteable));
                json_object_object_add(jsonMemoryRegionObj, "isOriginallyExecutable", json_object_new_boolean(memoryRegionList[memoryRegionIndex].isExecutable));
                json_object_object_add(jsonMemoryRegionObj, "copyOnWrite",            json_object_new_boolean(memoryRegionList[memoryRegionIndex].copyOnWrite));
                json_object_object_add(jsonMemoryRegionObj, "fileName",               json_object_new_string(memoryRegionList[memoryRegionIndex].fileName.c_str()));
                json_object_object_add(jsonMemoryRegionObj, "pathFileName",           json_object_new_string(memoryRegionList[memoryRegionIndex].pathFileName.c_str()));
            }

            finding = finding->next;
        }

    }

    if (outputFormat == OutputFormat::OUTPUT_TXT || outputFormat == OutputFormat::OUTPUT_DEFAULT)
    {
        fprintf(stdout, "\n");
    }
    if (txtStream != nullptr)
    {
        fprintf(txtStream, "\n");
    }
    if (outputFormat == OutputFormat::OUTPUT_JSON)
    {
        JsonOutputFlags jsonStdoutFlags = jsonStdoutPretty ? JSON_C_TO_STRING_PRETTY : JSON_C_TO_STRING_PLAIN;
        fprintf(stdout,
                "[YaraScanner] \"match\":%s\n\n",
                json_object_to_json_string_ext(jsonMatchObj, jsonStdoutFlags));
    }
    if (jsonStream != nullptr)
    {
        JsonOutputFlags jsonStreamFlags = jsonStreamPretty ? JSON_C_TO_STRING_PRETTY : JSON_C_TO_STRING_PLAIN;
        fprintf(jsonStream,
                "[YaraScanner] \"match\":%s\n\n",
                json_object_to_json_string_ext(jsonMatchObj, jsonStreamFlags));
    }

    if (outputFormat == OutputFormat::OUTPUT_JSON || jsonStream != nullptr)
    {
        json_object_put(jsonMatchObj);
    }
}
