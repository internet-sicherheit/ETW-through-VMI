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



#include "yarascanner.h"

#include <sys/mman.h>

#include "colors.h"



/**
 * Escape sequences configuration for colored output
 */
#define FMT_RESET       ESC_RESET

#define FMT_MATCHED     ESC_FG_LIGHT_GREEN
#define FMT_NOT_MATCHED ESC_FG_LIGHT_RED

#define FMT_SCANNING    ESC_FG_LIGHT_WHITE



/**
 * Constructor of the YaraScanner plugin
 *
 * @param[in] drakvuf       pointer to drakvuf instance
 * @param[in] config        pointer to struct with config settings (from CLI args) for this yarascanner plugin
 * @param[in] outputFormat  specified output format (from CLI arg -o) (CSV, TXT, JSON, etc.)
 *
 * @throws  in case of an error the constructor function throws an exception with status code
 */
YaraScanner::YaraScanner(IN Drakvuf* drakvuf, IN const YaraScannerConfig* config, IN OutputFormat outputFormat)
THROWS(STATUS)
    : PluginEx(drakvuf, outputFormat)
    , drakvuf(drakvuf)
    , vmiLock(drakvuf)
    , config(*config)
    , outputFormat(outputFormat)
    , yaraAutomaton(nullptr)
{
    STATUS status;

    // initialize some instance variables
    this->triggerTime          = UNDEFINED64;
    this->triggeredSyscallName = nullptr;

    this->causingThreadID                  = UNDEFINED32;
    this->causingProcessID                 = UNDEFINED32;
    this->causingProcessName               = nullptr;
    this->causingProcessExecutableFilename = nullptr;
    this->causingProcessParentPID          = UNDEFINED32;
    this->causingUserID                    = UNDEFINED32;

    this->currentProcessName     = nullptr;
    this->currentProcessPathName = nullptr;

    this->currentAccessList = nullptr;

    // only TXT and JSON output formats are supported
    if (outputFormat != OutputFormat::OUTPUT_DEFAULT &&
        outputFormat != OutputFormat::OUTPUT_TXT &&
        outputFormat != OutputFormat::OUTPUT_JSON)
    {
        PRINT_ERROR("[YaraScanner] Error: output format not supported \n");
        throw EXIT_FAILURE;
    }

    // open optional file/pipe output streams
    if (this->config.txtStreamFilePathName != nullptr)
    {
        this->txtOutputStream = fopen(this->config.txtStreamFilePathName, "w");
        if (this->txtOutputStream == nullptr)
        {
            PRINT_ERROR("[YaraScanner] Error: could not open TXT output file %s (%d) \n",
                        this->config.txtStreamFilePathName, errno);
            PRINT_ERROR("[YaraScanner]        %s \n", strerror(errno));
            throw EXIT_FAILURE;
        }
    }
    else
    {
        this->txtOutputStream = nullptr;
    }
    if (this->config.jsonStreamFilePathName != nullptr)
    {
        this->jsonOutputStream = fopen(this->config.jsonStreamFilePathName, "w");
        if (this->jsonOutputStream == nullptr)
        {
            PRINT_ERROR("[YaraScanner] Error: could not open JSON output file %s (%d) \n",
                        this->config.jsonStreamFilePathName, errno);
            PRINT_ERROR("[YaraScanner]        %s \n", strerror(errno));
            throw EXIT_FAILURE;
        }
    }
    else
    {
        this->jsonOutputStream = nullptr;
    }

    // initialize LibYara
    status = yr_initialize();
    if (status != ERROR_SUCCESS)
    {
        PRINT_ERROR("[YaraScanner] Error: could not initialize YARA library (%d) \n", status);
        PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
        throw EXIT_FAILURE;
    }

    // create/load YARA automaton
    switch (this->config.ruleKind)
    {
        case YaraRuleKind::YARA_SINGLE_RULE:
            PRINT_DEBUG("[YaraScanner] create YARA automaton from rule (%s) \n", this->config.ruleFilePathName);
            status = this->createYaraAutomatonFromRule();
            if (status != ERROR_SUCCESS)
            {
                PRINT_ERROR("[YaraScanner] Error: could not create YARA automaton from rule (%d) \n", status);
                throw EXIT_FAILURE;
            }
            break;
        case YaraRuleKind::YARA_RULESET:
            PRINT_DEBUG("[YaraScanner] create YARA automaton from ruleset (%s) \n", this->config.rulesetDirPath);
            status = this->createYaraAutomatonFromRuleset();
            if (status != ERROR_SUCCESS)
            {
                PRINT_ERROR("[YaraScanner] Error: could not create YARA automaton from ruleset (%d) \n", status);
                throw EXIT_FAILURE;
            }
            break;
        case YaraRuleKind::YARA_AUTOMATON:
            PRINT_DEBUG("[YaraScanner] load YARA automaton (%s) \n", this->config.automatonFilePathName);
            status = this->loadYaraAutomaton();
            if (status != ERROR_SUCCESS)
            {
                PRINT_ERROR("[YaraScanner] Error: could not load YARA automaton (%d) \n", status);
                throw EXIT_FAILURE;
            }
            break;
    }

    // create YARA scanner
    status = yr_scanner_create(this->yaraAutomaton, &(this->yaraProcessor));
    if (status != ERROR_SUCCESS)
    {
        PRINT_ERROR("[YaraScanner] Error: could not create YARA processor (%d) \n", status);
        PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
        throw EXIT_FAILURE;
    }

    // operation mode branching (requested scanning, triggered scanning, immediate scanning)
    if (this->config.scanOnRequest)
    {
        status = this->setupPluginCallHandler();
        if (status != EXIT_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not setup call handler for requests from external plugins (%d) \n", status);
            throw EXIT_FAILURE;
        }
    }
    if (this->config.scanOnTrigger)
    {
        status = this->setupScanTrigger();
        if (status != EXIT_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not setup scan trigger (%d) \n", status);
            throw EXIT_FAILURE;
        }
    }
    if (this->config.scanNow)
    {
        status = this->scanNow();
        if (status != EXIT_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not scan now (%d) \n", status);
            throw EXIT_FAILURE;
        }
        if (!(this->config.scanOnRequest) && !(this->config.scanOnTrigger))
        {
            throw EXIT_SUCCESS;
        }
    }
}



/**
 * Destructor of YaraScanner plugin
 */
YaraScanner::~YaraScanner()
{
    STATUS status;

    if (this->currentProcessName != nullptr)
    {
        delete this->currentProcessName;
        this->currentProcessName = nullptr;
    }

    if (this->yaraProcessor != nullptr)
    {
        yr_scanner_destroy(this->yaraProcessor);
        this->yaraProcessor = nullptr;
    }

    if (this->yaraAutomaton != nullptr)
    {
        status = yr_rules_destroy(this->yaraAutomaton);
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not destroy YARA automaton (%d) \n", status);
        }
        this->yaraAutomaton = nullptr;
    }

    status = yr_finalize();
    if (status != ERROR_SUCCESS)
    {
        PRINT_ERROR("[YaraScanner] Error: could not finalize YARA library (%d) \n", status);
    }

    if (this->txtOutputStream != nullptr)
    {
        status = fclose(this->txtOutputStream);
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not close TXT output file (%d) \n", status);
        }
        this->txtOutputStream = nullptr;
    }

    if (this->jsonOutputStream != nullptr)
    {
        status = fclose(this->jsonOutputStream);
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not close JSON output file (%d) \n", status);
        }
        this->jsonOutputStream = nullptr;
    }

}



/**
 * creates the YARA automaton of this plugin instance from
 * one rule file specified by filename in config struct
 * of this plugin instance
 *
 * @read   this->config.ruleFilePathName  filename of YARA rule file
 * @write  this->yaraAutomaton            compiled automaton
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::createYaraAutomatonFromRule()
{
    STATUS status = ERROR_SUCCESS;

    FILE* yaraRuleFile = nullptr;
    YaraCompiler* yaraCompiler = nullptr;

    try
    {
        yaraRuleFile = fopen(this->config.ruleFilePathName, "r");
        if (yaraRuleFile == nullptr)
        {
            PRINT_ERROR("[YaraScanner] Error: could not open YARA rule file (%s) \n",
                        this->config.ruleFilePathName);
            throw status;
        }

        status = yr_compiler_create(&yaraCompiler);
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not create YARA compiler (%d) \n", status);
            PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
            throw status;
        }

        status = yr_compiler_add_file(yaraCompiler, yaraRuleFile, nullptr, this->config.ruleFilePathName);
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not read YARA rule file (%d) \n", status);
            PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
            throw status;
        }

        status = yr_compiler_get_rules(yaraCompiler, &(this->yaraAutomaton));
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not compile YARA rule (%d) \n", status);
            PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
            throw status;
        }

        yr_compiler_destroy(yaraCompiler);
        yaraCompiler = nullptr;

        status = fclose(yaraRuleFile);
        yaraRuleFile = nullptr;
        if (status != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: could not close YARA rule file (%s) \n",
                        this->config.ruleFilePathName);
            throw status;
        }
    }
    catch (int exception)
    {
        if (yaraRuleFile != nullptr)
        {
            status = fclose(yaraRuleFile);
            yaraRuleFile = nullptr;
            if (status != ERROR_SUCCESS)
            {
                PRINT_ERROR("[YaraScanner] Error: could not close YARA rule file (%s) \n",
                            this->config.ruleFilePathName);
            }
        }
        if (yaraCompiler != nullptr)
        {
            yr_compiler_destroy(yaraCompiler);
            yaraCompiler = nullptr;
        }
        return exception;
    }
    return ERROR_SUCCESS;
}



/**
 * creates the YARA automaton of this plugin instance from
 * a directory with multiple rule files (recursively traversed)
 * specified by the path of the dir in config struct
 * of this plugin instance
 *
 * @read   this->config.rulesetDirPath  dirname of directory with YARA rule files
 * @write  this->yaraAutomaton          compiled automaton
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::createYaraAutomatonFromRuleset()
{
    PRINT_ERROR("[YaraScanner] Error: --yarascanner-ruleset not implemented yet \n");
    return ERROR_SYNTAX_ERROR;
}



/**
 * loads the YARA automaton of this plugin instance from
 * a YARA automaton file specified by filename in config struct
 * of this plugin instance
 *
 * @read   this->config.automatonFilePathName  filename of YARA automaton file
 * @write  this->yaraAutomaton                 compiled automaton
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::loadYaraAutomaton()
{
    STATUS status = ERROR_SUCCESS;

    status = yr_rules_load(this->config.automatonFilePathName, &(this->yaraAutomaton));
    if (status != ERROR_SUCCESS)
    {
        PRINT_ERROR("[YaraScanner] Error: could not load YARA automaton (%d) \n", status);
        PRINT_ERROR("[YaraScanner]        %s \n", getYaraErrorString(status).c_str());
        return status;
    }
    return ERROR_SUCCESS;
}



/**
 *
 */
STATUS YaraScanner::setupPluginCallHandler()
{
    pluginCallManager.registerFunction<YaraScanner, PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace>(
        PLUGIN_ID__YARASCANNER,
        FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
        this,
        &YaraScanner::on_externalPlugin_scanProcessAddressSpaceRequested
    );

    pluginCallManager.registerFunction<YaraScanner, PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces>(
        PLUGIN_ID__YARASCANNER,
        FUNCTION_ID__YARASCANNER__SCAN_ALL_ADDR_SPACES,
        this,
        &YaraScanner::on_externalPlugin_scanAllAddressSpacesRequested
    );

    return EXIT_SUCCESS;
}



/**
 * installs a VMI syscall trap for every syscall given in config struct
 *
 * @read   this->config.triggerSyscallNames  list with syscall names that should be hooked
 * @write  this->scanTrapList                list with all installed syscall traps
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::setupScanTrigger()
{
    for (const CppStr& syscallName : this->config.triggerSyscallNames)
    {
        SPTR<SyscallHook> scanTrap = createSyscallHook(syscallName, &YaraScanner::on_scanTrap_triggered);
        if (scanTrap == nullptr)
        {
            PRINT_ERROR("[YaraScanner] Error: could not setup trap on syscall %s \n", syscallName.c_str());
            return EXIT_FAILURE;
        }

        this->scanTrapList.push_back(scanTrap);
    }

    return EXIT_SUCCESS;
}



/**
 * scans address spaces of all specified processes (CLI argument)
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::scanNow()
{
    bool status;

    // If PID list/set with specified processes to scan (CLI argument)
    // is empty, the set will be filled with PIDs of all processes
    // on guest system
    if (this->config.pidSet.empty())
    {
        this->processListTraversalCallbackContext.plugin = this;
        this->processListTraversalCallbackContext.process_visited_callback = &YaraScanner::on_process_visited;
        status = drakvuf_enumerate_processes(this->drakvuf,
                                             &(ProcessListTraversalCallbackContext<YaraScanner>::on_process_visited),
                                             &(this->processListTraversalCallbackContext));
        if (!status)
        {
            PRINT_ERROR("[YaraScanner] Error: could not traverse process list \n");
            return EXIT_FAILURE;
        }
    }

    // Scan address spaces of all processes in PID list/set
    {
        this->matchesCount = 0;

        this->processCount = this->config.pidSet.size();
        this->currentProcess = 1;
        for (UINT32 pid : this->config.pidSet)
        {
            // Scan address space of one process
            this->scanProcessAddressSpace(pid);
            this->currentProcess++;
        }
    }

    PRINT_DEBUG("[YaraScanner] Result: %d matches in all scanned address spaces \n", this->matchesCount);

    return EXIT_SUCCESS;
}



/**
 * scans address space of one specified process
 *
 * @param[in]  pid  PID of the process that should be scanned
 *
 * @returns  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::scanProcessAddressSpace(IN UINT32 pid)
{
    STATUS yaraStatus;
    bool status;

    // initialize some state variables of the scanning process
    {
        this->currentMatchesCount = 0;
        this->currentMatches.clear();

        this->currentPid = pid;
        this->currentVadList.clear();
    }

    // determine address to EPROCESS struct of the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d) find EPROCESS struct of process %d\n",
                this->currentProcess, this->processCount, this->currentPid,
                this->currentPid);
    status = drakvuf_find_process(this->drakvuf, this->currentPid, NULL, &(this->currentEProcessAddr));
    if (!status)
    {
        PRINT_ERROR("[YaraScanner] Error: process %d not found \n",
                    this->currentPid);
        return status;
    }

    // determine name of the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d) determine name of process %d\n",
                this->currentProcess, this->processCount, this->currentPid,
                this->currentPid);
    if (this->currentProcessName != nullptr)
    {
        delete this->currentProcessName;
        this->currentProcessName = nullptr;
    }
    this->currentProcessName = drakvuf_get_process_name(this->drakvuf, this->currentEProcessAddr, false);
    if (this->currentProcessName == nullptr)
    {
        PRINT_ERROR("[YaraScanner] Error: could not determine name of process %d\n",
                    this->currentPid);
        return EXIT_FAILURE;
    }

    // determine executable path of the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) determine executable path of process %d (%s)\n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                this->currentPid, this->currentProcessName);
    if (this->currentProcessPathName != nullptr)
    {
        delete this->currentProcessPathName;
        this->currentProcessPathName = nullptr;
    }
    this->currentProcessPathName = drakvuf_get_process_name(this->drakvuf, this->currentEProcessAddr, true);
    if (this->currentProcessPathName == nullptr)
    {
        PRINT_ERROR("[YaraScanner] Error: could not determine executable path of process %d (%s)\n",
                    this->currentPid, this->currentProcessName);
        return EXIT_FAILURE;
    }

    // determine parent PID (PPID) of the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) determine parent PID of process %d (%s)\n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                this->currentPid, this->currentProcessName);
    SINT32 ppid;
    status = drakvuf_get_process_ppid(this->drakvuf, this->currentEProcessAddr, &ppid);
    if (!status && ppid >= 0)
    {
        PRINT_ERROR("[YaraScanner] Error: could not determine parent PID of process %d (%s)\n",
                    this->currentPid, this->currentProcessName);
        return EXIT_FAILURE;
    }
    this->currentParentPid = (UINT32) ppid;

    // determine user context (sessioin ID) of the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) determine user context of process %d (%s)\n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                this->currentPid, this->currentProcessName);
    this->currentUserID = drakvuf_get_process_userid(this->drakvuf, this->currentEProcessAddr);
    if (this->causingUserID < 0)
    {
        PRINT_ERROR("[YaraScanner] Error: could not determine user context of process %d (%s)\n",
                    this->currentPid, this->currentProcessName);
        return EXIT_FAILURE;
    }

    // fill a list with all VAD nodes of the process that should be scannedof the process that should be scanned
    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) traverse VAD tree of process %d (%s)\n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                this->currentPid, this->currentProcessName);
    this->vadTreeTraversalCallbackContext.plugin = this;
    this->vadTreeTraversalCallbackContext.vad_visited_callback = &YaraScanner::on_vad_visited;
    status = drakvuf_traverse_mmvad(this->drakvuf,
                                    this->currentEProcessAddr,
                                    &(VadTreeTraversalCallbackContext<YaraScanner>::on_vad_visited),
                                    &(this->vadTreeTraversalCallbackContext));
    if (status)
    {
        PRINT_ERROR("[YaraScanner] Error: could not traverse VAD tree of process %d (%s)\n",
                    this->currentPid, this->currentProcessName);
        return status;
    }

    // except if VAD list is empty
    if (this->currentVadList.empty())
    {
        PRINT_ERROR("[YaraScanner] Error: VAD tree of process %d (%s) is empty\n",
                    this->currentPid, this->currentProcessName);
        return EXIT_FAILURE;
    }

    // scan all memory regions (from VAD list)
    {
        this->yaraMemBlockIter.context    = &(this->yaraCallbackContext);
        this->yaraMemBlockIter.first      = &(YaraCallbackContext<YaraScanner>::on_memBlockIter_first);
        this->yaraMemBlockIter.next       = &(YaraCallbackContext<YaraScanner>::on_memBlockIter_next);
        this->yaraMemBlockIter.file_size  = nullptr;
        this->yaraMemBlockIter.last_error = 0;

        this->yaraMemBlockDesc.context    = &(this->yaraCallbackContext);
        this->yaraMemBlockDesc.fetch_data = &(YaraCallbackContext<YaraScanner>::on_memBlockDesc_fetchData);

        this->yaraCallbackContext.plugin                           = this;
        this->yaraCallbackContext.memBlockIter_first_callback      = &YaraScanner::on_iter_first;
        this->yaraCallbackContext.memBlockIter_next_callback       = &YaraScanner::on_iter_next;
        this->yaraCallbackContext.memBlockDesc_fetchData_callback  = &YaraScanner::on_memoryBlockDescriptor_fetchData;
        this->yaraCallbackContext.scanner_messageReceived_callback = &YaraScanner::on_yaraScanner_messageReceived;

        yr_scanner_set_callback(this->yaraProcessor,
                                &(YaraCallbackContext<YaraScanner>::on_scanner_messageReceived),
                                &(this->yaraCallbackContext));
        this->scanTime = g_get_real_time();
        yaraStatus = yr_scanner_scan_mem_blocks(this->yaraProcessor, &(this->yaraMemBlockIter));
        if (yaraStatus != ERROR_SUCCESS)
        {
            PRINT_ERROR("[YaraScanner] Error: error occured while scanning memory of process %d (%s)"
                        "(error code: %d) \n",
                        this->currentPid, this->currentProcessName, yaraStatus);
            PRINT_ERROR("[YaraScanner]        %s \n",
                        getYaraErrorString(yaraStatus).c_str());
            return yaraStatus;
        }
    }

    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) Result: %d rules match in process %d (%s)\n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                this->currentMatchesCount, this->currentPid, this->currentProcessName);

    return EXIT_SUCCESS;
}



/**
 * This function maps the choosen memory region (by this->currentVadIndex) of the guest process which is
 * currently being scanned into this DRAKVUF process that it can be scanned.
 * This function will be called into callback context of yr_scanner_scan_mem_blocks function.
 *
 * @returns  boolean value that indicates whether this operation was successful
 */
bool YaraScanner::mapMemoryRegion()
{
    VmiStatus status;

    MemoryRegion& memRegion = this->currentVadList[this->currentVadIndex];

    this->currentAccessList = (BYTE**) g_realloc((void*) this->currentAccessList, memRegion.pageCount * sizeof(BYTE*));

    // VMI_PM_NONE     0   /**< no page mode */
    // VMI_PM_UNKNOWN  1   /**< unknown paging mode */
    // VMI_PM_LEGACY   2   /**< x86 32-bit paging */
    // VMI_PM_PAE      3   /**< x86 PAE paging */
    // VMI_PM_IA32E    4   /**< x86 IA-32e paging */   guest paging mode (IA-32e = AMD64)
    // VMI_PM_AARCH32  5   /**< ARM 32-bit paging */
    // VMI_PM_AARCH64  6   /**< ARM 64-bit paging */
    // VMI_PM_EPT_4L   7   /**< x86 4-level EPT */     host paging mode
    // VMI_PM_EPT_5L   8   /**< x86 5-level EPT */

    // VMI_TM_NONE              0   /**< No translation is required, address is physical address */
    // VMI_TM_PROCESS_DTB       1   /**< Translate addr via specified pagetable (aka. directory table base). */
    // VMI_TM_PROCESS_PT        1   /**< Translate addr via specified pagetable. */
    // VMI_TM_PROCESS_PID       2   /**< Translate addr by finding process first to use its DTB. */
    // VMI_TM_KERNEL_SYMBOL     3   /**< Find virtual address of kernel symbol and translate it via kernel DTB. */

    AccessContext accessContext;
    accessContext.version             = ACCESS_CONTEXT_VERSION;
    accessContext.page_mode           = VMI_PM_NONE;
    accessContext.nested_page_mode    = VMI_PM_NONE;
    accessContext.translate_mechanism = VMI_TM_PROCESS_PID;
    accessContext.pid                 = memRegion.pid;
    accessContext.addr                = memRegion.startAddr;
    status = vmi_mmap_guest(this->vmiLock, &accessContext, memRegion.pageCount, (void**) this->currentAccessList);
    if (status != VMI_SUCCESS)
    {
        PRINT_ERROR("[YaraScanner] Error: mapping guest memory region %04d of process %d (%s) failed\n",
                    this->currentVadIndex, this->currentPid, this->currentProcessName);
        return false;
    }

    this->currentMemoryRegionAddr = memRegion.startAddr;
    this->currentAccessIndex = 0;
    this->currentAccessListSize = memRegion.pageCount;
    return true;
}



/**
 * This function increments the access pointer that points to the next present page
 * of the currently being scanned address space of guest process.
 * This function will be called into callback context of yr_scanner_scan_mem_blocks function.
 *
 * @returns  boolean value that indicates whether this operation was successful
 */
bool YaraScanner::gotoNextAccessPointer()
{
    bool done = false;

    while (!done)
    {
        bool isPagePresent = (this->currentAccessIndex < this->currentAccessListSize)
                         ? (this->currentAccessList[this->currentAccessIndex] != nullptr)
                         : false;
        if (isPagePresent)
        {
            done = true;
        }
        else
        {
            if (this->currentAccessIndex < this->currentAccessListSize)
            {
                this->currentAccessIndex++;
            }
            else
            {
                if (this->currentVadIndex < this->currentVadList.size())
                {
                    this->currentVadIndex++;
                    while(this->currentVadIndex < this->currentVadList.size() &&
                          !this->currentVadList[this->currentVadIndex].toScan)
                    {
                        this->currentVadIndex++;
                    }
                    if (this->currentVadIndex < this->currentVadList.size())
                    {
                        PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) mapping memory region %04d \n",
                                    this->currentProcess, this->processCount,
                                    this->currentPid, this->currentProcessName,
                                    this->currentVadIndex);
                        bool status = this->mapMemoryRegion();
                        if (status)
                        {
                            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) "
                                        FMT_SCANNING "scanning memory region %04d" FMT_RESET "\n",
                                        this->currentProcess, this->processCount,
                                        this->currentPid, this->currentProcessName,
                                        this->currentVadIndex);
                        }
                    }
                }
                else
                {
                    done = true;
                }
            }
        }
    }

    if (this->currentVadIndex < this->currentVadList.size())
    {
        this->currentPage = this->currentAccessList[this->currentAccessIndex];
        return true;
    }
    else
    {
        this->currentPage = nullptr;
        return false;
    }
}



/**
 * Callback function that will be called if an external plugin requests
 * a scan of a specific process address space
 *
 * @param[in]  params  pointer to a struct with IN/OUT parameters of the requested function
 *                     IN UINT32 pid  process id of the process which address space should be scanned
 *
 * @return  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::on_externalPlugin_scanProcessAddressSpaceRequested(IN PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace* params)
{
    return this->scanProcessAddressSpace(params->pid);
}



/**
 * Callback function that will be called if an external plugin requests
 * a scan of all process address spaces
 *
 * @param[in]  params  pointer to a struct with IN/OUT parameters of the requested function
 *                     NONE
 *
 * @return  status code (ERROR_SUCCESS on success)
 */
STATUS YaraScanner::on_externalPlugin_scanAllAddressSpacesRequested(IN PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces* params)
{
    UNUSED(params);
    return this->scanNow();
}



/**
 * Callback function that will be called by DRAKVUF event loop when
 * an installed scan trap triggers (e.g. syscall tarp)
 *
 * @param[in]  drak      pointer to the DRAKLVUF instance
 * @param[in]  trapInfo  pointer to the TrapInfo struct that contains context
 *                       information of the triggering trap and the guest state
 *                       at interception time (TID, PID, vCPU registers, etc.)
 *
 * @returns  enum that specifies how DRAKVUF should resume intercepted guest execution
 */
EventResponse YaraScanner::on_scanTrap_triggered(IN Drakvuf* drak, IN TrapInfo* trapInfo)
{
    this->triggerTime          = g_get_real_time();
    this->triggeredSyscallName = trapInfo->trap->name;

    PRINT_DEBUG("[YaraScanner] process %d (%s) triggered the %s syscall trap \n",
                trapInfo->proc_data.pid, trapInfo->proc_data.name, trapInfo->trap->name);

    // proof whether current PID is in include list (specified by CLI args)
    if (this->config.pidFilterMode == YaraScannerConfig::PID_INCLUDE_FILTER)
    {
        if (this->config.pidSet.find(trapInfo->proc_data.pid) == this->config.pidSet.end())
        {
            PRINT_DEBUG("[YaraScanner] but process %d will not be scanned because pid is not on the include list \n",
                        trapInfo->proc_data.pid);
            return VMI_EVENT_RESPONSE_NONE;
        }
    }
    // proof whether current PID is not in exclude list (specified by CLI args)
    else if (this->config.pidFilterMode == YaraScannerConfig::PID_EXCLUDE_FILTER)
    {
        if (this->config.pidSet.find(trapInfo->proc_data.pid) != this->config.pidSet.end())
        {
            PRINT_DEBUG("[YaraScanner] but process %d will not be scanned because pid is on the exclude list \n",
                        trapInfo->proc_data.pid);
            return VMI_EVENT_RESPONSE_NONE;
        }
    }

    // extract processName from exeFilename of the cuurent process
    CStr exeFilename = trapInfo->proc_data.name;
    CStr processName = exeFilename + strlen(exeFilename) - 1;
    while (processName > exeFilename && processName[0] != '\\')
    {
        processName--;
    }
    if (processName[0] == '\\')
    {
        processName++;
    }

    // initialize state variables that describe the causing event / causing guest state
    this->causingThreadID                  = trapInfo->proc_data.tid;
    this->causingProcessID                 = trapInfo->proc_data.pid;
    this->causingProcessName               = processName;
    this->causingProcessExecutableFilename = exeFilename;
    this->causingProcessParentPID          = trapInfo->proc_data.ppid;
    this->causingUserID                    = trapInfo->proc_data.userid;

    // scan address space of current process
    PRINT_DEBUG("[YaraScanner] process %d will be scanned now \n",
                trapInfo->proc_data.pid);
    this->scanProcessAddressSpace(trapInfo->proc_data.pid);

    return VMI_EVENT_RESPONSE_NONE;
}



/**
 * Callback function that will be called by drakvuf_enumerate_process function
 * for every process that DRAKVUF finds on guest system.
 * The function adds the PID of the found process to the PID list/set.
 *
 * @param[in]  eProcessAddr  virtual guest address of EPROCESS struct of found process
 */
void YaraScanner::on_process_visited(IN GuestVirtAddr64 eProcessAddr)
{
    bool status;

    SINT32 pid;
    status = drakvuf_get_process_pid(this->drakvuf, eProcessAddr, &pid);
    if (!status)
    {
        PRINT_ERROR("[YaraScanner] Error: could not determine PID (EPROCESS address: %lx) \n",
                    eProcessAddr);
        return;
    }

    this->config.pidSet.insert((UINT32) pid);
}



/**
 * Callback function that will be called by drakvuf_traverse_vad_tree function
 * for every VAD node that DRAKVUF visits in the VAD tree of the specified process.
 * The function adds the VAD node to the VAD node list of the currently scanned
 * process address space.
 *
 * @param[in]  vadInfo  Pointer to the VadInfo struct DRAKVUF creates for every visited VAD node.
 *                      The VadInfo struct contains prepared information about the corresponding
 *                      VAD node.
 *
 * @returns  boolean value that indicates whether the VAD tree traversal should be stopped
 *           (true: stop traversal,  false: keep going)
 */
bool YaraScanner::on_vad_visited(IN VadInfo* vadInfo)
{
    // add visited VAD node to VAD node list
    this->currentVadList.push_back(MemoryRegion(this->drakvuf, *vadInfo, MEM_USER_SPACE, this->currentPid));

    // mark memory region (described by VAD node) to be scanned
    // if its size is lower than 4 GiB
    if (this->currentVadList.back().size < 4'294'967'296)  // lower than 4 GiB
    {
        this->currentVadList.back().markToScan();
    }

    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) memory region %04zu:  %s\n",
                this->currentProcess,
                this->processCount,
                this->currentPid,
                this->currentProcessName,
                this->currentVadList.size() - 1,
                this->currentVadList.back().toString().c_str());

    return false;
}



/**
 * Callback function that will be called by yr_scanner_scan_mem_blocks to get the first memory block (page)
 * of guest process address space that should be scanned.
 *
 * @returns  pointer to YaraMemoryBlockDescriptor that describes the first memory block (page) that should be scanned
 */
YaraMemoryBlockDescriptor* YaraScanner::on_iter_first()
{
    bool status = false;

    this->currentVadIndex = 0;
    this->currentAccessIndex = 0;

    PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) start scanning memory regions \n",
                this->currentProcess, this->processCount, this->currentPid, this->currentProcessName);

    while(this->currentVadIndex < this->currentVadList.size() && !this->currentVadList[this->currentVadIndex].toScan)
    {
        this->currentVadIndex++;
    }
    if (this->currentVadIndex < this->currentVadList.size())
    {
        PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) mapping memory region %04d \n",
                    this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                    this->currentVadIndex);
        status = this->mapMemoryRegion();
        if (status)
        {
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) "
                        FMT_SCANNING "scanning memory region %04d" FMT_RESET "\n",
                        this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                        this->currentVadIndex);
        }
    }
    while (this->currentVadIndex < this->currentVadList.size() && !status)
    {
        this->currentVadIndex++;
        while(this->currentVadIndex < this->currentVadList.size() &&
              !this->currentVadList[this->currentVadIndex].toScan)
        {
            this->currentVadIndex++;
        }
        if (this->currentVadIndex < this->currentVadList.size())
        {
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) mapping memory region %04d \n",
                        this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                        this->currentVadIndex);
            status = this->mapMemoryRegion();
            if (status)
            {
                PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) "
                            FMT_SCANNING "scanning memory region %04d" FMT_RESET "\n",
                            this->currentProcess, this->processCount, this->currentPid, this->currentProcessName,
                            this->currentVadIndex);
            }
        }
    }

    if (status)
    {
        status = this->gotoNextAccessPointer();
    }

    if (status)
    {
        this->yaraMemBlockDesc.base = this->currentMemoryRegionAddr + this->currentAccessIndex * 4096;
        this->yaraMemBlockDesc.size = 4096;
        return &(this->yaraMemBlockDesc);
    }
    else
    {
        this->yaraMemBlockDesc.base = 0;
        this->yaraMemBlockDesc.size = 0;
        return nullptr;
    }
}



/**
 * Callback function that will be called by yr_scanner_scan_mem_blocks to get the next memory block (page)
 * of guest process address space that should be scanned.
 *
 * @returns  pointer to YaraMemoryBlockDescriptor that describes the next memory block (page) that should be scanned
 */
YaraMemoryBlockDescriptor* YaraScanner::on_iter_next()
{
    munmap(this->currentPage, 4096);
    this->currentPage = nullptr;

    this->currentAccessIndex++;

    bool status = this->gotoNextAccessPointer();

    if (status)
    {
        this->yaraMemBlockDesc.base = this->currentMemoryRegionAddr + this->currentAccessIndex * 4096;
        this->yaraMemBlockDesc.size = 4096;
        return &(this->yaraMemBlockDesc);
    }
    else
    {
        this->yaraMemBlockDesc.base = 0;
        this->yaraMemBlockDesc.size = 0;
        return nullptr;
    }
}



/**
 * Callback function that will be called by yr_scanner_scan_mem_blocks to get a pointer to
 * the data that the current memoryBlockDescriptor describes. This is the pointer to
 * the beginning of the mapped guest page that should be scanned.
 *
 * @returns  Pointer to the data that the current memoryBlockDescriptor describes.
 *           This is the pointer to the beginning of the mapped guest page that should be scanned.
 */
const BYTE* YaraScanner::on_memoryBlockDescriptor_fetchData()
{
    return this->currentPage;
}



/**
 * Callback function that will be called by yr_scanner_scan_mem_blocks when the YARA scanner
 * emits an event message.
 *
 * @param[in]  context      pointer to YARA scan context
 * @param[in]  messageCode  code number that describes the event message type
 *                          (CALLBACK_MSG_RULE_MATCHING, CALLBACK_MSG_RULE_NOT_MATCHING, CALLBACK_MSG_SCAN_FINISHED,
 *                           CALLBACK_MSG_IMPORT_MODULE, CALLBACK_MSG_MODULE_IMPORTED, CALLBACK_MSG_TOO_MANY_MATCHES,
 *                           CALLBACK_MSG_CONSOLE_LOG)
 * @param[in]  messageData  pointer to data of the event message (message data type depends on the message type)
 *                          (for CALLBACK_MSG_RULE_MATCHING:      messageData is YaraRule;
 *                           for CALLBACK_MSG_RULE_NOT_MATCHING:  messageData is YaraRule;
 *                           for CALLBACK_MSG_SCAN_FINISHED:      no messageData... NULL;
 *                           for CALLBACK_MSG_IMPORT_MODULE:      messageData is YaraModuleImport;
 *                           for CALLBACK_MSG_MODULE_IMPORTED:    messageData is YaraModuleImport;
 *                           for CALLBACK_MSG_TOO_MANY_MATCHES:   messageData is YaraSearchPattern;
 *                           for CALLBACK_MSG_CONSOLE_LOG:        messageData is CStr)
 *
 * @returns  status code that indicates whether the YARA scanning should be abort or keep going
 *           (CALLBACK_CONTINUE: keep going)
 */
int YaraScanner::on_yaraScanner_messageReceived(IN YaraScanContext* context, IN int messageCode, IN void* messageData)
{
    static UINT32 ruleIndex = 0;

    switch (messageCode)
    {
        // This event massage will be received for every rule that has matched
        // at the end of the whole scan of one process address space.
        // This message will not be received while scanning, it will be received after the scan has finished
        // and before the CALLBACK_MSG_SCAN_FINISHED will be received.
        case CALLBACK_MSG_RULE_MATCHING:
        {
            YaraRule* rule = (YaraRule*) messageData;
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) rule "
                        FMT_MATCHED "%04d %s " FMT_RESET "matched \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName,
                        ruleIndex, rule->identifier);
            // add YARA match to currentMatches list/map (resulting matches)
            this->currentMatches[ruleIndex] = YaraMatch(ruleIndex, rule, context);
            this->currentMatchesCount++;
            this->matchesCount++;
            ruleIndex++;
            break;
        }

        // This event massage will be received for every rule that has not matched
        // at the end of the whole scan of one process address space.
        // This message will not be received while scanning, it will be received after the scan has finished
        // and before the CALLBACK_MSG_SCAN_FINISHED will be received.
        case CALLBACK_MSG_RULE_NOT_MATCHING:
        {
            YaraRule* rule = (YaraRule*) messageData;
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) rule "
                        FMT_NOT_MATCHED "%04d %s " FMT_RESET "not matched \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName,
                        ruleIndex, rule->identifier);
            ruleIndex++;
            break;
        }

        // This event message will be received when the scan of one process address space is finished
        // before the yr_scanner_scan_mem_blocks returns.
        case CALLBACK_MSG_SCAN_FINISHED:
        {
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) scanning memory regions finished \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName);
            // Print all YARA matches that were collected in currentMatches list/map (resulting matches)
            for (Map<UINT32,YaraMatch>::iterator iter = this->currentMatches.begin();
                 iter != this->currentMatches.end();
                 iter++)
            {
                iter->second.print(this->currentProcess, this->processCount,
                                   this->scanTime, this->config.scanOnTrigger,
                                   this->currentPid, this->currentProcessName, this->currentProcessPathName,
                                   this->currentParentPid, this->currentUserID,
                                   this->currentVadList,
                                   this->triggerTime, this->triggeredSyscallName,
                                   this->causingThreadID,
                                   this->causingProcessID, this->causingProcessName,
                                   this->causingProcessExecutableFilename,
                                   this->causingProcessParentPID, this->causingUserID,
                                   this->config.ruleKind, this->config.rulesPath,
                                   this->outputFormat, this->txtOutputStream, this->jsonOutputStream,
                                   this->config.jsonStdoutPretty, this->config.jsonStreamPretty);
            }
            ruleIndex = 0;
            break;
        }

        case CALLBACK_MSG_IMPORT_MODULE:
        {
            YaraModuleImport* moduleImport = (YaraModuleImport*) messageData;
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) try to import module %s \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName,
                        moduleImport->module_name);
            break;
        }

        case CALLBACK_MSG_MODULE_IMPORTED:
        {
            YaraModuleImport* moduleImport = (YaraModuleImport*) messageData;
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) module %s imported successfully \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName,
                        moduleImport->module_name);
            break;
        }

        case CALLBACK_MSG_TOO_MANY_MATCHES:
        {
            YaraSearchPattern* searchPattern = (YaraSearchPattern*) messageData;
            CppStr searchPatternStr((CStr) searchPattern->string, searchPattern->length);
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %s) too many findings for the pattern: \"%s\" \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName,
                        searchPatternStr.c_str());
            break;
        }

        // not supported in this version of YARA
        // case CALLBACK_MSG_CONSOLE_LOG:
        // {
        //    CStr message = (CStr) messageData;
        //    PRINT_DEBUG("[YaraScanner] %s \n", message);
        //    break;
        // }

        default:
        {
            PRINT_DEBUG("[YaraScanner] (%04d/%04d pid=%04d %16s) unknown message received \n",
                        this->currentProcess, this->processCount,
                        this->currentPid, this->currentProcessName);
            break;
        }
    }
    return CALLBACK_CONTINUE;
}


