/**
 * HypErSIS DRAKVUF ETW Event Monitoring Plugin (EtwEventMon)
 *
 * This DRAKVUF plugin was created in the HypErSIS research project.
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



#include "etweventmon.h"

#include "libhypersis/collections/collectionsoperations.h"



EtwEventMon::EtwEventMon(IN Drakvuf* drakvuf, IN const EtwEventMonConfig* config, IN OutputFormat outputFormat) THROWS(EXCEPTION)
    : PluginEx(drakvuf, outputFormat)
    , vmiLock(drakvuf)
{
    this->drakvuf = drakvuf;
    this->outputFormat = outputFormat;


    this->trapManager                    = nullptr;
    this->providerClassManager           = nullptr;
    this->providerEnableCallbackInjector = nullptr;
    this->eventIdBuffer                  = nullptr;
    this->poolAllocationInjector         = nullptr;
    this->eventProcessor                 = nullptr;
    this->logStream                      = nullptr;
    this->binaryOutStream                = nullptr;

    this->userModeETW   = config->userModeETW;
    this->kernelModeETW = config->kernelModeETW;

    try
    {
        /*  1.  open log file  */
        this->logStream = nullptr;
        if (config->logFilePathName != "")
        {
            this->logStream = fopen(config->logFilePathName.c_str(), "w");
            if (this->logStream == nullptr)
            {
                fprintf(stderr, "[EtwEventMon] Could not open or create log file %s\n", config->logFilePathName.c_str());
                fprintf(stderr, "              %s (%d)\n", strerror(errno), errno);
                fflush(stderr);
                throw EXIT_FAILURE;
            }
        }


        /*  2.  init logger  */
        Logger::init(stdout, stderr, this->logStream,
                     config->verbosityLevelStdOut, config->verbosityLevelLog,
                     config->resultsInStdOut,      config->resultsInLog,
                     config->autoFlushStdOut,      config->autoFlushLog,
                     "[EtwEventMon]", "             ", "    ");


        /*  3.  open binary output file (*.xed2)  */
        this->binaryOutStream = nullptr;
        if (config->binaryOutFilePathName != "")
        {
            this->binaryOutStream = fopen(config->binaryOutFilePathName.c_str(), "wb");
            if (this->binaryOutStream == nullptr)
            {
                LOGF_ERROR(HEAD, "Could not open or create binary output file %s\n"
                           "%s (%d)\n",
                           config->binaryOutFilePathName.c_str(),
                           strerror(errno), errno);
                if (this->logStream != nullptr) { fclose(this->logStream); this->logStream = nullptr; }
                throw EXIT_FAILURE;
            }
        }


        /*  4.  create a trap manager  */
        this->trapManager = new TrapManager(this->drakvuf);


        /*  5.  init ETW provider class infos  */
        initProviderClassGUID();


        /*  6.  determine PDB symbols  */
        try
        {
            Symbols::init(this->drakvuf, config->ntoskrnlSymbolsFilePathName) THROWS(SymbolException);
            EtwSymbols::MODULES[ETW_MODULE_SYM__NT        ].setRekallSymbolsFile(config->ntoskrnlSymbolsFilePathName);
            EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL     ].setRekallSymbolsFile(config->ntdllSymbolsFilePathName);
            EtwSymbols::MODULES[ETW_MODULE_SYM__KERNELBASE].setRekallSymbolsFile(config->kernelbaseSymbolsFilePathName);
            EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32  ].setRekallSymbolsFile(config->advapi32SymbolsFilePathName);
            EtwSymbols::determineInfosFromPDB(this->drakvuf) THROWS(SymbolException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            delete this->trapManager; this->trapManager = nullptr;
            if (this->binaryOutStream != nullptr)
            {
                fclose(this->binaryOutStream);
                this->binaryOutStream = nullptr;
            }
            if (this->logStream != nullptr)
            {
                fclose(this->logStream);
                this->logStream = nullptr;
            }
            throw EXIT_FAILURE;
        }
        LOG_DEBUG_CLASS(EtwSymbols, VERBOSITY_2);


        /*  7.  determine dummy process id */
        this->dummyProcessID = this->getDummyProcessID();


        /*  8.  initialize global injector lock  */
        this->globalInjectorLock = UNLOCKED;


        /*  9.  create the provider class manager and the enable callback injector for provider activation */
        if (true)
        {
            this->providerEnableCallbackInjector = new EtwProviderEnableCallbackInjector(this->drakvuf, this->trapManager,
                                                                                         &(this->globalInjectorLock));
            this->providerClassManager = new EtwProviderClassManager(this->drakvuf, this->trapManager,
                                                                     config->userModeETW, config->kernelModeETW,
                                                                     this->dummyProcessID,
                                                                     config->providerHandleZeroingProtection
                                                                        ? &(this->providerHandleZeroingProtectionMap)
                                                                        : nullptr,
                                                                     config->providerHandleZeroingProtectionWarning);
        }


        /* 10.  create the event ID buffer and the pool allocation injector */
        if (config->insertHostGeneratedEventNumber)
        {
            this->poolAllocationInjector = new EtwPoolAllocationInjector(this->drakvuf, this->trapManager,
                                                                         &(this->globalInjectorLock));
            this->eventIdBuffer = new EtwEventIdBuffer(this->drakvuf, this->poolAllocationInjector,
                                                       config->hostGeneratedEventNumberRingbufferSize);
        }


        /* 11.  create the event monitoring processor */
        try
        {
            this->eventProcessor = new EtwEventMonProcessor(this->drakvuf,
                                                            this->trapManager,
                                                            config->configFilePathName,
                                                            this->providerClassManager,
                                                            this->providerEnableCallbackInjector,
                                                            this->binaryOutStream,
                                                            outputFormat,
                                                            config->noBuffer,
                                                            config->printUnusedFields,
                                                            config->insertHostGeneratedEventNumber
                                                                ? this->eventIdBuffer
                                                                : nullptr,
                                                            config->providerHandleZeroingProtection
                                                                ? &(this->providerHandleZeroingProtectionMap)
                                                                : nullptr,
                                                            config->providerHandleZeroingProtectionWarning)
                                                            THROWS(ConfigException);
        }
        catch (const ConfigException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }


        /* 12.  register ETW event extraction breakpoints  */
        try
        {
            this->registerEventExtractionTraps() THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }


        /* 13.  register initialization breakpoints */
        try
        {
            this->registerInitializationTraps() THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }


        /* 14.  register ETW provider registration breakpoints */
        try
        {
            if (config->providerRegistrationMonitoring)
                this->registerProviderRegistrationTraps() THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            throw EXIT_FAILURE;
        }
    }
    catch (const EXCEPTION& caughtException)
    {
        // Clean up partially allocated resources before re-throwing
        if (this->eventProcessor != nullptr)
        {
            delete this->eventProcessor;
            this->eventProcessor = nullptr;
        }
        if (this->eventIdBuffer != nullptr)
        {
            delete this->eventIdBuffer;
            this->eventIdBuffer = nullptr;
        }
        if (this->poolAllocationInjector != nullptr)
        {
            delete this->poolAllocationInjector;
            this->poolAllocationInjector = nullptr;
        }
        if (this->providerClassManager != nullptr)
        {
            delete this->providerClassManager;
            this->providerClassManager = nullptr;
        }
        if (this->providerEnableCallbackInjector != nullptr)
        {
            delete this->providerEnableCallbackInjector;
            this->providerEnableCallbackInjector = nullptr;
        }
        if (this->trapManager != nullptr)
        {
            delete this->trapManager;
            this->trapManager = nullptr;
        }

        if (this->binaryOutStream != nullptr)
        {
            fclose(this->binaryOutStream);
            this->binaryOutStream = nullptr;
        }
        if (this->logStream       != nullptr)
        {
            fclose(this->logStream);
            this->logStream = nullptr;
        }

        throw EXIT_FAILURE;
    }
}

EtwEventMon::~EtwEventMon()
{
    if (this->logStream != nullptr)
    {
        fclose(this->logStream);
    }
    if (this->binaryOutStream != nullptr)
    {
        fclose(this->binaryOutStream);
    }

    delete this->eventProcessor;

    if (this->eventIdBuffer != nullptr)
        delete this->eventIdBuffer;
    if (this->poolAllocationInjector != nullptr)
        delete this->poolAllocationInjector;

    if (this->providerClassManager != nullptr)
        delete this->providerClassManager;
    if (this->providerEnableCallbackInjector != nullptr)
        delete this->providerEnableCallbackInjector;

    delete this->trapManager;
}

BOOL EtwEventMon::stop_impl()
{
    return PluginEx::stop_impl();
}



VOID EtwEventMon::registerEventExtractionTraps() THROWS(SymbolException, TrapManagerException)
{
    if (this->kernelModeETW)
        this->registerNtoskrnlEtwWriteExTrap()      THROWS(SymbolException, TrapManagerException);

    if (this->userModeETW)
        this->registerNtdllEtwpEventWriteFullTrap() THROWS(SymbolException, TrapManagerException);
}



VOID EtwEventMon::registerInitializationTraps()  THROWS(SymbolException, TrapManagerException)
{
    if (this->kernelModeETW)
        this->registerNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);

    if (this->userModeETW)
        this->registerNtdllNtCloseTrap()    THROWS(SymbolException, TrapManagerException);
}



VOID EtwEventMon::registerProviderRegistrationTraps() THROWS(SymbolException, TrapManagerException)
{
    if (this->kernelModeETW)
    {
        this->registerNtoskrnlEtwRegisterTrap()   THROWS(SymbolException, TrapManagerException);
        this->registerNtoskrnlEtwUnregisterTrap()   THROWS(SymbolException, TrapManagerException);
    }

    if (this->userModeETW)
    {
        this->registerNtdllEtwEventRegisterTrap() THROWS(SymbolException, TrapManagerException);
        this->registerNtdllEtwEventUnregisterTrap() THROWS(SymbolException, TrapManagerException);
    }
}



VOID EtwEventMon::registerNtoskrnlEtwWriteExTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwWriteEx = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__ETW_WRITE_EX].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!EtwWriteEx",
                                                         vaEtwWriteEx,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwEventMon::on_NTOSKRNL_EtwWriteEx_triggered))
                                                         THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!EtwWriteEx installed successfully. \n");
}



VOID EtwEventMon::registerNtdllEtwpEventWriteFullTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwpEventWriteFull = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__ETWP_EVENT_WRITE_FULL].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!EtwpEventWriteFull",
                                                       this->dummyProcessID,
                                                       vaEtwpEventWriteFull,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwEventMon::on_NTDLL_EtwpEventWriteFull_triggered))
                                                       THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!EtwpEventWriteFull installed successfully. \n");
}



VOID EtwEventMon::registerNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaNtClose = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__NT_CLOSE].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!NtClose",
                                                         vaNtClose,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwEventMon::on_NTOSKRNL_NtClose_triggered),
                                                         nullptr,
                                                         true)
                                                         THROWS(TrapManagerException);

    this->isNtoskrnlNtCloseTrapInstalled = true;

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!NtClose installed successfully. \n");
}



VOID EtwEventMon::unregisterNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaNtClose = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__NT_CLOSE].getAddr() THROWS(SymbolException);

    this->trapManager->unregisterKernelSpaceBreakpointTrap(vaNtClose) THROWS(TrapManagerException);

    this->isNtoskrnlNtCloseTrapInstalled = false;

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!NtClose removed successfully. \n");
}



VOID EtwEventMon::registerNtdllNtCloseTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaNtClose = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__NT_CLOSE].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!NtClose",
                                                       this->dummyProcessID,
                                                       vaNtClose,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwEventMon::on_NTDLL_NtClose_triggered),
                                                       nullptr,
                                                       true)
                                                       THROWS(TrapManagerException);

    this->isNtdllNtCloseTrapInstalled = true;

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!NtClose installed successfully. \n");
}



VOID EtwEventMon::unregisterNtdllNtCloseTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaNtClose = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__NT_CLOSE].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->unregisterUserSpaceBreakpointTrap(this->dummyProcessID, vaNtClose) THROWS(TrapManagerException);

    this->isNtdllNtCloseTrapInstalled = false;

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!NtClose removed successfully. \n");
}



VOID EtwEventMon::registerNtoskrnlEtwRegisterTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwRegister = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__ETW_REGISTER].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!EtwRegister",
                                                         vaEtwRegister,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwEventMon::on_NTOSKRNL_EtwRegister_triggered))
                                                         THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!EtwRegister installed successfully. \n");
}



VOID EtwEventMon::registerNtdllEtwEventRegisterTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwEventRegister = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_REGISTER].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!EtwEventRegister",
                                                       this->dummyProcessID,
                                                       vaEtwEventRegister,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwEventMon::on_NTDLL_EtwEventRegister_triggered))
                                                       THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!EtwEventRegister installed successfully. \n");
}



VOID EtwEventMon::registerNtoskrnlEtwUnregisterTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwUnregister = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__ETW_UNREGISTER].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!EtwUnregister",
                                                         vaEtwUnregister,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwEventMon::on_NTOSKRNL_EtwUnregister_triggered))
                                                         THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!EtwUnregister installed successfully. \n");
}



VOID EtwEventMon::registerNtdllEtwEventUnregisterTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwEventUnregister = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_UNREGISTER].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!EtwEventUnregister",
                                                       this->dummyProcessID,
                                                       vaEtwEventUnregister,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwEventMon::on_NTDLL_EtwEventUnregister_triggered))
                                                       THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!EtwEventUnregister installed successfully. \n");
}



UINT32 EtwEventMon::getDummyProcessID()
{
    UINT32 processID = UNDEFINED32;

    try
    {
        BOOL status;

        VirtAddr64 vaEProcess = NULLADDR64;
        status = drakvuf_find_process(this->drakvuf, UNDEFINED32, "explorer.exe", &vaEProcess);
        if (!status || vaEProcess == NULLADDR64)
        {
            throw VmiException("Could not find EPROCESS struct of explorer.exe process.", status, vaEProcess);
        }

        SINT32 pid = UNDEFINED32;
        status = drakvuf_get_process_pid(this->drakvuf, vaEProcess, &pid);
        if (!status || pid == (SINT32) UNDEFINED32 || pid < 0)
        {
            throw VmiException("Could not determine process ID of explorer.exe process.", status, vaEProcess);
        }

        processID = (UINT32) pid;
    }
    catch(const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }

    return processID;
}



EventResponse EtwEventMon::on_NTOSKRNL_EtwWriteEx_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_3, HEAD | FLUSH, "caught ETW event.\n");

    BOOL suppressInterceptedApiCall = false;
    try
    {
        this->eventProcessor->execute(trapInfo, EXTRACTION_METHOD__KM__ETW_WRITE_EX__64, g_get_real_time(), suppressInterceptedApiCall) THROWS(PageFaultRequestedException);
    }
    catch (PageFaultRequestedException)
    {
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (this->userModeETW &&
        !(this->isNtdllNtCloseTrapInstalled) &&
       (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingUserModeRequests()))
    {
        try
        {
            this->registerNtdllNtCloseTrap()    THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    if (this->kernelModeETW &&
        !(this->isNtoskrnlNtCloseTrapInstalled) &&
       ((this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingKernelModeRequests()) ||
        (this->poolAllocationInjector != nullptr && this->poolAllocationInjector->hasPendingRequests())))
    {
        try
        {
            this->registerNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);

        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    if (suppressInterceptedApiCall)
    {
        try
        {
            VmiStatus status;

            VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;

            VirtAddr64 returnAddr = NULLADDR64;
            status = vmi_read_64_va(this->vmiLock, returnPointerAddr, SYSTEM_PROCESS, &returnAddr);
            if (status != VMI_SUCCESS || returnAddr == NULLADDR64)
            {
                throw VmiException("Could not read return address from stack.", status, returnPointerAddr);
            }

            trapInfo->regs->rip = returnAddr;
            trapInfo->regs->rsp += 8;
            trapInfo->regs->rax = 0;    // Return: NTSTATUS_SUCCESS

            return response | VMI_EVENT_RESPONSE_SET_REGISTERS;
        }
        catch (const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    return response;
}



EventResponse EtwEventMon::on_NTDLL_EtwpEventWriteFull_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_3, HEAD | FLUSH, "caught ETW event. \n");
    LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH, "Event from process %d (%s)\n",
               trapInfo->proc_data.pid, trapInfo->proc_data.name);

    // we do not support 32 bit WOW64 processes
    if (drakvuf_is_wow64(this->drakvuf, trapInfo))
    {
        LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH | INSERT,
                   "The 32 bit WOW64 Process %d (%s) tries to signal an ETW event (ntdll!EtwpEventWriteFull). \n"
                   "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                   trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
        return VMI_EVENT_RESPONSE_NONE;
    }

    BOOL suppressInterceptedApiCall = false;
    try
    {
        this->eventProcessor->execute(trapInfo, EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64, g_get_real_time(), suppressInterceptedApiCall) THROWS(PageFaultRequestedException);
    }
    catch (PageFaultRequestedException)
    {
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (this->userModeETW &&
        !(this->isNtdllNtCloseTrapInstalled) &&
       (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingUserModeRequests()))
    {
        try
        {
            this->registerNtdllNtCloseTrap()    THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    if (this->kernelModeETW &&
        !(this->isNtoskrnlNtCloseTrapInstalled) &&
       ((this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingKernelModeRequests()) ||
        (this->poolAllocationInjector != nullptr && this->poolAllocationInjector->hasPendingRequests())))
    {
        try
        {
            this->registerNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);

        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    if (suppressInterceptedApiCall)
    {
        try
        {
            VmiStatus status;

            VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;

            VirtAddr64 returnAddr = NULLADDR64;
            status = vmi_read_64_va(this->vmiLock, returnPointerAddr, SYSTEM_PROCESS, &returnAddr);
            if (status != VMI_SUCCESS || returnAddr == NULLADDR64)
            {
                throw VmiException("Could not read return address from stack.", status, returnPointerAddr);
            }

            trapInfo->regs->rip = returnAddr;
            trapInfo->regs->rsp += 8;
            trapInfo->regs->rax = 0;    // Return: NTSTATUS_SUCCESS

            response |= VMI_EVENT_RESPONSE_SET_REGISTERS;
        }
        catch (const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    // Protection against malicious hooks that use hardware breakpoints, such those used by the Kazuar malware.
    // see: https://r136a1.dev/2026/01/14/command-and-evade-turlas-kazuar-v3-loader/
    // These lines remove the malicious hardware breakpoint.
    //trapInfo->regs->dr7 = 0;
    //response |= VMI_EVENT_RESPONSE_SET_REGISTERS;

    return response;
}



EventResponse EtwEventMon::on_NTOSKRNL_NtClose_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "nt!NtClose triggered.\n");

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    if (!(this->eventProcessor->isInitialized()))
    {
        this->eventProcessor->initialize(trapInfo);
    }
    if (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingKernelModeRequests())
    {
        response = this->providerEnableCallbackInjector->inject(trapInfo, response);
    }
    if (this->poolAllocationInjector != nullptr && this->poolAllocationInjector->hasPendingRequests())
    {
        response = this->poolAllocationInjector->inject(trapInfo, response);
    }

    if ((this->providerEnableCallbackInjector == nullptr || !(this->providerEnableCallbackInjector->hasPendingKernelModeRequests())) &&
        (this->poolAllocationInjector == nullptr || !(this->poolAllocationInjector->hasPendingRequests())) &&
        this->eventProcessor->isInitialized())
    {
        try
        {
            this->unregisterNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    return response;
}



EventResponse EtwEventMon::on_NTDLL_NtClose_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "ntdll.dll!NtClose triggered.\n");
    LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH, "From process %d (%s)\n",
               trapInfo->proc_data.pid, trapInfo->proc_data.name);

    // we do not support 32 bit WOW64 processes
    if (drakvuf_is_wow64(this->drakvuf, trapInfo))
    {
        LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH | INSERT,
                   "The 32 bit WOW64 Process %d (%s) has called ntdll!NtClose. \n"
                   "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                   trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
        return VMI_EVENT_RESPONSE_NONE;
    }

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    if (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingUserModeRequests())
    {
        response = this->providerEnableCallbackInjector->inject(trapInfo, response);
    }

    if (this->providerEnableCallbackInjector == nullptr || !(this->providerEnableCallbackInjector->hasPendingUserModeRequests()))
    {
        try
        {
            this->unregisterNtdllNtCloseTrap() THROWS(SymbolException, TrapManagerException);
        }
        catch (const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    return response;
}



struct EtwRegisterTrapContext
{
    GUID       providerClassGUID;
    VirtAddr64 enableCallbackAddr;
    VirtAddr64 callbackContextAddr;
    VirtAddr64 regHandleDestinationAddr;
};



EventResponse EtwEventMon::on_NTOSKRNL_EtwRegister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "nt!EtwRegister triggered.\n");

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    try
    {
        VmiStatus vmiStatus  = VMI_FAILURE;
        BOOL      drakStatus = false;


        // NTSTATUS nt!EtwRegister (
        //   IN      LPCGUID            ProviderId,         // RCX
        //   IN  OPT PETWENABLECALLBACK EnableCallback,     // RDX
        //   IN  OPT PVOID              CallbackContext,    // R8
        //   OUT     PREGHANDLE         RegHandle           // R9
        // );


        // get provider attributes from params

        // get provider GUID from param
        GUID providerClassGUID;

        UINT8 providerIdParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_REGISTER__PROVIDER_ID].getNumber() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                      trapInfo,
                                                                                      providerIdParamNumber);

        SIZE64 readBytes = 0;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, SYSTEM_PROCESS, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            throw VmiException("Could not read provider class GUID.", vmiStatus, providerClassGuidAddr);
        }

        LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
                   "A kernel component tries to register an ETW provider for ETW provider class %s (%s).\n",
                   providerClassGUID.toCppStr().c_str(), getProviderClassName(providerClassGUID).c_str());

        // get EnableCallback address from param
        UINT8 enableCallbackParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_REGISTER__ENABLE_CALLBACK].getNumber() THROWS(SymbolException);
        VirtAddr64 enableCallbackAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                   trapInfo,
                                                                                   enableCallbackParamNumber);

        // get CallbackContext address from param
        UINT8 callbackContextParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_REGISTER__CALLBACK_CONTEXT].getNumber() THROWS(SymbolException);
        VirtAddr64 callbackContextAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                    trapInfo,
                                                                                    callbackContextParamNumber);

        // get RegHandle destination address from param
        UINT8 regHandleDestinationParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_REGISTER__REG_HANDLE].getNumber() THROWS(SymbolException);
        VirtAddr64 regHandleDestinationAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                         trapInfo,
                                                                                         regHandleDestinationParamNumber);


        // prepare TrapContext
        EtwRegisterTrapContext* trapContext = new EtwRegisterTrapContext();
        trapContext->providerClassGUID        = providerClassGUID;
        trapContext->enableCallbackAddr       = enableCallbackAddr;
        trapContext->callbackContextAddr      = callbackContextAddr;
        trapContext->regHandleDestinationAddr = regHandleDestinationAddr;

        // install return breakpoint

        // get return address
        VirtAddr64 returnAddr        = NULLADDR64;
        VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;
        vmiStatus = vmi_read_64_va(this->vmiLock, returnPointerAddr, SYSTEM_PROCESS, &returnAddr);
        if (vmiStatus != VMI_SUCCESS || returnAddr == NULLADDR64)
        {
            delete trapContext;
            throw VmiException("Could not read return address from stack.", vmiStatus, returnPointerAddr);
        }

        // get ThreadID
        UINT32 threadID = trapInfo->proc_data.tid;

        // get current IRQL
        UINT8 irql = UNDEFINED8;
        drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
        if (!drakStatus || irql == UNDEFINED8)
        {
            delete trapContext;
            throw VmiException("Could not determine IRQL.", drakStatus);
        }

        // install breakpoint
        try
        {
            this->trapManager->registerKernelSpaceBreakpointTrap("Nt_EtwRegister_ReturnTrap",
                                                             returnAddr,
                                                             threadID,
                                                             irql,
                                                             ToTrapCallbackProviderPtr(this),
                                                             ToContextRelatedTrapCallbackPtr(&EtwEventMon::on_NTOSKRNL_EtwRegister_return_triggered),
                                                             (VOID*) trapContext)
                                                             THROWS(TrapManagerException);
        }
        catch(const TrapManagerException& caughtException)
        {
            delete trapContext;
            throw caughtException;
        }


    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }

    return response;
}



EventResponse EtwEventMon::on_NTDLL_EtwEventRegister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    // VERBOSITY_4
    LOG_DEBUG(VERBOSITY_1, HEAD | FLUSH, "ntdll!EtwEventRegister triggered.\n");

    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    try
    {
        VmiStatus vmiStatus  = VMI_FAILURE;
        BOOL      drakStatus = false;


        // we do not support 32 bit WOW64 processes
        if (drakvuf_is_wow64(this->drakvuf, trapInfo))
        {
            LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH | INSERT,
                       "The 32 bit WOW64 Process %d (%s) tries to register an ETW provider. \n"
                       "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                       trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
            return VMI_EVENT_RESPONSE_NONE;
        }


        // get provider attributes from params

        // ULONG NTAPI ntdll!EtwEventRegister (
        //   IN      LPCGUID         ProviderId,        // RCX
        //   IN  OPT PENABLECALLBACK EnableCallback,    // RDX
        //   IN  OPT PVOID           CallbackContext,   // R8
        //   OUT     PREGHANDLE      RegHandle          // R9
        // );

        // get provider GUID from param
        GUID providerClassGUID;

        UINT8 providerIdParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__PROVIDER_ID].getNumber() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                      trapInfo,
                                                                                      providerIdParamNumber);

        SIZE64 readBytes = 0;
        static VirtAddr64 lastPageFaultAddr         = NULLADDR64;
        static SINT32     lastPageFaultAddressSpace = UNDEFINED32;
        static UINT32     lastPageFaultThread       = UNDEFINED32;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, trapInfo->proc_data.pid, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            if (lastPageFaultAddressSpace == trapInfo->proc_data.pid &&
                lastPageFaultAddr         == providerClassGuidAddr &&
                lastPageFaultThread       == trapInfo->proc_data.tid)
            {
                printf("process: %d (%s)   thread: %d   address: %lX\n"
                       "attached process: %d (%s)   attached thread: %d \n",
                       trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'), trapInfo->proc_data.tid, providerClassGuidAddr,
                       trapInfo->attached_proc_data.pid, getLastSearchChar(trapInfo->attached_proc_data.name, '\\'), trapInfo->attached_proc_data.tid);
                fflush(stdout);
                throw VmiException("Could not read provider class GUID.", vmiStatus, providerClassGuidAddr);
            }
            else
            {
                lastPageFaultAddressSpace = trapInfo->proc_data.pid;
                lastPageFaultAddr         = providerClassGuidAddr;
                lastPageFaultThread       = trapInfo->proc_data.tid;
                vmiStatus = vmi_request_page_fault(this->vmiLock, trapInfo->vcpu, providerClassGuidAddr, PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_READ);
                if (vmiStatus != VMI_SUCCESS)
                {
                    throw VmiException("PageFault injection failed while reading provider class GUID.", vmiStatus, providerClassGuidAddr);
                }
                return VMI_EVENT_RESPONSE_NONE;
            }
        }

        // VERBOSITY_3
        LOGF_DEBUG(VERBOSITY_1, HEAD | FLUSH,
                   "Thread %d of process %d (%s) tries to register an ETW provider for ETW provider class %s (%s).\n",
                   trapInfo->proc_data.tid, trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'),
                   providerClassGUID.toCppStr().c_str(), getProviderClassName(providerClassGUID).c_str());

        // get EnableCallback address from param
        UINT8 enableCallbackParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__ENABLE_CALLBACK].getNumber() THROWS(SymbolException);
        VirtAddr64 enableCallbackAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                   trapInfo,
                                                                                   enableCallbackParamNumber);

        // get CallbackContext address from param
        UINT8 callbackContextParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__CALLBACK_CONTEXT].getNumber() THROWS(SymbolException);
        VirtAddr64 callbackContextAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                    trapInfo,
                                                                                    callbackContextParamNumber);

        // get RegHandle destination address from param
        UINT8 regHandleDestinationParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__REG_HANDLE].getNumber() THROWS(SymbolException);
        VirtAddr64 regHandleDestinationAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                         trapInfo,
                                                                                         regHandleDestinationParamNumber);


        // prepare TrapContext
        EtwRegisterTrapContext* trapContext = new EtwRegisterTrapContext();
        trapContext->providerClassGUID   = providerClassGUID;
        trapContext->enableCallbackAddr  = enableCallbackAddr;
        trapContext->callbackContextAddr = callbackContextAddr;
        trapContext->regHandleDestinationAddr = regHandleDestinationAddr;

        // install return breakpoint

        // get return address
        VirtAddr64 returnAddr        = NULLADDR64;
        VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;
        vmiStatus = vmi_read_64_va(this->vmiLock, returnPointerAddr, trapInfo->proc_data.pid, &returnAddr);
        if (vmiStatus != VMI_SUCCESS || returnAddr == NULLADDR64)
        {
            delete trapContext;
            throw VmiException("Could not read return address from stack.", vmiStatus, returnPointerAddr);
        }

        // get current ProcessID
        UINT32 processID = trapInfo->proc_data.pid;

        // get current ThreadID
        UINT32 threadID = trapInfo->proc_data.tid;

        // get current IRQL
        UINT8 irql = UNDEFINED8;
        drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
        if (!drakStatus || irql == UNDEFINED8)
        {
            delete trapContext;
            throw VmiException("Could not determine IRQL.", drakStatus);
        }

        // install breakpoint
        try
        {
            this->trapManager->registerUserSpaceBreakpointTrap("Ntdll_EtwEventRegister_ReturnTrap",
                                                               processID,
                                                               returnAddr,
                                                               threadID,
                                                               irql,
                                                               ToTrapCallbackProviderPtr(this),
                                                               ToContextRelatedTrapCallbackPtr(&EtwEventMon::on_NTDLL_EtwEventRegister_return_triggered),
                                                               (VOID*) trapContext,
                                                               true)                            // Actually, Overwrite should be set to False, but then there are errors that we do not understand.
                                                               THROWS(TrapManagerException);
        }
        catch(const TrapManagerException& caughtException)
        {
            delete trapContext;
            throw caughtException;
        }
    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        printf("process: %d (%s)   thread: %d \n"
               "attached process: %d (%s)   attached thread: %d \n",
               trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'), trapInfo->proc_data.tid,
               trapInfo->attached_proc_data.pid, getLastSearchChar(trapInfo->attached_proc_data.name, '\\'), trapInfo->attached_proc_data.tid);
        fflush(stdout);
        LOG_ERROR_EXCEPTION(caughtException);
    }

    // Protection against malicious hooks that use hardware breakpoints, such those used by the Kazuar malware.
    // see: https://r136a1.dev/2026/01/14/command-and-evade-turlas-kazuar-v3-loader/
    // These lines remove the malicious hardware breakpoint.
    //trapInfo->regs->dr7 = 0;
    //response |= VMI_EVENT_RESPONSE_SET_REGISTERS;

    return response;
}



EventResponse EtwEventMon::on_NTOSKRNL_EtwRegister_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "nt!EtwRegister return trap triggered.\n");

    VmiStatus vmiStatus  = VMI_FAILURE;
    BOOL      drakStatus = false;


    // get TrapContext from payload
    EtwRegisterTrapContext* trapContext = (EtwRegisterTrapContext*) payload;


    try
    {
        // get ProviderClass via GUID
        EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(trapContext->providerClassGUID)
                                                                                       THROWS(EtwProviderClassException);


        // get ProviderStructAddress from RegHandle out parameter

        // get RegHandle destination address
        VirtAddr64 regHandleDestinationAddr = trapContext->regHandleDestinationAddr;

        // get RegHandle
        UINT64 regHandle = UNDEFINED64;
        vmiStatus = vmi_read_64_va(this->vmiLock, regHandleDestinationAddr, SYSTEM_PROCESS, &regHandle);
        if (vmiStatus != VMI_SUCCESS || regHandle == UNDEFINED64)
        {
            throw VmiException("Could not read RegHandle written by called nt!EtwRegister function.",
                               vmiStatus, regHandleDestinationAddr);
        }
        if (regHandle == 0)
        {
            // If nt!EtwRegister has failed and ETW API has returned a zero RegHandle
            BREAK_TRY_BLOCK;
        }

        // get provider class struct from provider struct inside kernel registration structs
        VirtAddr64 kernelModeProviderRegistrationObjectAddr = (VirtAddr64) regHandle;
        OFFSET64 etwRegEntryGuidEntryOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY].getOffset() THROWS(SymbolException);
        VirtAddr64 guidEntryAddr = kernelModeProviderRegistrationObjectAddr + etwRegEntryGuidEntryOffset;

        VirtAddr64 providerClassObjectAddr = NULLADDR64;
        vmiStatus = vmi_read_64_va(this->vmiLock, guidEntryAddr, SYSTEM_PROCESS, &providerClassObjectAddr);
        if (vmiStatus != VMI_SUCCESS || providerClassObjectAddr == NULLADDR64)
        {
            throw VmiException("Could not access ETW_REG_ENTRY.GuidEntry",
                               vmiStatus, guidEntryAddr);
        }

        // get provider class GUID from provider class struct
        OFFSET64 etwGuidEntryGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = providerClassObjectAddr + etwGuidEntryGuidOffset;

        GUID providerClassGUID;
        SIZE64 readBytes = 0;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, SYSTEM_PROCESS, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            throw VmiException("Could not access ETW_GUID_ENTRY.Guid",
                               vmiStatus, providerClassGuidAddr);
        }

        // check GUID
        if (providerClassGUID != providerClass->getGUID())
        {
            throw RunTimeException("Provider class GUID of registered provider does not match!\n"
                                   "This should never happen!");
        }


        // create new Provider for the ProviderClass
        providerClass->createKernelModeProvider(this->drakvuf, true,
                                                kernelModeProviderRegistrationObjectAddr,
                                                trapContext->enableCallbackAddr,
                                                trapContext->callbackContextAddr,
                                                true,
                                                this->providerEnableCallbackInjector,
                                                this->trapManager)
                                                THROWS(VmiException, SymbolException,
                                                       RunTimeException, TrapManagerException);
    } BREAKABLE_TRY_BLOCK
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }
    catch (const RunTimeException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    // delete TrapContext
    delete trapContext;


    try
    {
        // uninstall return breakpoint

        // get breakpoint address
        VirtAddr64 breakpointAddr = trapInfo->regs->rip;

        // get current ThreadID
        UINT32 threadID = trapInfo->proc_data.tid;

        // get current IRQL
        UINT8 irql = UNDEFINED8;
        drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
        if (!drakStatus || irql == UNDEFINED8)
        {
            throw VmiException("Could not determine IRQL.", drakStatus);
        }

        // uninstall breakpoint
        this->trapManager->unregisterKernelSpaceBreakpointTrap(breakpointAddr, threadID, irql) THROWS(TrapManagerException);
    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    try
    {
        // perform pending injections
        response = this->providerEnableCallbackInjector->inject(trapInfo, response);


        // activate nt!NtClose trap to perform pending injections
        if (!(this->isNtoskrnlNtCloseTrapInstalled) &&
           (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingKernelModeRequests()))
        {
            this->registerNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);
        }
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    return response;
}



EventResponse EtwEventMon::on_NTDLL_EtwEventRegister_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    EventResponse response = VMI_EVENT_RESPONSE_NONE;

    // VERBOSITY_4
    LOG_DEBUG(VERBOSITY_1, HEAD | FLUSH, "ntdll!EtwEventRegister return trap triggered.\n");

    VmiStatus vmiStatus  = VMI_FAILURE;
    BOOL      drakStatus = false;


    // get TrapContext from payload
    EtwRegisterTrapContext* trapContext = (EtwRegisterTrapContext*) payload;


    try
    {
        // get ProviderClass via GUID
        EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(trapContext->providerClassGUID)
                                                                                       THROWS(EtwProviderClassException);


        // get EPROCESS address of current process
        VirtAddr64 eProcessAddr = drakvuf_get_current_process(this->drakvuf, trapInfo);
        if (eProcessAddr == NULLADDR64)
        {
            throw VmiException("Could not determine EPROCESS address of the current process.", eProcessAddr);
        }


        // get ProviderStructAddress from RegHandle out parameter

        // get RegHandle destination address
        VirtAddr64 regHandleDestinationAddr = trapContext->regHandleDestinationAddr;

        // get RegHandle
        UINT64 regHandle = UNDEFINED64;
        vmiStatus = vmi_read_64_va(this->vmiLock, regHandleDestinationAddr, trapInfo->proc_data.pid, &regHandle);
        if (vmiStatus != VMI_SUCCESS || regHandle == UNDEFINED64)
        {
            throw VmiException("Could not read RegHandle written by called ntdll!EtwEventRegister function.",
                               vmiStatus, regHandleDestinationAddr);
        }
        // VERBOSITY_3
        LOGF_DEBUG(VERBOSITY_1, HEAD | FLUSH,
                   "Thread %d of process %d (%s) returned from ntdll!EtwEventRegister.  (EtwProviderClass: %s (%s)   handle: %lu   returnCode: %d)\n",
                   trapInfo->proc_data.tid, trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'),
                   trapContext->providerClassGUID.toCppStr().c_str(), getProviderClassName(trapContext->providerClassGUID).c_str(), regHandle, trapInfo->regs->rax);
        if (regHandle == 0)
        {
            // If ntdll!EtwEventRegister has failed and ETW API has returned a zero RegHandle
            BREAK_TRY_BLOCK;
        }

        // get provider class GUID from provider struct inside NTDLL registration structs
        VirtAddr64 userModeProviderRegistrationObjectAddr = (VirtAddr64) (regHandle & 0x0000'FFFF'FFFF'FFFFUL);
        UINT16 processInternalProviderIndex = regHandle >> 48;
        OFFSET64 etwRegistrationEntryProviderGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID].getOffset() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = userModeProviderRegistrationObjectAddr + etwRegistrationEntryProviderGuidOffset;

        GUID providerClassGUID;
        SIZE64 readBytes = 0;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, trapInfo->proc_data.pid, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            throw VmiException("Could not access ETW_REGISTRATION_ENTRY.ProviderGuid",
                               vmiStatus, providerClassGuidAddr);
        }

        // check GUID
        if (providerClassGUID != providerClass->getGUID())
        {
            throw RunTimeException("Provider class GUID of registered provider does not match!\n"
                                   "This should never happen!");
        }


        // create new Provider for the ProviderClass
        providerClass->createUserModeProvider(this->drakvuf, true,
                                              eProcessAddr,
                                              userModeProviderRegistrationObjectAddr,
                                              processInternalProviderIndex,
                                              trapContext->enableCallbackAddr,
                                              trapContext->callbackContextAddr,
                                              true,
                                              this->providerEnableCallbackInjector,
                                              this->trapManager)
                                              THROWS(VmiException, SymbolException,
                                                     RunTimeException, TrapManagerException);
    } BREAKABLE_TRY_BLOCK
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }
    catch (const RunTimeException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    // delete TrapContext
    delete trapContext;


    try
    {
        // uninstall return breakpoint

        // get breakpoint address
        VirtAddr64 breakpointAddr = trapInfo->regs->rip;

        // get current ProcessID
        UINT32 processID = trapInfo->proc_data.pid;

        // get current ThreadID
        UINT32 threadID = trapInfo->proc_data.tid;

        // get current IRQL
        UINT8 irql = UNDEFINED8;
        drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
        if (!drakStatus || irql == UNDEFINED8)
        {
            throw VmiException("Could not determine IRQL.", drakStatus);
        }

        // uninstall breakpoint
        this->trapManager->unregisterUserSpaceBreakpointTrap(processID, breakpointAddr, threadID, irql) THROWS(TrapManagerException);
    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    try
    {
        // perform pending injections
        response = this->providerEnableCallbackInjector->inject(trapInfo, response);


        // activate ntdll!NtClose trap to perform pending injections
        if (!(this->isNtdllNtCloseTrapInstalled) &&
           (this->providerEnableCallbackInjector != nullptr && this->providerEnableCallbackInjector->hasPendingUserModeRequests()))
        {
            this->registerNtdllNtCloseTrap() THROWS(SymbolException, TrapManagerException);
        }
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }


    return response;
}



EventResponse EtwEventMon::on_NTOSKRNL_EtwUnregister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "nt!EtwUnregister triggered.\n");

    try
    {
        VmiStatus vmiStatus  = VMI_FAILURE;


        // get ProviderStructAddress from RegHandle parameter

        // NTSTATUS nt!EtwUnregister (
        //   IN REGHANDLE RegHandle     // RCX
        // );

        // get RegHandle (first parameter) from RCX register
        UINT64 regHandle = trapInfo->regs->rcx;
        if (regHandle == UNDEFINED64)
        {
            throw VmiException("Could not determine the first parameter RegHandle.", regHandle);
        }
        if (regHandle == 0)
        {
            // If nt!EtwRegister fails, it returns a zero-valued RegHandle.
            // ETW APIs such as nt!EtwUnregister will safely accept a zero-valued RegHandle value
            // and do nothing.
            // (from https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventunregister)
            return VMI_EVENT_RESPONSE_NONE;
        }

        // get provider class struct from provider struct inside kernel registration structs
        VirtAddr64 kernelModeProviderRegistrationObjectAddr = (VirtAddr64) regHandle;
        OFFSET64 etwRegEntryGuidEntryOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY].getOffset() THROWS(SymbolException);
        VirtAddr64 guidEntryAddr = kernelModeProviderRegistrationObjectAddr + etwRegEntryGuidEntryOffset;

        VirtAddr64 providerClassObjectAddr = NULLADDR64;
        vmiStatus = vmi_read_64_va(this->vmiLock, guidEntryAddr, SYSTEM_PROCESS, &providerClassObjectAddr);
        if (vmiStatus != VMI_SUCCESS || providerClassObjectAddr == NULLADDR64)
        {
            throw VmiException("Could not access ETW_REG_ENTRY.GuidEntry",
                               vmiStatus, guidEntryAddr);
        }

        // get provider class GUID from provider class struct
        OFFSET64 etwGuidEntryGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = providerClassObjectAddr + etwGuidEntryGuidOffset;

        GUID providerClassGUID;
        SIZE64 readBytes = 0;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, SYSTEM_PROCESS, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            throw VmiException("Could not access ETW_GUID_ENTRY.Guid",
                               vmiStatus, providerClassGuidAddr);
        }


        // get provider class
        EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(providerClassGUID) THROWS(EtwProviderClassException);


        LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
                   "A kernel component tries to unregister an ETW provider for ETW provider class %s (%s).\n",
                   providerClassGUID.toCppStr().c_str(), getProviderClassName(providerClassGUID).c_str());


        // delete provider
        providerClass->deleteKernelModeProvider(kernelModeProviderRegistrationObjectAddr);
    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }

    return VMI_EVENT_RESPONSE_NONE;
}



EventResponse EtwEventMon::on_NTDLL_EtwEventUnregister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "ntdll!EtwEventUnregister triggered.\n");

    try
    {
        VmiStatus vmiStatus  = VMI_FAILURE;


        // we do not support 32 bit WOW64 processes
        if (drakvuf_is_wow64(this->drakvuf, trapInfo))
        {
            LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH | INSERT,
                       "The 32 bit WOW64 Process %d (%s) tries to register an ETW provider. \n"
                       "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                       trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
            return VMI_EVENT_RESPONSE_NONE;
        }


        // get ProviderStructAddress from RegHandle parameter

        // ULONG NTAPI EtwEventUnregister (
        //   IN REGHANDLE RegHandle         // RCX
        // );

        // get RegHandle (first parameter) from RCX register
        UINT64 regHandle = trapInfo->regs->rcx;
        if (regHandle == UNDEFINED64)
        {
            throw VmiException("Could not determine the first parameter RegHandle.", regHandle);
        }
        if (regHandle == 0)
        {
            // If ntdll!EtwEventRegister fails, it returns a zero-valued RegHandle.
            // ETW APIs such as ntdll!EtwEventUnregister will safely accept a zero-valued RegHandle value
            // and do nothing.
            // (from https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventunregister)
            return VMI_EVENT_RESPONSE_NONE;
        }

        // get provider class GUID from provider struct inside NTDLL registration structs
        VirtAddr64 userModeProviderRegistrationObjectAddr = (VirtAddr64) (regHandle & 0x0000'FFFF'FFFF'FFFFUL);
        OFFSET64 etwRegistrationEntryProviderGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID].getOffset() THROWS(SymbolException);
        VirtAddr64 providerClassGuidAddr = userModeProviderRegistrationObjectAddr + etwRegistrationEntryProviderGuidOffset;

        GUID providerClassGUID;
        SIZE64 readBytes = 0;
        vmiStatus = vmi_read_va(this->vmiLock, providerClassGuidAddr, trapInfo->proc_data.pid, sizeof(GUID), &providerClassGUID, &readBytes);
        if (vmiStatus != VMI_SUCCESS || readBytes != sizeof(GUID))
        {
            throw VmiException("Could not access ETW_REGISTRATION_ENTRY.ProviderGuid",
                               vmiStatus, providerClassGuidAddr);
        }


        // get provider class
        EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(providerClassGUID) THROWS(EtwProviderClassException);


        // get EPROCESS address of current process
        VirtAddr64 eProcessAddr = drakvuf_get_current_process(this->drakvuf, trapInfo);
        if (eProcessAddr == NULLADDR64)
        {
            throw VmiException("Could not determine EPROCESS address of the current process.", eProcessAddr);
        }


        LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
                   "Process %d (%s) tries to unregister an ETW provider for ETW provider class %s (%s).\n",
                   trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'),
                   providerClassGUID.toCppStr().c_str(), getProviderClassName(providerClassGUID).c_str());


        // delete provider
        providerClass->deleteUserModeProvider(eProcessAddr, userModeProviderRegistrationObjectAddr);
    }
    catch (const VmiException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const SymbolException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

