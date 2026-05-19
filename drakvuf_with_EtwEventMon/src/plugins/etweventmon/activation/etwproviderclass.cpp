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



#include "etwproviderclass.h"



EtwProviderClass::EtwProviderClass(IN Drakvuf* drakvuf, IN BOOL useDrakvuf, IN VirtAddr64 providerClassStructAddr) THROWS(VmiException, SymbolException)
{
    this->providerClassStructAddr = providerClassStructAddr;

    this->init(drakvuf, useDrakvuf) THROWS(VmiException, SymbolException);
}



EtwProviderClass::~EtwProviderClass()
{
    this->clearProviders();
}



VOID EtwProviderClass::init(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    VmiLockGuard vmiLock(drakvuf);

    OFFSET64 guidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
    VirtAddr64 guidAddr = this->providerClassStructAddr + guidOffset;

    GUID providerClassGUID;
    status = vmi_read_va(vmiLock, guidAddr, SYSTEM_PROCESS, sizeof(GUID), &providerClassGUID, nullptr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_GUID_ENTRY.Guid", status, guidAddr);
    }

    this->initProviders(drakvuf, useDrakvuf) THROWS(VmiException, SymbolException);


    this->guid = providerClassGUID;
    this->name = getProviderClassName(providerClassGUID);
    this->type = getProviderClassType(providerClassGUID);

    this->enabled = false;
    this->levelFilter = 5;
    this->matchAnyKeywordsFilter = 0xFFFF'FFFF'FFFF'FFFF;
    this->matchAllKeywordsFilter = 0x0000'0000'0000'0000;
    this->suppressPositiveEnableRequestCalls = false;
    this->suppressNegativeEnableRequestCalls = false;

    this->resetPreperation();
}



VOID EtwProviderClass::initProviders(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException)
{
    this->clearProviders();


    VmiStatus status;

    VmiLockGuard vmiLock(drakvuf);

    OFFSET64 regListHeadOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__REG_LIST_HEAD].getOffset() THROWS(SymbolException);
    VirtAddr64 providerListHeadAddr = this->providerClassStructAddr + regListHeadOffset;

    VirtAddr64 providerStructAddr = NULLADDR64;
    status = vmi_read_64_va(vmiLock, providerListHeadAddr, SYSTEM_PROCESS, &providerStructAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_GUID_ENTRY.RegListHead", status, providerListHeadAddr);
    }

    while (providerStructAddr != providerListHeadAddr &&
           providerStructAddr != NULLADDR64)
    {
        try
        {
            EtwProvider* newProvider = new EtwProvider(drakvuf, useDrakvuf, providerStructAddr) THROWS(VmiException, SymbolException, RunTimeException);
            this->providers.push_back(newProvider);
        }
        catch (const RunTimeException& caughtException)
        {
            LOG_WARNING_EXCEPTION(caughtException);
        }

        status = vmi_read_64_va(vmiLock, providerStructAddr, SYSTEM_PROCESS, &providerStructAddr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access ETW_REG_ENTRY.RegList", status, providerStructAddr);
        }
    }
}



VOID EtwProviderClass::clearProviders()
{
    for (const EtwProvider* provider : this->providers)
    {
        delete provider;
    }
    this->providers.clear();
}



VOID EtwProviderClass::update(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException)
{
    this->initProviders(drakvuf, useDrakvuf) THROWS(VmiException, SymbolException);
}



VOID EtwProviderClass::addProvider(IN Drakvuf* drakvuf,
                                   IN MAN EtwProvider* provider,
                                   IN OPT BOOL activateIfEnabled,
                                   MODIFY OPT EtwProviderEnableCallbackInjector* injector,
                                   MODIFY OPT TrapManager* trapManager)
                                   THROWS(RunTimeException, TrapManagerException)
{
    this->providers.push_back(provider);

    if (activateIfEnabled && this->enabled)
    {
        provider->injectCallOfProviderEnableCallback(injector,
                                                     this->guid,
                                                     ETW_PROVIDER_CHANGE_SETTINGS,
                                                     this->enabled,
                                                     this->levelFilter,
                                                     this->matchAnyKeywordsFilter,
                                                     this->matchAllKeywordsFilter)
                                                     THROWS(RunTimeException);
        provider->installProviderEnableCallbackTrap(drakvuf,
                                                    trapManager,
                                                    ToTrapCallbackProviderPtr(this),
                                                    ToFunctionArgumentRelatedTrapCallbackPtr(&EtwProviderClass::on_providerEnableCallback_triggered))
                                                    THROWS(RunTimeException, TrapManagerException);
    }
}



EtwProvider* EtwProviderClass::createKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                                        IN MAN VirtAddr64 providerStructAddr,
                                                        IN OPT VirtAddr64 providerEnableCallbackAddr,
                                                        IN OPT VirtAddr64 providerEnableCallbackContextAddr,
                                                        IN OPT BOOL activateIfEnabled,
                                                        MODIFY OPT EtwProviderEnableCallbackInjector* injector,
                                                        MODIFY OPT TrapManager* trapManager)
                                                        THROWS(VmiException, SymbolException, RunTimeException, TrapManagerException)
{
    EtwProvider* newProvider = EtwProvider::createKernelModeProvider(drakvuf, useDrakvuf,
                                                                     providerStructAddr,
                                                                     providerEnableCallbackAddr,
                                                                     providerEnableCallbackContextAddr)
                                                                     THROWS(VmiException, SymbolException);
    this->providers.push_back(newProvider);

    if (activateIfEnabled && this->enabled)
    {
        newProvider->injectCallOfProviderEnableCallback(injector,
                                                        this->guid,
                                                        ETW_PROVIDER_CHANGE_SETTINGS,
                                                        this->enabled,
                                                        this->levelFilter,
                                                        this->matchAnyKeywordsFilter,
                                                        this->matchAllKeywordsFilter)
                                                        THROWS(RunTimeException);
        newProvider->installProviderEnableCallbackTrap(drakvuf,
                                                       trapManager,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToFunctionArgumentRelatedTrapCallbackPtr(&EtwProviderClass::on_providerEnableCallback_triggered))
                                                       THROWS(RunTimeException, TrapManagerException);
    }

    return newProvider;
}



EtwProvider* EtwProviderClass::createUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                                      IN MAN VirtAddr64 eProcessAddr,
                                                      IN MAN VirtAddr64 providerStructAddr,
                                                      IN OPT UINT16 processInternalProviderIndex,
                                                      IN OPT VirtAddr64 providerEnableCallbackAddr,
                                                      IN OPT VirtAddr64 providerEnableCallbackContextAddr,
                                                      IN OPT BOOL activateIfEnabled,
                                                      MODIFY OPT EtwProviderEnableCallbackInjector* injector,
                                                      MODIFY OPT TrapManager* trapManager)
                                                      THROWS(VmiException, SymbolException, RunTimeException, TrapManagerException)
{
    EtwProvider* newProvider = EtwProvider::createUserModeProvider(drakvuf, useDrakvuf,
                                                                   eProcessAddr,
                                                                   providerStructAddr,
                                                                   processInternalProviderIndex,
                                                                   providerEnableCallbackAddr,
                                                                   providerEnableCallbackContextAddr)
                                                                   THROWS(VmiException, SymbolException);
    this->providers.push_back(newProvider);

    if (activateIfEnabled && this->enabled)
    {
        newProvider->injectCallOfProviderEnableCallback(injector,
                                                        this->guid,
                                                        ETW_PROVIDER_CHANGE_SETTINGS,
                                                        this->enabled,
                                                        this->levelFilter,
                                                        this->matchAnyKeywordsFilter,
                                                        this->matchAllKeywordsFilter)
                                                        THROWS(RunTimeException);
        newProvider->installProviderEnableCallbackTrap(drakvuf,
                                                       trapManager,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToFunctionArgumentRelatedTrapCallbackPtr(&EtwProviderClass::on_providerEnableCallback_triggered))
                                                       THROWS(RunTimeException, TrapManagerException);
    }

    return newProvider;
}



VOID EtwProviderClass::deleteKernelModeProvider(IN MAN VirtAddr64 providerStructAddr)
{
    ArrayList<EtwProvider*>::iterator iter = this->providers.begin();
    while (iter != this->providers.end())
    {
        if ((*iter)->isSpecificKernelModeProvider(providerStructAddr))
        {
            delete *iter;
            iter = this->providers.erase(iter);
        }
        else
        {
            iter++;
        }
    }
}



VOID EtwProviderClass::deleteUserModeProvider(IN MAN VirtAddr64 eProcessAddr, IN MAN VirtAddr64 providerStructAddr)
{
    ArrayList<EtwProvider*>::iterator iter = this->providers.begin();
    while (iter != this->providers.end())
    {
        if ((*iter)->isSpecificUserModeProvider(eProcessAddr, providerStructAddr))
        {
            delete *iter;
            iter = this->providers.erase(iter);
        }
        else
        {
            iter++;
        }
    }
}



GUID EtwProviderClass::getGUID() const
{
    return this->guid;
}



CppStr8 EtwProviderClass::getName() const
{
    return this->name;
}



EtwProviderClassType EtwProviderClass::getType() const
{
    return this->type;
}



BOOL EtwProviderClass::hasRegisteredProviders() const
{
    return !this->providers.empty();
}



UINT16 EtwProviderClass::getNumberOfRegisteredProviders() const
{
    return this->providers.size();
}



BOOL EtwProviderClass::hasRegisteredUserModeProvider() const
{
    for (const EtwProvider* provider : this->providers)
    {
        if (provider->isUserModeProvider())
        {
            return true;
        }
    }
    return false;
}



BOOL EtwProviderClass::hasRegisteredKernelModeProvider() const
{
    for (const EtwProvider* provider : this->providers)
    {
        if (provider->isKernelModeProvider())
        {
            return true;
        }
    }
    return false;
}



VOID EtwProviderClass::enable()
{
    this->prepEnabled = true;
}



VOID EtwProviderClass::disable()
{
    this->prepEnabled = false;
}



VOID EtwProviderClass::setLevelFilter(IN UINT8 level)
{
    // TRACE_LEVEL_CRITICAL     1 	Abnormal exit or termination events
    // TRACE_LEVEL_ERROR        2 	Severe error events
    // TRACE_LEVEL_WARNING      3 	Warning events such as allocation failures
    // TRACE_LEVEL_INFORMATION  4 	Non-error events such as entry or exit events
    // TRACE_LEVEL_VERBOSE      5 	Detailed trace events

    this->prepLevelFilter = level;
}



VOID EtwProviderClass::setAnyKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAnyKeywordsFilter = keywords;
}

VOID EtwProviderClass::addAnyKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAnyKeywordsFilter |= keywords;
}

VOID EtwProviderClass::deleteAnyKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAnyKeywordsFilter = (this->prepMatchAnyKeywordsFilter | keywords) ^ keywords;
}



VOID EtwProviderClass::setAllKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAllKeywordsFilter = keywords;
}

VOID EtwProviderClass::addAllKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAllKeywordsFilter |= keywords;
}

VOID EtwProviderClass::deleteAllKeywordsFilter(IN FLAG64 keywords)
{
    this->prepMatchAllKeywordsFilter = (this->prepMatchAllKeywordsFilter | keywords) ^ keywords;
}


VOID EtwProviderClass::suppressPositiveEnableRequests()
{
    this->prepSuppressPositiveEnableRequestCalls = true;
}

VOID EtwProviderClass::notSuppressPositiveEnableRequests()
{
    this->prepSuppressPositiveEnableRequestCalls = false;
}

VOID EtwProviderClass::suppressNegativeEnableRequests()
{
    this->prepSuppressNegativeEnableRequestCalls = true;
}

VOID EtwProviderClass::notSuppressNegativeEnableRequests()
{
    this->prepSuppressNegativeEnableRequestCalls = false;
}


VOID EtwProviderClass::commit(MODIFY Drakvuf* drakvuf,
                              MODIFY TrapManager* trapManager,
                              MODIFY EtwProviderEnableCallbackInjector* injector)
                              THROWS(RunTimeException, TrapManagerException)
{
    this->enabled                = this->prepEnabled;
    this->levelFilter            = this->prepLevelFilter;
    this->matchAnyKeywordsFilter = this->prepMatchAnyKeywordsFilter;
    this->matchAllKeywordsFilter = this->prepMatchAllKeywordsFilter;

    this->suppressPositiveEnableRequestCalls = this->prepSuppressPositiveEnableRequestCalls;
    this->suppressNegativeEnableRequestCalls = this->prepSuppressNegativeEnableRequestCalls;

    this->installProviderEnableCallbackTraps(drakvuf, trapManager) THROWS(RunTimeException, TrapManagerException);

    this->injectCallsOfProviderEnableCallbacks(injector, ETW_PROVIDER_CHANGE_SETTINGS) THROWS(RunTimeException);
}



VOID EtwProviderClass::resetPreperation()
{
    this->prepEnabled                = this->enabled;
    this->prepLevelFilter            = this->levelFilter;
    this->prepMatchAnyKeywordsFilter = this->matchAnyKeywordsFilter;
    this->prepMatchAllKeywordsFilter = this->matchAllKeywordsFilter;

    this->prepSuppressPositiveEnableRequestCalls = this->suppressPositiveEnableRequestCalls;
    this->prepSuppressNegativeEnableRequestCalls = this->suppressNegativeEnableRequestCalls;
}



BOOL EtwProviderClass::isEnabled() const
{
    return this->enabled;
}



BOOL EtwProviderClass::isEventTypeEnabled(IN UINT8 eventTypeLevel, IN FLAG64 eventTypeKeywords) const
{
    return  this->enabled &&
            eventTypeLevel <= this->levelFilter &&
            ( eventTypeKeywords == 0 || (
                (eventTypeKeywords & this->matchAnyKeywordsFilter) > 0 &&
                (eventTypeKeywords & this->matchAllKeywordsFilter) == this->matchAllKeywordsFilter
            ));
}


UINT8 EtwProviderClass::getLevelFilter() const
{
    return this->levelFilter;
}
FLAG64 EtwProviderClass::getMatchAnyKeywordsFilter() const
{
    return this->matchAnyKeywordsFilter;
}
FLAG64 EtwProviderClass::getMatchAllKeywordsFilter() const
{
    return this->matchAllKeywordsFilter;
}


BOOL EtwProviderClass::shouldPositiveEnableRequestCallSuppressed() const
{
    return this->suppressPositiveEnableRequestCalls;
}

BOOL EtwProviderClass::shouldNegativeEnableRequestCallSuppressed() const
{
    return this->suppressNegativeEnableRequestCalls;
}


VOID EtwProviderClass::rundown(MODIFY EtwProviderEnableCallbackInjector* injector) const
                               THROWS(RunTimeException)
{
    this->injectCallsOfProviderEnableCallbacks(injector, ETW_PROVIDER_RUNDOWN) THROWS(RunTimeException);
}



VOID EtwProviderClass::print(MODIFY FILE* stream, IN UINT8 indentLevel) const
{
    for (UINT8 i = 0; i < indentLevel; i++)
    {
        fprintf(stream, "    ");
    }
    fprintf(stream, "ETW Provider Class   %s   %-8s   %s\n",
            this->guid.toCppStr().c_str(),
            ETW_PROVIDER_CLASS_TYPE_STRING[this->type],
            this->name.c_str());

    fprintf(stream, "    isEnabled                      = %s \n", this->enabled ? "true" : "false");
    fprintf(stream, "    levelFilter                    = %"      PRIu16 " \n", (UINT16) this->levelFilter);
    fprintf(stream, "    matchAnyKeywordsFilter         = 0x%016" PRIX64 " \n", this->matchAnyKeywordsFilter);
    fprintf(stream, "    matchAllKeywordsFilter         = 0x%016" PRIX64 " \n", this->matchAllKeywordsFilter);
    fprintf(stream, "    suppressPositiveEnableRequests = %s \n", this->suppressPositiveEnableRequestCalls ? "true" : "false");
    fprintf(stream, "    suppressNegativeEnableRequests = %s \n", this->suppressNegativeEnableRequestCalls ? "true" : "false");

    if (!(this->providers.empty()))
        fprintf(stream, "    providers: \n");
    for (const EtwProvider* provider : this->providers)
    {
        provider->print(stream, indentLevel + 2);
    }
}



VOID EtwProviderClass::log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
{
    LOGF(HEAD, "ETW Provider Class   %s   %-8s   %s\n",
         this->guid.toCppStr().c_str(),
         ETW_PROVIDER_CLASS_TYPE_STRING[this->type],
         this->name.c_str());

    indentLevel++;

    LOGF(NONE, "isEnabled                      = %s \n", this->enabled ? "true" : "false");
    LOGF(NONE, "levelFilter                    = %"      PRIu16 " \n", (UINT16) this->levelFilter);
    LOGF(NONE, "matchAnyKeywordsFilter         = 0x%016" PRIX64 " \n", this->matchAnyKeywordsFilter);
    LOGF(NONE, "matchAllKeywordsFilter         = 0x%016" PRIX64 " \n", this->matchAllKeywordsFilter);
    LOGF(NONE, "suppressPositiveEnableRequests = %s \n", this->suppressPositiveEnableRequestCalls ? "true" : "false");
    LOGF(NONE, "suppressNegativeEnableRequests = %s \n", this->suppressNegativeEnableRequestCalls ? "true" : "false");

    if (!(this->providers.empty()))
        LOG(NONE, "providers: \n");
    for (const EtwProvider* provider : this->providers)
    {
        LOG_OBJ_PTR(provider);
    }

    LOG(FLUSH, "\n");
}



VOID EtwProviderClass::injectCallsOfProviderEnableCallbacks(MODIFY EtwProviderEnableCallbackInjector* injector,
                                                            IN EtwEnableCallbackCommand command) const
                                                            THROWS(RunTimeException)
{
    for (const EtwProvider* provider : this->providers)
    {
        provider->injectCallOfProviderEnableCallback(injector,
                                                     this->guid,
                                                     command,
                                                     this->enabled,
                                                     this->levelFilter,
                                                     this->matchAnyKeywordsFilter,
                                                     this->matchAllKeywordsFilter)
                                                     THROWS(RunTimeException);
    }
}

VOID EtwProviderClass::installProviderEnableCallbackTraps(MODIFY Drakvuf* drakvuf, MODIFY TrapManager* trapManager)
                                                          THROWS(RunTimeException, TrapManagerException)
{
    for (const EtwProvider* provider : this->providers)
    {
        provider->installProviderEnableCallbackTrap(drakvuf,
                                                    trapManager,
                                                    ToTrapCallbackProviderPtr(this),
                                                    ToFunctionArgumentRelatedTrapCallbackPtr(&EtwProviderClass::on_providerEnableCallback_triggered))
                                                    THROWS(RunTimeException, TrapManagerException);
    }
}



EventResponse EtwProviderClass::on_providerEnableCallback_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload,
                                                                    IN UINT8 funcArgNumber, IN VAL64 funcArgValue)
{
    LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH,
               "ProviderEnableCallback triggered. (CallbackAddr: 0x%016lX  CallbackContextAddr: 0x%016lX  ControlCode: %d  ProcessID: %d  (%s)) \n",
               trapInfo->regs->rip, funcArgValue, trapInfo->regs->rdx, trapInfo->proc_data.pid, trapInfo->proc_data.name);

    // we do not support 32 bit WOW64 processes
    if (drakvuf_is_wow64((Drakvuf*) payload, trapInfo))
    {
        LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH | INSERT,
                   "An ETW provider inside the 32 bit WOW64 Process %d (%s) was enabled. \n"
                   "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                   trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
        return VMI_EVENT_RESPONSE_NONE;
    }

    GUID sourceGUID;    // implicit initialized as 00000000-0000-0000-0000-000000000000 (default ctor)
    VmiStatus sourceGuidReadStatus = vmi_read_va(VmiLockGuard((Drakvuf*) payload), drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 1), trapInfo->proc_data.pid, sizeof(GUID), &sourceGUID, nullptr);
    if (sourceGuidReadStatus != VMI_SUCCESS)
    {
        LOGF_WARNING(HEAD | FLUSH, "Could not read SourceId GUID from ProviderEnableCallback (status: %d).\n", sourceGuidReadStatus);
    }
    LOGF_DEBUG(VERBOSITY_4, HEAD | INSERT | FLUSH,
               "\n"
               "ProviderEnableCallback arguments: \n"
               "   IN    MAN GUID*  SourceId:        0x%016lX  ->  %s \n"
               "   IN    MAN ENUM32 ControlCode:     %d       \n"
               "   IN    MAN UINT8  Level:           %u       \n"
               "   IN    MAN FLAG64 MatchAnyKeyword: 0x%016lX \n"
               "   IN    MAN FLAG64 MatchAllKeyword: 0x%016lX \n"
               "   IN    OPT OBJ*   FilterData:      0x%016lX \n"
               "   INOUT OPT OBJ*   CallbackContext: 0x%016lX \n"
               "\n"
               "StackSize: %lu Bytes \n\n",
               (VirtAddr64) drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 1),
               sourceGUID.toCppStr8().c_str(),
               (ENUM32)     drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 2),
               (UINT8)      drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 3),
               (FLAG64)     drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 4),
               (FLAG64)     drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 5),
               (VirtAddr64) drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 6),
               (VirtAddr64) drakvuf_get_function_argument((Drakvuf*) payload, trapInfo, 7),
               (SIZE64) (drakvuf_get_current_thread_stackbase((Drakvuf*) payload, trapInfo) - trapInfo->regs->rsp));

    //  https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-etwenablecallback
    //
    //  VOID EtwEnableCallback (
    //     IN    MAN  LPCGUID                   SourceId,           // RCX    RSP -  8
    //     IN    MAN  ULONG                     ControlCode,        // RDX    RSP - 16
    //     IN    MAN  UCHAR                     Level,              // R8     RSP - 24
    //     IN    MAN  ULONGLONG                 MatchAnyKeyword,    // R9     RSP - 32
    //     IN    MAN  ULONGLONG                 MatchAllKeyword,    //        RSP - 40
    //     IN    OPT  PEVENT_FILTER_DESCRIPTOR  FilterData,         //        RSP - 48
    //     INOUT OPT  PVOID                     CallbackContext     //        RSP - 56
    //  );

    if (this->isEnabled())
    {
        try
        {
            Drakvuf* drakvuf = (Drakvuf*) payload;
            VmiLockGuard vmiLock(drakvuf);

            VmiStatus status;

            static UINT8 controlCodeParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CONTROL_CODE].getNumber() THROWS(SymbolException);
            EtwProviderControlCode guestControlCode     = (EtwProviderControlCode) drakvuf_get_function_argument(drakvuf, trapInfo, controlCodeParamNumber);
            EtwProviderControlCode resultingControlCode = (guestControlCode == ETW_PROVIDER_CONTROL_DISABLE) ? ETW_PROVIDER_CONTROL_ENABLE : guestControlCode;
            trapInfo->regs->rdx = resultingControlCode;

            static UINT8 levelFilterParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__LEVEL].getNumber() THROWS(SymbolException);
            UINT8 guestLevelFilter     = (UINT8) drakvuf_get_function_argument(drakvuf, trapInfo, levelFilterParamNumber);
            UINT8 resultingLevelFilter = this->levelFilter > guestLevelFilter ? this->levelFilter : guestLevelFilter;
            trapInfo->regs->r8 = resultingLevelFilter;

            static UINT8 matchAnyKeywordsParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ANY_KEYWORD].getNumber() THROWS(SymbolException);
            FLAG64 guestMatchAnyKeywordsFilter     = (FLAG64) drakvuf_get_function_argument(drakvuf, trapInfo, matchAnyKeywordsParamNumber);
            FLAG64 resultingMatchAnyKeywordsFilter = this->matchAnyKeywordsFilter | guestMatchAnyKeywordsFilter;
            trapInfo->regs->r9 = resultingMatchAnyKeywordsFilter;

            static UINT8 matchAllKeywordsParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD].getNumber() THROWS(SymbolException);
            static UINT8 matchAllKeywordsParamOffset = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD].getOffset() THROWS(SymbolException);
            FLAG64 guestMatchAllKeywordsFilter     = (FLAG64) drakvuf_get_function_argument(drakvuf, trapInfo, matchAllKeywordsParamNumber);
            FLAG64 resultingMatchAllKeywordsFilter = this->matchAllKeywordsFilter & guestMatchAllKeywordsFilter;
            UINT32 currentPID = trapInfo->proc_data.pid;
            VirtAddr64 matchAllKeywordsParamAddr = trapInfo->regs->rsp - matchAllKeywordsParamOffset;
            status = vmi_write_64_va(vmiLock, matchAllKeywordsParamAddr, currentPID, &resultingMatchAllKeywordsFilter);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not manipulate function call argument 5 (MatchAllKeyword) on the stack.",
                                   status, matchAllKeywordsParamAddr);
            }

            static UINT8 filterDataParamOffset = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__FILTER_DATA].getOffset() THROWS(SymbolException);
            VirtAddr64 filterDataParamAddr = trapInfo->regs->rsp - filterDataParamOffset;
            VirtAddr64 resultingFilterData = NULLADDR64;
            status = vmi_write_64_va(vmiLock, filterDataParamAddr, currentPID, &resultingFilterData);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not manipulate function call argument 6 (FilterData) on the stack.",
                                   status, filterDataParamAddr);
            }

            return VMI_EVENT_RESPONSE_SET_REGISTERS;
        }
        catch(const SymbolException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch(const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

