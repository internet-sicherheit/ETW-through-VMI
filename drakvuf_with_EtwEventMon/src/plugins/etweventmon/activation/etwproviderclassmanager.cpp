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



#include "etwproviderclassmanager.h"


EtwProviderClassManager::EtwProviderClassManager (
    MODIFY MAN Drakvuf*     drakvuf,
    MODIFY MAN TrapManager* trapManager,
    IN     MAN BOOL         userModeETW,
    IN     MAN BOOL         kernelModeETW,
    IN     OPT UINT32       dummyProcessID,
    MODIFY OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap,
    IN     OPT BOOL                                 providerHandleZeroingProtectionWarning
)
: vmiLock(drakvuf)
{
    this->drakvuf     = drakvuf;
    this->trapManager = trapManager;

    this->userModeETW   = userModeETW;
    this->kernelModeETW = kernelModeETW;

    this->dummyProcessID = dummyProcessID;

    this->providerHandleZeroingProtectionMap     = providerHandleZeroingProtectionMap;
    this->providerHandleZeroingProtectionWarning = providerHandleZeroingProtectionWarning;
}

EtwProviderClassManager::~EtwProviderClassManager()
{
    this->clear();
}

VOID EtwProviderClassManager::init(IN BOOL useDrakvuf) THROWS(VmiException, SymbolException, TrapManagerException)
{
    this->clear();

    try
    {

    VmiStatus status;

    VirtAddr64 pspHostSiloGlobalsAddr = EtwSymbols::KSPACE_GLOBAL_VARIABLES[ETW_KSPACE_VAR_SYM__NT__PSP_HOST_SILO_GLOBALS].getAddr() THROWS(SymbolException);

    OFFSET64 etwSiloStateOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ESERVERSILO_GLOBAS__ETW_SILO_STATE].getOffset() THROWS(SymbolException);
    VirtAddr64 etwSiloStateAddr = pspHostSiloGlobalsAddr + etwSiloStateOffset;

    VirtAddr64 etwSiloDriverStateAddr = NULLADDR64;
    status = vmi_read_64_va(this->vmiLock, etwSiloStateAddr, SYSTEM_PROCESS, &etwSiloDriverStateAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ESERVERSILO_GLOBALS.EtwSiloState", status, etwSiloStateAddr);
    }

    OFFSET64 etwpGuidHashTableOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_SILODRIVERSTATE__ETWP_GUID_HASH_TABLE].getOffset() THROWS(SymbolException);
    VirtAddr64 etwpGuidHashTableAddr = etwSiloDriverStateAddr + etwpGuidHashTableOffset;

    for (UINT8 i = 0; i < 64; i++)
    {
        SIZE64 guidHashBucketSize = EtwSymbols::STRUCTS[ETW_STRUCT_SYM__NT__ETW_HASH_BUCKET].getSize() THROWS(SymbolException);
        VirtAddr64 guidHashBucketAddr = etwpGuidHashTableAddr + (guidHashBucketSize * i);

        OFFSET64 etwTraceGuidsOffset = 0;
        VirtAddr64 providerClassListHeadAddr = guidHashBucketAddr + etwTraceGuidsOffset;

        VirtAddr64 providerClassStructAddr = NULLADDR64;
        status = vmi_read_64_va(this->vmiLock, providerClassListHeadAddr, SYSTEM_PROCESS, &providerClassStructAddr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access ETW_HASH_BUCKET.EtwTraceGuids", status, providerClassListHeadAddr);
        }

        static constexpr SIZE32 MAX_ETW_GUID_ENTRIES = 65536;
        SIZE32 entryCount = 0;

        while (providerClassStructAddr != providerClassListHeadAddr &&
               providerClassStructAddr != NULLADDR64)
        {
            EtwProviderClass* providerClass = new EtwProviderClass(this->drakvuf, useDrakvuf, providerClassStructAddr) THROWS(VmiException, SymbolException);

            GUID providerClassGUID = providerClass->getGUID();
            Map<GUID, EtwProviderClass*>::iterator existingIter = this->providerClassGuidMap.find(providerClassGUID);
            if (existingIter != this->providerClassGuidMap.end())
            {
                delete providerClass;
                providerClass = existingIter->second;
            }
            else
            {
                this->providerClassGuidMap[providerClassGUID] = providerClass;
            }
            this->providerClassNameMap[providerClass->getName()] = providerClass;

            status = vmi_read_64_va(this->vmiLock, providerClassStructAddr, SYSTEM_PROCESS, &providerClassStructAddr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not access ETW_GUID_ENTRY.GuidList", status, providerClassStructAddr);
            }

            entryCount++;
            if (entryCount >= MAX_ETW_GUID_ENTRIES)
            {
                throw VmiException("Exceeded maximum ETW GUID entries while traversing hash bucket. "
                                   "Possible circular list in guest memory.", VMI_FAILURE, NULLADDR64);
            }
        }
    }


    this->registerProviderEnablementCheckTraps() THROWS(SymbolException, TrapManagerException);
    }
    catch (...)
    {
        this->clear();
        throw;
    }
}

VOID EtwProviderClassManager::clear()
{
    for (const std::pair<const GUID, EtwProviderClass*>& entry : this->providerClassGuidMap)
    {
        delete entry.second;
    }
    this->providerClassGuidMap.clear();
    this->providerClassNameMap.clear();
}

VOID EtwProviderClassManager::update(IN BOOL useDrakvuf) THROWS(VmiException, SymbolException)
{
    for (const std::pair<const GUID, EtwProviderClass*>& entry : this->providerClassGuidMap)
    {
        entry.second->update(this->drakvuf, useDrakvuf) THROWS(VmiException, SymbolException);
    }
}

EtwProviderClass* EtwProviderClassManager::getProviderClass(IN GUID providerClassGUID) const THROWS(EtwProviderClassException)
{
    EtwProviderClass* requestedProviderClass = nullptr;
    try
    {
        requestedProviderClass = providerClassGuidMap.at(providerClassGUID);
    }
    catch (const OutOfRangeException& caughtException)
    {
        throw EtwProviderClassException("Could not find the requested ETW provider class.", caughtException,
                                        providerClassGUID.toCppStr(), getProviderClassName(providerClassGUID));
    }
    return requestedProviderClass;
}

EtwProviderClass* EtwProviderClassManager::getProviderClass(IN CppStr8 providerClassName) const THROWS(EtwProviderClassException)
{
    EtwProviderClass* requestedProviderClass = nullptr;
    try
    {
        requestedProviderClass = providerClassNameMap.at(providerClassName);
    }
    catch (const OutOfRangeException& caughtException)
    {
        throw EtwProviderClassException("Could not find the requested ETW provider class.", caughtException,
                                        getProviderClassGUID(providerClassName).toCppStr(), providerClassName);
    }
    return requestedProviderClass;
}

VOID EtwProviderClassManager::print(MODIFY FILE* stream, IN UINT8 indentLevel) const
{
    for (const std::pair<const GUID, EtwProviderClass*>& entry : this->providerClassGuidMap)
    {
        entry.second->print(stream, indentLevel);
        fprintf(stream, "\n");
    }
}

VOID EtwProviderClassManager::log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
{
    LOG(NONE, "\n");
    LOG(HEAD, "ETW Provider Classes:\n");

    for (const std::pair<const GUID, EtwProviderClass*>& entry : this->providerClassGuidMap)
    {
        LOG_OBJ_PTR(entry.second);
    }

    LOG(FLUSH, "\n");
}


VOID EtwProviderClassManager::registerProviderEnablementCheckTraps() THROWS(SymbolException, TrapManagerException)
{
    /* Kernel Mode Enablement Check Traps */
    if (this->kernelModeETW)
    {
        this->registerNtoskrnlEtwEventEnabledTrap()    THROWS(SymbolException, TrapManagerException);
        this->registerNtoskrnlEtwProviderEnabledTrap() THROWS(SymbolException, TrapManagerException);
    }

    /* User Mode Enablement Check Traps */
    if (this->userModeETW)
    {
        this->registerNtdllEtwEventEnabledTrap()         THROWS(SymbolException, TrapManagerException);
        this->registerNtdllEtwEventProviderEnabledTrap() THROWS(SymbolException, TrapManagerException);
    }
}


VOID EtwProviderClassManager::registerNtoskrnlEtwEventEnabledTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwEventEnabled = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__ETW_EVENT_ENABLED].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!EtwEventEnabled",
                                                         vaEtwEventEnabled,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwProviderClassManager::on_EtwEventEnabled_triggered),
                                                         nullptr,
                                                         true)
                                                         THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!EtwEventEnabled installed successfully. \n");
}

VOID EtwProviderClassManager::registerNtoskrnlEtwProviderEnabledTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwProviderEnabled = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__ETW_PROVIDER_ENABLED].getAddr() THROWS(SymbolException);

    this->trapManager->registerKernelSpaceBreakpointTrap("nt!EtwProviderEnabled",
                                                         vaEtwProviderEnabled,
                                                         ToTrapCallbackProviderPtr(this),
                                                         ToTrapCallbackPtr(&EtwProviderClassManager::on_EtwProviderEnabled_triggered),
                                                         nullptr,
                                                         true)
                                                         THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at nt!EtwProviderEnabled installed successfully. \n");
}

VOID EtwProviderClassManager::registerNtdllEtwEventEnabledTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwEventEnabled = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_ENABLED].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!EtwEventEnabled",
                                                       this->dummyProcessID,
                                                       vaEtwEventEnabled,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwProviderClassManager::on_EtwEventEnabled_triggered),
                                                       nullptr,
                                                       true)
                                                       THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!EtwEventEnabled installed successfully. \n");
}

VOID EtwProviderClassManager::registerNtdllEtwEventProviderEnabledTrap() THROWS(SymbolException, TrapManagerException)
{
    VirtAddr64 vaEtwEventProviderEnabled = EtwSymbols::USPACE_FUNCTIONS[ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED].getAddr(this->drakvuf, this->dummyProcessID) THROWS(SymbolException);

    this->trapManager->registerUserSpaceBreakpointTrap("ntdll.dll!EtwEventProviderEnabled",
                                                       this->dummyProcessID,
                                                       vaEtwEventProviderEnabled,
                                                       ToTrapCallbackProviderPtr(this),
                                                       ToTrapCallbackPtr(&EtwProviderClassManager::on_EtwProviderEnabled_triggered),
                                                       nullptr,
                                                       true)
                                                       THROWS(TrapManagerException);

    LOG_DEBUG(VERBOSITY_2, HEAD | FLUSH, "breakpoint at ntdll.dll!EtwEventProviderEnabled installed successfully. \n");
}


VOID EtwProviderClassManager::registerEnabledReturnTrap(INOUT TrapInfo* trapInfo, IN UINT32 threadID, UINT8 irql) THROWS(VmiException, TrapManagerException)
{
    VmiStatus vmiStatus;

    VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;

    VirtAddr64 vaBreakpoint = NULLADDR64;
    vmiStatus = vmi_read_64_va(this->vmiLock, returnPointerAddr, trapInfo->proc_data.pid, &vaBreakpoint);
    if (vmiStatus != VMI_SUCCESS || vaBreakpoint == NULLADDR64)
    {
        throw VmiException("Could not read return address from stack.", vmiStatus, returnPointerAddr);
    }

    if (isWin64KernelSpaceAddress(vaBreakpoint))
    {
        this->trapManager->registerKernelSpaceBreakpointTrap("enableReturnTrap",
                                                             vaBreakpoint,
                                                             threadID, irql,
                                                             ToTrapCallbackProviderPtr(this),
                                                             ToContextRelatedTrapCallbackPtr(&EtwProviderClassManager::on_return_triggered))
                                                             THROWS(TrapManagerException);
    }
    else
    {
        this->trapManager->registerUserSpaceBreakpointTrap("enableReturnTrap",
                                                           (UINT32) trapInfo->proc_data.pid,
                                                           vaBreakpoint,
                                                           threadID, irql,
                                                           ToTrapCallbackProviderPtr(this),
                                                           ToContextRelatedTrapCallbackPtr(&EtwProviderClassManager::on_return_triggered))
                                                           THROWS(TrapManagerException);
    }

    LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
               "trap at return address installed successfully "
               "(tid: %" PRIu32 ", returnAddr: 0x%" PRIX64 "). \n",
               threadID, vaBreakpoint);
}

VOID EtwProviderClassManager::unregisterEnabledReturnTrap(INOUT TrapInfo* trapInfo, UINT32 threadID, UINT8 irql) THROWS(TrapManagerException)
{
    VirtAddr64 vaBreakpoint = trapInfo->regs->rip;

    if (isWin64KernelSpaceAddress(vaBreakpoint))
    {
        this->trapManager->unregisterKernelSpaceBreakpointTrap(vaBreakpoint,
                                                               threadID, irql)
                                                               THROWS(TrapManagerException);
    }
    else
    {
        this->trapManager->unregisterUserSpaceBreakpointTrap((UINT32) trapInfo->proc_data.pid,
                                                             vaBreakpoint,
                                                             threadID, irql)
                                                             THROWS(TrapManagerException);
    }

    LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
               "trap at return address removed successfully "
               "(tid: %" PRIu32 ", returnAddr: 0x%" PRIX64 "). \n",
               threadID, trapInfo->regs->rip);
}


VirtAddr64 EtwProviderClassManager::getFunctionCallReturnAddr(INOUT TrapInfo* trapInfo) THROWS(VmiException)
{
    VmiStatus status;

    UINT32     pid               = trapInfo->proc_data.pid;
    VirtAddr64 returnPointerAddr = trapInfo->regs->rsp;

    VirtAddr64 returnAddr = NULLADDR64;
    status = vmi_read_64_va(this->vmiLock, returnPointerAddr, pid, &returnAddr);
    if (status != VMI_SUCCESS || returnAddr == NULLADDR64)
    {
        throw VmiException("Could not read return address from stack.", status, returnPointerAddr);
    }

    return returnAddr;
}


EventResponse EtwProviderClassManager::on_EtwEventEnabled_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "EtwEventEnabled triggered. \n");


    //   BOOLEAN EtwEventEnabled
    //       IN PCETW_REG_ENTRY    RegObjPtr         Param 1   RAX   RSP +  8
    //       IN PCEVENT_DESCRIPTOR EventDescriptor   Param 2   RBX   RSP + 16

    try
    {
        VmiStatus status;

        // we do not support 32 bit WOW64 processes
        if (drakvuf_is_wow64(this->drakvuf, trapInfo))
        {
            LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH | INSERT,
                       "The 32 bit WOW64 Process %d (%s) requests the provider class and event type enablement (ntdll!EtwEventEnabled). \n"
                       "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                       trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
            return VMI_EVENT_RESPONSE_NONE;
        }

        UINT32 pid = (UINT32) trapInfo->proc_data.pid;

        UINT8 regHandleParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__REG_HANDLE].getNumber() THROWS(SymbolException);
        UINT64 regHandle = (UINT64) drakvuf_get_function_argument(this->drakvuf,
                                                                  trapInfo,
                                                                  regHandleParamNumber);

        GUID providerClassGUID;
        if (regHandle != 0)
        {
            if (isWin64UserSpaceAddress(trapInfo->regs->rip))
            {
                // User Mode Reg Handle
                //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/reghandle.htm)
                //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/registration_entry.htm)
                VirtAddr64 userModeProviderRegistrationObjectAddr = (VirtAddr64) (regHandle & 0x0000'FFFF'FFFF'FFFFUL);

                OFFSET64 etwRegistrationEntryProviderGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID].getOffset() THROWS(SymbolException);
                VirtAddr64 providerClassGuidAddr = userModeProviderRegistrationObjectAddr + etwRegistrationEntryProviderGuidOffset;

                status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_REGISTRATION_ENTRY.ProviderGuid", status, providerClassGuidAddr);
                }
            }
            else
            {
                // Kernel Mode Reg Handle
                // (https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/ntos/etwp/etw_reg_entry/index.htm)
                VirtAddr64 kernelModeProviderRegistrationObjectAddr = (VirtAddr64) regHandle;

                OFFSET64 etwRegEntryGuidEntryOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY].getOffset() THROWS(SymbolException);
                VirtAddr64 guidEntryAddr = kernelModeProviderRegistrationObjectAddr + etwRegEntryGuidEntryOffset;

                VirtAddr64 providerClassObjectAddr = NULLADDR64;
                status = vmi_read_64_va(this->vmiLock, guidEntryAddr, pid, &providerClassObjectAddr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_REG_ENTRY.GuidEntry", status, guidEntryAddr);
                }

                OFFSET64 etwGuidEntryGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
                VirtAddr64 providerClassGuidAddr = providerClassObjectAddr + etwGuidEntryGuidOffset;

                status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_GUID_ENTRY.Guid", status, providerClassGuidAddr);
                }
            }

            if (this->providerHandleZeroingProtectionMap != nullptr)
            {
                try
                {
                    UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
                    VirtAddr64 retAddr   = this->getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);
                    (*(this->providerHandleZeroingProtectionMap))[Pair<UINT32, VirtAddr64>(processID, retAddr)]
                        = providerClassGUID;
                }
                catch(const VmiException& caughtException)
                {
                    throw VmiException("Caching mechanism of Provider Handle Zeroing Protection failed (EtwEventEnabled).",
                                       caughtException);
                }
            }
        }
        else if (this->providerHandleZeroingProtectionMap != nullptr)
        {
            try
            {
                UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
                VirtAddr64 retAddr   = this->getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);
                providerClassGUID = this->providerHandleZeroingProtectionMap->at(Pair<UINT32, VirtAddr64>(processID, retAddr))
                                                                                 THROWS(OutOfRangeException);

                if (this->providerHandleZeroingProtectionWarning)
                {
                    LOG_WARNING(HEAD | INSERT | FLUSH, "ETW provider handle is NULL (EtwEventEnabled).\n"
                                                       "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                                       "Provider Handle Zeroing Protection has restored the origin handle value from cache.\n");
                }
            }
            catch(const OutOfRangeException& caughtException)
            {
                throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwEventEnabled).\n"
                                   "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                   "Provider Handle Zeroing Protection is enabled but could not cache the origin handle value.",
                                   caughtException);
            }
            catch(const VmiException& caughtException)
            {
                throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwEventEnabled).\n"
                                   "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                   "Provider Handle Zeroing Protection is enabled but failed.",
                                   caughtException);
            }
        }
        else
        {
            throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwEventEnabled).\n"
                               "This indicates that internal data of the ETW provider component was (maliciously) manipulated.");
        }

        UINT8 eventDescriptorParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__EVENT_DESCRIPTOR].getNumber() THROWS(SymbolException);
        VirtAddr64 eventDescriptorAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                    trapInfo,
                                                                                    eventDescriptorParamNumber);

        EtwEventDescriptor eventDescriptor;
        status = vmi_read_va(this->vmiLock, eventDescriptorAddr, pid, sizeof(EtwEventDescriptor), &eventDescriptor, nullptr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not read EVENT_DESCRIPTOR", status, eventDescriptorAddr);
        }

        EtwProviderClass* providerClass = this->getProviderClass(providerClassGUID) THROWS(EtwProviderClassException);

        BOOL isEnabled = providerClass->isEventTypeEnabled(eventDescriptor.eventLevel, eventDescriptor.eventKeywords);

        if (isEnabled)
        {
            BOOL shouldPositiveEnableRequestCallSuppressed = providerClass->shouldPositiveEnableRequestCallSuppressed();

            if (shouldPositiveEnableRequestCallSuppressed)
            {
                VirtAddr64 returnAddr = getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);

                trapInfo->regs->rip = returnAddr;
                trapInfo->regs->rsp += 8;
                trapInfo->regs->rax = 1;    // Return: TRUE (event type is enabled)

                return VMI_EVENT_RESPONSE_SET_REGISTERS;
            }
            else
            {
                UINT32 threadID = trapInfo->proc_data.tid;
                UINT8  irql     = UNDEFINED8;

                BOOL drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
                if (!drakStatus || irql == UNDEFINED8)
                {
                    throw VmiException("Could not determine IRQL.", drakStatus);
                }

                this->registerEnabledReturnTrap(trapInfo, threadID, irql) THROWS(VmiException, TrapManagerException);

                return VMI_EVENT_RESPONSE_NONE;
            }
        }
        else
        {
            BOOL shouldNegativeEnableRequestCallSuppressed = providerClass->shouldNegativeEnableRequestCallSuppressed();

            if (shouldNegativeEnableRequestCallSuppressed)
            {
                VirtAddr64 returnAddr = getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);

                trapInfo->regs->rip = returnAddr;
                trapInfo->regs->rsp += 8;
                trapInfo->regs->rax = 0;    // Return: FALSE (event type is not enabled)

                return VMI_EVENT_RESPONSE_SET_REGISTERS;
            }
            else
            {
                return VMI_EVENT_RESPONSE_NONE;
            }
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
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

EventResponse EtwProviderClassManager::on_EtwProviderEnabled_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);

    LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "EtwProviderEnabled triggered. \n");


    // BOOLEAN EtwProviderEnabled
    //     IN PCETW_REG_ENTRY RegObjPtr    Param 1   RAX   RSP +  8
    //     IN UCHAR           Level        Raram 2   RBX   RSP + 16
    //     IN ULONGLONG       Keywords     Raram 3   R8    RSP + 24

    try
    {
        VmiStatus status;

        // we do not support 32 bit WOW64 processes
        if (drakvuf_is_wow64(this->drakvuf, trapInfo))
        {
            LOGF_DEBUG(VERBOSITY_4, HEAD | FLUSH | INSERT,
                       "The 32 bit WOW64 Process %d (%s) requests the provider class and event type enablement (ntdll!EtwProviderEnabled). \n"
                       "We do not handle this because 32 bit WOW64 processes are not supported yet. \n",
                       trapInfo->proc_data.pid, getLastSearchChar(trapInfo->proc_data.name, '\\'));
            return VMI_EVENT_RESPONSE_NONE;
        }

        UINT32 pid = (UINT32) trapInfo->proc_data.pid;

        UINT8 regHandleParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__REG_HANDLE].getNumber() THROWS(SymbolException);
        UINT64 regHandle = (UINT64) drakvuf_get_function_argument(this->drakvuf,
                                                                  trapInfo,
                                                                  regHandleParamNumber);

        GUID providerClassGUID;
        if (regHandle != 0)
        {
            if (isWin64UserSpaceAddress(trapInfo->regs->rip))
            {
                // User Mode Reg Handle
                //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/reghandle.htm)
                //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/registration_entry.htm)
                VirtAddr64 userModeProviderRegistrationObjectAddr = (VirtAddr64) (regHandle & 0x0000'FFFF'FFFF'FFFFUL);

                OFFSET64 etwRegistrationEntryProviderGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID].getOffset() THROWS(SymbolException);
                VirtAddr64 providerClassGuidAddr = userModeProviderRegistrationObjectAddr + etwRegistrationEntryProviderGuidOffset;

                status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_REGISTRATION_ENTRY.ProviderGuid", status, providerClassGuidAddr);
                }
            }
            else
            {
                // Kernel Mode Reg Handle
                // (https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/ntos/etwp/etw_reg_entry/index.htm)
                VirtAddr64 kernelModeProviderRegistrationObjectAddr = (VirtAddr64) regHandle;

                OFFSET64 etwRegEntryGuidEntryOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY].getOffset() THROWS(SymbolException);
                VirtAddr64 guidEntryAddr = kernelModeProviderRegistrationObjectAddr + etwRegEntryGuidEntryOffset;

                VirtAddr64 providerClassObjectAddr = NULLADDR64;
                status = vmi_read_64_va(this->vmiLock, guidEntryAddr, pid, &providerClassObjectAddr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_REG_ENTRY.GuidEntry", status, guidEntryAddr);
                }

                OFFSET64 etwGuidEntryGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
                VirtAddr64 providerClassGuidAddr = providerClassObjectAddr + etwGuidEntryGuidOffset;

                status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("Could not access ETW_GUID_ENTRY.Guid", status, providerClassGuidAddr);
                }
            }

            if (this->providerHandleZeroingProtectionMap != nullptr)
            {
                try
                {
                    UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
                    VirtAddr64 retAddr   = this->getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);
                    (*(this->providerHandleZeroingProtectionMap))[Pair<UINT32, VirtAddr64>(processID, retAddr)]
                        = providerClassGUID;
                }
                catch(const VmiException& caughtException)
                {
                    throw VmiException("Caching mechanism of Provider Handle Zeroing Protection failed (EtwProviderEnabled).",
                                       caughtException);
                }
            }
        }
        else if (this->providerHandleZeroingProtectionMap != nullptr)
        {
            try
            {
                UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
                VirtAddr64 retAddr   = this->getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);
                providerClassGUID = this->providerHandleZeroingProtectionMap->at(Pair<UINT32, VirtAddr64>(processID, retAddr))
                                                                                 THROWS(OutOfRangeException);

                if (this->providerHandleZeroingProtectionWarning)
                {
                    LOG_WARNING(HEAD | INSERT | FLUSH, "ETW provider handle is NULL (EtwProviderEnabled).\n"
                                                       "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                                       "Provider Handle Zeroing Protection has restored the origin handle value from cache.\n");
                }
            }
            catch(const OutOfRangeException& caughtException)
            {
                throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwProviderEnabled).\n"
                                   "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                   "Provider Handle Zeroing Protection is enabled but could not cache the origin handle value.",
                                   caughtException);
            }
            catch(const VmiException& caughtException)
            {
                throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwProviderEnabled).\n"
                                   "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                   "Provider Handle Zeroing Protection is enabled but failed.",
                                   caughtException);
            }
        }
        else
        {
            throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (EtwProviderEnabled).\n"
                               "This indicates that internal data of the ETW provider component was (maliciously) manipulated.");
        }

        UINT8 levelParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__LEVEL].getNumber() THROWS(SymbolException);
        UINT8 eventTypeLevel = (UINT8) drakvuf_get_function_argument(this->drakvuf,
                                                                     trapInfo,
                                                                     levelParamNumber);

        UINT8 keywordsParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__KEYWORDS].getNumber() THROWS(SymbolException);
        FLAG64 eventTypeKeywords = (FLAG64) drakvuf_get_function_argument(this->drakvuf,
                                                                          trapInfo,
                                                                          keywordsParamNumber);


        EtwProviderClass* providerClass = this->getProviderClass(providerClassGUID) THROWS(EtwProviderClassException);

        BOOL isEnabled = providerClass->isEventTypeEnabled(eventTypeLevel, eventTypeKeywords);

        if (isEnabled)
        {
            BOOL shouldPositiveEnableRequestCallSuppressed = providerClass->shouldPositiveEnableRequestCallSuppressed();

            if (shouldPositiveEnableRequestCallSuppressed)
            {
                VirtAddr64 returnAddr = getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);

                trapInfo->regs->rip = returnAddr;
                trapInfo->regs->rsp += 8;
                trapInfo->regs->rax = 1;    // Return: TRUE (provider class is enabled)

                return VMI_EVENT_RESPONSE_SET_REGISTERS;
            }
            else
            {
                UINT32 threadID = trapInfo->proc_data.tid;
                UINT8  irql     = UNDEFINED8;

                BOOL drakStatus = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
                if (!drakStatus || irql == UNDEFINED8)
                {
                    throw VmiException("Could not determine IRQL.", drakStatus);
                }

                this->registerEnabledReturnTrap(trapInfo, threadID, irql) THROWS(VmiException, TrapManagerException);

                return VMI_EVENT_RESPONSE_NONE;
            }
        }
        else
        {
            BOOL shouldNegativeEnableRequestCallSuppressed = providerClass->shouldNegativeEnableRequestCallSuppressed();

            if (shouldNegativeEnableRequestCallSuppressed)
            {
                VirtAddr64 returnAddr = getFunctionCallReturnAddr(trapInfo) THROWS(VmiException);

                trapInfo->regs->rip = returnAddr;
                trapInfo->regs->rsp += 8;
                trapInfo->regs->rax = 0;    // Return: FALSE (provider class is not enabled)

                return VMI_EVENT_RESPONSE_SET_REGISTERS;
            }
            else
            {
                return VMI_EVENT_RESPONSE_NONE;
            }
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
    catch (const EtwProviderClassException& caughtException)
    {
        LOG_DEBUG_EXCEPTION(VERBOSITY_4, caughtException);
    }
    catch (const TrapManagerException& caughtException)
    {
        LOG_ERROR_EXCEPTION(caughtException);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

EventResponse EtwProviderClassManager::on_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload, IN UINT32 threadID, UINT8 irql)
{
    UNUSED(payload);

    LOGF_DEBUG(VERBOSITY_3, HEAD | FLUSH,
               "return trap triggered (tid: %" PRIu32 ", rip: 0x%" PRIX64 "). \n",
               threadID, trapInfo->regs->rip);

    try
    {
        this->unregisterEnabledReturnTrap(trapInfo, threadID, irql) THROWS(TrapManagerException);

        trapInfo->regs->rax = 0x1;

        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }
    catch(const TrapManagerException& caughtException)
    {
        /* pass */
        LOG_WARNING_EXCEPTION(caughtException);
        LOGF_WARNING(HEAD | FLUSH,
                     "return trap was triggered by an other thread that has not triggered "
                     "the call trap before (tid: %" PRIu32 ", rip: 0x%" PRIX64 "). \n",
                     threadID, trapInfo->regs->rip);
    }

    return VMI_EVENT_RESPONSE_NONE;
}



