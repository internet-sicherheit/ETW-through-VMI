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



#ifndef ETWPROVIDERENABLECALLBACKINJECTOR_H
#define ETWPROVIDERENABLECALLBACKINJECTOR_H


#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/trap/trapmanager.h"


enum EtwEnableCallbackCommand : ENUM8
{
    ETW_PROVIDER_CHANGE_SETTINGS = 0,
    ETW_PROVIDER_RUNDOWN = 1
};

enum EtwProviderControlCode : ENUM32
{
    ETW_PROVIDER_CONTROL_DISABLE = 0,
    ETW_PROVIDER_CONTROL_ENABLE  = 1,
    ETW_PROVIDER_CONTROL_RUNDOWN = 2
};


class EtwProviderEnableCallbackInjectionRequest
{
private:
    UINT32                   targetProcessID;
    VirtAddr64               providerEnableCallbackAddr;
    VirtAddr64               providerEnableCallbackContextAddr;
    GUID                     providerClassGUID;
    EtwEnableCallbackCommand command;
    BOOL                     isProviderClassEnabled;
    UINT32                   levelFilter;
    FLAG64                   matchAnyKeywordsFilter;
    FLAG64                   matchAllKeywordsFilter;

public:
    EtwProviderEnableCallbackInjectionRequest(IN VirtAddr64               providerEnableCallbackAddr,
                                              IN VirtAddr64               providerEnableCallbackContextAddr,
                                              IN GUID                     providerClassGUID,
                                              IN EtwEnableCallbackCommand command,
                                              IN BOOL                     isProviderClassEnabled,
                                              IN UINT32                   levelFilter,
                                              IN FLAG64                   matchAnyKeywordsFilter,
                                              IN FLAG64                   matchAllKeywordsFilter)
    {
        this->targetProcessID                   = UNDEFINED32;
        this->providerEnableCallbackAddr        = providerEnableCallbackAddr;
        this->providerEnableCallbackContextAddr = providerEnableCallbackContextAddr;
        this->providerClassGUID                 = providerClassGUID;
        this->command                           = command;
        this->isProviderClassEnabled            = isProviderClassEnabled;
        this->levelFilter                       = levelFilter;
        this->matchAnyKeywordsFilter            = matchAnyKeywordsFilter;
        this->matchAllKeywordsFilter            = matchAllKeywordsFilter;
    }

    EtwProviderEnableCallbackInjectionRequest(IN UINT32                   targetProcessID,
                                              IN VirtAddr64               providerEnableCallbackAddr,
                                              IN VirtAddr64               providerEnableCallbackContextAddr,
                                              IN GUID                     providerClassGUID,
                                              IN EtwEnableCallbackCommand command,
                                              IN BOOL                     isProviderClassEnabled,
                                              IN UINT32                   levelFilter,
                                              IN FLAG64                   matchAnyKeywordsFilter,
                                              IN FLAG64                   matchAllKeywordsFilter)
    {
        this->targetProcessID                   = targetProcessID;
        this->providerEnableCallbackAddr        = providerEnableCallbackAddr;
        this->providerEnableCallbackContextAddr = providerEnableCallbackContextAddr;
        this->providerClassGUID                 = providerClassGUID;
        this->command                           = command;
        this->isProviderClassEnabled            = isProviderClassEnabled;
        this->levelFilter                       = levelFilter;
        this->matchAnyKeywordsFilter            = matchAnyKeywordsFilter;
        this->matchAllKeywordsFilter            = matchAllKeywordsFilter;
    }

public:
    BOOL shouldBeUserModeInjection() const
    {
        return this->targetProcessID != UNDEFINED32;
    }
    BOOL shouldBeKernelModeInjection() const
    {
        return this->targetProcessID == UNDEFINED32;
    }
    UINT32 getTargetProcessID() const
    {
        return this->targetProcessID != UNDEFINED32
               ? this->targetProcessID
               : SYSTEM_PROCESS;
    }
    VirtAddr64 getProviderEnableCallbackAddr() const
    {
        return this->providerEnableCallbackAddr;
    }
    VirtAddr64 getProviderEnableCallbackContextAddr() const
    {
        return this->providerEnableCallbackContextAddr;
    }
    GUID getProviderClassGUID() const
    {
        return this->providerClassGUID;
    }
    EtwEnableCallbackCommand getCommand() const
    {
        return this->command;
    }
    BOOL getIsProviderClassEnabled() const
    {
        return this->isProviderClassEnabled;
    }
    EtwProviderControlCode getControlCode() const
    {
        EtwProviderControlCode controlCode = (EtwProviderControlCode) UNDEFINED32;
        if (this->command == ETW_PROVIDER_CHANGE_SETTINGS)
        {
            if (this->isProviderClassEnabled)
            {
                controlCode = ETW_PROVIDER_CONTROL_ENABLE;
            }
            else
            {
                controlCode = ETW_PROVIDER_CONTROL_DISABLE;
            }
        }
        else if (this->command == ETW_PROVIDER_RUNDOWN)
        {
            controlCode = ETW_PROVIDER_CONTROL_RUNDOWN;
        }
        return controlCode;
    }
    UINT32 getLevelFilter() const
    {
        return this->levelFilter;
    }
    FLAG64 getMatchAnyKeywordsFilter() const
    {
        return this->matchAnyKeywordsFilter;
    }
    FLAG64 getMatchAllKeywordsFilter() const
    {
        return this->matchAllKeywordsFilter;
    }
};


struct InjectionInfo
{
private:
    UINT32       injectionProcessID;
    VirtAddr64   injectionAddr;
    X86Registers registerBackup;

public:
    InjectionInfo(IN VirtAddr64 injectionAddr)
    {
        this->injectionProcessID = UNDEFINED32;
        this->injectionAddr      = injectionAddr;
    }
    InjectionInfo(IN UINT32 injectionProcessID, IN VirtAddr64 injectionAddr)
    {
        this->injectionProcessID = injectionProcessID;
        this->injectionAddr      = injectionAddr;
    }

    BOOL isKernelModeInjection() const
    {
        return this->injectionProcessID == UNDEFINED32;
    }
    BOOL isUserModeInjection() const
    {
        return this->injectionProcessID != UNDEFINED32;
    }
    UINT32 getInjectionProcessID() const
    {
        return this->injectionProcessID != UNDEFINED32
               ? this->injectionProcessID
               : SYSTEM_PROCESS;
    }

    VirtAddr64 getInjectionAddr() const
    {
        return this->injectionAddr;
    }
    const X86Registers& getRegisterBackup() const
    {
        return this->registerBackup;
    }

    VOID backupAllRegisters(IN const X86Registers* registers)
    {
        memcpy(&(this->registerBackup), registers, sizeof(X86Registers));
    }
    VOID backupGeneralPurposeRegisters(IN const X86Registers* registers)
    {
        this->registerBackup.rip = registers->rip;

        this->registerBackup.rax = registers->rax;
        this->registerBackup.rbx = registers->rbx;
        this->registerBackup.rcx = registers->rcx;
        this->registerBackup.rdx = registers->rdx;
        this->registerBackup.rsi = registers->rsi;
        this->registerBackup.rdi = registers->rdi;
        this->registerBackup.rsp = registers->rsp;
        this->registerBackup.rbp = registers->rbp;
        this->registerBackup.r8  = registers->r8;
        this->registerBackup.r9  = registers->r9;
        this->registerBackup.r10 = registers->r10;
        this->registerBackup.r11 = registers->r11;
        this->registerBackup.r12 = registers->r12;
        this->registerBackup.r13 = registers->r13;
        this->registerBackup.r14 = registers->r14;
        this->registerBackup.r15 = registers->r15;

        //this->registerBackup.rflags = registers->rflags;
    }
    VOID restoreAllRegistersFromBackup(OUT X86Registers* registers) const
    {
        memcpy(registers, &(this->registerBackup), sizeof(X86Registers));
    }
    VOID restoreGeneralPurposeRegistersFromBackup(MODIFY X86Registers* registers) const
    {
        registers->rip = this->registerBackup.rip;

        registers->rax = this->registerBackup.rax;
        registers->rbx = this->registerBackup.rbx;
        registers->rcx = this->registerBackup.rcx;
        registers->rdx = this->registerBackup.rdx;
        registers->rsi = this->registerBackup.rsi;
        registers->rdi = this->registerBackup.rdi;
        registers->rsp = this->registerBackup.rsp;
        registers->rbp = this->registerBackup.rbp;
        registers->r8  = this->registerBackup.r8;
        registers->r9  = this->registerBackup.r9;
        registers->r10 = this->registerBackup.r10;
        registers->r11 = this->registerBackup.r11;
        registers->r12 = this->registerBackup.r12;
        registers->r13 = this->registerBackup.r13;
        registers->r14 = this->registerBackup.r14;
        registers->r15 = this->registerBackup.r15;

        //registers->rflags = this->registerBackup.rflags;
    }

};



class EtwProviderEnableCallbackInjector
{
    //  https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-etwenablecallback
    //
    //  VOID EtwEnableCallback (
    //     IN    MAN  LPCGUID                   SourceId,
    //     IN    MAN  ULONG                     ControlCode,
    //     IN    MAN  UCHAR                     Level,
    //     IN    MAN  ULONGLONG                 MatchAnyKeyword,
    //     IN    MAN  ULONGLONG                 MatchAllKeyword,
    //     IN    OPT  PEVENT_FILTER_DESCRIPTOR  FilterData,
    //     INOUT OPT  PVOID                     CallbackContext
    //  );

private:
    static constexpr SIZE8  SIZE_GUID        = sizeof(GUID);           //    16
    static constexpr SIZE8  SIZE_PADDING_MAX = 15;                     // +  15
    static constexpr SIZE8  SIZE_STACK_ARGS  = 3 * sizeof(UINT64);     // +  24
    static constexpr SIZE8  SIZE_HOME_SPACE  = 4 * sizeof(UINT64);     // +  32  (*)
    static constexpr SIZE8  SIZE_RETURN_ADDR = sizeof(VirtAddr64);     // +   8
                                                                       // -----
    static constexpr SIZE16 SIZE_REQUIREMENT = SIZE_GUID               // =  95
                                             + SIZE_PADDING_MAX
                                             + SIZE_STACK_ARGS
                                             + SIZE_HOME_SPACE
                                             + SIZE_RETURN_ADDR;

    // (*) 4 QWORDS must always be reserved for the HomeSpace,
    //     regardless of how many registers are used for parameters.

private:
    Drakvuf*     drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

    UINT16 requestsCount;
    UINT16 kernelModeRequestsCount;
    UINT16 userModeRequestsCount;
    LinkedList<EtwProviderEnableCallbackInjectionRequest*> requests;
    Set<InjectionInfo*> activeInjectionInfos;

    Lock* globalInjectorLock;

public:
    EtwProviderEnableCallbackInjector(IN Drakvuf* drakvuf, IN TrapManager* trapManager, MODIFY Lock* globalInjectorLock)
    : vmiLock(drakvuf)
    {
        this->drakvuf     = drakvuf;
        this->trapManager = trapManager;

        this->requestsCount           = 0;
        this->userModeRequestsCount   = 0;
        this->kernelModeRequestsCount = 0;

        this->globalInjectorLock = globalInjectorLock;
    }
    ~EtwProviderEnableCallbackInjector()
    {
        for (const EtwProviderEnableCallbackInjectionRequest* request : this->requests)
        {
            delete request;
        }

        for (const InjectionInfo* injectionInfo : this->activeInjectionInfos)
        {
            delete injectionInfo;
        }
    }

public:
    VOID requestKernelModeInjection(IN VirtAddr64               providerEnableCallbackAddr,
                                    IN VirtAddr64               providerEnableCallbackContextAddr,
                                    IN GUID                     providerClassGUID,
                                    IN EtwEnableCallbackCommand command,
                                    IN BOOL                     isProviderClassEnabled,
                                    IN UINT32                   levelFilter,
                                    IN FLAG64                   matchAnyKeywordsFilter,
                                    IN FLAG64                   matchAllKeywordsFilter)
    {
        EtwProviderEnableCallbackInjectionRequest* request
            = new EtwProviderEnableCallbackInjectionRequest(providerEnableCallbackAddr,
                                                            providerEnableCallbackContextAddr,
                                                            providerClassGUID,
                                                            command,
                                                            isProviderClassEnabled,
                                                            levelFilter,
                                                            matchAnyKeywordsFilter,
                                                            matchAllKeywordsFilter);
        this->requests.push_back(request);
        this->requestsCount++;
        this->kernelModeRequestsCount++;

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH,
                   "KM function call injection for ProviderEnableCallback requested (%s). "
                   "(InjectionAddress: 0x%016lX  CallbackContextAddr: 0x%016lX)\n",
                   request->getCommand() == ETW_PROVIDER_CHANGE_SETTINGS ? "CHANGE_SETTINGS" : "RUNDOWN",
                   providerEnableCallbackAddr,
                   providerEnableCallbackContextAddr);
    }

    VOID requestUserModeInjection(IN UINT32                   targetProcessID,
                                  IN VirtAddr64               providerEnableCallbackAddr,
                                  IN VirtAddr64               providerEnableCallbackContextAddr,
                                  IN GUID                     providerClassGUID,
                                  IN EtwEnableCallbackCommand command,
                                  IN BOOL                     isProviderClassEnabled,
                                  IN UINT32                   levelFilter,
                                  IN FLAG64                   matchAnyKeywordsFilter,
                                  IN FLAG64                   matchAllKeywordsFilter)
    {
        EtwProviderEnableCallbackInjectionRequest* request
            = new EtwProviderEnableCallbackInjectionRequest(targetProcessID,
                                                            providerEnableCallbackAddr,
                                                            providerEnableCallbackContextAddr,
                                                            providerClassGUID,
                                                            command,
                                                            isProviderClassEnabled,
                                                            levelFilter,
                                                            matchAnyKeywordsFilter,
                                                            matchAllKeywordsFilter);
        this->requests.push_back(request);
        this->requestsCount++;
        this->userModeRequestsCount++;

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH,
                   "UM function call injection for ProviderEnableCallback requested (%s). "
                   "(TargetProcessID: %4d  InjectionAddress: 0x%016lX  CallbackContextAddr: 0x%016lX)\n",
                   request->getCommand() == ETW_PROVIDER_CHANGE_SETTINGS ? "CHANGE_SETTINGS" : "RUNDOWN",
                   targetProcessID,
                   providerEnableCallbackAddr,
                   providerEnableCallbackContextAddr);
    }

    EventResponse inject(INOUT TrapInfo* trapInfo, IN EventResponse passThroughResponse = VMI_EVENT_RESPONSE_NONE)
    {
        if (this->requests.empty() || *(this->globalInjectorLock) == LOCKED)
        {
            return passThroughResponse;
        }

        // To prevent BSOD we should only do function call injections
        // at passive execution level (IRQL == 0)
        // and not inside any APC execution (PID == attachedPID) (causes APC_INDEX_MISMATCH).
        UINT8 irql = UNDEFINED8;
        BOOL status = drakvuf_get_current_irql(this->drakvuf, trapInfo, &irql);
        if (!status || irql == UNDEFINED8)
        {
            LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                       "Function Call Injection skipped because "
                       "IRQL could not be determined.\n"
                       "(ProcessID: %d  (%s))\n",
                       trapInfo->proc_data.pid,
                       trapInfo->proc_data.name);
            return passThroughResponse;
        }
        if (irql > 0)
        {
            LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                       "Function Call Injection skipped because "
                       "execution level is higher than passive level (IRQL > 0).\n"
                       "(ProcessID: %d  (%s))\n",
                       trapInfo->proc_data.pid,
                       trapInfo->proc_data.name);
            return passThroughResponse;
        }
        if (trapInfo->proc_data.pid != trapInfo->attached_proc_data.pid)
        {
            LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                       "Function Call Injection skipped because "
                       "APC execution is running (PID != attachedPID).\n"
                       "(ProcessID: %d  (%s))\n",
                       trapInfo->proc_data.pid,
                       trapInfo->proc_data.name);
            return passThroughResponse;
        }

        /* start critical sequence */
        EtwProviderEnableCallbackInjectionRequest* request = this->requests.front();
        this->requests.pop_front();
        /* end critical sequence */

        // We have currently a singlethreading application due to the lack of multithreading support of
        // DRAKVUF and libVMI, so actually we do not need to use mutexes.
        // If DRAKVUF libVMI ever implements multithreading, the critical sequence above
        // would have to be protected with mutexes.

        // We do not support 32 bit processes (WOW64) for User Mode function call injections yet.
        if (request->shouldBeUserModeInjection())
        {
            BOOL is32BitProcess = drakvuf_is_wow64(this->drakvuf, trapInfo);
            if (is32BitProcess)
            {
                LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                           "Function Call Injection skipped because "
                           "target process is a 32 bit process (WOW64).\n"
                           "(ProcessID: %d  (%s))\n",
                           trapInfo->proc_data.pid,
                           trapInfo->proc_data.name);
                return passThroughResponse;
            }
        }

        if (request->shouldBeUserModeInjection() &&
            (!isWin64UserSpaceAddress(trapInfo->regs->rip) ||
             request->getTargetProcessID() != (UINT32) trapInfo->proc_data.pid))
        {
            passThroughResponse = this->inject(trapInfo, passThroughResponse);
            this->requests.push_back(request);
            return passThroughResponse;
        }
        else if (request->shouldBeKernelModeInjection() &&
                 !isWin64KernelSpaceAddress(trapInfo->regs->rip))
        {
            passThroughResponse = this->inject(trapInfo, passThroughResponse);
            this->requests.push_back(request);
            return passThroughResponse;
        }

        EventResponse response = passThroughResponse;
        try
        {
            response |= this->injectFunctionCall(trapInfo, request) THROWS(VmiException, TrapManagerException);
            delete request;
        }
        catch (const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            /* pass */
            this->requests.push_front(request);
            *(this->globalInjectorLock) = UNLOCKED;
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            /* pass */
            this->requests.push_front(request);
            *(this->globalInjectorLock) = UNLOCKED;
        }

        return response;
    }

    BOOL hasPendingRequests() const
    {
        return this->requestsCount > 0;
    }
    BOOL hasPendingKernelModeRequests() const
    {
        return this->kernelModeRequestsCount > 0;
    }
    BOOL hasPendingUserModeRequests() const
    {
        return this->userModeRequestsCount > 0;
    }

private:
    EventResponse on_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload,
                                      IN UINT32 threadID, IN UINT8 irql)
    {
        EventResponse response = VMI_EVENT_RESPONSE_NONE;

        try
        {
            response = this->cleanFunctionCallInjection(trapInfo, payload, threadID, irql) THROWS(VmiException, TrapManagerException);
        }
        catch (const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            /* pass */
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            /* pass */
        }

        return this->inject(trapInfo, response);
    }

private:
    EventResponse injectFunctionCall(INOUT TrapInfo* trapInfo, EtwProviderEnableCallbackInjectionRequest* request)
                                     THROWS(VmiException, TrapManagerException)
    {
        *(this->globalInjectorLock) = LOCKED;

        InjectionInfo* injectionInfo = request->shouldBeKernelModeInjection()
                                       ? new InjectionInfo(request->getProviderEnableCallbackAddr())
                                       : new InjectionInfo(request->getTargetProcessID(),
                                                           request->getProviderEnableCallbackAddr());
        this->activeInjectionInfos.insert(injectionInfo);

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                   "Start function call injection for ProviderEnableCallback (%s). \n"
                   "   InjectionAddress: 0x%016lX   CallbackContextAddr: 0x%016lX \n"
                   "   RIP: 0x%016lX   ThreadID: %d   ProcessID: %d   AttachedProcessID: %d   StackSize: %lu Bytes \n"
                   "   RequestsCount: %d   KernelModeRequestsCount: %d   UserModeRequestsCount: %d\n",
                   request->getCommand() == ETW_PROVIDER_CHANGE_SETTINGS ? "CHANGE_SETTINGS" : "RUNDOWN",
                   request->getProviderEnableCallbackAddr(),
                   request->getProviderEnableCallbackContextAddr(),
                   trapInfo->regs->rip,
                   trapInfo->proc_data.tid,
                   trapInfo->proc_data.pid,
                   trapInfo->attached_proc_data.pid,
                   (SIZE64) (drakvuf_get_current_thread_stackbase(this->drakvuf, trapInfo) - trapInfo->regs->rsp),
                   this->requestsCount,
                   this->kernelModeRequestsCount,
                   this->userModeRequestsCount);

        VmiStatus status;


        //  https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-etwenablecallback
        //
        //  VOID EtwEnableCallback (
        //     IN    MAN  LPCGUID                   SourceId,
        //     IN    MAN  ULONG                     ControlCode,
        //     IN    MAN  UCHAR                     Level,
        //     IN    MAN  ULONGLONG                 MatchAnyKeyword,
        //     IN    MAN  ULONGLONG                 MatchAllKeyword,
        //     IN    OPT  PEVENT_FILTER_DESCRIPTOR  FilterData,
        //     INOUT OPT  PVOID                     CallbackContext
        //  );


        // VOID EtwEnableCallback  <-  request.providerEnableCallbackAddr
        //     IN        LPCGUID                  SourceId         RCX <-  &(spoofedSessionGUID)
        //     IN        ULONG                    ControlCode      RDX <-  request.controlCode
        //     IN        UCHAR                    Level            R8  <-  request.levelFilter
        //     IN        ULONGLONG                MatchAnyKeyword  R9  <-  request.matchAnyKeywordsFilter
        //     IN        ULONGLONG                MatchAllKeyword  --- <-  request.matchAllKeywordsFilter
        //     IN    OPT PEVENT_FILTER_DESCRIPTOR FilterData       --- <-  NULL
        //     INOUT OPT PVOID                    CallbackContext  --- <-  request.providerEnableCallbackContextAddr


        //        RET_ADDR                         <- RIP
        //         (ARG 0)   SourceId         RCX  <- &(spoofedSessionGUID)
        //         (ARG 1)   ControlCode      RDX  <- request.controlCode
        //         (ARG 2)   Level            R8   <- request.levelFilter
        //         (ARG 3)   MatchanyKeyword  R9   <- request.matchAnyKeywordsFilter
        //          ARG 4    MatchAllKeyword  ---  <- request.matchAllKeywordsFilter
        //          ARG 5    FilterData       ---  <- NULL
        //          ARG 6    CallbackContext  ---  <- request.providerEnableCallbackContextAddr
        //        (padding)
        //          GUID                           <- spoofedSessionGUID
        // RSP ->    ...


        UINT32 pid = request->getTargetProcessID();



        // 1. check page size of stack

        VirtAddr64& stackPtr = trapInfo->regs->rsp;
        SIZE16 pageUsage    = stackPtr % 4096;
        SIZE16 pageCapacity = 4096 - pageUsage;

        if (pageCapacity < SIZE_REQUIREMENT)
        {
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not do the function call injection, because there is not enough free space "
                               "in the current memory page of the stack.\n"
                               "Do not worry, we will try the function call injection again "
                               "on an other thread with a different stack.");
        }



        // 2. backup all general purpose registers

        injectionInfo->backupGeneralPurposeRegisters(trapInfo->regs);

        // It is very important to backup only general purpose registers and not all registers!
        // Backup only RIP, RAX, RBX, RCX, RDX, RSI, RDI, RSP, RBP, R8, R9, R10, R11, R12, R13, R14, R15
        // Restoring all registers from backup could break guest OS, because there could be interrupts while
        // injected function call is active which could cause changes in control registers that we
        // are not allowed to undo.



        // 3. place referenced data: GUID

        // GUID:  spoofedSessionGuid
        GUID spoofedSessionGuid;    // implicit initialized as 00000000-0000-0000-0000-000000000000 (default ctor)
        stackPtr -= sizeof(GUID);
        status = vmi_write_va(this->vmiLock, stackPtr, pid, sizeof(GUID), &spoofedSessionGuid, nullptr);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push the spoofed session GUID on the stack.", status, stackPtr);
        }
        VirtAddr64 spoofedSessionGuidAddr = stackPtr;



        // 4. align stack

        UINT8 paddingBytesCount = ((stackPtr + SIZE_STACK_ARGS) % 16 > 0) ? (16 - ((stackPtr + SIZE_STACK_ARGS) % 16)) : 0;
        stackPtr -= paddingBytesCount;



        // 5. place stack arguments

        // ARG 6:  CallbackContext  <-  request.providerEnableCallbackContextAddr
        VirtAddr64 callbackContext = request->getProviderEnableCallbackContextAddr();
        stackPtr -= sizeof(VirtAddr64);
        status = vmi_write_64_va(this->vmiLock, stackPtr, pid, &callbackContext);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push function call argument 6 (CallbackContext) on the stack.", status, stackPtr);
        }

        // ARG 5:  FilterData  <-  NULL
        VirtAddr64 filterData = NULLADDR64;
        stackPtr -= sizeof(VirtAddr64);
        status = vmi_write_64_va(this->vmiLock, stackPtr, pid, &filterData);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push function call argument 5 (FilterData) on the stack.", status, stackPtr);
        }

        // ARG 4:  MatchAllKeyword  <-  request.matchAllKeywordsFilter
        FLAG64 matchAllKeyword = request->getMatchAllKeywordsFilter();
        stackPtr -= sizeof(FLAG64);
        status = vmi_write_64_va(this->vmiLock, stackPtr, pid, &matchAllKeyword);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push function call argument 4 (MatchAllKeywords) on the stack.", status, stackPtr);
        }



        // 6. place home space

        stackPtr -= SIZE_HOME_SPACE;



        // 7. place register arguments

        // ARG 3:
        trapInfo->regs->r9  = request->getMatchAnyKeywordsFilter();

        // ARG 2:
        trapInfo->regs->r8  = request->getLevelFilter();

        // ARG 1:
        trapInfo->regs->rdx = request->getControlCode();

        // ARG 0:
        trapInfo->regs->rcx = spoofedSessionGuidAddr;



        // 8. place return address

        // RET_ADDR  <-  RIP
        VirtAddr64& instructionPtr = trapInfo->regs->rip;
        stackPtr -= sizeof(VirtAddr64);
        status = vmi_write_64_va(this->vmiLock, stackPtr, pid, &instructionPtr);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push return address on the stack.", status, stackPtr);
        }



        // 9. set breakpoint at return address

        UINT32 threadID = trapInfo->proc_data.tid;
        UINT8  irql     = UNDEFINED8;

        BOOL drakStatus = drakvuf_get_current_irql(this->drakvuf, trapInfo, &irql);
        if (!drakStatus)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not determine IRQL.", drakStatus);
        }

        try
        {
            if (request->shouldBeKernelModeInjection())
            {
                this->trapManager->registerKernelSpaceBreakpointTrap("ProviderEnableCallbackReturn", instructionPtr,
                                                                     threadID, irql,
                                                                     ToTrapCallbackProviderPtr(this),
                                                                     ToContextRelatedTrapCallbackPtr(&EtwProviderEnableCallbackInjector::on_return_triggered),
                                                                     injectionInfo)
                                                                     THROWS(TrapManagerException);
            }
            else
            {
                this->trapManager->registerUserSpaceBreakpointTrap("ProviderEnableCallbackReturn", pid, instructionPtr,
                                                                   threadID, irql,
                                                                   ToTrapCallbackProviderPtr(this),
                                                                   ToContextRelatedTrapCallbackPtr(&EtwProviderEnableCallbackInjector::on_return_triggered),
                                                                   injectionInfo)
                                                                   THROWS(TrapManagerException);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw;
        }



        // 10. manipulate control flow

        instructionPtr = request->getProviderEnableCallbackAddr();



        // 11. resume

        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }

    EventResponse cleanFunctionCallInjection(INOUT TrapInfo* trapInfo, INOUT VOID* payload,
                                             IN UINT32 threadID, IN UINT8 irql)
                                             THROWS(VmiException, TrapManagerException)
    {
        InjectionInfo* injectionInfo = (InjectionInfo*) payload;

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                   "Cleanup function call injection for ProviderEnableCallback. \n"
                   "   InjectionAddress: 0x%016lX \n"
                   "   RIP: 0x%016lX   ThreadID: %d   ProcessID: %d   AttachedProcessID: %d \n",
                   injectionInfo->getInjectionAddr(),
                   trapInfo->regs->rip,
                   trapInfo->proc_data.tid,
                   trapInfo->proc_data.pid,
                   trapInfo->attached_proc_data.pid);

        VmiStatus status;


        UINT32 pid = injectionInfo->getInjectionProcessID();



        // 1. remove breakpoint

        if (injectionInfo->isKernelModeInjection())
        {
            this->trapManager->unregisterKernelSpaceBreakpointTrap(trapInfo->regs->rip, threadID, irql) THROWS(TrapManagerException);
        }
        else
        {
            this->trapManager->unregisterUserSpaceBreakpointTrap(pid, trapInfo->regs->rip, threadID, irql) THROWS(TrapManagerException);
        }



        // 2. restore all general registers from backup

        injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
        // This also restores the RSP register and shrinks the stack to it's origin size before injection starts.

        // It is very important to restore only general purpose registers and not all registers!
        // Restore only RIP, RAX, RBX, RCX, RDX, RSI, RDI, RSP, RBP, R8, R9, R10, R11, R12, R13, R14, R15
        // Restoring all registers could break guest OS, because there could be interrupts while
        // injected function call is active which could cause changes in control registers that we
        // are not allowed to undo.

        // Dev Note: In case of error, swap step 1 and step 2
        // (register backup changes RIP, that could possibly break trap unregistration from step 1)



        // 3. overwrite stack data to hide traces from the injection

        if (true)
        {
            BYTE* buf = (BYTE*) alloca(SIZE_REQUIREMENT);
            memset(buf, '\0', SIZE_REQUIREMENT);
            status = vmi_write_va(this->vmiLock, trapInfo->regs->rsp - SIZE_REQUIREMENT, pid, SIZE_REQUIREMENT, buf, nullptr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not overwrite function call arguments on stack to hide traces.", status, trapInfo->regs->rsp - SIZE_REQUIREMENT);
            }
        }



        // 4. resume

        this->requestsCount--;
        if (injectionInfo->isKernelModeInjection())
        {
            this->kernelModeRequestsCount--;
        }
        else if (injectionInfo->isUserModeInjection())
        {
            this->userModeRequestsCount--;
        }

        this->activeInjectionInfos.erase(injectionInfo);
        delete injectionInfo;

        *(this->globalInjectorLock) = UNLOCKED;

        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }
};


#endif  // ETWPROVIDERENABLECALLBACKINJECTOR_H

