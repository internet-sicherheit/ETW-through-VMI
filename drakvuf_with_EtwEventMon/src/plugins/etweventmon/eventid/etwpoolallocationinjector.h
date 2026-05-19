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



#ifndef ETWPOOLALLOCATIONINJECTOR_H
#define ETWPOOLALLOCATIONINJECTOR_H


#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/trap/trapmanager.h"

#include "../etwsymbols.h"



/*------------------------------------------------------------------------------------------------------------*/

#define POOL_FLAG_REQUIRED_START          0x0000000000000001

#define POOL_FLAG_USE_QUOTA               0x0000000000000001     // Charge quota
#define POOL_FLAG_UNINITIALIZED           0x0000000000000002     // Don't zero-initialize allocation
#define POOL_FLAG_SESSION                 0x0000000000000004     // Use session specific pool
#define POOL_FLAG_CACHE_ALIGNED           0x0000000000000008     // Cache aligned allocation
#define POOL_FLAG_RESERVED1               0x0000000000000010     // Reserved for system use
#define POOL_FLAG_RAISE_ON_FAILURE        0x0000000000000020     // Raise exception on failure
#define POOL_FLAG_NON_PAGED               0x0000000000000040     // Non paged pool NX
#define POOL_FLAG_NON_PAGED_EXECUTE       0x0000000000000080     // Non paged pool executable
#define POOL_FLAG_PAGED                   0x0000000000000100     // Paged pool
#define POOL_FLAG_RESERVED2               0x0000000000000200     // Reserved for system use
#define POOL_FLAG_RESERVED3               0x0000000000000400     // Reserved for system use

#define POOL_FLAG_REQUIRED_END            0x0000000080000000

/*------------------------------------------------------------------------------------------------------------*/

#define POOL_FLAG_OPTIONAL_START          0x0000000100000000

#define POOL_FLAG_SPECIAL_POOL            0x0000000100000000     // Make special pool allocation

#define POOL_FLAG_OPTIONAL_END            0x8000000000000000

/*------------------------------------------------------------------------------------------------------------*/



enum PoolType : UINT16
{
    NON_PAGED_DATA_POOL = 0x0040,
    NON_PAGED_CODE_POOL = 0x0080,
    PAGED_POOL          = 0x0100
};


class EtwPoolAllocationInjectionRequest
{
private:
    SIZE64   numberOfBytes;
    UINT32   allocationTag;

    PoolType poolType;

    BOOL useQuota;
    BOOL doNotInitializeWithZeros;
    BOOL useSessionSpecificPool;
    BOOL cacheAlignment;
    BOOL throwExceptionOnFailure;

    VirtAddr64* returnedAddressOfAllocatedMemoryDestination;

public:
    EtwPoolAllocationInjectionRequest(IN SIZE64   numberOfBytes,
                                      IN UINT32   allocationTag,
                                      IN PoolType poolType,
                                      IN BOOL     useQuota,
                                      IN BOOL     doNotInitializeWithZeros,
                                      IN BOOL     useSessionSpecificPool,
                                      IN BOOL     cacheAlignment,
                                      IN BOOL     throwExceptionOnFailure,
                                      OUT VirtAddr64* returnedAddressOfAllocatedMemoryDestination)
    {
        this->numberOfBytes            = numberOfBytes;
        this->allocationTag            = allocationTag;
        this->poolType                 = poolType;
        this->useQuota                 = useQuota;
        this->doNotInitializeWithZeros = doNotInitializeWithZeros;
        this->useSessionSpecificPool   = useSessionSpecificPool;
        this->cacheAlignment           = cacheAlignment;
        this->throwExceptionOnFailure  = throwExceptionOnFailure;
        this->returnedAddressOfAllocatedMemoryDestination = returnedAddressOfAllocatedMemoryDestination;

        *(this->returnedAddressOfAllocatedMemoryDestination) = NULLADDR64;
    }

public:
    SIZE64 getNumberOfBytes() const
    {
        return this->numberOfBytes;
    }
    UINT32 getAllocationTag() const
    {
        return this->allocationTag;
    }
    PoolType getPoolType() const
    {
        return this->poolType;
    }
    BOOL getUseQuota() const
    {
        return this->useQuota;
    }
    BOOL getThrowExceptionOnFailure() const
    {
        return this->throwExceptionOnFailure;
    }
    FLAG64 getPoolAllocationFlags() const
    {
        FLAG64 poolAllocationFlags = 0;

        poolAllocationFlags |= this->poolType;

        poolAllocationFlags |= this->useQuota                 ? POOL_FLAG_USE_QUOTA        : 0;
        poolAllocationFlags |= this->doNotInitializeWithZeros ? POOL_FLAG_UNINITIALIZED    : 0;
        poolAllocationFlags |= this->useSessionSpecificPool   ? POOL_FLAG_SESSION          : 0;
        poolAllocationFlags |= this->cacheAlignment           ? POOL_FLAG_CACHE_ALIGNED    : 0;
        poolAllocationFlags |= this->throwExceptionOnFailure  ? POOL_FLAG_RAISE_ON_FAILURE : 0;

        return poolAllocationFlags;
    }
    VirtAddr64* getReturnValueDestination() const
    {
        return this->returnedAddressOfAllocatedMemoryDestination;
    }
    void setReturnValue(IN VirtAddr64 returnedAddressOfAllocatedMemory)
    {
        *(this->returnedAddressOfAllocatedMemoryDestination) = returnedAddressOfAllocatedMemory;
    }
};


struct PoolAllocationInjectionInfo
{
private:
    VirtAddr64   injectionAddr;
    UINT64*      returnValueDestination;
    X86Registers registerBackup;

public:
    PoolAllocationInjectionInfo(IN VirtAddr64 injectionAddr, IN UINT64* returnValueDestination)
    {
        this->injectionAddr          = injectionAddr;
        this->returnValueDestination = returnValueDestination;
    }

    VirtAddr64 getInjectionAddr() const
    {
        return this->injectionAddr;
    }
    UINT64* getReturnValueDestination() const
    {
        return this->returnValueDestination;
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

    VOID setReturnValue(IN UINT64 returnValue) const
    {
        *(this->returnValueDestination) = returnValue;
    }

};



class EtwPoolAllocationInjector
{
    //  https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2
    //
    //  DECLSPEC_RESTRICT PVOID ExAllocatePool2 (
    //      IN  MAN  POOL_FLAGS  Flags,
    //      IN  MAN  SIZE_T      NumberOfBytes,
    //      IN  MAN  ULONG       Tag
    //  );

private:
    static constexpr SIZE8  SIZE_PADDING_MAX = 15;                     // +  15
    static constexpr SIZE8  SIZE_STACK_ARGS  = 0 * sizeof(UINT64);     // +   0
    static constexpr SIZE8  SIZE_HOME_SPACE  = 4 * sizeof(UINT64);     // +  32  (*)
    static constexpr SIZE8  SIZE_RETURN_ADDR = sizeof(VirtAddr64);     // +   8
                                                                       // -----
    static constexpr SIZE16 SIZE_REQUIREMENT = SIZE_PADDING_MAX        //    55
                                             + SIZE_STACK_ARGS
                                             + SIZE_HOME_SPACE
                                             + SIZE_RETURN_ADDR;

    // (*) 4 QWORDS must always be reserved for the HomeSpace,
    //     regardless of how many registers are used for parameters.

private:
    Drakvuf*     drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

    LinkedList<EtwPoolAllocationInjectionRequest*> requests;
    Set<PoolAllocationInjectionInfo*> activeInjectionInfos;

    Lock* globalInjectorLock;

    VirtAddr64 exAllocatePool2Addr;

public:
    EtwPoolAllocationInjector(IN Drakvuf* drakvuf, IN TrapManager* trapManager, MODIFY Lock* globalInjectorLock)
    : vmiLock(drakvuf)
    {
        this->drakvuf     = drakvuf;
        this->trapManager = trapManager;

        this->globalInjectorLock = globalInjectorLock;

        this->exAllocatePool2Addr = EtwSymbols::KSPACE_FUNCTIONS[ETW_KSPACE_FUNC_SYM__NT__EX_ALLOCATE_POOL_2].getAddr();
    }
    ~EtwPoolAllocationInjector()
    {
        for (const EtwPoolAllocationInjectionRequest* request : this->requests)
        {
            delete request;
        }

        for (const PoolAllocationInjectionInfo* injectionInfo : this->activeInjectionInfos)
        {
            delete injectionInfo;
        }
    }

public:
    VOID request(IN SIZE64   numberOfBytes,
                 IN UINT32   allocationTag,
                 IN PoolType poolType,
                 IN BOOL     useQuota,
                 IN BOOL     doNotInitializeWithZeros,
                 IN BOOL     useSessionSpecificPool,
                 IN BOOL     cacheAlignment,
                 IN BOOL     throwExceptionOnFailure,
                 OUT VirtAddr64* returnedAddressOfAllocatedMemoryDestination)
    {
        EtwPoolAllocationInjectionRequest* request
            = new EtwPoolAllocationInjectionRequest(numberOfBytes, allocationTag, poolType,
                                                    useQuota, doNotInitializeWithZeros, useSessionSpecificPool,
                                                    cacheAlignment, throwExceptionOnFailure,
                                                    returnedAddressOfAllocatedMemoryDestination);
        this->requests.push_back(request);

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH,
                   "KM function call injection for ExAllocatePool2 requested. "
                   "(InjectionAddress: %lX)\n",
                   this->exAllocatePool2Addr);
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
        EtwPoolAllocationInjectionRequest* request = this->requests.front();
        this->requests.pop_front();
        /* end critical sequence */

        // We have currently a singlethreading application due to the lack of multithreading support of
        // DRAKVUF and libVMI, so actually we do not need to use mutexes.
        // If DRAKVUF libVMI ever implements multithreading, the critical sequence above
        // would have to be protected with mutexes.

        EventResponse response = passThroughResponse;
        try
        {
            response |= this->injectFunctionCall(trapInfo, request) THROWS(VmiException, TrapManagerException);
            delete request;
        }
        catch (const VmiException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            this->requests.push_front(request);
            *(this->globalInjectorLock) = UNLOCKED;
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
            this->requests.push_front(request);
            *(this->globalInjectorLock) = UNLOCKED;
        }

        return response;
    }

    BOOL hasPendingRequests() const
    {
        return !(this->requests.empty());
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
        }
        catch (const TrapManagerException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }

        return this->inject(trapInfo, response);
    }

private:
    EventResponse injectFunctionCall(INOUT TrapInfo* trapInfo, EtwPoolAllocationInjectionRequest* request)
                                     THROWS(VmiException, TrapManagerException)
    {
        *(this->globalInjectorLock) = LOCKED;

        PoolAllocationInjectionInfo* injectionInfo = new PoolAllocationInjectionInfo(this->exAllocatePool2Addr,
                                                         (UINT64*) request->getReturnValueDestination());
        this->activeInjectionInfos.insert(injectionInfo);

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                   "Start function call injection for nt!ExAllocatePool2. \n"
                   "   InjectionAddress: 0x%016lX \n"
                   "   RIP: 0x%016lX   ThreadID: %d   ProcessID: %d   AttachedProcessID: %d   StackSize: %lu Bytes)\n",
                   this->exAllocatePool2Addr,
                   trapInfo->proc_data.tid,
                   trapInfo->proc_data.pid,
                   trapInfo->attached_proc_data.pid,
                   (SIZE64) (drakvuf_get_current_thread_stackbase(this->drakvuf, trapInfo) - trapInfo->regs->rsp));

        VmiStatus status;


        //  https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2
        //
        //  DECLSPEC_RESTRICT PVOID ExAllocatePool2 (
        //      IN  MAN  POOL_FLAGS  Flags,
        //      IN  MAN  SIZE_T      NumberOfBytes,
        //      IN  MAN  ULONG       Tag
        //  );


        // VOID* ExAllocatePool2
        //     IN  POOL_FLAGS  Flags          RCX  <-  request.poolAllocationFlags
        //     IN  SIZE_T      NumberOfBytes  RDX  <-  request.numberOfBytes
        //     IN  ULONG       Tag            R8   <-  request.allocationTag


        //        RET_ADDR                         <-  RIP
        //         (ARG 0)     Flags          RCX  <-  request.poolAllocationFlags
        //         (ARG 1)     NumberOfBytes  RDX  <-  request.numberOfBytes
        //         (ARG 2)     Tag            R8   <-  request.allocationTag
        //        (padding)
        // RSP ->    ...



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



        // 3. align stack

        UINT8 paddingBytesCount = ((stackPtr + SIZE_STACK_ARGS) % 16 > 0) ? (16 - ((stackPtr + SIZE_STACK_ARGS) % 16)) : 0;
        stackPtr -= paddingBytesCount;



        // 4. place home space

        stackPtr -= SIZE_HOME_SPACE;



        // 5. place register arguments

        // ARG 2:
        trapInfo->regs->r8  = request->getAllocationTag();

        // ARG 1:
        trapInfo->regs->rdx = request->getNumberOfBytes();

        // ARG 0:
        trapInfo->regs->rcx = request->getPoolAllocationFlags();



        // 6. place return address

        // RET_ADDR  <-  RIP
        VirtAddr64& instructionPtr = trapInfo->regs->rip;
        stackPtr -= sizeof(VirtAddr64);
        status = vmi_write_64_va(this->vmiLock, stackPtr, SYSTEM_PROCESS, &instructionPtr);
        if (status != VMI_SUCCESS)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw VmiException("Could not push return address on the stack.", status, stackPtr);
        }



        // 7. set breakpoint at return address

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
            this->trapManager->registerKernelSpaceBreakpointTrap("PoolAllocationReturn", instructionPtr,
                                                                 threadID, irql,
                                                                 ToTrapCallbackProviderPtr(this),
                                                                 ToContextRelatedTrapCallbackPtr(&EtwPoolAllocationInjector::on_return_triggered),
                                                                 injectionInfo)
                                                                 THROWS(TrapManagerException);
        }
        catch (const TrapManagerException& caughtException)
        {
            // Rollback guest state: restore registers from backup
            injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
            this->activeInjectionInfos.erase(injectionInfo);
            delete injectionInfo;
            throw;
        }



        // 8. manipulate control flow

        instructionPtr = this->exAllocatePool2Addr;



        // 9. resume

        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }

    EventResponse cleanFunctionCallInjection(INOUT TrapInfo* trapInfo, INOUT VOID* payload,
                                             IN UINT32 threadID, IN UINT8 irql)
                                             THROWS(VmiException, TrapManagerException)
    {
        PoolAllocationInjectionInfo* injectionInfo = (PoolAllocationInjectionInfo*) payload;

        LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH | INSERT,
                   "Cleanup function call injection for nt!ExAllocatePool2. \n"
                   "   InjectionAddress: 0x%016lX \n"
                   "   RIP: 0x%016lX   ThreadID: %d   ProcessID: %d   AttachedProcessID: %d   ReturnValue: %lX)\n",
                   this->exAllocatePool2Addr,
                   trapInfo->regs->rip,
                   trapInfo->proc_data.tid,
                   trapInfo->proc_data.pid,
                   trapInfo->attached_proc_data.pid,
                   trapInfo->regs->rax);

        VmiStatus status;



        // 1. remove breakpoint

        this->trapManager->unregisterKernelSpaceBreakpointTrap(trapInfo->regs->rip, threadID, irql) THROWS(TrapManagerException);



        // 2. save return value

        injectionInfo->setReturnValue(trapInfo->regs->rax);



        // 3. restore all general registers from backup

        injectionInfo->restoreGeneralPurposeRegistersFromBackup(trapInfo->regs);
        // This also restores the RSP register and shrinks the stack to it's origin size before injection starts.

        // It is very important to restore only general purpose registers and not all registers!
        // Restore only RIP, RAX, RBX, RCX, RDX, RSI, RDI, RSP, RBP, R8, R9, R10, R11, R12, R13, R14, R15
        // Restoring all registers could break guest OS, because there could be interrupts while
        // injected function call is active which could cause changes in control registers that we
        // are not allowed to undo.

        // Dev Note: In case of error, swap step 1 and step 2
        // (register backup changes RIP, that could possibly break trap unregistration from step 1)



        // 4. overwrite stack data to hide traces from the injection

        if (true)
        {
            BYTE* buf = (BYTE*) alloca(SIZE_REQUIREMENT);
            memset(buf, '\0', SIZE_REQUIREMENT);
            status = vmi_write_va(this->vmiLock, trapInfo->regs->rsp - SIZE_REQUIREMENT, SYSTEM_PROCESS, SIZE_REQUIREMENT, buf, nullptr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not overwrite function call arguments on stack to hide traces.", status, trapInfo->regs->rsp - SIZE_REQUIREMENT);
            }
        }



        // 5. resume

        this->activeInjectionInfos.erase(injectionInfo);
        delete injectionInfo;

        *(this->globalInjectorLock) = UNLOCKED;

        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }
};


#endif  // ETWPOOLALLOCATIONINJECTOR_H

