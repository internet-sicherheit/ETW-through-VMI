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



#ifndef ETWEVENTIDBUFFER_H
#define ETWEVENTIDBUFFER_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"

#include "etwpoolallocationinjector.h"



#define WIN_KERNEL_MEM_ALLOCATION_TAG   0x53494649          // "IFIS" = 0x49 0x46 0x49 0x53

#define EVENT_ID_IDENTIFICATION_PREFIX  0x5349537245707948  // "HypErSIS" = 0x48 0x79 0x70 0x45 0x72 0x53 0x49 0x53



class EtwEventIdBuffer
{
private:
    struct EtwEventIdBytes
    {
        UINT64 eventIdPrefixTag;
        UINT64 eventID;
    };

private:
    VmiLockGuard vmiLock;

    VirtAddr64 eventIdBufferAddr;
    SIZE32     eventIdBufferSize;

    VirtAddr64 eventIdAddr;

public:
    EtwEventIdBuffer(IN Drakvuf* drakvuf, MODIFY EtwPoolAllocationInjector* injector, IN SIZE32 bufferSize = 4096)
    : vmiLock(drakvuf)
    {
        this->eventIdBufferSize = bufferSize;
        this->eventIdBufferAddr = NULLADDR64;

        this->eventIdAddr = NULLADDR64;

        //  VOID* ExAllocatePool2 (
        //      IN  POOL_FLAGS  Flags,
        //      IN  SIZE_T      NumberOfBytes,
        //      IN  ULONG       Tag
        //  );
        //
        //  eventIdBufferAddr = ExAllocatePool2(POOL_FLAG_NON_PAGED, eventIdBufferSize, WIN_KERNEL_MEM_ALLOCATION_TAG);

        injector->request(this->eventIdBufferSize, WIN_KERNEL_MEM_ALLOCATION_TAG, NON_PAGED_DATA_POOL,
                          false,    // use quota
                          false,    // doNotInitializeWithZeros
                          false,    // useSessionSpecificPool
                          false,    // cacheAlignment
                          false,    // throwExceptionOnFailure
                          &(this->eventIdBufferAddr));
    }

    BOOL isInitialized() const
    {
        return this->eventIdBufferAddr != NULLADDR64;
    }

    VirtAddr64 writeEventID(IN UINT64 eventID) THROWS(VmiException, EtwEventIdException)
    {
        if (this->eventIdBufferAddr == NULLADDR64)
        {
            throw EtwEventIdException("Could not write event ID because buffer allocation is not finished yet.");
        }

        VirtAddr64 idAddr = this->eventIdAddr == NULLADDR64
                            ? this->eventIdBufferAddr
                            : this->eventIdAddr;

        this->eventIdAddr = ((idAddr + sizeof(EtwEventIdBytes)) <= (this->eventIdBufferAddr + this->eventIdBufferSize))
                            ? idAddr + sizeof(EtwEventIdBytes)
                            : this->eventIdBufferAddr;

        EtwEventIdBytes eventIdBytes = {EVENT_ID_IDENTIFICATION_PREFIX, eventID};

        COUNT64 bytesWritten = 0;
        VmiStatus status = vmi_write_va(this->vmiLock, idAddr, SYSTEM_PROCESS,
                                        sizeof(EtwEventIdBytes), (void*) &eventIdBytes, &bytesWritten);
        if (status != VMI_SUCCESS || bytesWritten != sizeof(EtwEventIdBytes))
        {
            throw VmiException("Could not write event ID into buffer.", status, idAddr);
        }

        return idAddr;
    }
};


#endif  // ETWEVENTIDBUFFER_H

