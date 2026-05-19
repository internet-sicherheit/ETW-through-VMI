/**
 * HypErSIS DRAKVUF Library (libHypersis)
 *
 * This DRAKVUF library was created in the HypErSIS research project.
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



#ifndef TRAP_H
#define TRAP_H

#include "libhypersis/types.h"



struct ExecutionContextSignature
{
    union
    {
        struct
        {
            UINT32 tid;
            UINT8  irql;
        };
        UINT64 signature;
    };


    inline ExecutionContextSignature()
    {
        this->signature = UNDEFINED64;
    }
    inline ExecutionContextSignature(UINT32 threadID, UINT8 irql)
    {
        this->signature = 0;

        this->tid  = threadID;
        this->irql = irql;
    }

    inline bool operator == (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) == 0;
    }
    inline bool operator != (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) != 0;
    }
    inline bool operator <  (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) < 0;
    }
    inline bool operator >  (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) > 0;
    }
    inline bool operator <= (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) <= 0;
    }
    inline bool operator >= (IN const TrapSignature& other) const
    {
        return memcmp(this.signature, &(other.signature), sizeof(UINT64)) >= 0;
    }
};

struct TrapSignature
{
    UINT64     pid;
    VirtAddr64 breakpointAddr;

    inline TrapSignature()
    {
        this->pid            = UNDEFINED64;
        this->breakpointAddr = NULLADDR64;
    }
    inline TrapSignature(UINT64 processID, VirtAddr64 breakpointAddr)
    {
        this->pid            = processID;
        this->breakpointAddr = breakpointAddr;
    }

    inline bool operator == (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) == 0;
    }
    inline bool operator != (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) != 0;
    }
    inline bool operator <  (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) < 0;
    }
    inline bool operator >  (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) > 0;
    }
    inline bool operator <= (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) <= 0;
    }
    inline bool operator >= (IN const TrapSignature& other) const
    {
        return memcmp(this, &other, 16) >= 0;
    }
};

struct TrappedThreadSignature
{
    UINT64     tid;
    VirtAddr64 breakpointAddr;

    inline TrappedThreadSignature()
    {
        this->tid            = UNDEFINED64;
        this->breakpointAddr = NULLADDR64;
    }
    inline TrappedThreadSignature(UINT64 threadID, VirtAddr64 breakpointAddr)
    {
        this->tid            = threadID;
        this->breakpointAddr = breakpointAddr;
    }

    inline bool operator == (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) == 0;
    }
    inline bool operator != (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) != 0;
    }
    inline bool operator <  (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) < 0;
    }
    inline bool operator >  (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) > 0;
    }
    inline bool operator <= (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) <= 0;
    }
    inline bool operator >= (IN const TrappedThreadSignature& other) const
    {
        return memcmp(this, &other, 16) >= 0;
    }
};


template <class TRAP_CLASS>
struct TrapCountContainer
{
    UINT32 trapCount;
    TRAP_CLASS trap;

    inline TrapCountContainer()
    {
        this->trapCount = 0;
    }
    inline TRAP_CLASS& createTrap(OUT BOOL& createdTrapMustBeRegistered)
    {
        createdTrapMustBeRegistered = this->trapCount == 0;

        this->trapCount++;

        return this->trap;
    }
    inline TRAP_CLASS& deleteTrap(OUT BOOL& deletedTrapMustBeUnregistered)
    {
        deletedTrapMustBeUnregistered = this->trapCount == 1;

        if (this->trapCount > 0)
            this->trapCount--;

        return this->trap;
    }
};



template <class CALLBACK_PROVIDER_CLASS>
using TrapCallbackPtr = EventResponse (CALLBACK_PROVIDER_CLASS::*) (INOUT TrapInfo*);


template <class CALLBACK_PROVIDER_CLASS>
struct TrapCallbackData
{
    CALLBACK_PROVIDER_CLASS*                 instance;
    TrapCallbackPtr<CALLBACK_PROVIDER_CLASS> cb;
};


template <class CALLBACK_PROVIDER_CLASS>
struct Trap
{
    inline static EventResponse staticTrapHandler(IN Drakvuf* drak, INOUT TrapInfo* info)
    {
        UNUSED(drak);

        TrapCallbackData<CALLBACK_PROVIDER_CLASS>* cbData = (TrapCallbackData<CALLBACK_PROVIDER_CLASS>*) info->trap->data;
        return ((cbData->instance)->*(cbData->cb))(info);
    };

    TrapConfig                                config;
    TrapCallbackData<CALLBACK_PROVIDER_CLASS> cbData;
};


template <class CALLBACK_PROVIDER_CLASS, class CALLBACK_PROVIDER_CHILD_CLASS>
struct NestedTrapCallbackData
{
    CALLBACK_PROVIDER_CLASS*                 instance;
    TrapCallbackPtr<CALLBACK_PROVIDER_CLASS> cb;


};


template <class CALLBACK_PROVIDER_CLASS, class CALLBACK_PROVIDER_CHILD_CLASS>
struct NestedTrap
{
    inline static EventResponse staticTrapHandler(IN Drakvuf* drak, INOUT TrapInfo* info)
    {
        UNUSED(drak);

        TrapCallbackData<CALLBACK_PROVIDER_CLASS>* cbData = (TrapCallbackData<CALLBACK_PROVIDER_CLASS>*) info->trap->data;
        return ((cbData->instance)->*(cbData->cb))(info);
    };

    TrapConfig                                config;
    TrapCallbackData<CALLBACK_PROVIDER_CLASS> cbData;
}



#endif  // TRAP_H
