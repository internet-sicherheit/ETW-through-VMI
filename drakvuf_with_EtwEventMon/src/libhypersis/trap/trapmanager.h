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



#ifndef TRAPMANAGER_H
#define TRAPMANAGER_H


#include "libhypersis/types.h"

#include "libhypersis/exception/exception.h"

#include "libhypersis/logging/logger.h"



struct ExecutionContextSignature
{
private:
    union
    {
        struct
        {
            UINT32 tid;
            UINT8  irql;
        };
        UINT64 signature;
    };

public:
    inline ExecutionContextSignature()
    {
        this->signature = UNDEFINED64;
    }
    inline ExecutionContextSignature(IN UINT32 threadID, IN UINT8 irql)
    {
        this->signature = 0;

        this->tid  = threadID;
        this->irql = irql;
    }

    inline ExecutionContextSignature(IN const ExecutionContextSignature& origin)
    {
        this->signature = origin.signature;
    }
    inline ExecutionContextSignature(IN const ExecutionContextSignature&& origin)
    {
        this->signature = origin.signature;
    }

public:
    inline bool operator == (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) == 0;
    }
    inline bool operator != (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) != 0;
    }
    inline bool operator <  (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) < 0;
    }
    inline bool operator >  (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) > 0;
    }
    inline bool operator <= (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) <= 0;
    }
    inline bool operator >= (IN const ExecutionContextSignature& other) const
    {
        return memcmp(&(this->signature), &(other.signature), sizeof(UINT64)) >= 0;
    }
};



class TrapCallbackProvider {};

using TrapCallbackProviderPtr                = TrapCallbackProvider*;
using TrapCallbackPtr                        = EventResponse (TrapCallbackProvider::*) (TrapInfo*, VOID*);
using ContextRelatedTrapCallbackPtr          = EventResponse (TrapCallbackProvider::*) (TrapInfo*, VOID*, UINT32, UINT8);
using FunctionArgumentRelatedTrapCallbackPtr = EventResponse (TrapCallbackProvider::*) (TrapInfo*, VOID*, UINT8, VAL64);

#define ToTrapCallbackProviderPtr(TRAP_CALLBACK_PROVIDER_PTR) \
        reinterpret_cast<TrapCallbackProviderPtr>(TRAP_CALLBACK_PROVIDER_PTR)
#define ToTrapCallbackPtr(TRAP_CALLBACK_PTR) \
        reinterpret_cast<TrapCallbackPtr>(TRAP_CALLBACK_PTR)
#define ToContextRelatedTrapCallbackPtr(CONTEXT_RELATED_TRAP_CALLBACK_PTR) \
        reinterpret_cast<ContextRelatedTrapCallbackPtr>(CONTEXT_RELATED_TRAP_CALLBACK_PTR)
#define ToFunctionArgumentRelatedTrapCallbackPtr(FUNCTION_ARGUMENT_RELATED_TRAP_CALLBACK_PTR) \
        reinterpret_cast<FunctionArgumentRelatedTrapCallbackPtr>(FUNCTION_ARGUMENT_RELATED_TRAP_CALLBACK_PTR)

struct TrapCallbackData
{
    CppStr                  name;
    TrapCallbackProviderPtr instance;
    TrapCallbackPtr         callback;
    VOID*                   payload;

    TrapCallbackData(IN CppStr name,
                     IN TrapCallbackProviderPtr instance, IN TrapCallbackPtr callback,
                     IN OPT VOID* payload)
    {
        this->name     = name;
        this->instance = instance;
        this->callback = callback;
        this->payload  = payload;
    }
};

struct ContextRelatedTrapCallbackData
{
    CppStr                        name;
    TrapCallbackProviderPtr       instance;
    ContextRelatedTrapCallbackPtr callback;
    VOID*                         payload;

    ContextRelatedTrapCallbackData(IN CppStr name,
                                   IN TrapCallbackProviderPtr instance, IN ContextRelatedTrapCallbackPtr callback,
                                   IN OPT VOID* payload)
    {
        this->name     = name;
        this->instance = instance;
        this->callback = callback;
        this->payload  = payload;
    }
};

struct FunctionArgumentRelatedTrapCallbackData
{
    CppStr                                 name;
    TrapCallbackProviderPtr                instance;
    FunctionArgumentRelatedTrapCallbackPtr callback;
    VOID*                                  payload;

    FunctionArgumentRelatedTrapCallbackData(IN CppStr name,
                                            IN TrapCallbackProviderPtr instance, IN FunctionArgumentRelatedTrapCallbackPtr callback,
                                            IN OPT VOID* payload)
    {
        this->name     = name;
        this->instance = instance;
        this->callback = callback;
        this->payload  = payload;
    }
};

struct Trap
{
private:
    static BOOL noBreakpointRemoval;

public:
    static inline VOID init(BOOL skipBreakpointRemoval = false)
    {
        Trap::noBreakpointRemoval = skipBreakpointRemoval;
    }

public:
    static inline Trap* createBreakpointTrap(IN Drakvuf* drakvuf,
                                             IN PhyAddr64 breakpointTrapAddr)
                                             THROWS(VmiException)
    {
        Trap* trap = new Trap();

        // name
        trap->config.name = "";

        // type
        trap->config.type = BREAKPOINT;

        // callback
        trap->config.cb       = &Trap::staticTrapHandler;
        trap->config.data     = trap;

        // breakpoint location
        trap->config.breakpoint.lookup_type = LOOKUP_NONE;
        trap->config.breakpoint.addr_type   = ADDR_PA;
        trap->config.breakpoint.addr        = breakpointTrapAddr;

        // ttl
        //returnTrap.config.ttl   = drakvuf_get_limited_traps_ttl(drakvuf);
        trap->config.ttl          = UNLIMITED_TTL;
        trap->config.last_ttl_rst = TRAP_TTL_RESET_INTERVAL_SEC;
        trap->config.ah_cb        = nullptr;

        BOOL status = drakvuf_add_trap(drakvuf, &(trap->config));
        if (!status)
        {
            throw VmiException("Could not install breakpoint at physical address.", status, breakpointTrapAddr);
        }

        return trap;
    }
    static inline Trap* createKernelSpaceBreakpointTrap(IN Drakvuf* drakvuf,
                                                        IN VirtAddr64 breakpointTrapAddr)
                                                        THROWS(VmiException)
    {
        Trap* trap = new Trap();

        // name
        trap->config.name = "";

        // type
        trap->config.type = BREAKPOINT;

        // callback
        trap->config.cb       = &Trap::staticTrapHandler;
        trap->config.data     = trap;

        // breakpoint location
        trap->config.breakpoint.lookup_type = LOOKUP_KERNEL;
        trap->config.breakpoint.addr_type   = ADDR_VA;
        trap->config.breakpoint.addr        = breakpointTrapAddr;

        // ttl
        //returnTrap.config.ttl   = drakvuf_get_limited_traps_ttl(drakvuf);
        trap->config.ttl          = UNLIMITED_TTL;
        trap->config.last_ttl_rst = TRAP_TTL_RESET_INTERVAL_SEC;
        trap->config.ah_cb        = nullptr;

        BOOL status = drakvuf_add_trap(drakvuf, &(trap->config));
        if (!status)
        {
            throw VmiException("Could not install kernel space breakpoint at virtual address.", status, breakpointTrapAddr);
        }

        return trap;
    }
    static inline Trap* createUserSpaceBreakpointTrap(IN Drakvuf* drakvuf,
                                                      IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr)
                                                      THROWS(VmiException)
    {
        Trap* trap = new Trap();

        // name
        trap->config.name = "";

        // type
        trap->config.type = BREAKPOINT;

        // callback
        trap->config.cb       = &Trap::staticTrapHandler;
        trap->config.data     = trap;

        // breakpoint location
        trap->config.breakpoint.lookup_type = LOOKUP_DTB;
        trap->config.breakpoint.addr_type   = ADDR_VA;
        trap->config.breakpoint.dtb         = rootPageTableAddr;
        trap->config.breakpoint.addr        = breakpointTrapAddr;

        // ttl
        //returnTrap.config.ttl   = drakvuf_get_limited_traps_ttl(drakvuf);
        trap->config.ttl          = UNLIMITED_TTL;
        trap->config.last_ttl_rst = TRAP_TTL_RESET_INTERVAL_SEC;
        trap->config.ah_cb        = nullptr;

        BOOL status = drakvuf_add_trap(drakvuf, &(trap->config));
        if (!status)
        {
            throw VmiException("Could not install user space breakpointat virtual address.", status, breakpointTrapAddr);
        }

        return trap;
    }
    static inline Trap* createUserSpaceBreakpointTrap(IN Drakvuf* drakvuf,
                                                      IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr)
                                                      THROWS(VmiException)
    {
        Trap* trap = new Trap();

        // name
        trap->config.name = "";

        // type
        trap->config.type = BREAKPOINT;

        // callback
        trap->config.cb       = &Trap::staticTrapHandler;
        trap->config.data     = trap;

        // breakpoint location
        trap->config.breakpoint.lookup_type = LOOKUP_PID;
        trap->config.breakpoint.addr_type   = ADDR_VA;
        trap->config.breakpoint.pid         = processID;
        trap->config.breakpoint.addr        = breakpointTrapAddr;

        // ttl
        //returnTrap.config.ttl   = drakvuf_get_limited_traps_ttl(drakvuf);
        trap->config.ttl          = UNLIMITED_TTL;
        trap->config.last_ttl_rst = TRAP_TTL_RESET_INTERVAL_SEC;
        trap->config.ah_cb        = nullptr;

        BOOL status = drakvuf_add_trap(drakvuf, &(trap->config));
        if (!status)
        {
            throw VmiException("Could not install user space breakpointat virtual address.", status, breakpointTrapAddr);
        }

        return trap;
    }

    static inline Trap* createMemAccessTrap(IN Drakvuf* drakvuf,
                                            IN PhyAddr64 memAccessTrapAddr)
                                            THROWS(VmiException)
    {
        throw VmiException("Memory access traps are not supported yet.");

        return nullptr;
    }
    static inline Trap* createKernelSpaceMemAccessTrap(IN Drakvuf* drakvuf,
                                                       IN VirtAddr64 memAccessTrapAddr)
                                                       THROWS(VmiException)
    {
        throw VmiException("Memory access traps are not supported yet.");

        return nullptr;
    }
    static inline Trap* createUserSpaceMemAccessTrap(IN Drakvuf* drakvuf,
                                                     IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 memAccessTrapAddr)
                                                     THROWS(VmiException)
    {
        throw VmiException("Memory access traps are not supported yet.");

        return nullptr;
    }
    static inline Trap* createUserSpaceMemAccessTrap(IN Drakvuf* drakvuf,
                                                     IN UINT32 processID, IN VirtAddr64 memAccessTrapAddr)
                                                     THROWS(VmiException)
    {
        throw VmiException("Memory access traps are not supported yet.");

        return nullptr;
    }

    static inline Trap* createRegAccessTrap(IN Drakvuf* drakvuf,
                                            IN ENUM16 registerEvent)
                                            THROWS(VmiException)
    {
        Trap* trap = new Trap();

        // name
        trap->config.name = "";

        // type
        trap->config.type = REGISTER;

        // callback
        trap->config.cb       = &Trap::staticTrapHandler;
        trap->config.data     = trap;

        // register event
        trap->config.regaccess.type = registerEvent;

        // ttl
        //returnTrap.config.ttl   = drakvuf_get_limited_traps_ttl(drakvuf);
        trap->config.ttl          = UNLIMITED_TTL;
        trap->config.last_ttl_rst = TRAP_TTL_RESET_INTERVAL_SEC;
        trap->config.ah_cb        = nullptr;

        BOOL status = drakvuf_add_trap(drakvuf, &(trap->config));
        if (!status)
        {
            throw VmiException("Could not install register access trap.", status);
        }

        return trap;
    }


    static inline VOID destroyTrap(IN Drakvuf* drakvuf, IN Trap* trap)
    {
        // I do not know why a trap entry with a null pointer could exist
        // Anyway this check prevents the SegFault that occures sometimes
        // see: https://gitlab.internet-sicherheit.de/hypersis/hypersis-drakvuf/-/issues/53
        if (trap != nullptr)
        {

            drakvuf_remove_trap(drakvuf, &(trap->config), &Trap::staticTrapFreeHandler);

            // delete trap <-- this is wrong

            // Do not delete the trap here, because Drakvuf need the included config at a later time.
            // For that give drakvuf_remove_trap the staticTrapFreeHandler that deletes the trap.
            // Drakvuf can call this handler at the right time.
            // The staticTrapFreeHandler can get the address of the trap to delete from the TrapConfig.
            // TrapConfig is given Drakvuf here (&(trap->config)) and it will provide it as argument
            // for the call of staticTrapFreeHandler.

        }
        else
        {
            printf("nullpointer trap entry detected; this should never happen;\n"
                   "see: https://gitlab.internet-sicherheit.de/hypersis/hypersis-drakvuf/-/issues/53\n");
            fflush(stdout);
        }
    }



private:
    inline static EventResponse staticTrapHandler(IN Drakvuf* drakvuf, INOUT TrapInfo* trapInfo)
    {
        UNUSED(drakvuf);

        Trap* trap = (Trap*) trapInfo->trap->data;

        if (trap == nullptr)
        {
            LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "Trap has already been removed.\n");
            return VMI_EVENT_RESPONSE_NONE;
        }

        TrapCallbackData*                        callbackData                        = trap->defaultCallback;
        ContextRelatedTrapCallbackData*          contextRelatedCallbackData          = nullptr;
        FunctionArgumentRelatedTrapCallbackData* functionArgumentRelatedCallbackData = nullptr;

        UINT32 threadID = UNDEFINED32;
        UINT8  irql     = UNDEFINED8;
        if (!(trap->contextRelatedCallbacks.empty()))
        {
            threadID = (UINT32) trapInfo->proc_data.tid;

            BOOL status = drakvuf_get_current_irql(drakvuf, trapInfo, &irql);
            if (!status)
            {
                LOG_ERROR(HEAD | FLUSH, "Determination of IRQL failed.\n");
                /* pass */
            }

            try
            {
                contextRelatedCallbackData = trap->contextRelatedCallbacks.at(ExecutionContextSignature(threadID, irql));
            }
            catch (const OutOfRangeException& caughtException) { /* pass */ }
        }

        UINT8 functionArgumentNumber = UNDEFINED8;
        VAL64 functionArgumentValue  = UNDEFINED64;
        if (!(trap->functionArgumentRelatedCallbacks.empty()))
        {
            for (const std::pair<const UINT8, Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>>& funcArgRelatedCallbacks
                : trap->functionArgumentRelatedCallbacks)
            {
                functionArgumentNumber = funcArgRelatedCallbacks.first;
                functionArgumentValue  = drakvuf_get_function_argument(drakvuf,
                                                                       trapInfo,
                                                                       functionArgumentNumber);

                try
                {
                    functionArgumentRelatedCallbackData = funcArgRelatedCallbacks.second.at(functionArgumentValue);
                    break;
                }
                catch (const OutOfRangeException& caughtException) { /* pass */ }
            }
        }

        EventResponse response = VMI_EVENT_RESPONSE_NONE;
        if (contextRelatedCallbackData != nullptr)
        {
            response = ((contextRelatedCallbackData->instance)
                        ->*(contextRelatedCallbackData->callback))
                           (trapInfo, contextRelatedCallbackData->payload, threadID, irql);
        }
        else if (functionArgumentRelatedCallbackData != nullptr)
        {
            response = ((functionArgumentRelatedCallbackData->instance)
                        ->*(functionArgumentRelatedCallbackData->callback))
                           (trapInfo, functionArgumentRelatedCallbackData->payload, functionArgumentNumber, functionArgumentValue);
        }
        else if (callbackData != nullptr)
        {
            response = ((callbackData->instance)
                        ->*(callbackData->callback))
                           (trapInfo, callbackData->payload);
        }
        else
        {
            if (!(Trap::noBreakpointRemoval))
            {
                LOG_DEBUG(VERBOSITY_4, HEAD | FLUSH, "No trap handler registered.\n");
            }
            /* pass */
        }

        return response;
    }

    inline static VOID staticTrapFreeHandler(MODIFY TrapConfig* trapConfig)
    {
        Trap* trap = (Trap*) trapConfig->data;
        delete trap;
        trapConfig->data = nullptr;
    }



private:
    CppStr                                                           name;
    TrapConfig                                                       config;

    TrapCallbackData*                                                defaultCallback;

    Map<ExecutionContextSignature, ContextRelatedTrapCallbackData*>  contextRelatedCallbacks;

    Map<UINT8, Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>> functionArgumentRelatedCallbacks;

private:
    inline Trap()
    {
        this->defaultCallback = nullptr;
    }
    inline ~Trap()
    {
        if (this->defaultCallback != nullptr)
        {
            delete this->defaultCallback;
        }

        for (const Pair<const ExecutionContextSignature, ContextRelatedTrapCallbackData*>& entry
                : this->contextRelatedCallbacks)
        {
            delete entry.second;
        }

        for (const Pair<const UINT8, Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>>& entry
                : this->functionArgumentRelatedCallbacks)
        {
            for (const Pair<const VAL64, FunctionArgumentRelatedTrapCallbackData*>& subEntry
                : entry.second)
            {
                delete subEntry.second;
            }
        }
    }

public:
    inline const CppStr& getName() const
    {
        return this->name;
    }

    inline VOID setDefaultCallback(const CppStr& callbackName,
                                   TrapCallbackProviderPtr instance, TrapCallbackPtr callback,
                                   VOID* payload,
                                   IN BOOL overwrite)
                                   THROWS(TrapManagerException)
    {
        if (this->defaultCallback != nullptr)
        {
            if (!overwrite)
            {
                throw TrapManagerException("Could not register the default callback, because an other registered "
                                           "default callback already exists.",
                                           callbackName);
            }

            delete this->defaultCallback;
        }
        this->defaultCallback = new TrapCallbackData(callbackName, instance, callback, payload);
        this->determineName();
    }
    inline BOOL removeDefaultCallback() THROWS(TrapManagerException)
    {
        if (this->defaultCallback != nullptr)
        {
            delete this->defaultCallback;
            this->defaultCallback = nullptr;
        }
        else
        {
            throw TrapManagerException("Could not unregister the default callback, because there was no default "
                                       "callback registered.");
        }
        this->determineName();

        if (Trap::noBreakpointRemoval)
        {
            return false;
        }

        return this->contextRelatedCallbacks.empty() &&
               this->functionArgumentRelatedCallbacks.empty() &&
               (this->defaultCallback == nullptr);
    }

    inline VOID addContextRelatedCallback(const CppStr& callbackName,
                                          UINT32 threadID, UINT8 irql,
                                          TrapCallbackProviderPtr instance, ContextRelatedTrapCallbackPtr callback,
                                          VOID* payload,
                                          IN BOOL overwrite)
                                          THROWS(TrapManagerException)
    {
        ExecutionContextSignature signature(threadID, irql);
        ContextRelatedTrapCallbackData*& callbackData = this->contextRelatedCallbacks[signature];
        if (callbackData != nullptr)
        {
            if (!overwrite)
            {
                throw TrapManagerException("Could not register the context related callback, because an other "
                                           "registered callback for the given execution context already exists.",
                                           callbackName,
                                           threadID, irql);
            }

            delete callbackData;
        }
        callbackData = new ContextRelatedTrapCallbackData(callbackName, instance, callback, payload);
        this->determineName();
    }
    inline BOOL removeContextRelatedCallback(UINT32 threadID, UINT8 irql)
    {
        ExecutionContextSignature signature(threadID, irql);
        ContextRelatedTrapCallbackData* callbackData = this->contextRelatedCallbacks[signature];
        this->contextRelatedCallbacks.erase(signature);
        if (callbackData != nullptr)
        {
            delete callbackData;
        }
        else
        {
            throw TrapManagerException("Could not unregister context related callback, because there was no callback "
                                       "registered for the given execution context.",
                                       threadID, irql);
        }
        this->determineName();

        if (Trap::noBreakpointRemoval)
        {
            return false;
        }

        return this->contextRelatedCallbacks.empty() &&
               this->functionArgumentRelatedCallbacks.empty() &&
               (this->defaultCallback == nullptr);
    }

    inline VOID addFunctionArgumentRelatedCallback(const CppStr& callbackName,
                                                   IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue,
                                                   TrapCallbackProviderPtr instance, FunctionArgumentRelatedTrapCallbackPtr callback,
                                                   VOID* payload,
                                                   IN BOOL overwrite)
                                                   THROWS(TrapManagerException)
    {
        Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>& funcArgRelatedCallbacks = this->functionArgumentRelatedCallbacks[argumentFilterNumber];
        FunctionArgumentRelatedTrapCallbackData*& callbackData = funcArgRelatedCallbacks[argumentFilterValue];
        if (callbackData != nullptr)
        {
            if (!overwrite)
            {
                throw TrapManagerException("Could not register the function argument related callback, because an other "
                                           "registered callback for the given function argument filter value already exists.",
                                           callbackName);
            }

            delete callbackData;
        }
        callbackData = new FunctionArgumentRelatedTrapCallbackData(callbackName, instance, callback, payload);
        this->determineName();
    }
    inline BOOL removeFunctionArgumentRelatedCallback(IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue)
    {
        Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>& funcArgRelatedCallbacks = this->functionArgumentRelatedCallbacks[argumentFilterNumber];
        FunctionArgumentRelatedTrapCallbackData* callbackData = funcArgRelatedCallbacks[argumentFilterValue];
        funcArgRelatedCallbacks.erase(argumentFilterValue);
        if (this->functionArgumentRelatedCallbacks[argumentFilterNumber].empty())
        {
            this->functionArgumentRelatedCallbacks.erase(argumentFilterNumber);
        }
        if (callbackData != nullptr)
        {
            delete callbackData;
        }
        else
        {
            throw TrapManagerException("Could not unregister function argument related callback, because there was no callback "
                                       "registered for the given function argument filter value.");
        }
        this->determineName();

        if (Trap::noBreakpointRemoval)
        {
            return false;
        }

        return this->contextRelatedCallbacks.empty() &&
               this->functionArgumentRelatedCallbacks.empty() &&
               (this->defaultCallback == nullptr);
    }
private:
    inline VOID determineName()
    {
        CppStrStream stream;
        stream << "Trap " << (UINT32)((UINT64) this) << " [";
        if (this->defaultCallback != nullptr)
        {
            stream << this->defaultCallback;
            stream << ", ";
        }
        COUNT8 i = 1;
        for (const std::pair<const ExecutionContextSignature, ContextRelatedTrapCallbackData*>& entry
                : this->contextRelatedCallbacks)
        {
            if (i > 1)
                stream << ", ";
            stream << entry.second->name;
            stream << " " << i;
            i++;
        }
        for (const std::pair<const UINT8, Map<VAL64, FunctionArgumentRelatedTrapCallbackData*>>& funcArgRelatedCallbacks
                : this->functionArgumentRelatedCallbacks)
        {
            i = 1;
            for (const std::pair<const VAL64, FunctionArgumentRelatedTrapCallbackData*>& entry
                : funcArgRelatedCallbacks.second)
            {
                if (i > 1)
                    stream << ", ";
                stream << entry.second->name;
                stream << " " << i;
                i++;
            }
        }
        stream << "]";
        this->name = stream.str();
        this->config.name = this->name.c_str();
    }
};



enum TrapType : ENUM8
{
    TRAP_TYPE_UNDEFINED,

    TRAP_TYPE_BREAKPOINT_PA,
    TRAP_TYPE_BREAKPOINT_VA_KERNEL_SPACE,
    TRAP_TYPE_BREAKPOINT_VA_USER_SPACE_PTADDR,
    TRAP_TYPE_BREAKPOINT_VA_USER_SPACE_PID,

    TRAP_TYPE_MEM_ACCESS_PA,
    TRAP_TYPE_MEM_ACCESS_VA_KERNEL_SPACE,
    TRAP_TYPE_MEM_ACCESS_VA_USER_SPACE_PTADDR,
    TRAP_TYPE_MEM_ACCESS_VA_USER_SPACE_PID,

    TRAP_TYPE_REG_ACCESS
};

struct TrapHash
{
public:
    static inline TrapHash getNullHash()
    {
        TrapHash hash;
        memset(&hash, '\0', sizeof(TrapHash));
        hash.type = TRAP_TYPE_UNDEFINED;
        return hash;
    }

    static inline TrapHash getBreakpointTrapHash(PhyAddr64 breakpointTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.breakpointTrapPhyAddr.breakpointTrapAddr = breakpointTrapAddr;
        hash.type = TRAP_TYPE_BREAKPOINT_PA;
        return hash;
    }
    static inline TrapHash getKernelSpaceBreakpointTrapHash(VirtAddr64 breakpointTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.breakpointTrapVirtAddrKernelSpace.breakpointTrapAddr = breakpointTrapAddr;
        hash.type = TRAP_TYPE_BREAKPOINT_VA_KERNEL_SPACE;
        return hash;
    }
    static inline TrapHash getUserSpaceBreakpointTrapHash(PhyAddr64 rootPageTableAddr, VirtAddr64 breakpointTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.breakpointTrapVirtAddrUserSpacePageTableAddr.rootPageTableAddr  = rootPageTableAddr;
        hash.breakpointTrapVirtAddrUserSpacePageTableAddr.breakpointTrapAddr = breakpointTrapAddr;
        hash.type = TRAP_TYPE_BREAKPOINT_VA_USER_SPACE_PTADDR;
        return hash;
    }
    static inline TrapHash getUserSpaceBreakpointTrapHash(UINT32 processID, VirtAddr64 breakpointTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.breakpointTrapVirtAddrUserSpaceProcessID.processID          = processID;
        hash.breakpointTrapVirtAddrUserSpaceProcessID.breakpointTrapAddr = breakpointTrapAddr;
        hash.type = TRAP_TYPE_BREAKPOINT_VA_USER_SPACE_PID;
        return hash;
    }

    static inline TrapHash getMemAccessTrapHash(PhyAddr64 memAccessTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.memAccessTrapPhyAddr.memAccessTrapAddr = memAccessTrapAddr;
        hash.type = TRAP_TYPE_MEM_ACCESS_PA;
        return hash;
    }
    static inline TrapHash getKernelSpaceMemAccessTrapHash(VirtAddr64 memAccessTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.memAccessTrapVirtAddrKernelSpace.memAccessTrapAddr = memAccessTrapAddr;
        hash.type = TRAP_TYPE_MEM_ACCESS_VA_KERNEL_SPACE;
        return hash;
    }
    static inline TrapHash getUserSpaceMemAccessTrapHash(PhyAddr64 rootPageTableAddr, VirtAddr64 memAccessTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.memAccessTrapVirtAddrUserSpacePageTableAddr.rootPageTableAddr = rootPageTableAddr;
        hash.memAccessTrapVirtAddrUserSpacePageTableAddr.memAccessTrapAddr = memAccessTrapAddr;
        hash.type = TRAP_TYPE_MEM_ACCESS_VA_USER_SPACE_PTADDR;
        return hash;
    }
    static inline TrapHash getUserSpaceMemAccessTrapHash(UINT32 processID, VirtAddr64 memAccessTrapAddr)
    {
        TrapHash hash = getNullHash();
        hash.memAccessTrapVirtAddrUserSpaceProcessID.processID         = processID;
        hash.memAccessTrapVirtAddrUserSpaceProcessID.memAccessTrapAddr = memAccessTrapAddr;
        hash.type = TRAP_TYPE_MEM_ACCESS_VA_USER_SPACE_PID;
        return hash;
    }

    static inline TrapHash getRegAccessTrapHash(ENUM16 registerEvent)
    {
        TrapHash hash = getNullHash();
        hash.regAccessTrap.registerEvent = registerEvent;
        hash.type = TRAP_TYPE_REG_ACCESS;
        return hash;
    }

private:
    TrapType type;
    union {
        struct
        {
            PhyAddr64 breakpointTrapAddr;
        } breakpointTrapPhyAddr;
        struct
        {
            VirtAddr64 breakpointTrapAddr;
        } breakpointTrapVirtAddrKernelSpace;
        struct
        {
            VirtAddr64 breakpointTrapAddr;
            PhyAddr64  rootPageTableAddr;
        } breakpointTrapVirtAddrUserSpacePageTableAddr;
        struct
        {
            VirtAddr64 breakpointTrapAddr;
            UINT64     processID;
        } breakpointTrapVirtAddrUserSpaceProcessID;

        struct
        {
            PhyAddr64 memAccessTrapAddr;
        } memAccessTrapPhyAddr;
        struct
        {
            VirtAddr64 memAccessTrapAddr;
        } memAccessTrapVirtAddrKernelSpace;
        struct
        {
            VirtAddr64 memAccessTrapAddr;
            PhyAddr64  rootPageTableAddr;
        } memAccessTrapVirtAddrUserSpacePageTableAddr;
        struct
        {
            VirtAddr64 memAccessTrapAddr;
            UINT64     processID;
        } memAccessTrapVirtAddrUserSpaceProcessID;

        struct
        {
            ENUM16 registerEvent;
        } regAccessTrap;
    };

public:
    inline BOOL operator == (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) == 0;
    }
    inline BOOL operator != (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) != 0;
    }
    inline BOOL operator <  (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) < 0;
    }
    inline BOOL operator >  (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) > 0;
    }
    inline BOOL operator <= (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) <= 0;
    }
    inline BOOL operator >= (IN const TrapHash& other) const
    {
        return memcmp(this, &other, sizeof(TrapHash)) >= 0;
    }
};



class TrapManager
{
private:
    static BOOL noBreakpointRemoval;

public:
    static inline VOID init(BOOL skipBreakpointRemoval = false)
    {
        TrapManager::noBreakpointRemoval = skipBreakpointRemoval;
        Trap::init(skipBreakpointRemoval);
    }

private:
    Drakvuf* drakvuf;
    Map<TrapHash, Trap*> traps;

public:
    TrapManager(IN Drakvuf* drakvuf)
    {
        this->drakvuf = drakvuf;
    }
    ~TrapManager()
    {
        for (const std::pair<const TrapHash, Trap*>& entry : this->traps)
        {
            Trap::destroyTrap(this->drakvuf, entry.second);
        }
    }

public:
    inline VOID registerBreakpointTrap(IN const CppStr& name,
                                       IN PhyAddr64 breakpointTrapAddr,
                                       IN TrapCallbackProviderPtr instance, IN TrapCallbackPtr callback,
                                       IN VOID* payload = nullptr,
                                       IN BOOL overwrite = false)
                                       THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, true);
            }
        }

        trap->setDefaultCallback(name, instance, callback, payload, overwrite)
                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterBreakpointTrap(IN PhyAddr64 breakpointTrapAddr)
                                         THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot unregister breakpoint trap because no one was ever registered for the "
                                       "given address.",
                                       breakpointTrapAddr, true);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeDefaultCallback() THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the default callback of a breakpoint trap because no default "
                                       "callback was registered.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, true);
        }
    }
    inline VOID registerBreakpointTrap(IN const CppStr& name,
                                       IN PhyAddr64 breakpointTrapAddr,
                                       IN UINT32 threadID, IN UINT8 irql,
                                       IN TrapCallbackProviderPtr instance, IN ContextRelatedTrapCallbackPtr callback,
                                       IN VOID* payload = nullptr,
                                       IN BOOL overwrite = false)
                                       THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register execution context related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, true,
                                           UNDEFINED32,
                                           threadID, irql);
            }
        }

        trap->addContextRelatedCallback(name, threadID, irql, instance, callback, payload, overwrite)
                                        THROWS(TrapManagerException);
    }
    inline VOID unregisterBreakpointTrap(IN PhyAddr64 breakpointTrapAddr,
                                         IN UINT32 threadID, IN UINT8 irql)
                                         THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot unregister breakpoint trap because no one was ever registered for the "
                                       "given address.",
                                       breakpointTrapAddr, true,
                                       UNDEFINED32,
                                       threadID, irql);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeContextRelatedCallback(threadID, irql)
                                                                         THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the execution context related callback of a breakpoint trap "
                                       "because no callback was registered for the given execution context.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, true, UNDEFINED32,
                                       threadID, irql);
        }
    }
    inline VOID registerBreakpointTrap(IN const CppStr& name,
                                       IN PhyAddr64 breakpointTrapAddr,
                                       IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue,
                                       IN TrapCallbackProviderPtr instance, IN FunctionArgumentRelatedTrapCallbackPtr callback,
                                       IN VOID* payload = nullptr,
                                       IN BOOL overwrite = false)
                                       THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register function argument related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false);
            }
        }

        trap->addFunctionArgumentRelatedCallback(name, argumentFilterNumber, argumentFilterValue, instance, callback, payload, overwrite)
                                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterBreakpointTrap(IN PhyAddr64 breakpointTrapAddr,
                                         IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue)
                                         THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeFunctionArgumentRelatedCallback(argumentFilterNumber,
                                                                                  argumentFilterValue)
                                                                                  THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the function argument related callback of a breakpoint trap "
                                       "because no callback was registered for the given function argument filter value.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false);
        }
    }



    inline VOID registerKernelSpaceBreakpointTrap(IN const CppStr& name,
                                                  IN VirtAddr64 breakpointTrapAddr,
                                                  IN TrapCallbackProviderPtr instance, IN TrapCallbackPtr callback,
                                                  IN VOID* payload = nullptr,
                                                  IN BOOL overwrite = false)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createKernelSpaceBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false);
            }
        }

        trap->setDefaultCallback(name, instance, callback, payload, overwrite)
                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterKernelSpaceBreakpointTrap(IN VirtAddr64 breakpointTrapAddr)
                                                    THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot unregister breakpoint trap because no one was ever registered for the "
                                       "given address.",
                                       breakpointTrapAddr, false);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeDefaultCallback() THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the default callback of a breakpoint trap because no default "
                                       "callback was registered.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false);
        }
    }
    inline VOID registerKernelSpaceBreakpointTrap(IN const CppStr& name,
                                                  IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT32 threadID, IN UINT8 irql,
                                                  IN TrapCallbackProviderPtr instance, IN ContextRelatedTrapCallbackPtr callback,
                                                  IN VOID* payload = nullptr,
                                                  IN BOOL overwrite = false)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createKernelSpaceBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register execution context related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           threadID, irql);
            }
        }

        trap->addContextRelatedCallback(name, threadID, irql, instance, callback, payload, overwrite)
                                        THROWS(TrapManagerException);
    }
    inline VOID unregisterKernelSpaceBreakpointTrap(IN VirtAddr64 breakpointTrapAddr,
                                                    IN UINT32 threadID, IN UINT8 irql)
                                                    THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false,
                                       threadID, irql);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeContextRelatedCallback(threadID, irql)
                                                                         THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the execution context related callback of a breakpoint trap "
                                       "because no callback was registered for the given execution context.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       threadID, irql);
        }
    }
    inline VOID registerKernelSpaceBreakpointTrap(IN const CppStr& name,
                                                  IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue,
                                                  IN TrapCallbackProviderPtr instance, IN FunctionArgumentRelatedTrapCallbackPtr callback,
                                                  IN VOID* payload = nullptr,
                                                  IN BOOL overwrite = false)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createKernelSpaceBreakpointTrap(this->drakvuf, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register function argument related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false);
            }
        }

        trap->addFunctionArgumentRelatedCallback(name, argumentFilterNumber, argumentFilterValue, instance, callback, payload, overwrite)
                                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterKernelSpaceBreakpointTrap(IN VirtAddr64 breakpointTrapAddr,
                                                    IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue)
                                                    THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getKernelSpaceBreakpointTrapHash(breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeFunctionArgumentRelatedCallback(argumentFilterNumber,
                                                                                  argumentFilterValue)
                                                                                  THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the function argument related callback of a breakpoint trap "
                                       "because no callback was registered for the given function argument filter value.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false);
        }
    }


    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr,
                                                IN TrapCallbackProviderPtr instance, IN TrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, rootPageTableAddr, breakpointTrapAddr)
                       THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           rootPageTableAddr);
            }
        }

        trap->setDefaultCallback(name, instance, callback, payload, overwrite)
                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, rootPageTableAddr);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeDefaultCallback() THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the default callback of a breakpoint trap because no default "
                                       "callback was registered.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       rootPageTableAddr);
        }
    }
    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr,
                                                IN TrapCallbackProviderPtr instance, IN TrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, processID, breakpointTrapAddr)
                       THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           processID);
            }
        }

        trap->setDefaultCallback(name, instance, callback, payload, overwrite)
                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, processID);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeDefaultCallback() THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the default callback of a breakpoint trap because no default "
                                       "callback was registered.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       processID);
        }
    }
    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr,
                                                IN UINT32 threadID, IN UINT8 irql,
                                                IN TrapCallbackProviderPtr instance, IN ContextRelatedTrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, rootPageTableAddr, breakpointTrapAddr)
                       THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register execution context related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           rootPageTableAddr,
                                           threadID, irql);
            }
        }

        trap->addContextRelatedCallback(name, threadID, irql, instance, callback, payload, overwrite)
                                        THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT32 threadID, IN UINT8 irql)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false,
                                       rootPageTableAddr,
                                       threadID, irql);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeContextRelatedCallback(threadID, irql)
                                                                         THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the execution context related callback of a breakpoint trap "
                                       "because no callback was registered for the given execution context.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       rootPageTableAddr,
                                       threadID, irql);
        }
    }
    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr,
                                                IN UINT32 threadID, IN UINT8 irql,
                                                IN TrapCallbackProviderPtr instance, IN ContextRelatedTrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, processID, breakpointTrapAddr)
                       THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register execution context related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           processID,
                                           threadID, irql);
            }
        }

        trap->addContextRelatedCallback(name, threadID, irql, instance, callback, payload, overwrite)
                                        THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT32 threadID, IN UINT8 irql)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false,
                                       processID,
                                       threadID, irql);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeContextRelatedCallback(threadID, irql)
                                                                         THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the execution context related callback of a breakpoint trap "
                                       "because no callback was registered for the given execution context.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       processID,
                                       threadID, irql);
        }
    }
    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr,
                                                IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue,
                                                IN TrapCallbackProviderPtr instance, IN FunctionArgumentRelatedTrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, rootPageTableAddr, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register function argument related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           rootPageTableAddr);
            }
        }

        trap->addFunctionArgumentRelatedCallback(name, argumentFilterNumber, argumentFilterValue, instance, callback, payload, overwrite)
                                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN PhyAddr64 rootPageTableAddr, IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(rootPageTableAddr, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false,
                                       rootPageTableAddr);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeFunctionArgumentRelatedCallback(argumentFilterNumber,
                                                                                  argumentFilterValue)
                                                                                  THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the function argument related callback of a breakpoint trap "
                                       "because no callback was registered for the given function argument filter value.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       rootPageTableAddr);
        }
    }
    inline VOID registerUserSpaceBreakpointTrap(IN const CppStr& name,
                                                IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr,
                                                IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue,
                                                IN TrapCallbackProviderPtr instance, IN FunctionArgumentRelatedTrapCallbackPtr callback,
                                                IN VOID* payload = nullptr,
                                                IN BOOL overwrite = false)
                                                THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            try
            {
                trap = Trap::createUserSpaceBreakpointTrap(this->drakvuf, processID, breakpointTrapAddr) THROWS(VmiException);
            }
            catch (const VmiException& caughtException)
            {
                throw TrapManagerException("Could not register function argument related breakpoint trap.",
                                           caughtException, name,
                                           breakpointTrapAddr, false,
                                           processID);
            }
        }

        trap->addFunctionArgumentRelatedCallback(name, argumentFilterNumber, argumentFilterValue, instance, callback, payload, overwrite)
                                                 THROWS(TrapManagerException);
    }
    inline VOID unregisterUserSpaceBreakpointTrap(IN UINT32 processID, IN VirtAddr64 breakpointTrapAddr,
                                                  IN UINT8 argumentFilterNumber, IN VAL64 argumentFilterValue)
                                                  THROWS(TrapManagerException)
    {
        TrapHash hash = TrapHash::getUserSpaceBreakpointTrapHash(processID, breakpointTrapAddr);

        Trap*& trap = this->traps[hash];

        if (trap == nullptr)
        {
            this->traps.erase(hash);
            throw TrapManagerException("Cannot remove breakpoint because no one was ever created at the given address.",
                                       breakpointTrapAddr, false,
                                       processID);
        }

        try
        {
            BOOL trapShouldBeErased = trap->removeFunctionArgumentRelatedCallback(argumentFilterNumber,
                                                                                  argumentFilterValue)
                                                                                  THROWS(TrapManagerException);

            if (trapShouldBeErased)
            {
                Trap::destroyTrap(this->drakvuf, trap);
                this->traps.erase(hash);
            }
        }
        catch (const TrapManagerException& caughtException)
        {
            throw TrapManagerException("Cannot unregister the function argument related callback of a breakpoint trap "
                                       "because no callback was registered for the given function argument filter value.",
                                       caughtException, trap->getName(),
                                       breakpointTrapAddr, false,
                                       processID);
        }
    }

};


#endif  // TRAPMANAGER_H
