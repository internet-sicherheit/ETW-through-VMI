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



#ifndef ETWEVENTMON_H
#define ETWEVENTMON_H

#include <libvmi/libvmi.h>

#include "plugins/plugins_ex.h"

#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/stringutils/stringutils.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/trap/trapmanager.h"

#include "etwsymbols.h"
#include "etweventmonprocessor.h"
#include "activation/etwproviderclassmanager.h"
#include "eventid/etweventidbuffer.h"



struct EtwEventMonConfig
{
    BOOL   userModeETW;                             // --etw-no-user-mode
    BOOL   kernelModeETW;                           // --etw-no-kernel-mode
    BOOL   providerRegistrationMonitoring;          // --etw-no-provider-registration-monitoring
    CppStr configFilePathName;                      // --etw-configfile <filename>
    CppStr logFilePathName;                         // --etw-logfile    <filename>
    CppStr binaryOutFilePathName;                   // --etw-binfile    <filename>
    UINT8  verbosityLevelStdOut;                    // --etw-out-verbose <level>  -v  --verbose
    UINT8  verbosityLevelLog;                       // --etw-log-verbose <level>
    BOOL   autoFlushStdOut;                         // --etw-out-auto-flush
    BOOL   autoFlushLog;                            // --etw-log-auto-flush
    BOOL   resultsInStdOut;                         // --etw-out-suppress-results
    BOOL   resultsInLog;                            // --etw-log-suppress-results
    BOOL   printUnusedFields;                       // --etw-print-unused-fields
    BOOL   noBuffer;                                // --etw-no-buffer
    BOOL   insertHostGeneratedEventNumber;          // --etw-insert-host-generated-event-number
    SIZE32 hostGeneratedEventNumberRingbufferSize;  // --etw-host-generated-event-number-ringbuffer-size
    BOOL   providerHandleZeroingProtection;         // --etw-provider-handle-zeroing-protection
    BOOL   providerHandleZeroingProtectionWarning;  // --etw-provider-handle-zeroing-protection-no-warnings

    CppStr ntoskrnlSymbolsFilePathName;             // --json-kernel
    CppStr ntdllSymbolsFilePathName;                // --json-ntdll
    CppStr kernelbaseSymbolsFilePathName;           // --json-kernelbase
    CppStr advapi32SymbolsFilePathName;             // --json-advapi32
};



class EtwEventMon : public PluginEx
{
private:
    Drakvuf* drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

    UINT32 dummyProcessID;

    Lock globalInjectorLock;

    EtwProviderClassManager*           providerClassManager;
    EtwProviderEnableCallbackInjector* providerEnableCallbackInjector;

    EtwEventIdBuffer*          eventIdBuffer;
    EtwPoolAllocationInjector* poolAllocationInjector;

    EtwEventMonProcessor*    eventProcessor;

    BOOL userModeETW;
    BOOL kernelModeETW;

    OutputFormat outputFormat;
    OPT FILE* logStream;
    OPT FILE* binaryOutStream;

    Map<Pair<UINT32, VirtAddr64>, GUID> providerHandleZeroingProtectionMap;

    BOOL isNtoskrnlNtCloseTrapInstalled;
    BOOL isNtdllNtCloseTrapInstalled;

public:
    EtwEventMon(IN Drakvuf* drakvuf, IN const EtwEventMonConfig* config, IN OutputFormat outputFormat) THROWS(EXCEPTION);
    EtwEventMon(IN const EtwEventMon&) = delete;
    EtwEventMon& operator=(IN const EtwEventMon&) = delete;
    ~EtwEventMon();
    BOOL stop_impl() override;

private:
    VOID registerEventExtractionTraps()      THROWS(SymbolException, TrapManagerException);
    VOID registerInitializationTraps()       THROWS(SymbolException, TrapManagerException);
    VOID registerProviderRegistrationTraps() THROWS(SymbolException, TrapManagerException);

    VOID registerNtoskrnlEtwWriteExTrap()      THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllEtwpEventWriteFullTrap() THROWS(SymbolException, TrapManagerException);

    VOID registerNtoskrnlNtCloseTrap()   THROWS(SymbolException, TrapManagerException);
    VOID unregisterNtoskrnlNtCloseTrap() THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllNtCloseTrap()      THROWS(SymbolException, TrapManagerException);
    VOID unregisterNtdllNtCloseTrap()    THROWS(SymbolException, TrapManagerException);

    VOID registerNtoskrnlEtwRegisterTrap()     THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllEtwEventRegisterTrap()   THROWS(SymbolException, TrapManagerException);
    VOID registerNtoskrnlEtwUnregisterTrap()   THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllEtwEventUnregisterTrap() THROWS(SymbolException, TrapManagerException);

    UINT32 getDummyProcessID();

private:
    EventResponse on_NTOSKRNL_EtwWriteEx_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTDLL_EtwpEventWriteFull_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);

    EventResponse on_NTOSKRNL_NtClose_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTDLL_NtClose_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);

    EventResponse on_NTOSKRNL_EtwRegister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTDLL_EtwEventRegister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTOSKRNL_EtwRegister_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTDLL_EtwEventRegister_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTOSKRNL_EtwUnregister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_NTDLL_EtwEventUnregister_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
};


#endif  // ETWEVENTMON_H
