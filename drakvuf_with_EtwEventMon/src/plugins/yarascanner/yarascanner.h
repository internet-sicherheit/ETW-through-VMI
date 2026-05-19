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



#ifndef YARASCANNER_H
#define YARASCANNER_H


#include <libvmi/libvmi.h>
#include <yara.h>

#include "plugins/plugins_ex.h"

#include "libhypersis/types.h"
#include "memoryregion.h"
#include "processlisttraversalcallbackcontext.h"
#include "vadtreetraversalcallbackcontext.h"
#include "yaracallbackcontext.h"
#include "yaraerror.h"
#include "yaramatch.h"

#include "libhypersis/plugincall/plugincall.h"
#include "libhypersis/plugincall/plugincallid.h"
#include "libhypersis/plugincall/plugincallparams.h"



/**
 * This struct combines all configuration settings
 * that will be collected from DRAKVUF CLI arguments
 * for the YaraScanner plugin.
 */
struct YaraScannerConfig
{
    YaraRuleKind ruleKind;
    union {
        CStr ruleFilePathName;
        CStr rulesetDirPath;
        CStr automatonFilePathName;
        CStr rulesPath;
    };

    bool scanOnRequest;

    bool scanOnTrigger;
    ArrayList<CppStr> triggerSyscallNames;

    bool scanNow;
    enum {
        PID_NO_FILTER,
        PID_INCLUDE_FILTER,
        PID_EXCLUDE_FILTER
    } pidFilterMode;

    enum {
        USER_SPACE,
        KERNEL_SPACE,
        USER_AND_KERNEL_SPACE
    } virtualMemorySpace;

    Set<UINT32> pidSet;

    bool permissionFilterRead;
    bool permissionFilterWrite;
    bool permissionFilterExecute;

    CStr txtStreamFilePathName;
    CStr jsonStreamFilePathName;
    bool jsonStdoutPretty;
    bool jsonStreamPretty;
};



/**
 * Instances of this class represent YaraScanner DRAKVUF plugin.
 */
class YaraScanner : public PluginEx
{

private:
    Drakvuf* drakvuf;
    VmiLockGuard vmiLock;
    YaraScannerConfig config;
    OutputFormat outputFormat;
    FILE* txtOutputStream;
    FILE* jsonOutputStream;

    ArrayList<SPTR<SyscallHook>> scanTrapList;

    TIME64 triggerTime;
    CStr   triggeredSyscallName;
    UINT32 causingThreadID;
    UINT32 causingProcessID;
    CStr   causingProcessName;
    CStr   causingProcessExecutableFilename;
    UINT32 causingProcessParentPID;
    SINT64 causingUserID;

    ProcessListTraversalCallbackContext<YaraScanner> processListTraversalCallbackContext;
    VadTreeTraversalCallbackContext<YaraScanner>     vadTreeTraversalCallbackContext;

    UINT16 processCount;
    UINT16 currentProcess;

    TIME64 scanTime;
    UINT32 currentPid;
    GuestVirtAddr64 currentEProcessAddr;
    CStr currentProcessName;
    CStr currentProcessPathName;
    UINT32 currentParentPid;
    UINT32 currentUserID;
    ArrayList<MemoryRegion> currentVadList;
    UINT32                  currentVadIndex;
    GuestVirtAddr64 currentMemoryRegionAddr;
    BYTE** currentAccessList;
    SIZE32 currentAccessListSize;
    UINT32 currentAccessIndex;
    BYTE* currentPage;

    YaraAutomaton* yaraAutomaton;
    YaraProcessor* yaraProcessor;
    YaraCallbackContext<YaraScanner> yaraCallbackContext;
    YaraMemoryBlockIterator yaraMemBlockIter;
    YaraMemoryBlockDescriptor yaraMemBlockDesc;

    Map<UINT32,YaraMatch> currentMatches;
    UINT32 currentMatchesCount;

    UINT32 matchesCount;

public:
    YaraScanner(IN Drakvuf* drakvuf, IN const YaraScannerConfig* config, IN OutputFormat outputFormat) THROWS(STATUS);
    YaraScanner(IN const YaraScanner&) = delete;
    YaraScanner& operator=(IN const YaraScanner&) = delete;
    ~YaraScanner();

private:
    STATUS createYaraAutomatonFromRule();
    STATUS createYaraAutomatonFromRuleset();
    STATUS loadYaraAutomaton();

    STATUS setupPluginCallHandler();
    STATUS setupScanTrigger();

    STATUS scanNow();
    STATUS scanProcessAddressSpace(IN UINT32 pid);

    bool mapMemoryRegion();
    bool gotoNextAccessPointer();

private:
    STATUS on_externalPlugin_scanProcessAddressSpaceRequested(PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace* params);
    STATUS on_externalPlugin_scanAllAddressSpacesRequested(PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces* params);
    EventResponse on_scanTrap_triggered(IN Drakvuf* drak, IN TrapInfo* trapInfo);
    void on_process_visited(IN GuestVirtAddr64 eProcessAddr);
    bool on_vad_visited(IN VadInfo* vadInfo);
    YaraMemoryBlockDescriptor* on_iter_first();
    YaraMemoryBlockDescriptor* on_iter_next();
    const BYTE* on_memoryBlockDescriptor_fetchData();
    int on_yaraScanner_messageReceived(IN YaraScanContext* context, IN int message, IN void* message_data);
};



#endif  // YARASCANNER_H
