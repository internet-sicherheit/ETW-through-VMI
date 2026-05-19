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



#ifndef ETWPROVIDERCLASSMANAGER_H
#define ETWPROVIDERCLASSMANAGER_H


#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/trap/trapmanager.h"

#include "../etwsymbols.h"
#include "../etweventdescriptor.h"

#include "etwproviderclass.h"



// PROVIDER_INIT_ALL                     PROVIDER  ALL  INIT
// PROVIDER_INIT_ALL_DRAK                PROVIDER  ALL  INIT  USE_DRAKVUF
// PROVIDER_INIT                         PROVIDER  <Guid>  INIT
// PROVIDER_INIT_DRAK                    PROVIDER  <Guid>  INIT  USE_DRAKVUF

// PROVIDER_UPDATE_ALL                   PROVIDER  ALL  UPDATE
// PROVIDER_UPDATE_ALL_DRAK              PROVIDER  ALL  UPDATE  USE_DRAKVUF
// PROVIDER_UPDATE                       PROVIDER  <Guid>  UPDATE
// PROVIDER_UPDATE_DRAK                  PROVIDER  <Guid>  UPDATE  USE_DRAKVUF

// PROVIDER_START_EDIT                   PROVIDER  <Guid>  START_EDIT
// PROVIDER_END_EDIT                     PROVIDER  <Guid>  END_EDIT

// PROVIDER_ENABLE                       PROVIDER  <Guid>  ENABLE
// PROVIDER_ENABLE_START_EDIT            PROVIDER  <Guid>  ENABLE  START_EDIT
// PROVIDER_ENABLE_END_EDIT              PROVIDER  <Guid>  ENABLE  END_EDIT
// PROVIDER_ENABLE_COMMIT                PROVIDER  <Guid>  ENABLE  COMMIT
// PROVIDER_DISABLE                      PROVIDER  <Guid>  DISABLE
// PROVIDER_DISABLE_START_EDIT           PROVIDER  <Guid>  DISABLE  START_EDIT
// PROVIDER_DISABLE_END_EDIT             PROVIDER  <Guid>  DISABLE  END_EDIT
// PROVIDER_DISABLE_COMMIT               PROVIDER  <Guid>  DISABLE  COMMIT
// PROVIDER_SET_LEVEL                    PROVIDER  <Guid>  SET  levelFilter        :=  <UnsignedNumber>
// PROVIDER_SET_LEVEL_START_EDIT         PROVIDER  <Guid>  SET  levelFilter        :=  <UnsignedNumber>  START_EDIT
// PROVIDER_SET_LEVEL_END_EDIT           PROVIDER  <Guid>  SET  levelFilter        :=  <UnsignedNumber>  END_EDIT
// PROVIDER_SET_LEVEL_COMMIT             PROVIDER  <Guid>  SET  levelFilter        :=  <UnsignedNumber>  COMMIT
// PROVIDER_SET_ANY_KEYWORDS             PROVIDER  <Guid>  SET  anyKeywordsFilter  :=  <Flags>#include "libhypersis/exception/exception.h"
// PROVIDER_SET_ALL_KEYWORDS_END_EDIT    PROVIDER  <Guid>  SET  allKeywordsFilter  :=  <Flags>  END_EDIT
// PROVIDER_SET_ALL_KEYWORDS_COMMIT      PROVIDER  <Guid>  SET  allKeywordsFilter  :=  <Flags>  COMMIT
// PROVIDER_ADD_ALL_KEYWORDS             PROVIDER  <Guid>  ADD  allKeywordsFilter  <-  <Flags>
// PROVIDER_ADD_ALL_KEYWORDS_START_EDIT  PROVIDER  <Guid>  ADD  allKeywordsFilter  <-  <Flags>  START_EDIT
// PROVIDER_ADD_ALL_KEYWORDS_END_EDIT    PROVIDER  <Guid>  ADD  allKeywordsFilter  <-  <Flags>  END_EDIT
// PROVIDER_ADD_ALL_KEYWORDS_COMMIT      PROVIDER  <Guid>  ADD  allKeywordsFilter  <-  <Flags>  COMMIT
// PROVIDER_DEL_ALL_KEYWORDS             PROVIDER  <Guid>  DEL  allKeywordsFilter  ->  <Flags>
// PROVIDER_DEL_ALL_KEYWORDS_START_EDIT  PROVIDER  <Guid>  DEL  allKeywordsFilter  ->  <Flags>  START_EDIT
// PROVIDER_DEL_ALL_KEYWORDS_END_EDIT    PROVIDER  <Guid>  DEL  allKeywordsFilter  ->  <Flags>  END_EDIT
// PROVIDER_DEL_ALL_KEYWORDS_COMMIT      PROVIDER  <Guid>  DEL  allKeywordsFilter  ->  <Flags>  COMMIT

// PROVIDER_PRINT_ALL                    PRINT  PROVIDER  ALL
// PROVIDER_PRINT                        PRINT  PROVIDER  <Guid>



class EtwProviderClassManager
{
private:
    Drakvuf*     drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

    BOOL userModeETW;
    BOOL kernelModeETW;

    OPT UINT32 dummyProcessID;

    Map<GUID,    EtwProviderClass*> providerClassGuidMap;
    Map<CppStr8, EtwProviderClass*> providerClassNameMap;

    OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap;
    BOOL                                     providerHandleZeroingProtectionWarning;

public:
    EtwProviderClassManager(MODIFY MAN Drakvuf*     drakvuf,
                            MODIFY MAN TrapManager* trapManager,
                            IN     MAN BOOL         userModeETW,
                            IN     MAN BOOL         kernelModeETW,
                            IN     OPT UINT32       dummyProcessID = UNDEFINED32,
                            MODIFY OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap     = nullptr,
                            IN     OPT BOOL                                 providerHandleZeroingProtectionWarning = true);
    ~EtwProviderClassManager();

public:
    VOID init(IN BOOL useDrakvuf) THROWS(VmiException, SymbolException, TrapManagerException);
    VOID clear();
    VOID update(IN BOOL useDrakvuf) THROWS(VmiException, SymbolException);

    EtwProviderClass* getProviderClass(IN GUID    providerClassGUID) const THROWS(EtwProviderClassException);
    EtwProviderClass* getProviderClass(IN CppStr8 providerClassName) const THROWS(EtwProviderClassException);

    VOID print(MODIFY FILE* stream = stdout, IN UINT8 indentLevel = 0) const;
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const;

private:
    VOID registerProviderEnablementCheckTraps() THROWS(SymbolException, TrapManagerException);

    VOID registerNtoskrnlEtwEventEnabledTrap()      THROWS(SymbolException, TrapManagerException);
    VOID registerNtoskrnlEtwProviderEnabledTrap()   THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllEtwEventEnabledTrap()         THROWS(SymbolException, TrapManagerException);
    VOID registerNtdllEtwEventProviderEnabledTrap() THROWS(SymbolException, TrapManagerException);

    VOID registerEnabledReturnTrap(INOUT TrapInfo* trapInfo, IN UINT32 threadID, IN UINT8 irql) THROWS(VmiException, TrapManagerException);
    VOID unregisterEnabledReturnTrap(INOUT TrapInfo* trapInfo, IN UINT32 threadID, IN UINT8 irql) THROWS(TrapManagerException);

    VirtAddr64 getFunctionCallReturnAddr(INOUT TrapInfo* trapInfo) THROWS(VmiException);

private:
    EventResponse on_EtwEventEnabled_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_EtwProviderEnabled_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload);
    EventResponse on_return_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload, IN UINT32 threadID, UINT8 irql);
};


#endif  // ETWPROVIDERCLASSMANAGER_H
