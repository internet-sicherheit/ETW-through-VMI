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



#ifndef ETWPROVIDERCLASS_H
#define ETWPROVIDERCLASS_H


#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/exception/exception.h"

#include "../etwsymbols.h"

#include "etwprovider.h"

#include "../etwproviderclassinfo.h"



class EtwProviderClass
{
private:
    VirtAddr64 providerClassStructAddr;

    GUID    guid;
    CppStr8 name;
    EtwProviderClassType type;

    BOOL   prepEnabled;
    UINT8  prepLevelFilter;
    FLAG64 prepMatchAnyKeywordsFilter;
    FLAG64 prepMatchAllKeywordsFilter;
    BOOL   prepSuppressPositiveEnableRequestCalls;
    BOOL   prepSuppressNegativeEnableRequestCalls;

    BOOL   enabled;
    UINT8  levelFilter;
    FLAG64 matchAnyKeywordsFilter;
    FLAG64 matchAllKeywordsFilter;
    BOOL   suppressPositiveEnableRequestCalls;
    BOOL   suppressNegativeEnableRequestCalls;

    ArrayList<EtwProvider*> providers;

public:
    EtwProviderClass(IN Drakvuf* drakvuf, IN BOOL useDrakvuf, IN VirtAddr64 providerClassStructAddr)
                     THROWS(VmiException, SymbolException);
    ~EtwProviderClass();
    VOID init(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException);

private:
    VOID initProviders(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException);
    VOID clearProviders();

public:
    VOID update(IN Drakvuf* drakvuf, IN BOOL useDrakvuf) THROWS(VmiException, SymbolException);

    VOID addProvider(IN Drakvuf* drakvuf,
                     IN MAN EtwProvider* provider,
                     IN OPT BOOL activateIfEnabled = false,
                     MODIFY OPT EtwProviderEnableCallbackInjector* injector    = nullptr,
                     MODIFY OPT TrapManager*                       trapManager = nullptr)
                     THROWS(RunTimeException, TrapManagerException);
    EtwProvider* createKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                          IN MAN VirtAddr64 providerStructAddr,
                                          IN OPT VirtAddr64 providerEnableCallbackAddr        = NULLADDR64,
                                          IN OPT VirtAddr64 providerEnableCallbackContextAddr = NULLADDR64,
                                          IN OPT BOOL activateIfEnabled = false,
                                          MODIFY OPT EtwProviderEnableCallbackInjector* injector    = nullptr,
                                          MODIFY OPT TrapManager*                       trapManager = nullptr);
                                          THROWS(VmiException, SymbolException, RunTimeException, TrapManagerException);
    EtwProvider* createUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                        IN MAN VirtAddr64 eProcessAddr,
                                        IN MAN VirtAddr64 providerStructAddr,
                                        IN OPT UINT16 processInternalProviderIndex          = UNDEFINED16,
                                        IN OPT VirtAddr64 providerEnableCallbackAddr        = NULLADDR64,
                                        IN OPT VirtAddr64 providerEnableCallbackContextAddr = NULLADDR64,
                                        IN OPT BOOL activateIfEnabled = false,
                                        MODIFY OPT EtwProviderEnableCallbackInjector* injector    = nullptr,
                                        MODIFY OPT TrapManager*                       trapManager = nullptr);
                                        THROWS(VmiException, SymbolException, RunTimeException, TrapManagerException);
    VOID deleteKernelModeProvider(IN MAN VirtAddr64 providerStructAddr);
    VOID deleteUserModeProvider(IN MAN VirtAddr64 eProcessAddr, IN MAN VirtAddr64 providerStructAddr);

    GUID getGUID() const;
    CppStr8 getName() const;
    EtwProviderClassType getType() const;

    BOOL hasRegisteredProviders() const;
    UINT16 getNumberOfRegisteredProviders() const;
    BOOL hasRegisteredUserModeProvider() const;
    BOOL hasRegisteredKernelModeProvider() const;

    VOID enable();
    VOID disable();
    VOID setLevelFilter(IN UINT8 level);
    VOID setAnyKeywordsFilter(IN FLAG64 keywords);
    VOID addAnyKeywordsFilter(IN FLAG64 keywords);
    VOID deleteAnyKeywordsFilter(IN FLAG64 keywords);
    VOID setAllKeywordsFilter(IN FLAG64 keywords);
    VOID addAllKeywordsFilter(IN FLAG64 keywords);
    VOID deleteAllKeywordsFilter(IN FLAG64 keywords);
    VOID suppressPositiveEnableRequests();
    VOID notSuppressPositiveEnableRequests();
    VOID suppressNegativeEnableRequests();
    VOID notSuppressNegativeEnableRequests();
    VOID commit(MODIFY Drakvuf* drakvuf, MODIFY TrapManager* trapManager, MODIFY EtwProviderEnableCallbackInjector* injector)
                THROWS(RunTimeException, TrapManagerException);
    VOID resetPreperation();

    BOOL isEnabled() const;
    BOOL isEventTypeEnabled(IN UINT8 eventTypeLevel, IN FLAG64 eventTypeKeywords) const;

    UINT8  getLevelFilter() const;
    FLAG64 getMatchAnyKeywordsFilter() const;
    FLAG64 getMatchAllKeywordsFilter() const;

    BOOL shouldPositiveEnableRequestCallSuppressed() const;
    BOOL shouldNegativeEnableRequestCallSuppressed() const;

    VOID rundown(MODIFY EtwProviderEnableCallbackInjector* injector) const
                 THROWS(RunTimeException);

    VOID print(MODIFY FILE* stream = stdout, IN UINT8 indentLevel = 0) const;
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const;

private:
    VOID injectCallsOfProviderEnableCallbacks(MODIFY EtwProviderEnableCallbackInjector* injector,
                                              IN EtwEnableCallbackCommand command) const
                                              THROWS(RunTimeException);
    VOID installProviderEnableCallbackTraps(MODIFY Drakvuf* drakvuf, MODIFY TrapManager* trapManager)
                                            THROWS(RunTimeException, TrapManagerException);

private:
    EventResponse on_providerEnableCallback_triggered(INOUT TrapInfo* trapInfo, INOUT VOID* payload,
                                                      IN UINT8 funcArgNumber, IN VAL64 funcArgValue);
};


#endif  // ETWPROVIDERCLASS_H
