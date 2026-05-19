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



#ifndef ETWPROVIDER_H
#define ETWPROVIDER_H

#include "etwproviderenablecallbackinjector.h"

#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/exception/exception.h"

#include "../etwsymbols.h"

#include <variant>



enum EtwProviderType : ENUM8
{
    ETW_KERNEL_MODE_PROVIDER = 0,
    ETW_USER_MODE_PROVIDER   = 1
};



class EtwProvider
{
public:
    static EtwProvider* createKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                                 IN MAN VirtAddr64 providerStructAddr,
                                                 IN OPT VirtAddr64 providerEnableCallbackAddr        = NULLADDR64,
                                                 IN OPT VirtAddr64 providerEnableCallbackContextAddr = NULLADDR64)
                                                 THROWS(VmiException, SymbolException);
    static EtwProvider* createUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                               IN MAN VirtAddr64 eProcessAddr,
                                               IN MAN VirtAddr64 providerStructAddr,
                                               IN OPT UINT16 processInternalProviderIndex          = UNDEFINED16,
                                               IN OPT VirtAddr64 providerEnableCallbackAddr        = NULLADDR64,
                                               IN OPT VirtAddr64 providerEnableCallbackContextAddr = NULLADDR64)
                                               THROWS(VmiException, SymbolException);

private:
    VirtAddr64 providerStructAddr;

    EtwProviderType type;
    union
    {
        struct
        {
            OPT VirtAddr64 providerEnableCallbackAddr;
            OPT VirtAddr64 providerEnableCallbackContextAddr;
        } kernelModeProviderAttributes;
        struct
        {
            MAN VirtAddr64 eProcessAddr;
            MAN UINT32     pid;
            MAN CStr       processName;
            MAN CStr       executablePathName;
            OPT UINT16     processInternalProviderIndex;
            OPT VirtAddr64 providerEnableCallbackAddr;
            OPT VirtAddr64 providerEnableCallbackContextAddr;
        } userModeProviderAttributes;
    };

public:
    EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                IN VirtAddr64 providerStructAddr)
                THROWS(VmiException, SymbolException, RunTimeException);
    EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                IN MAN VirtAddr64 providerStructAddr,
                IN OPT VirtAddr64 providerEnableCallbackAddr,
                IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                THROWS(VmiException, SymbolException);
    EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                IN MAN VirtAddr64 eProcessAddr,
                IN MAN VirtAddr64 providerStructAddr,
                IN OPT UINT16 processInternalProviderIndex,
                IN OPT VirtAddr64 providerEnableCallbackAddr,
                IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                THROWS(VmiException, SymbolException);
    EtwProvider(const EtwProvider& origin) = delete;
    ~EtwProvider();

private:
    VOID initKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                IN MAN VirtAddr64 providerEnableCallbackAddr,
                                IN MAN VirtAddr64 providerEnableCallbackContextAddr) THROWS(VmiException, SymbolException);

    VOID initUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                              IN MAN VirtAddr64 eProcessAddr,
                              IN OPT UINT16     processInternalProviderIndex,
                              IN OPT VirtAddr64 providerEnableCallbackAddr,
                              IN OPT VirtAddr64 providerEnableCallbackContextAddr) THROWS(VmiException, SymbolException);

public:
    BOOL isKernelModeProvider() const;
    BOOL isUserModeProvider() const;

    BOOL isSpecificKernelModeProvider(IN VirtAddr64 providerRegistrationStructAddr) const;
    BOOL isSpecificUserModeProvider(IN VirtAddr64 eProcessAddr, IN VirtAddr64 providerRegistrationStructAddr) const;

    VOID injectCallOfProviderEnableCallback(MODIFY EtwProviderEnableCallbackInjector* injector,
                                            IN GUID                     providerClassGUID,
                                            IN EtwEnableCallbackCommand command,
                                            IN BOOL                     isProviderClassEnabled,
                                            IN UINT32                   levelFilter,
                                            IN FLAG64                   matchAnyKeywordsFilter,
                                            IN FLAG64                   matchAllKeywordsFilter)
                                            const THROWS(RunTimeException);
    VOID installProviderEnableCallbackTrap(MODIFY Drakvuf*     drakvuf,
                                           MODIFY TrapManager* trapManager,
                                           IN const TrapCallbackProviderPtr                providerClass,
                                           IN const FunctionArgumentRelatedTrapCallbackPtr providerEnableCallbackTrapCallback)
                                           const THROWS(RunTimeException, TrapManagerException);

    VOID print(MODIFY FILE* stream = stdout, IN UINT8 indentLevel = 0) const;
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const;
};


#endif  // ETWPROVIDER_H
