/**
 * HypErSIS DRAKVUF Mock Breakpoint Plugin (MockBreakpoint)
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


#include "mockbreakpoint.h"


MockBreakpoint::MockBreakpoint(IN Drakvuf* drakvuf, IN const MockBreakpointConfig* config, IN OutputFormat outputFormat) THROWS(EXCEPTION)
    : PluginEx(drakvuf, outputFormat)
    , drakvuf(drakvuf)
    , vmiLock(drakvuf)
{
    this->trapManager = new TrapManager(this->drakvuf);

    try
    {
        this->trapManager->registerUserSpaceBreakpointTrap("MockBreakpoint",
                                                           config->processID,
                                                           config->breakpointAddr,
                                                           ToTrapCallbackProviderPtr(this),
                                                           ToTrapCallbackPtr(&MockBreakpoint::on_Breakpoint_triggered))
                                                           THROWS(TrapManagerException);
    }
    catch(const TrapManagerException& caughtException)
    {
        PRINT_ERROR("%s\n", caughtException.what());
        throw EXIT_FAILURE;
    }
    PRINT_DEBUG("[MockBreakpoint] Breakpoint installed successfully. \n");
}

MockBreakpoint::~MockBreakpoint()
{
    delete this->trapManager;
}

BOOL MockBreakpoint::stop_impl()
{
    return PluginEx::stop_impl();
}


EventResponse MockBreakpoint::on_Breakpoint_triggered(IN TrapInfo* trapInfo, INOUT VOID* payload)
{
    UNUSED(payload);
    UNUSED(trapInfo);

    return VMI_EVENT_RESPONSE_NONE;
}

