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


#ifndef PLUGINCALL_H
#define PLUGINCALL_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"

#include "plugincallid.h"



template <class CALLABLE_PLUGIN, class PLUGIN_CALL_HANDLER_PARAMS>
using PluginFunctionCallback = STATUS (CALLABLE_PLUGIN::*) (INOUT PLUGIN_CALL_HANDLER_PARAMS*);

class AbstractPluginCallHandlerParams
{
public:
    virtual ~AbstractPluginCallHandlerParams(){}
};

class AbstractPluginCallHandler
{
public:
    virtual ~AbstractPluginCallHandler(){}

public:
    virtual STATUS call(INOUT AbstractPluginCallHandlerParams* params) const = 0;
};

template <class CALLABLE_PLUGIN, class PLUGIN_CALL_HANDLER_PARAMS>
class PluginCallHandler : public AbstractPluginCallHandler
{
private:
    CALLABLE_PLUGIN*                                                    plugin;
    PluginFunctionCallback<CALLABLE_PLUGIN, PLUGIN_CALL_HANDLER_PARAMS> functionCallback;

public:
    PluginCallHandler(IN CALLABLE_PLUGIN*                                                    plugin,
                      IN PluginFunctionCallback<CALLABLE_PLUGIN, PLUGIN_CALL_HANDLER_PARAMS> functionCallback)
    {
        this->plugin           = plugin;
        this->functionCallback = functionCallback;
    }

public:
    STATUS call(INOUT AbstractPluginCallHandlerParams* params) const override
    {
        PLUGIN_CALL_HANDLER_PARAMS* specificParams = dynamic_cast<PLUGIN_CALL_HANDLER_PARAMS*>(params);
        return ((this->plugin)->*(this->functionCallback))(specificParams);
    }
};

class PluginCallManager
{
private:
    Map<UINT8, Map<UINT8, AbstractPluginCallHandler*>> registeredPluginFunctions;

public:
    ~PluginCallManager()
    {
        for (const Pair<const UINT8, Map<UINT8, AbstractPluginCallHandler*>>& registeredFunctionsEntry : registeredPluginFunctions)
        {
            const Map<UINT8, AbstractPluginCallHandler*>& registeredFunctions = registeredFunctionsEntry.second;
            for (const Pair<const UINT8, AbstractPluginCallHandler*>& registeredHandlerEntry : registeredFunctions)
            {
                const AbstractPluginCallHandler* registeredHandler = registeredHandlerEntry.second;
                if (registeredHandler != nullptr)
                {
                    delete registeredHandler;
                }
            }
        }
    }

public:
    template <class CALLABLE_PLUGIN, class PLUGIN_CALL_HANDLER_PARAMS>
    VOID registerFunction(IN UINT8 pluginID, IN UINT8 functionID, IN CALLABLE_PLUGIN* plugin,
                          IN PluginFunctionCallback<CALLABLE_PLUGIN, PLUGIN_CALL_HANDLER_PARAMS> functionCallback)
    {
        PluginCallHandler<CALLABLE_PLUGIN, PLUGIN_CALL_HANDLER_PARAMS>* handler
            = new PluginCallHandler<CALLABLE_PLUGIN, PLUGIN_CALL_HANDLER_PARAMS>(plugin, functionCallback);
        this->registeredPluginFunctions[pluginID][functionID] = handler;
    }

    template <class PLUGIN_CALL_FUNCTION_PARAMS>
    STATUS call(IN UINT8 pluginID, IN UINT8 functionID, INOUT PLUGIN_CALL_FUNCTION_PARAMS* params) const
    THROWS(PluginCallException)
    {
        STATUS status = STATUS_UNDEFINED;
        try
        {
            const Map<UINT8, AbstractPluginCallHandler*>& registeredFunctions
                = this->registeredPluginFunctions.at(pluginID);
            try
            {
                const AbstractPluginCallHandler* registeredHandler
                    = registeredFunctions.at(functionID);
                if (registeredHandler != nullptr)
                {
                    status = registeredHandler->call(params);
                }
                else
                {
                    throw PluginCallException("The requested function does not exist or has not been registered.",
                                              pluginID, getPluginName(pluginID),
                                              functionID, getPluginFunctionName(pluginID, functionID));
                }
            }
            catch(const OutOfRangeException& caughtException)
            {
                throw PluginCallException("The requested function does not exist or has not been registered.",
                                          pluginID, getPluginName(pluginID),
                                          functionID, getPluginFunctionName(pluginID, functionID),
                                          caughtException);
            }
        }
        catch(const OutOfRangeException& caughtException)
        {
            throw PluginCallException("The requested plugin does not exist or has not been started.",
                                      pluginID, getPluginName(pluginID),
                                      functionID, getPluginFunctionName(pluginID, functionID),
                                      caughtException);
        }
        return status;
    }
};


extern PluginCallManager pluginCallManager;


#endif  // PLUGINCALL_H

