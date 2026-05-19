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


#ifndef PLUGINCALLID_H
#define PLUGINCALLID_H

#include "libhypersis/types.h"


#define PLUGIN_ID__YARASCANNER 11

#define PLUGIN_NAME__YARASCANNER "YaraScanner"

static Map<UINT8, const CHAR*> pluginCallPluginNames = {
    {PLUGIN_ID__YARASCANNER, PLUGIN_NAME__YARASCANNER}
};

static inline const CHAR* getPluginName(IN UINT8 pluginID)
{
    const CHAR* pluginName = nullptr;
    try
    {
        pluginName = pluginCallPluginNames.at(pluginID);
    }
    catch(const OutOfRangeException& caughtException)
    {
        pluginName = "NA";
    }
    return pluginName;
}


#define FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE 11
#define FUNCTION_ID__YARASCANNER__SCAN_ALL_ADDR_SPACES 12

#define FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE "scanProcessAddressSpace"
#define FUNCTION_NAME__YARASCANNER__SCAN_ALL_ADDR_SPACES "scanAllProcessAddressSpaces"


static Map<UINT8, Map<UINT8, const CHAR*>> pluginCallFunctionNames = {
    {PLUGIN_ID__YARASCANNER, {
        {FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE, FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE},
        {FUNCTION_ID__YARASCANNER__SCAN_ALL_ADDR_SPACES, FUNCTION_NAME__YARASCANNER__SCAN_ALL_ADDR_SPACES}
    }}
};

static inline const CHAR* getPluginFunctionName(IN UINT8 pluginID, IN UINT8 functionID)
{
    const CHAR* functionName = nullptr;
    try
    {
        functionName = pluginCallFunctionNames.at(pluginID).at(functionID);
    }
    catch(const OutOfRangeException& caughtException)
    {
        functionName = "NA";
    }
    return functionName;
}



#endif  // PLUGINCALLID_H

