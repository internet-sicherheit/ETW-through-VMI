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



#ifndef PROCESSLISTTRAVERSALCALLBACKCONTEXT_H
#define PROCESSLISTTRAVERSALCALLBACKCONTEXT_H


#include "libhypersis/types.h"

template <class PLUGIN_CLASS>
using ProcessListTraversalCallbackPtr = void (PLUGIN_CLASS::*) (IN GuestVirtAddr64 eProcessAddr);

template <class PLUGIN_CLASS>
struct ProcessListTraversalCallbackContext
{
    static void on_process_visited(IN Drakvuf* drakvuf, IN GuestVirtAddr64 eProcessAddr, IN void* contextData)
    {
        UNUSED(drakvuf);

        ProcessListTraversalCallbackContext<PLUGIN_CLASS>* context
            = (ProcessListTraversalCallbackContext<PLUGIN_CLASS>*) contextData;
        ((context->plugin)->*(context->process_visited_callback))(eProcessAddr);
    }

    PLUGIN_CLASS*                                 plugin;
    ProcessListTraversalCallbackPtr<PLUGIN_CLASS> process_visited_callback;
};

#endif  // PROCESSLISTTRAVERSALCALLBACKCONTEXT_H
