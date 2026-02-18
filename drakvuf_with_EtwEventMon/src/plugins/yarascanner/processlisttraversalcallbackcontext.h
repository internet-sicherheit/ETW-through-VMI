


#ifndef PROCESSLISTTRAVERSALCALLBACKCONTEXT_H
#define PROCESSLISTTRAVERSALCALLBACKCONTEXT_H


#include "libxxx/types.h"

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
