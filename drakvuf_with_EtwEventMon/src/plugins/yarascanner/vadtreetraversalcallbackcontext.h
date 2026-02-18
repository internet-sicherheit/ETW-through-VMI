



#ifndef VADTREETRAVERSALCALLBACKCONTEXT_H
#define VADTREETRAVERSALCALLBACKCONTEXT_H


#include "libxxx/types.h"

template <class PLUGIN_CLASS>
using VadTreeTraversalCallbackPtr = bool (PLUGIN_CLASS::*) (IN VadInfo* vadInfo);

template <class PLUGIN_CLASS>
struct VadTreeTraversalCallbackContext
{
    static bool on_vad_visited(IN Drakvuf* drakvuf, IN VadInfo* vadInfo, IN void* contextData)
    {
        UNUSED(drakvuf);

        VadTreeTraversalCallbackContext<PLUGIN_CLASS>* context
            = (VadTreeTraversalCallbackContext<PLUGIN_CLASS>*) contextData;
        return ((context->plugin)->*(context->vad_visited_callback))(vadInfo);
    }

    PLUGIN_CLASS*                             plugin;
    VadTreeTraversalCallbackPtr<PLUGIN_CLASS> vad_visited_callback;
};

#endif  // VADTREETRAVERSALCALLBACKCONTEXT_H
