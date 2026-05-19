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



#ifndef VADTREETRAVERSALCALLBACKCONTEXT_H
#define VADTREETRAVERSALCALLBACKCONTEXT_H


#include "libhypersis/types.h"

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
