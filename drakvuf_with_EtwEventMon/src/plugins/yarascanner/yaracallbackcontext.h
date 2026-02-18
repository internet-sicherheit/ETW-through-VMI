



#ifndef YARACALLBACKCONTEXT_H
#define YARACALLBACKCONTEXT_H


#include "libxxx/types.h"

template <class PLUGIN_CLASS>
using YaraMemoryBlockIteratorFirstCallback = YaraMemoryBlockDescriptor* (PLUGIN_CLASS::*)();

template <class PLUGIN_CLASS>
using YaraMemoryBlockIteratorNextCallback = YaraMemoryBlockDescriptor* (PLUGIN_CLASS::*)();

template <class PLUGIN_CLASS>
using YaraMemoryBlockDescriptorFetchDataCallback = const BYTE* (PLUGIN_CLASS::*)();

template <class PLUGIN_CLASS>
using YaraScannerMessageReceivedCallback = int (PLUGIN_CLASS::*)(IN YaraScanContext* context,
                                                                 IN int messageCode,
                                                                 IN void* messageData);

template <class PLUGIN_CLASS>
struct YaraCallbackContext
{
    static YaraMemoryBlockDescriptor* on_memBlockIter_first(IN YaraMemoryBlockIterator* self)
    {
        YaraCallbackContext<PLUGIN_CLASS>* callbackContext = (YaraCallbackContext<PLUGIN_CLASS>*) self->context;
        return ((callbackContext->plugin)->*(callbackContext->memBlockIter_first_callback))();
    }
    static YaraMemoryBlockDescriptor* on_memBlockIter_next(IN YaraMemoryBlockIterator* self)
    {
        YaraCallbackContext<PLUGIN_CLASS>* callbackContext = (YaraCallbackContext<PLUGIN_CLASS>*) self->context;
        return ((callbackContext->plugin)->*(callbackContext->memBlockIter_next_callback))();
    }
    static const BYTE* on_memBlockDesc_fetchData(IN YaraMemoryBlockDescriptor* self)
    {
        YaraCallbackContext<PLUGIN_CLASS>* callbackContext = (YaraCallbackContext<PLUGIN_CLASS>*) self->context;
        return ((callbackContext->plugin)->*(callbackContext->memBlockDesc_fetchData_callback))();
    }
    static int on_scanner_messageReceived(IN YR_SCAN_CONTEXT* context,
                                          IN int messageCode,
                                          IN void* messageData,
                                          IN void* callbackContextData)
    {
        YaraCallbackContext<PLUGIN_CLASS>* callbackContext
            = (YaraCallbackContext<PLUGIN_CLASS>*) callbackContextData;
        return ((callbackContext->plugin)->*(callbackContext->scanner_messageReceived_callback))(context,
                                                                                                 messageCode,
                                                                                                 messageData);
    }

    PLUGIN_CLASS* plugin;
    YaraMemoryBlockIteratorFirstCallback<PLUGIN_CLASS>        memBlockIter_first_callback;
    YaraMemoryBlockIteratorNextCallback<PLUGIN_CLASS>         memBlockIter_next_callback;
    YaraMemoryBlockDescriptorFetchDataCallback<PLUGIN_CLASS>  memBlockDesc_fetchData_callback;
    YaraScannerMessageReceivedCallback<PLUGIN_CLASS>          scanner_messageReceived_callback;
};

#endif  // YARACALLBACKCONTEXT_H
