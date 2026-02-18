



#ifndef MOCKBREAKPOINT_H
#define MOCKBREAKPOINT_H

#include <libvmi/libvmi.h>

#include "plugins/plugins_ex.h"

#include "libxxx/types.h"
#include "libxxx/trap/trapmanager.h"



struct MockBreakpointConfig
{
    VirtAddr64 breakpointAddr;      // --mockbp-addr
    UINT32     processID;           // --mockbp-pid
};



class MockBreakpoint : public PluginEx
{
private:
    Drakvuf*     drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

public:
    MockBreakpoint(IN Drakvuf* drakvuf, IN const MockBreakpointConfig* config, IN OutputFormat outputFormat) THROWS(EXCEPTION);
    MockBreakpoint(IN const MockBreakpoint&) = delete;
    MockBreakpoint& operator=(IN const MockBreakpoint&) = delete;
    ~MockBreakpoint();
    BOOL stop_impl() override;

private:
    EventResponse on_Breakpoint_triggered(IN TrapInfo* trapInfo, INOUT VOID* payload);
};


#endif  // MOCKBREAKPOINT_H
