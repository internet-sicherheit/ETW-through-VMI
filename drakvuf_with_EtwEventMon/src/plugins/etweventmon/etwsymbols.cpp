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



#include "etwsymbols.h"



ModuleSymbols EtwSymbols::MODULES[__ETW_MODULE_SYM_MAX] = {
    [ETW_MODULE_SYM__DUMMY_MOD] = ModuleSymbols("DummyMod", MODTYPE_KERNEL_DRIVER, PLATFORM_WIN_X86_64BIT, "DummyFile.dll"),

    [ETW_MODULE_SYM__NT]         = ModuleSymbols("nt",             MODTYPE_KERNEL,        PLATFORM_WIN_X86_64BIT, "NtOsKrnl.exe"),

    [ETW_MODULE_SYM__NTDLL]      = ModuleSymbols("ntdll.dll",      MODTYPE_USER_MODE_DLL, PLATFORM_WIN_X86_64BIT, "NtDll.dll"),
    [ETW_MODULE_SYM__KERNELBASE] = ModuleSymbols("kernelbase.dll", MODTYPE_USER_MODE_DLL, PLATFORM_WIN_X86_64BIT, "KernelBase.dll"),
    [ETW_MODULE_SYM__ADVAPI32]   = ModuleSymbols("advapi32.dll",   MODTYPE_USER_MODE_DLL, PLATFORM_WIN_X86_64BIT, "AdvApi32.dll")
};



KernelSpaceFunctionSymbol EtwSymbols::KSPACE_FUNCTIONS[__ETW_KSPACE_FUNC_SYM_MAX] = {
    [ETW_KSPACE_FUNC_SYM__DUMMY_MOD__DUMMY_FUNC] = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyFunc", false, false),

    [ETW_KSPACE_FUNC_SYM__NT__ETW_WRITE_EX]         = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         false, true),

    [ETW_KSPACE_FUNC_SYM__NT__ETW_PROVIDER_ENABLED] = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwProviderEnabled", false, true),
    [ETW_KSPACE_FUNC_SYM__NT__ETW_EVENT_ENABLED]    = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEventEnabled",    false, true),

    [ETW_KSPACE_FUNC_SYM__NT__ETW_REGISTER]         = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwRegister",        false, true),
    [ETW_KSPACE_FUNC_SYM__NT__ETW_UNREGISTER]       = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwUnregister",      false, true),

    [ETW_KSPACE_FUNC_SYM__NT__NT_CLOSE]             = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "NtClose",            false, true),

    [ETW_KSPACE_FUNC_SYM__NT__EX_ALLOCATE_POOL_2]   = KernelSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "ExAllocatePool2",    false, true)
};



UserSpaceFunctionSymbol EtwSymbols::USPACE_FUNCTIONS[__ETW_USPACE_FUNC_SYM_MAX] = {
    [ETW_USPACE_FUNC_SYM__DUMMY_MOD__DUMMY_FUNC] = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyFunc", false, false),

    [ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_WRITE_EX]          = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32], "EventWriteEx",            false, false),

    [ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_PROVIDER_ENABLED]  = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32], "EventProviderEnabled",    false, false),
    [ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_ENABLED]           = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32], "EventEnabled",            false, false),

    [ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_REGISTER]          = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32], "EventRegister",           false, false),
    [ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_UNREGISTER]        = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__ADVAPI32], "EventUnregister",         false, false),

    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_WRITE]            = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventWrite",           false, true),
    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_WRITE_EX]         = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventWriteEx",         false, true),
    [ETW_USPACE_FUNC_SYM__NTDLL__ETWP_EVENT_WRITE_FULL]      = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwpEventWriteFull",      false, true),

    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED] = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventProviderEnabled", false, true),
    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_ENABLED]          = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventEnabled",         false, true),

    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_REGISTER]         = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventRegister",        false, true),
    [ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_UNREGISTER]       = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "EtwEventUnregister",      false, true),

    [ETW_USPACE_FUNC_SYM__NTDLL__NT_CLOSE]                   = UserSpaceFunctionSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL],    "NtClose",                 false, true)
};



KernelSpaceGlobalVariableSymbol EtwSymbols::KSPACE_GLOBAL_VARIABLES[__ETW_KSPACE_VAR_SYM_MAX] = {
    [ETW_KSPACE_VAR_SYM__DUMMY_MOD__DUMMY_VAR] = KernelSpaceGlobalVariableSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyVar", false, false),

    [ETW_KSPACE_VAR_SYM__NT__PSP_HOST_SILO_GLOBALS] = KernelSpaceGlobalVariableSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "PspHostSiloGlobals", false, true)
};



UserSpaceGlobalVariableSymbol EtwSymbols::USPACE_GLOBAL_VARIABLES[__ETW_USPACE_VAR_SYM_MAX] = {
    [ETW_USPACE_VAR_SYM__DUMMY_MOD__DUMMY_VAR] = UserSpaceGlobalVariableSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyVar", false, false)
};



KernelSpaceGlobalConstantSymbol EtwSymbols::KSPACE_GLOBAL_CONSTANTS[__ETW_KSPACE_CONST_SYM_MAX] = {
    [ETW_KSPACE_CONST_SYM__DUMMY_MOD__DUMMY_CONST] = KernelSpaceGlobalConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyConst", false, false)
};



UserSpaceGlobalConstantSymbol EtwSymbols::USPACE_GLOBAL_CONSTANTS[__ETW_USPACE_CONST_SYM_MAX] = {
    [ETW_USPACE_CONST_SYM__DUMMY_MOD__DUMMY_CONST] = UserSpaceGlobalConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyConst", false, false)
};



StructSymbol EtwSymbols::STRUCTS [__ETW_STRUCT_SYM_MAX] = {
    [ETW_STRUCT_SYM__DUMMY_MOD__DUMMY_STRUCT] = StructSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyStruct", false),

    [ETW_STRUCT_SYM__NT__EVENT_DATA_DESCRIPTOR] = StructSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "_EVENT_DATA_DESCRIPTOR", true, 16),
    [ETW_STRUCT_SYM__NT__ETW_HASH_BUCKET]       = StructSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "_ETW_HASH_BUCKET",       true, 56),

    [ETW_STRUCT_SYM__NTDLL__EVENT_DATA_DESCRIPTOR] = StructSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "_EVENT_DATA_DESCRIPTOR", false, 16)
};



StructMemberSymbol EtwSymbols::STRUCT_MEMBERS [__ETW_MEMBER_SYM_MAX] = {
    [ETW_MEMBER_SYM__DUMMY_MOD__DUMMY_MEMBER] = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyStruct", "DummyMember", false),

    [ETW_MEMBER_SYM__NT__ESERVERSILO_GLOBAS__ETW_SILO_STATE]         = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ESERVERSILO_GLOBALS",         "EtwSiloState",                 true,  0x360),

    [ETW_MEMBER_SYM__NT__ETW_SILODRIVERSTATE__ETWP_GUID_HASH_TABLE]  = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_SILODRIVERSTATE",         "EtwpGuidHashTable",            true,  0x1D0),

    [ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID]                       = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_GUID_ENTRY",              "Guid",                         true,  0x28),
    [ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__REG_LIST_HEAD]              = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_GUID_ENTRY",              "RegListHead",                  true,  0x38),

    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY]                  = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "GuidEntry",                    true,  0x20),
    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__FLAGS]                       = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "Flags",                        true,  0x62),
    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__PROCESS]                     = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "Process",                      true,  0x50),
    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK]                    = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "Callback",                     true,  0x58),
    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK_CONTEXT]            = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "CallbackContext",              true,  0x50),
    [ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__INDEX]                       = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETW_REG_ENTRY",               "Index",                        true,  0x60),

    [ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__PTR]                 = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EVENT_DATA_DESCRIPTOR",       "Ptr",                          true,  0x0),
    [ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__SIZE]                = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EVENT_DATA_DESCRIPTOR",       "Size",                         true,  0x8),

    [ETW_MEMBER_SYM__NT__KPCR__PRCB]                                 = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_KPCR",                        "Prcb",                         true,  0x180),
    [ETW_MEMBER_SYM__NT__KPCR__IRQL]                                 = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_KPCR",                        "Irql",                         true,  0x50),

    [ETW_MEMBER_SYM__NT__KPRCB__CURRENT_THREAD]                      = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_KPRCB",                       "CurrentThread",                true,  0x8),
    [ETW_MEMBER_SYM__NT__KPRCB__NUMBER]                              = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_KPRCB",                       "Number",                       true,  0x24),

    [ETW_MEMBER_SYM__NT__ETHREAD__TCB]                               = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETHREAD",                     "Tcb",                          true,  0x0),
    [ETW_MEMBER_SYM__NT__ETHREAD__CID]                               = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_ETHREAD",                     "Cid",                          true,  0x478),

    [ETW_MEMBER_SYM__NT__KTHREAD__PROCESS]                           = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_KTHREAD",                     "Process",                      true,  0x220),

    [ETW_MEMBER_SYM__NT__CLIENT_ID__UNIQUE_PROCESS]                  = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_CLIENT_ID",                   "UniqueProcess",                true,  0x0),
    [ETW_MEMBER_SYM__NT__CLIENT_ID__UNIQUE_THREAD]                   = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_CLIENT_ID",                   "UniqueThread",                 true,  0x8),

    [ETW_MEMBER_SYM__NT__EPROCESS__UNIQUE_PROCESS_ID]                = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EPROCESS",                    "UniqueProcessId",              true,  0x440),
    [ETW_MEMBER_SYM__NT__EPROCESS__INHERITED_FROM_UNIQUE_PROCESS_ID] = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EPROCESS",                    "InheritedFromUniqueProcessId", true,  0x540),
    [ETW_MEMBER_SYM__NT__EPROCESS__IMAGE_FILE_NAME]                  = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EPROCESS",                    "ImageFileName",                true,  0x5A8),
    [ETW_MEMBER_SYM__NT__EPROCESS__IMAGE_FILE_Pointer]               = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EPROCESS",                    "ImageFilePointer",             true,  0x5A0),
    [ETW_MEMBER_SYM__NT__EPROCESS__PEB]                              = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_EPROCESS",                    "Peb",                          true,  0x550),

    [ETW_MEMBER_SYM__NT__PEB__PROCESS_PARAMETERS]                    = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_PEB",                         "ProcessParameters",            true,  0x20),

    [ETW_MEMBER_SYM__NT__RTL_USER_PROCESS_PARAMETERS__COMMAND_LINE]  = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_RTL_USER_PROCESS_PARAMETERS", "CommandLine",                  true,  0x70),

    [ETW_MEMBER_SYM__NT__FILE_OBJECT__FILE_NAME]                     = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_FILE_OBJECT",                 "FileName",                     true,  0x58),

    [ETW_MEMBER_SYM__NT__UNICODE_STRING__LENGTH]                     = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_UNICODE_STRING",              "Length",                       true,  0x0),
    [ETW_MEMBER_SYM__NT__UNICODE_STRING__BUFFER]                     = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT],    "_UNICODE_STRING",              "Buffer",                       true,  0x8),

    [ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID]   = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "_ETW_REGISTRATION_ENTRY",      "ProviderGuid",                 false, 0x20),

    [ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__PTR]              = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "_EVENT_DATA_DESCRIPTOR",       "Ptr",                          false, 0x0),
    [ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__SIZE]             = StructMemberSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "_EVENT_DATA_DESCRIPTOR",       "Size",                         false, 0x8)
};



FunctionParameterSymbol EtwSymbols::FUNCTION_PARAMETERS [__ETW_PARAM_SYM_MAX] = {
    [ETW_PARAM_SYM__DUMMY_MOD__DUMMY_PARAM] = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyFunc", "DummyParam", false),

    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__REG_HANDLE]               = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__EVENT_DESCRIPTOR]         = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "EventDescriptor",   false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__FILTER]                   = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "Filter",            false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__FLAGS]                    = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "Flags",             false, 4, 32, PARAM_REG_R9),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__ACTIVITY_ID]              = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "ActivityId",        false, 5, 40, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__RELATED_ACTIVITY_ID]      = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "RelatedActivityId", false, 6, 48, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA_COUNT]          = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "UserDataCount",     false, 7, 56, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA]                = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwWriteEx",         "UserData",          false, 8, 64, PARAM_REG_NOT_USED),

    [ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__REG_HANDLE]          = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEventEnabled",    "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__EVENT_DESCRIPTOR]    = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEventEnabled",    "EventDescriptor",   false, 2, 16, PARAM_REG_RDX),

    [ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__REG_HANDLE]       = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwProviderEnabled", "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__LEVEL]            = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwProviderEnabled", "Level",             false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__KEYWORDS]         = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwProviderEnabled", "Keyword",           false, 3, 24, PARAM_REG_R8),

    [ETW_PARAM_SYM__NT__ETW_REGISTER__PROVIDER_ID]              = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwRegister",        "ProviderId",        false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NT__ETW_REGISTER__ENABLE_CALLBACK]          = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwRegister",        "EnableCallback",    false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NT__ETW_REGISTER__CALLBACK_CONTEXT]         = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwRegister",        "CallbackContext",   false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NT__ETW_REGISTER__REG_HANDLE]               = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwRegister",        "RegHandle",         false, 4, 32, PARAM_REG_R9),

    [ETW_PARAM_SYM__NT__ETW_UNREGISTER__REG_HANDLE]             = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwUnregister",      "RegHandle",         false, 1,  8, PARAM_REG_RCX),

    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__SOURCE_ID]         = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "SourceId",          false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CONTROL_CODE]      = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "ControlCode",       false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__LEVEL]             = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "Level",             false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ANY_KEYWORD] = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "MatchAnyKeyword",   false, 4, 32, PARAM_REG_R9),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD] = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "MatchAllKeyword",   false, 5, 40, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__FILTER_DATA]       = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "FilterData",        false, 6, 48, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT]  = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "EtwEnableCallback",  "CallbackContext",   false, 7, 56, PARAM_REG_NOT_USED),

    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__REG_HANDLE]          = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__EVENT_DESCRIPTOR]    = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "EventDescriptor",   false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__FILTER]              = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "Filter",            false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__FLAGS]               = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "Flags",             false, 4, 32, PARAM_REG_R9),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__EVENT_PROPERTY]      = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "EventProperty",     false, 5, 40, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__ACTIVITY_ID]         = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "ActivityId",        false, 6, 48, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__RELATED_ACTIVITY_ID] = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "RelatedActivityId", false, 7, 56, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA_COUNT]     = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "UserDataCount",     false, 8, 64, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA]           = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwpEventWriteFull",      "UserData",          false, 9, 72, PARAM_REG_NOT_USED),

    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_ENABLED__REG_HANDLE]              = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventEnabled",         "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_ENABLED__EVENT_DESCRIPTOR]        = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventEnabled",         "EventDescriptor",   false, 2, 16, PARAM_REG_RDX),

    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__REG_HANDLE]     = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventProviderEnabled", "RegHandle",         false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__LEVEL]          = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventProviderEnabled", "Level",             false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__KEYWORDS]       = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventProviderEnabled", "Keyword",           false, 3, 24, PARAM_REG_R8),

    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__PROVIDER_ID]            = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventRegister",        "ProviderId",        false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__ENABLE_CALLBACK]        = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventRegister",        "EnableCallback",    false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__CALLBACK_CONTEXT]       = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventRegister",        "CallbackContext",   false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__REG_HANDLE]             = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventRegister",        "RegHandle",         false, 4, 32, PARAM_REG_R9),

    [ETW_PARAM_SYM__NTDLL__ETW_EVENT_UNREGISTER__REG_HANDLE]           = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEventUnregister",      "RegHandle",         false, 1,  8, PARAM_REG_RCX),

    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__SOURCE_ID]             = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "SourceId",          false, 1,  8, PARAM_REG_RCX),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__IS_ENABLED]            = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "IsEnabled",         false, 2, 16, PARAM_REG_RDX),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__LEVEL]                 = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "Level",             false, 3, 24, PARAM_REG_R8),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__MATCH_ANY_KEYWORD]     = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "MatchAnyKeyword",   false, 4, 32, PARAM_REG_R9),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD]     = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "MatchAllKeyword",   false, 5, 40, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__FILTER_DATA]           = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "FilterData",        false, 6, 48, PARAM_REG_NOT_USED),
    [ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT]      = FunctionParameterSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NTDLL], "EtwEnableCallback",       "CallbackContext",   false, 7, 56, PARAM_REG_NOT_USED)
};



FlagConstantSymbol EtwSymbols::FLAG_CONSTANTS [__ETW_FLAG_SYM_MAX] = {
    [ETW_FLAG_SYM__DUMMY_MOD__DUMMY_FLAG] = FlagConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyType", "DummyConst", false, 16),

    [ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_KERNEL_REGISTRATION] = FlagConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "ETW_REG_ENTRY", "Flags", "DbgKernelRegistration", 16, false, 0x0001),  // https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/ntos/etwp/etw_reg_entry/flags.htm
    [ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_USER_REGISTRATION]   = FlagConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__NT], "ETW_REG_ENTRY", "Flags", "DbgUserRegistration",   16, false, 0x0002)
};



EnumConstantSymbol EtwSymbols::ENUM_CONSTANTS [__ETW_ENUM_SYM_MAX] = {
    [ETW_ENUM_SYM__DUMMY_MOD__DUMMY_ENUM] = EnumConstantSymbol(EtwSymbols::MODULES[ETW_MODULE_SYM__DUMMY_MOD], "DummyType", "DummyConst", false, 16)
};

