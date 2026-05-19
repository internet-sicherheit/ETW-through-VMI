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



#include "symbols.h"


ModuleSymbols Symbols::MODULES[__MODULE_SYM_MAX] = {
    [MODULE_SYM__DUMMY_MOD] = ModuleSymbols("DummyMod", MODTYPE_KERNEL_DRIVER, PLATFORM_WIN_X86_64BIT, "DummyFile.dll"),

    [MODULE_SYM__NT] = ModuleSymbols("nt", MODTYPE_KERNEL, PLATFORM_WIN_X86_64BIT, "NtOsKrnl.exe")
};

StructMemberSymbol Symbols::STRUCT_MEMBERS [__MEMBER_SYM_MAX] = {
    [MEMBER_SYM__DUMMY_MOD__DUMMY_MEMBER] = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__DUMMY_MOD], "DummyStruct", "DummyMember", false),

    [MEMBER_SYM__NT__EPROCESS__PEB]                           = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__NT], "_EPROCESS",             "Peb",                   true),

    [MEMBER_SYM__NT__PEB__LDR]                                = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__NT], "_PEB",                  "Ldr",                   true),

    [MEMBER_SYM__NT__PEB_LDR_DATA__IN_LOAD_ORDER_MODULE_LIST] = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__NT], "_PEB_LDR_DATA",         "InLoadOrderModuleList", true),

    [MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__BASE_DLL_NAME]     = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__NT], "_LDR_DATA_TABLE_ENTRY", "BaseDllName",           true),
    [MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__DLL_BASE]          = StructMemberSymbol(Symbols::MODULES[MODULE_SYM__NT], "_LDR_DATA_TABLE_ENTRY", "DllBase",               true)
};

