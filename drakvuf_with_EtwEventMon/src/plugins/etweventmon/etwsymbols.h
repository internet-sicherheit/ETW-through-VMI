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


#ifndef ETWSYMBOLS_H
#define ETWSYMBOLS_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/symbols/symbols.h"



enum EtwModuleSymbolsName
{
    ETW_MODULE_SYM__DUMMY_MOD,

    ETW_MODULE_SYM__NT,

    ETW_MODULE_SYM__NTDLL,
    ETW_MODULE_SYM__KERNELBASE,
    ETW_MODULE_SYM__ADVAPI32,

    __ETW_MODULE_SYM_MAX
};



enum EtwKernelSpaceFunctionSymbolName
{
    ETW_KSPACE_FUNC_SYM__DUMMY_MOD__DUMMY_FUNC,

    ETW_KSPACE_FUNC_SYM__NT__ETW_WRITE_EX,

    ETW_KSPACE_FUNC_SYM__NT__ETW_PROVIDER_ENABLED,
    ETW_KSPACE_FUNC_SYM__NT__ETW_EVENT_ENABLED,

    ETW_KSPACE_FUNC_SYM__NT__ETW_REGISTER,
    ETW_KSPACE_FUNC_SYM__NT__ETW_UNREGISTER,

    ETW_KSPACE_FUNC_SYM__NT__NT_CLOSE,

    ETW_KSPACE_FUNC_SYM__NT__EX_ALLOCATE_POOL_2,

    __ETW_KSPACE_FUNC_SYM_MAX
};

enum EtwUserSpaceFunctionSymbolName
{
    ETW_USPACE_FUNC_SYM__DUMMY_MOD__DUMMY_FUNC,

    ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_WRITE_EX,

    ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_PROVIDER_ENABLED,
    ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_ENABLED,

    ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_REGISTER,
    ETW_USPACE_FUNC_SYM__ADVAPI32__EVENT_UNREGISTER,

    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_WRITE,
    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_WRITE_EX,
    ETW_USPACE_FUNC_SYM__NTDLL__ETWP_EVENT_WRITE_FULL,

    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED,
    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_ENABLED,

    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_REGISTER,
    ETW_USPACE_FUNC_SYM__NTDLL__ETW_EVENT_UNREGISTER,

    ETW_USPACE_FUNC_SYM__NTDLL__NT_CLOSE,

    __ETW_USPACE_FUNC_SYM_MAX
};

enum EtwKernelSpaceGlobalVariableSymbolName
{
    ETW_KSPACE_VAR_SYM__DUMMY_MOD__DUMMY_VAR,

    ETW_KSPACE_VAR_SYM__NT__PSP_HOST_SILO_GLOBALS,

    __ETW_KSPACE_VAR_SYM_MAX
};

enum EtwUserSpaceGlobalVariableSymbolName
{
    ETW_USPACE_VAR_SYM__DUMMY_MOD__DUMMY_VAR,

    __ETW_USPACE_VAR_SYM_MAX
};

enum EtwKernelSpaceGlobalConstantSymbolName
{
    ETW_KSPACE_CONST_SYM__DUMMY_MOD__DUMMY_CONST,

    __ETW_KSPACE_CONST_SYM_MAX
};

enum EtwUserSpaceGlobalConstantSymbolName
{
    ETW_USPACE_CONST_SYM__DUMMY_MOD__DUMMY_CONST,

    __ETW_USPACE_CONST_SYM_MAX
};

enum EtwStructSymbolName
{
    ETW_STRUCT_SYM__DUMMY_MOD__DUMMY_STRUCT,

    ETW_STRUCT_SYM__NT__EVENT_DATA_DESCRIPTOR,
    ETW_STRUCT_SYM__NT__ETW_HASH_BUCKET,

    ETW_STRUCT_SYM__NTDLL__EVENT_DATA_DESCRIPTOR,

    __ETW_STRUCT_SYM_MAX
};

enum EtwStructMemberSymbolName
{
    ETW_MEMBER_SYM__DUMMY_MOD__DUMMY_MEMBER,

    ETW_MEMBER_SYM__NT__ESERVERSILO_GLOBAS__ETW_SILO_STATE,

    ETW_MEMBER_SYM__NT__ETW_SILODRIVERSTATE__ETWP_GUID_HASH_TABLE,

    ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID,
    ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__REG_LIST_HEAD,

    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY,
    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__FLAGS,
    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__PROCESS,
    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK,
    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK_CONTEXT,
    ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__INDEX,

    ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__PTR,
    ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__SIZE,

    ETW_MEMBER_SYM__NT__KPCR__PRCB,
    ETW_MEMBER_SYM__NT__KPCR__IRQL,

    ETW_MEMBER_SYM__NT__KPRCB__CURRENT_THREAD,
    ETW_MEMBER_SYM__NT__KPRCB__NUMBER,

    ETW_MEMBER_SYM__NT__ETHREAD__TCB,
    ETW_MEMBER_SYM__NT__ETHREAD__CID,

    ETW_MEMBER_SYM__NT__KTHREAD__PROCESS,

    ETW_MEMBER_SYM__NT__CLIENT_ID__UNIQUE_PROCESS,
    ETW_MEMBER_SYM__NT__CLIENT_ID__UNIQUE_THREAD,

    ETW_MEMBER_SYM__NT__EPROCESS__UNIQUE_PROCESS_ID,
    ETW_MEMBER_SYM__NT__EPROCESS__INHERITED_FROM_UNIQUE_PROCESS_ID,
    ETW_MEMBER_SYM__NT__EPROCESS__IMAGE_FILE_NAME,
    ETW_MEMBER_SYM__NT__EPROCESS__IMAGE_FILE_Pointer,
    ETW_MEMBER_SYM__NT__EPROCESS__PEB,

    ETW_MEMBER_SYM__NT__PEB__PROCESS_PARAMETERS,

    ETW_MEMBER_SYM__NT__RTL_USER_PROCESS_PARAMETERS__COMMAND_LINE,

    ETW_MEMBER_SYM__NT__FILE_OBJECT__FILE_NAME,

    ETW_MEMBER_SYM__NT__UNICODE_STRING__LENGTH,
    ETW_MEMBER_SYM__NT__UNICODE_STRING__BUFFER,

    ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID,

    ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__PTR,
    ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__SIZE,

    __ETW_MEMBER_SYM_MAX
};

enum EtwFunctionParameterSymbolName
{
    ETW_PARAM_SYM__DUMMY_MOD__DUMMY_PARAM,

    ETW_PARAM_SYM__NT__ETW_WRITE_EX__REG_HANDLE,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__EVENT_DESCRIPTOR,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__FILTER,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__FLAGS,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__ACTIVITY_ID,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__RELATED_ACTIVITY_ID,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA_COUNT,
    ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA,

    ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__REG_HANDLE,
    ETW_PARAM_SYM__NT__ETW_EVENT_ENABLED__EVENT_DESCRIPTOR,

    ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__REG_HANDLE,
    ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__LEVEL,
    ETW_PARAM_SYM__NT__ETW_PROVIDER_ENABLED__KEYWORDS,

    ETW_PARAM_SYM__NT__ETW_REGISTER__PROVIDER_ID,
    ETW_PARAM_SYM__NT__ETW_REGISTER__ENABLE_CALLBACK,
    ETW_PARAM_SYM__NT__ETW_REGISTER__CALLBACK_CONTEXT,
    ETW_PARAM_SYM__NT__ETW_REGISTER__REG_HANDLE,

    ETW_PARAM_SYM__NT__ETW_UNREGISTER__REG_HANDLE,

    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__SOURCE_ID,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CONTROL_CODE,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__LEVEL,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ANY_KEYWORD,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__FILTER_DATA,
    ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT,

    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__REG_HANDLE,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__EVENT_DESCRIPTOR,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__FILTER,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__FLAGS,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__EVENT_PROPERTY,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__ACTIVITY_ID,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__RELATED_ACTIVITY_ID,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA_COUNT,
    ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA,

    ETW_PARAM_SYM__NTDLL__ETW_EVENT_ENABLED__REG_HANDLE,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_ENABLED__EVENT_DESCRIPTOR,

    ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__REG_HANDLE,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__LEVEL,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_PROVIDER_ENABLED__KEYWORDS,

    ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__PROVIDER_ID,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__ENABLE_CALLBACK,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__CALLBACK_CONTEXT,
    ETW_PARAM_SYM__NTDLL__ETW_EVENT_REGISTER__REG_HANDLE,

    ETW_PARAM_SYM__NTDLL__ETW_EVENT_UNREGISTER__REG_HANDLE,

    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__SOURCE_ID,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__IS_ENABLED,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__LEVEL,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__MATCH_ANY_KEYWORD,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__MATCH_ALL_KEYWORD,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__FILTER_DATA,
    ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT,

    __ETW_PARAM_SYM_MAX
};

enum EtwFlagConstantSymbolName
{
    ETW_FLAG_SYM__DUMMY_MOD__DUMMY_FLAG,

    ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_KERNEL_REGISTRATION,
    ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_USER_REGISTRATION,

    __ETW_FLAG_SYM_MAX
};

enum EtwEnumConstantSymbolName
{
    ETW_ENUM_SYM__DUMMY_MOD__DUMMY_ENUM,

    __ETW_ENUM_SYM_MAX
};



class EtwSymbols
{
public:
    static ModuleSymbols                     MODULES                    [__ETW_MODULE_SYM_MAX];

    static KernelSpaceFunctionSymbol         KSPACE_FUNCTIONS           [__ETW_KSPACE_FUNC_SYM_MAX];
    static UserSpaceFunctionSymbol           USPACE_FUNCTIONS           [__ETW_USPACE_FUNC_SYM_MAX];
    static KernelSpaceGlobalVariableSymbol   KSPACE_GLOBAL_VARIABLES    [__ETW_KSPACE_VAR_SYM_MAX];
    static UserSpaceGlobalVariableSymbol     USPACE_GLOBAL_VARIABLES    [__ETW_USPACE_VAR_SYM_MAX];
    static KernelSpaceGlobalConstantSymbol   KSPACE_GLOBAL_CONSTANTS    [__ETW_KSPACE_CONST_SYM_MAX];
    static UserSpaceGlobalConstantSymbol     USPACE_GLOBAL_CONSTANTS    [__ETW_USPACE_CONST_SYM_MAX];
    static StructSymbol                      STRUCTS                    [__ETW_STRUCT_SYM_MAX];
    static StructMemberSymbol                STRUCT_MEMBERS             [__ETW_MEMBER_SYM_MAX];
    static FunctionParameterSymbol           FUNCTION_PARAMETERS        [__ETW_PARAM_SYM_MAX];
    static FlagConstantSymbol                FLAG_CONSTANTS             [__ETW_FLAG_SYM_MAX];
    static EnumConstantSymbol                ENUM_CONSTANTS             [__ETW_ENUM_SYM_MAX];

public:
    static VOID determineInfosFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        for (UINT16 i = 1; i < __ETW_KSPACE_FUNC_SYM_MAX; i++)
        {
            try
            {
                KSPACE_FUNCTIONS[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_FUNCTIONS[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_FUNCTIONS[i].calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_FUNCTIONS[i].calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_FUNCTIONS[i].calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_FUNCTIONS[i].determineAddrViaVMI(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_USPACE_FUNC_SYM_MAX; i++)
        {
            try
            {
                USPACE_FUNCTIONS[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                USPACE_FUNCTIONS[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_KSPACE_VAR_SYM_MAX; i++)
        {
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_VARIABLES[i].determineAddrViaVMI(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_USPACE_VAR_SYM_MAX; i++)
        {
            try
            {
                USPACE_GLOBAL_VARIABLES[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                USPACE_GLOBAL_VARIABLES[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_KSPACE_CONST_SYM_MAX; i++)
        {
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                KSPACE_GLOBAL_CONSTANTS[i].determineAddrViaVMI(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_USPACE_CONST_SYM_MAX; i++)
        {
            try
            {
                USPACE_GLOBAL_CONSTANTS[i].determineOffsetFromExportTable(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
            try
            {
                USPACE_GLOBAL_CONSTANTS[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_STRUCT_SYM_MAX; i++)
        {
            try
            {
                STRUCTS[i].determineSizeFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_MEMBER_SYM_MAX; i++)
        {
            try
            {
                STRUCT_MEMBERS[i].determineOffsetFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_PARAM_SYM_MAX; i++)
        {
            try
            {
                FUNCTION_PARAMETERS[i].determineNumberOffsetRegisterFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_FLAG_SYM_MAX; i++)
        {
            try
            {
                FLAG_CONSTANTS[i].determineValueFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }
        for (UINT16 i = 1; i < __ETW_ENUM_SYM_MAX; i++)
        {
            try
            {
                ENUM_CONSTANTS[i].determineValueFromPDB(drakvuf) THROWS(SymbolException);
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        for (UINT8 i = 1; i < __ETW_MODULE_SYM_MAX; i++)
        {
            MODULES[i].freeSymbols();
        }
    }

    static VOID print(MODIFY FILE* stream)
    {
        fprintf(stream, "\n");

        if ((__ETW_KSPACE_FUNC_SYM_MAX + __ETW_USPACE_FUNC_SYM_MAX) > 1)
            fprintf(stream, "Function Symbols:\n");
        for (UINT16 i = 1; i < __ETW_KSPACE_FUNC_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            KSPACE_FUNCTIONS[i].print(stream);
        }
        for (UINT16 i = 1; i < __ETW_USPACE_FUNC_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            USPACE_FUNCTIONS[i].print(stream);
        }

        if ((__ETW_KSPACE_VAR_SYM_MAX + __ETW_USPACE_VAR_SYM_MAX) > 1)
            fprintf(stream, "Global Varibale Symbols:\n");
        for (UINT16 i = 1; i < __ETW_KSPACE_VAR_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            KSPACE_GLOBAL_VARIABLES[i].print(stream);
        }
        for (UINT16 i = 1; i < __ETW_USPACE_VAR_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            USPACE_GLOBAL_VARIABLES[i].print(stream);
        }

        if ((__ETW_KSPACE_CONST_SYM_MAX + __ETW_USPACE_CONST_SYM_MAX) > 1)
            fprintf(stream, "Global Constant Symbols:\n");
        for (UINT16 i = 1; i < __ETW_KSPACE_CONST_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            KSPACE_GLOBAL_CONSTANTS[i].print(stream);
        }
        for (UINT16 i = 1; i < __ETW_USPACE_CONST_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            USPACE_GLOBAL_CONSTANTS[i].print(stream);
        }

        if (__ETW_STRUCT_SYM_MAX > 1)
            fprintf(stream, "Struct Symbols:\n");
        for (UINT16 i = 1; i < __ETW_STRUCT_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            STRUCTS[i].print(stream);
        }

        if (__ETW_MEMBER_SYM_MAX > 1)
            fprintf(stream, "Struct Member Symbols:\n");
        for (UINT16 i = 1; i < __ETW_MEMBER_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            STRUCT_MEMBERS[i].print(stream);
        }

        if (__ETW_PARAM_SYM_MAX > 1)
            fprintf(stream, "Function Parameter Symbols:\n");
        for (UINT16 i = 1; i < __ETW_PARAM_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            FUNCTION_PARAMETERS[i].print(stream);
        }

        if (__ETW_FLAG_SYM_MAX > 1)
            fprintf(stream, "Flag Constant Symbols:\n");
        for (UINT16 i = 1; i < __ETW_FLAG_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            FLAG_CONSTANTS[i].print(stream);
        }

        if (__ETW_ENUM_SYM_MAX > 1)
            fprintf(stream, "Enum Constant Symbols:\n");
        for (UINT16 i = 1; i < __ETW_ENUM_SYM_MAX; i++)
        {
            fprintf(stream, "   ");
            ENUM_CONSTANTS[i].print(stream);
        }

        fprintf(stream, "\n");
    }
    static VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel)
    {
        LOG(NONE, "\n");
        LOG(HEAD, "Symbols:\n");
        indentLevel++;

        if ((__ETW_KSPACE_FUNC_SYM_MAX + __ETW_USPACE_FUNC_SYM_MAX) > 1)
        {
            LOG(NONE, "Function Symbols:\n");
            for (UINT16 i = 1; i < __ETW_KSPACE_FUNC_SYM_MAX; i++)
            {
                LOG_OBJ(KSPACE_FUNCTIONS[i]);
            }
            for (UINT16 i = 1; i < __ETW_USPACE_FUNC_SYM_MAX; i++)
            {
                LOG_OBJ(USPACE_FUNCTIONS[i]);
            }
        }

        if ((__ETW_KSPACE_VAR_SYM_MAX + __ETW_USPACE_VAR_SYM_MAX) > 1)
        {
            LOG(NONE, "Global Varibale Symbols:\n");
            for (UINT16 i = 1; i < __ETW_KSPACE_VAR_SYM_MAX; i++)
            {
                LOG_OBJ(KSPACE_GLOBAL_VARIABLES[i]);
            }
            for (UINT16 i = 1; i < __ETW_USPACE_VAR_SYM_MAX; i++)
            {
                LOG_OBJ(USPACE_GLOBAL_VARIABLES[i]);
            }
        }

        if ((__ETW_KSPACE_CONST_SYM_MAX + __ETW_USPACE_CONST_SYM_MAX) > 1)
        {
            LOG(NONE, "Global Constant Symbols:\n");
            for (UINT16 i = 1; i < __ETW_KSPACE_CONST_SYM_MAX; i++)
            {
                LOG_OBJ(KSPACE_GLOBAL_CONSTANTS[i]);
            }
            for (UINT16 i = 1; i < __ETW_USPACE_CONST_SYM_MAX; i++)
            {
                LOG_OBJ(USPACE_GLOBAL_CONSTANTS[i]);
            }
        }

        if (__ETW_STRUCT_SYM_MAX > 1)
        {
            LOG(NONE, "Struct Symbols:\n");
            for (UINT16 i = 1; i < __ETW_STRUCT_SYM_MAX; i++)
            {
                LOG_OBJ(STRUCTS[i]);
            }
        }

        if (__ETW_MEMBER_SYM_MAX > 1)
        {
            LOG(NONE, "Struct Member Symbols:\n");
            for (UINT16 i = 1; i < __ETW_MEMBER_SYM_MAX; i++)
            {
                LOG_OBJ(STRUCT_MEMBERS[i]);
            }
        }

        if (__ETW_PARAM_SYM_MAX > 1)
        {
            LOG(NONE, "Function Parameter Symbols:\n");
            for (UINT16 i = 1; i < __ETW_PARAM_SYM_MAX; i++)
            {
                LOG_OBJ(FUNCTION_PARAMETERS[i]);
            }
        }

        if (__ETW_FLAG_SYM_MAX > 1)
        {
            LOG(NONE, "Flag Constant Symbols:\n");
            for (UINT16 i = 1; i < __ETW_FLAG_SYM_MAX; i++)
            {
                LOG_OBJ(FLAG_CONSTANTS[i]);
            }
        }

        if (__ETW_ENUM_SYM_MAX > 1)
        {
            LOG(NONE, "Enum Constant Symbols:\n");
            for (UINT16 i = 1; i < __ETW_ENUM_SYM_MAX; i++)
            {
                LOG_OBJ(ENUM_CONSTANTS[i]);
            }
        }

        LOG(FLUSH, "\n");
    }
};


#endif  // ETWSYMBOLS_H
