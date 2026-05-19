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



#include "etwprovider.h"

#include <stdlib.h>



EtwProvider* EtwProvider::createKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                                   IN MAN VirtAddr64 providerStructAddr,
                                                   IN OPT VirtAddr64 providerEnableCallbackAddr,
                                                   IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                                                   THROWS(VmiException, SymbolException)
{
    return new EtwProvider(drakvuf, useDrakvuf,
                           providerStructAddr,
                           providerEnableCallbackAddr,
                           providerEnableCallbackContextAddr)
                           THROWS(VmiException, SymbolException);
}
EtwProvider* EtwProvider::createUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                                 IN MAN VirtAddr64 eProcessAddr,
                                                 IN MAN VirtAddr64 providerStructAddr,
                                                 IN OPT UINT16 processInternalProviderIndex,
                                                 IN OPT VirtAddr64 providerEnableCallbackAddr,
                                                 IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                                                 THROWS(VmiException, SymbolException)
{
    return new EtwProvider(drakvuf, useDrakvuf,
                           eProcessAddr,
                           providerStructAddr,
                           processInternalProviderIndex,
                           providerEnableCallbackAddr,
                           providerEnableCallbackContextAddr)
                           THROWS(VmiException, SymbolException);
}



EtwProvider::EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                         IN VirtAddr64 providerStructAddr) THROWS(VmiException, SymbolException, RunTimeException)
{
    this->providerStructAddr = providerStructAddr;


    VmiStatus status;

    VmiLockGuard vmiLock(drakvuf);

    OFFSET64 flagsOffset           = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__FLAGS].getOffset()            THROWS(SymbolException);
    OFFSET64 processOffset         = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__PROCESS].getOffset()          THROWS(SymbolException);
    OFFSET64 callbackOffset        = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK].getOffset()         THROWS(SymbolException);
    OFFSET64 callbackContextOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__CALLBACK_CONTEXT].getOffset() THROWS(SymbolException);
    OFFSET64 indexOffset           = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__INDEX].getOffset()            THROWS(SymbolException);

    VirtAddr64 flagsAddr           = providerStructAddr + flagsOffset;
    VirtAddr64 processAddr         = providerStructAddr + processOffset;
    VirtAddr64 callbackAddr        = providerStructAddr + callbackOffset;
    VirtAddr64 callbackContextAddr = providerStructAddr + callbackContextOffset;
    VirtAddr64 indexAddr           = providerStructAddr + indexOffset;

    FLAG16 flags = UNDEFINED16;
    status = vmi_read_16_va(vmiLock, flagsAddr, SYSTEM_PROCESS, &flags);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_REG_ENTRY.Flags", status, flagsAddr);
    }

    VirtAddr64 eProcessAddr = NULLADDR64;
    status = vmi_read_64_va(vmiLock, processAddr, SYSTEM_PROCESS, &eProcessAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_REG_ENTRY.Process", status, processAddr);
    }

    VirtAddr64 providerEnableCallbackAddr = NULLADDR64;
    status = vmi_read_64_va(vmiLock, callbackAddr, SYSTEM_PROCESS, &providerEnableCallbackAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_REG_ENTRY.Callback", status, callbackAddr);
    }

    VirtAddr64 providerEnableCallbackContextAddr = NULLADDR64;
    status = vmi_read_64_va(vmiLock, callbackContextAddr, SYSTEM_PROCESS, &providerEnableCallbackContextAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_REG_ENTRY.CallbackContext", status, callbackContextAddr);
    }

    UINT16 processInternalProviderIndex = UNDEFINED16;
    status = vmi_read_16_va(vmiLock, indexAddr, SYSTEM_PROCESS, &processInternalProviderIndex);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETW_REG_ENTRY.Index", status, indexAddr);
    }


    FlagConstant flagDbgKernelRegistration = EtwSymbols::FLAG_CONSTANTS[ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_KERNEL_REGISTRATION].getFlagConstant() THROWS(SymbolException);
    FlagConstant flagDbgUserRegistration   = EtwSymbols::FLAG_CONSTANTS[ETW_FLAG_SYM__NT__ETW_REG_ENTRY__FLAGS__DBG_USER_REGISTRATION].getFlagConstant()   THROWS(SymbolException);
    if (flagDbgKernelRegistration.test(flags) && !flagDbgUserRegistration.test(flags))
    {
        // Kernel Mode Provider
        this->initKernelModeProvider(drakvuf, useDrakvuf,
                                     providerEnableCallbackAddr, providerEnableCallbackContextAddr)
                                     THROWS(VmiException, SymbolException);
    }
    else if (!flagDbgKernelRegistration.test(flags) && flagDbgUserRegistration.test(flags))
    {
        // User Mode Provider
        this->initUserModeProvider(drakvuf, useDrakvuf,
                                   eProcessAddr,
                                   processInternalProviderIndex,
                                   providerEnableCallbackAddr, NULLADDR64)
                                   THROWS(VmiException, SymbolException);
    }
    else
    {
        throw RunTimeException("Strange ETW Provider");
    }
}

EtwProvider::EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                         IN MAN VirtAddr64 providerStructAddr,
                         IN OPT VirtAddr64 providerEnableCallbackAddr,
                         IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                         THROWS(VmiException, SymbolException)
{
    this->providerStructAddr = providerStructAddr;
    this->initKernelModeProvider(drakvuf, useDrakvuf,
                                 providerEnableCallbackAddr,
                                 providerEnableCallbackContextAddr)
                                 THROWS(VmiException, SymbolException);
}

EtwProvider::EtwProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                         IN MAN VirtAddr64 eProcessAddr,
                         IN MAN VirtAddr64 providerStructAddr,
                         IN OPT UINT16 processInternalProviderIndex,
                         IN OPT VirtAddr64 providerEnableCallbackAddr,
                         IN OPT VirtAddr64 providerEnableCallbackContextAddr)
                         THROWS(VmiException, SymbolException)
{
    this->providerStructAddr = providerStructAddr;
    this->initUserModeProvider(drakvuf, useDrakvuf,
                               eProcessAddr,
                               processInternalProviderIndex,
                               providerEnableCallbackAddr,
                               providerEnableCallbackContextAddr)
                               THROWS(VmiException, SymbolException);
}

EtwProvider::~EtwProvider()
{
    if (this->type == ETW_USER_MODE_PROVIDER)
    {
        delete[] this->userModeProviderAttributes.processName;
        delete[] this->userModeProviderAttributes.executablePathName;
    }
}



VOID EtwProvider::initKernelModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                         IN MAN VirtAddr64 providerEnableCallbackAddr,
                                         IN MAN VirtAddr64 providerEnableCallbackContextAddr) THROWS(VmiException, SymbolException)
{
    this->type = ETW_KERNEL_MODE_PROVIDER;
    this->kernelModeProviderAttributes.providerEnableCallbackAddr        = providerEnableCallbackAddr;
    this->kernelModeProviderAttributes.providerEnableCallbackContextAddr = providerEnableCallbackContextAddr;
}



VOID EtwProvider::initUserModeProvider(IN Drakvuf* drakvuf, IN BOOL useDrakvuf,
                                       IN MAN VirtAddr64 eProcessAddr,
                                       IN MAN UINT16     processInternalProviderIndex,
                                       IN OPT VirtAddr64 providerEnableCallbackAddr,
                                       IN OPT VirtAddr64 providerEnableCallbackContextAddr) THROWS(VmiException, SymbolException)
{
    this->type = ETW_USER_MODE_PROVIDER;
    this->userModeProviderAttributes.eProcessAddr                      = eProcessAddr;
    this->userModeProviderAttributes.processInternalProviderIndex      = processInternalProviderIndex;
    this->userModeProviderAttributes.providerEnableCallbackAddr        = providerEnableCallbackAddr;
    this->userModeProviderAttributes.providerEnableCallbackContextAddr = providerEnableCallbackContextAddr;

    if (useDrakvuf)
    {
        BOOL status = false;

        SINT32 pid = UNDEFINED32;
        status = drakvuf_get_process_pid(drakvuf, eProcessAddr, &pid);
        if (!status || pid < 0)
        {
            throw VmiException("Could not determine the process ID of a process specified by its EPROCESS address.", pid, eProcessAddr);
        }

        this->userModeProviderAttributes.pid = pid;


        const CHAR* processName   = drakvuf_get_process_name(drakvuf, eProcessAddr, false);
        if (processName == nullptr)
        {
            throw VmiException("Could not determine the process name of a process specified by its EPROCESS address.", pid, eProcessAddr);
        }

        const CHAR* imagePathName = drakvuf_get_process_name(drakvuf, eProcessAddr, true);
        if (imagePathName == nullptr)
        {
            throw VmiException("Could not determine the executable filename of a process specified by its EPROCESS address.", pid, eProcessAddr);
        }

        if (strcmp(processName, "System") == 0)
        {
            this->userModeProviderAttributes.processName        = CSTR("System");
            this->userModeProviderAttributes.executablePathName = CSTR("\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
        }
        else if (strcmp(processName, "Registry") == 0)
        {
            this->userModeProviderAttributes.processName        = CSTR("Registry");
            this->userModeProviderAttributes.executablePathName = CSTR("\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
        }
        else
        {
            this->userModeProviderAttributes.processName        = CSTR(processName);
            this->userModeProviderAttributes.executablePathName = CSTR(imagePathName);
        }


        free((void*) processName);
        free((void*) imagePathName);
        processName   = nullptr;
        imagePathName = nullptr;
    }
    else
    {
        VmiStatus status;

        VmiLockGuard vmiLock(drakvuf);


        OFFSET64 eProcessPidPointerOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EPROCESS__UNIQUE_PROCESS_ID].getOffset() THROWS(SymbolException);
        VirtAddr64 eProcessPidPointerAddr = eProcessAddr + eProcessPidPointerOffset;

        UINT64 pidHandle;
        status = vmi_read_64_va(vmiLock, eProcessPidPointerAddr, SYSTEM_PROCESS, &pidHandle);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access EPROCESS.UniqueProcessId", status, eProcessPidPointerAddr);
        }

        UINT32 pid = (UINT32) pidHandle;

        this->userModeProviderAttributes.pid = pid;


        OFFSET64   eProcessImageFilePointerOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EPROCESS__IMAGE_FILE_NAME].getOffset() THROWS(SymbolException);
        VirtAddr64 eProcessImageFilePointerAddr = eProcessAddr + eProcessImageFilePointerOffset;

        VirtAddr64 imageFileObjectAddr;
        status = vmi_read_64_va(vmiLock, eProcessImageFilePointerAddr, SYSTEM_PROCESS, &imageFileObjectAddr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access EPROCESS.ImageFilePointer", status, eProcessImageFilePointerAddr);
        }

        OFFSET64 fileObjectFileNameOffset  = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__FILE_OBJECT__FILE_NAME].getOffset() THROWS(SymbolException);
        VirtAddr64 fileObjectFileNameAddr = imageFileObjectAddr + fileObjectFileNameOffset;

        OFFSET64 unicodeStringLengthOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__UNICODE_STRING__LENGTH].getOffset() THROWS(SymbolException);
        VirtAddr64 imageFileNameSizeAddr = fileObjectFileNameAddr + unicodeStringLengthOffset;

        UINT16 imageFileNameSize;
        status = vmi_read_16_va(vmiLock, imageFileNameSizeAddr, SYSTEM_PROCESS, &imageFileNameSize);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access FILE_OBJECT.FileName.Length", status, imageFileNameSizeAddr);
        }

        OFFSET64 unicodeStringBufferOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__UNICODE_STRING__BUFFER].getOffset() THROWS(SymbolException);
        VirtAddr64 imageFileNameBufferAddr = fileObjectFileNameAddr + unicodeStringBufferOffset;

        VirtAddr64 imageFileNameAddr;
        status = vmi_read_64_va(vmiLock, imageFileNameBufferAddr, SYSTEM_PROCESS, &imageFileNameAddr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access FILE_OBJECT.FileName.Buffer", status, imageFileNameBufferAddr);
        }

        if (imageFileNameSize == 0 || imageFileNameSize > 32768)
        {
            throw VmiException("FILE_OBJECT.FileName.Length is out of reasonable range.", VMI_FAILURE, imageFileNameAddr);
        }

        CHAR16* imageFileNameCStr16 = (CHAR16*) alloca(imageFileNameSize);
        status = vmi_read_va(vmiLock, imageFileNameAddr, SYSTEM_PROCESS, imageFileNameSize, imageFileNameCStr16, nullptr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not read 16 Bit string from FILE_OBJECT.FileName.Buffer", status, imageFileNameAddr);
        }

        CppStr16 imageFileNameCppStr16 = imageFileNameCStr16;
        CppStr   imageFileNameCppStr   = CONV_CPPSTR16_TO_CPPSTR(imageFileNameCppStr16);

        const CHAR* imageFileNameCStr = imageFileNameCppStr.c_str();
        const CHAR* processNameCStr = imageFileNameCStr + imageFileNameCppStr.length();
        while (processNameCStr > imageFileNameCStr && *processNameCStr != '\\')
        {
            processNameCStr--;
        }
        if (*processNameCStr == '\\')
        {
            processNameCStr++;
        }

        const CHAR* processName   = processNameCStr;
        const CHAR* imagePathName = imageFileNameCStr;

        if (strcmp(processName, "System") == 0)
        {
            this->userModeProviderAttributes.processName        = CSTR("System");
            this->userModeProviderAttributes.executablePathName = CSTR("\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
        }
        else if (strcmp(processName, "Registry") == 0)
        {
            this->userModeProviderAttributes.processName        = CSTR("Registry");
            this->userModeProviderAttributes.executablePathName = CSTR("\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
        }
        else
        {
            this->userModeProviderAttributes.processName        = CSTR(processName);
            this->userModeProviderAttributes.executablePathName = CSTR(imagePathName);
        }
    }
}



BOOL EtwProvider::isKernelModeProvider() const
{
    return this->type == ETW_KERNEL_MODE_PROVIDER;
}



BOOL EtwProvider::isUserModeProvider() const
{
    return this->type == ETW_USER_MODE_PROVIDER;
}



BOOL EtwProvider::isSpecificKernelModeProvider(IN VirtAddr64 providerRegistrationStructAddr) const
{
    return this->type == ETW_KERNEL_MODE_PROVIDER &&
           this->providerStructAddr == providerRegistrationStructAddr;
}



BOOL EtwProvider::isSpecificUserModeProvider(IN VirtAddr64 eProcessAddr,
                                             IN VirtAddr64 providerRegistrationStructAddr) const
{
    return this->type == ETW_USER_MODE_PROVIDER &&
           this->userModeProviderAttributes.eProcessAddr == eProcessAddr &&
           this->providerStructAddr == providerRegistrationStructAddr;
}



VOID EtwProvider::injectCallOfProviderEnableCallback(MODIFY EtwProviderEnableCallbackInjector* injector,
                                                     IN GUID                     providerClassGUID,
                                                     IN EtwEnableCallbackCommand command,
                                                     IN BOOL                     isProviderClassEnabled,
                                                     IN UINT32                   levelFilter,
                                                     IN FLAG64                   matchAnyKeywordsFilter,
                                                     IN FLAG64                   matchAllKeywordsFilter)
                                                     const THROWS(RunTimeException)
{
    if (this->type == ETW_KERNEL_MODE_PROVIDER)
    {
        if (this->kernelModeProviderAttributes.providerEnableCallbackAddr != NULLADDR64)
        {
            injector->requestKernelModeInjection(this->kernelModeProviderAttributes.providerEnableCallbackAddr,
                                                 this->kernelModeProviderAttributes.providerEnableCallbackContextAddr,
                                                 providerClassGUID,
                                                 command,
                                                 isProviderClassEnabled,
                                                 levelFilter,
                                                 matchAnyKeywordsFilter,
                                                 matchAllKeywordsFilter);
        }
    }
    else if (this->type == ETW_USER_MODE_PROVIDER)
    {
        if (this->userModeProviderAttributes.providerEnableCallbackAddr != NULLADDR64)
        {
            injector->requestUserModeInjection(this->userModeProviderAttributes.pid,
                                               this->userModeProviderAttributes.providerEnableCallbackAddr,
                                               this->userModeProviderAttributes.providerEnableCallbackContextAddr,
                                               providerClassGUID,
                                               command,
                                               isProviderClassEnabled,
                                               levelFilter,
                                               matchAnyKeywordsFilter,
                                               matchAllKeywordsFilter);
        }
    }
}



VOID EtwProvider::installProviderEnableCallbackTrap(MODIFY Drakvuf*     drakvuf,
                                                    MODIFY TrapManager* trapManager,
                                                    IN const TrapCallbackProviderPtr                providerClass,
                                                    IN const FunctionArgumentRelatedTrapCallbackPtr providerEnableCallbackTrapCallback)
                                                    const THROWS(RunTimeException, TrapManagerException)
{
    if (this->type == ETW_KERNEL_MODE_PROVIDER)
    {
        if (this->kernelModeProviderAttributes.providerEnableCallbackAddr != NULLADDR64)
        {
            UINT8 callbackContextParameterNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT].getNumber();
            trapManager->registerKernelSpaceBreakpointTrap("ProviderEnableCallback",
                                                           this->kernelModeProviderAttributes.providerEnableCallbackAddr,
                                                           callbackContextParameterNumber,
                                                           this->kernelModeProviderAttributes.providerEnableCallbackContextAddr,
                                                           providerClass,
                                                           providerEnableCallbackTrapCallback,
                                                           drakvuf)
                                                           THROWS(TrapManagerException);

            LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH,
                       "Breakpoint at nt!ProviderEnableCallback installed successfully. "
                       "(CallbackAddr: 0x%016lX  CallbackContextAddr: 0x%016lX) \n",
                       this->kernelModeProviderAttributes.providerEnableCallbackAddr,
                       this->kernelModeProviderAttributes.providerEnableCallbackContextAddr);
        }
    }
    else if (this->type == ETW_USER_MODE_PROVIDER)
    {
        if (this->userModeProviderAttributes.providerEnableCallbackAddr != NULLADDR64)
        {
            UINT8 callbackContextParameterNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETW_ENABLE_CALLBACK__CALLBACK_CONTEXT].getNumber();
            trapManager->registerUserSpaceBreakpointTrap("ProviderEnableCallback",
                                                         this->userModeProviderAttributes.pid,
                                                         this->userModeProviderAttributes.providerEnableCallbackAddr,
                                                         callbackContextParameterNumber,
                                                         this->userModeProviderAttributes.providerEnableCallbackContextAddr,
                                                         providerClass,
                                                         providerEnableCallbackTrapCallback,
                                                         drakvuf)
                                                         THROWS(TrapManagerException);

            LOGF_DEBUG(VERBOSITY_2, HEAD | FLUSH,
                       "Breakpoint at ntdll!ProviderEnableCallback installed successfully. "
                       "(CallbackAddr: 0x%016lX  CallbackContextAddr: 0x%016lX  ProcessID: %d  (%s)) \n",
                       this->userModeProviderAttributes.providerEnableCallbackAddr,
                       this->userModeProviderAttributes.providerEnableCallbackContextAddr,
                       this->userModeProviderAttributes.pid,
                       this->userModeProviderAttributes.processName);
        }
    }
}



VOID EtwProvider::print(MODIFY FILE* stream, IN UINT8 indentLevel) const
{
    for (UINT8 i = 0; i < indentLevel; i++)
    {
        fprintf(stream, "    ");
    }

    switch (this->type)
    {
    case ETW_KERNEL_MODE_PROVIDER:
        fprintf(stream, "Kernel Mode Provider:   Callback = 0x%016lX   CallbackContext = 0x%016lX \n",
                this->kernelModeProviderAttributes.providerEnableCallbackAddr,
                this->kernelModeProviderAttributes.providerEnableCallbackContextAddr);
        break;
    case ETW_USER_MODE_PROVIDER:
        fprintf(stream, "User Mode Provider:     Callback = 0x%016lX   CallbackContext = 0x%016lX   Index = %d   Process = %5u  %-30s (%s) \n",
                this->userModeProviderAttributes.providerEnableCallbackAddr,
                this->userModeProviderAttributes.providerEnableCallbackContextAddr,
                this->userModeProviderAttributes.processInternalProviderIndex,
                this->userModeProviderAttributes.pid,
                this->userModeProviderAttributes.processName,
                this->userModeProviderAttributes.executablePathName);
        break;
    default:
        fprintf(stream, "Unknown Provider\n");
        break;
    }
}



VOID EtwProvider::log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
{
    switch (this->type)
    {
    case ETW_KERNEL_MODE_PROVIDER:
        LOGF(HEAD | FLUSH, "Kernel Mode Provider:   Callback = 0x%016lX   CallbackContext = 0x%016lX \n",
             this->kernelModeProviderAttributes.providerEnableCallbackAddr,
             this->kernelModeProviderAttributes.providerEnableCallbackContextAddr);
        break;
    case ETW_USER_MODE_PROVIDER:
        LOGF(HEAD | FLUSH, "User Mode Provider:     Callback = 0x%016lX   CallbackContext = 0x%016lX   Index = %d   Process = %5u  %-30s (%s) \n",
             this->userModeProviderAttributes.providerEnableCallbackAddr,
             this->userModeProviderAttributes.providerEnableCallbackContextAddr,
             this->userModeProviderAttributes.processInternalProviderIndex,
             this->userModeProviderAttributes.pid,
             this->userModeProviderAttributes.processName,
             this->userModeProviderAttributes.executablePathName);
        break;
    default:
        LOG(HEAD | FLUSH, "Unknown Provider\n");
        break;
    }
}


