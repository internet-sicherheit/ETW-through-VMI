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


#ifndef SYMBOLS_H
#define SYMBOLS_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/logging/logger.h"

#include <json-c/json_util.h>




class ModuleSymbols
{
private:
    const CppStrView moduleName;
    const ModuleType moduleType;
    const Platform   modulePlatform;
    const CppStrView peFileName;

    CppStr rekallSymbolsFilePathName;

    JsonObj* symbols;

public:
    ModuleSymbols (
        IN const CppStrView& moduleName,
        IN const ModuleType  moduleType,
        IN const Platform    modulePlatform,
        IN const CppStrView& peFileName
    ) :
        moduleName(moduleName),
        moduleType(moduleType),
        modulePlatform(modulePlatform),
        peFileName(peFileName),
        rekallSymbolsFilePathName(""),
        symbols(nullptr)
    {}

    ~ModuleSymbols()
    {
        if (this->symbols != nullptr)
        {
            free(this->symbols);
            this->symbols = nullptr;
        }
    }

public:
    VOID setRekallSymbolsFile(IN const CppStr& filePathName)
    {
        this->rekallSymbolsFilePathName = filePathName;
    }

    const CppStrView& getName() const
    {
        return this->moduleName;
    }

    ModuleType getType() const
    {
        return this->moduleType;
    }

    BOOL isKernelModule() const
    {
        return this->moduleType > __MODTYPE_KERNEL_BEGIN &&
               this->moduleType < __MODTYPE_KERNEL_END;
    }

    BOOL isUserModule() const
    {
        return this->moduleType > __MODTYPE_USER_BEGIN &&
               this->moduleType < __MODTYPE_USER_END;
    }

    Platform getPlatform() const
    {
        return this->modulePlatform;
    }

    JsonObj* getSymbols() const THROWS(SymbolException)
    {
        if (this->rekallSymbolsFilePathName == "")
        {
            throw SymbolException("Could not load symbol information for specific module because "
                                  "the REKALL symbols file was not specified via CLI option.",
                                  CppStr(this->moduleName));
        }

        if (this->symbols == nullptr)
        {
            const_cast<ModuleSymbols*>(this)->symbols = json_object_from_file(this->rekallSymbolsFilePathName.c_str());
            if (this->symbols == nullptr)
            {
                LOGF_ERROR(HEAD | FLUSH, "Could not access REKALL symbols file: %s", json_util_get_last_err());
                throw SymbolException("Could not read symbol information from REKALL symbols file.",
                                      CppStr(this->moduleName));
            }
        }

        return this->symbols;
    }

    VOID freeSymbols()
    {
        if (this->symbols != nullptr)
        {
            free(this->symbols);
            this->symbols = nullptr;
        }
    }
};



inline VirtAddr64 getUserModuleAddr   (IN Drakvuf* drakvuf, IN const ModuleSymbols& userModuleSymbols, IN UINT32 pid) THROWS(VmiException);
inline VirtAddr64 getKernelModuleAddr (IN Drakvuf* drakvuf, IN const ModuleSymbols& kernelModuleSymbols)              THROWS(VmiException);



class KernelSpaceFunctionSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView functionName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    VirtAddr64 pdbAddr;
    VirtAddr64 expAddr;
    VirtAddr64 hcAddr;

    VirtAddr64 vmiAddr;

public:
    constexpr KernelSpaceFunctionSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& functionName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        functionName(functionName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset),
        pdbAddr(NULLADDR64),
        expAddr(NULLADDR64),
        hcAddr(NULLADDR64),
        vmiAddr(NULLADDR64)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of function from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->functionName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of function in PDB file.", this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->hcAddr = moduleAddr + this->hcOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            if (this->expOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of function from export entry offset, "
                                      "because the export entry offset was not determined yet or the "
                                      "export entry does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->expAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            if (this->pdbOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of function from PDB symbol offset, "
                                      "because the PDB symbol offset was not determined yet or the "
                                      "PDB symbol does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->pdbAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID determineAddrViaVMI(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->moduleSymbols.getType() == MODTYPE_KERNEL)
        {
            try
            {
                VirtAddr64 addr = drakvuf_kernel_symbol_to_va(drakvuf, CppStr(this->functionName).c_str());
                if (addr == NULLADDR64)
                {
                    throw VmiException("Could not determine the address of function of the Windows kernel (NtOsKrnl.exe).");
                }

                this->vmiAddr = addr;
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not determine the address of function of the Windows kernel (NtOsKrnl.exe) via VMI.",
                                      caughtException, this->getSymbolName());
            }
        }
        else
        {
            // FIX ME
            /*
            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            BOOL status = drakvuf_get_process_by_pid(drakvuf, SYSTEM_PROCESS, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of system process.");
            }

            VirtAddr64 addr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->functionName).c_str());
            if (addr == NULLADDR64)
            {
                throw VmiException("Could not determine the address of function from export table.");
            }

            this->expAddr = addr;
            */
            throw SymbolException("Could not determine the address of function of the kernel module, "
                                  "because image base address look up is only supported for NtOsKrnl.exe.",
                                  this->getSymbolName());
        }
    }

    OFFSET64 getOffset()    const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset()  const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of function", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr()    const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing address of function", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else
        {
            throw SymbolException("Missing PDB determined address of function", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getExpAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else
        {
            throw SymbolException("Missing export information (address) of function", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getHcAddr()  const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else
        {
            throw SymbolException("Missing hard coded address of function", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getVmiAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing vmi determined address of function", this->getSymbolName());
        }
        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->functionName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Function Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->pdbAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->pdbAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->expAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->hcOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->hcAddr;
        else
            stream << "........NA........";
        stream << "   ";

        stream << "VMI based:  ";
        stream << "VirtAddr = ";
        if (this->vmiAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->vmiAddr;
        else
            stream << "........NA........";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class UserSpaceFunctionSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView functionName;

    const CppStrView processName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    Map<UINT32, VirtAddr64> pdbAddrCache;
    Map<UINT32, VirtAddr64> expAddrCache;
    Map<UINT32, VirtAddr64> hcAddrCache;

    Map<UINT32, VirtAddr64> vmiAddrCache;

public:
    UserSpaceFunctionSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& functionName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN const CppStrView& processName = "",
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        functionName(functionName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of function from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->functionName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of function in PDB file.", this->getSymbolName());
            }
        }
    }

    OFFSET64 getOffset()    const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of function", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset()  const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of function", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr(IN Drakvuf* drakvuf, IN UINT32 processID)    THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        if (addr == NULLADDR64 && this->debugSymbolExists)
        {
            try
            {
                try
                {
                    addr = this->pdbAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64 && this->exportEntryExists)
        {
            try
            {
                try
                {
                    addr = this->expAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->hcAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->vmiAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            throw SymbolException("Missing address of function", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->pdbAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getExpAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->expAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getHcAddr(IN Drakvuf* drakvuf, IN UINT32 processID)  THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->hcAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getVmiAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->vmiAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->functionName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Function Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->hcOffset;
        else
            stream << ".NA.";
        stream << "     ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }

private:
    VirtAddr64 calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 hcAddr = NULLADDR64;

        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                hcAddr = moduleAddr + this->hcOffset;
                this->hcAddrCache[processID] = hcAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return hcAddr;
    }
    VirtAddr64 calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 expAddr = NULLADDR64;

        if (this->exportEntryExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                expAddr = moduleAddr + this->expOffset;
                this->expAddrCache[processID] = expAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return expAddr;
    }
    VirtAddr64 calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 pdbAddr = NULLADDR64;

        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                pdbAddr = moduleAddr + this->pdbOffset;
                this->pdbAddrCache[processID] = pdbAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of function from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return pdbAddr;
    }
    VirtAddr64 determineAddrViaVMI(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 vmiAddr = NULLADDR64;

        try
        {
            BOOL status = false;

            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            status = drakvuf_get_process_by_pid(drakvuf, processID, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of the given process specified by process ID.");
            }

            vmiAddr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->functionName).c_str());
            if (vmiAddr == NULLADDR64)
            {
                throw VmiException("Could not find the module or the address of function in export table of the module.");
            }

            this->vmiAddrCache[processID] = vmiAddr;
        }
        catch (const VmiException& caughtException)
        {
            throw SymbolException("Could not determine the address of function from export table.", caughtException, this->getSymbolName());
        }

        return vmiAddr;
    }
};

class KernelSpaceGlobalVariableSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView variableName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    VirtAddr64 pdbAddr;
    VirtAddr64 expAddr;
    VirtAddr64 hcAddr;

    VirtAddr64 vmiAddr;

public:
    constexpr KernelSpaceGlobalVariableSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& variableName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        variableName(variableName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset),
        pdbAddr(NULLADDR64),
        expAddr(NULLADDR64),
        hcAddr(NULLADDR64),
        vmiAddr(NULLADDR64)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of global variable from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->variableName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of global variable in PDB file.", this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->hcAddr = moduleAddr + this->hcOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            if (this->expOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of global variable from export entry offset, "
                                      "because the export entry offset was not determined yet or the "
                                      "export entry does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->expAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            if (this->pdbOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of global variable from PDB symbol offset, "
                                      "because the PDB symbol offset was not determined yet or the "
                                      "PDB symbol does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->pdbAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID determineAddrViaVMI(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->moduleSymbols.getType() == MODTYPE_KERNEL)
        {
            try
            {
                VirtAddr64 addr = drakvuf_kernel_symbol_to_va(drakvuf, CppStr(this->variableName).c_str());
                if (addr == NULLADDR64)
                {
                    throw VmiException("Could not determine the address of global variable of the Windows kernel (NtOsKrnl.exe).");
                }

                this->vmiAddr = addr;
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not determine the address of global variable of the Windows kernel (NtOsKrnl.exe) via VMI.",
                                      caughtException, this->getSymbolName());
            }
        }
        else
        {
            // FIX ME
            /*
            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            BOOL status = drakvuf_get_process_by_pid(drakvuf, SYSTEM_PROCESS, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of system process.");
            }

            VirtAddr64 addr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->functionName).c_str());
            if (addr == NULLADDR64)
            {
                throw VmiException("Could not determine the address of function from export table.");
            }

            this->expAddr = addr;
            */
            throw SymbolException("Could not determine the address of global variable of the kernel module, "
                                  "because image base address look up is only supported for NtOsKrnl.exe.",
                                  this->getSymbolName());
        }
    }

    OFFSET64 getOffset()    const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset()  const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of global variable", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr()    const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing address of global variable", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else
        {
            throw SymbolException("Missing PDB determined address of global variable", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getExpAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else
        {
            throw SymbolException("Missing export information (address) of global variable", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getHcAddr()  const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else
        {
            throw SymbolException("Missing hard coded address of global variable", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getVmiAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing VMI determined address of global variable", this->getSymbolName());
        }
        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->variableName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Global Variable Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->pdbAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->pdbAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->expAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->hcAddr;
        else
            stream << "........NA........";
        stream << "   ";

        stream << "VMI based:  ";
        stream << "VirtAddr = ";
        if (this->vmiAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->vmiAddr;
        else
            stream << "........NA........";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class UserSpaceGlobalVariableSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView variableName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    Map<UINT32, VirtAddr64> pdbAddrCache;
    Map<UINT32, VirtAddr64> expAddrCache;
    Map<UINT32, VirtAddr64> hcAddrCache;

    Map<UINT32, VirtAddr64> vmiAddrCache;

public:
    UserSpaceGlobalVariableSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& variableName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        variableName(variableName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of global variable from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->variableName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of global variable in PDB file.", this->getSymbolName());
            }
        }
    }

    OFFSET64 getOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of global variable", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of global variable", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr(IN Drakvuf* drakvuf, IN UINT32 processID)    THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        if (addr == NULLADDR64 && this->debugSymbolExists)
        {
            try
            {
                try
                {
                    addr = this->pdbAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64 && this->exportEntryExists)
        {
            try
            {
                try
                {
                    addr = this->expAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->hcAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->vmiAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            throw SymbolException("Missing address of global variable", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->pdbAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getExpAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->expAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getHcAddr(IN Drakvuf* drakvuf, IN UINT32 processID)  THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->hcAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getVmiAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->vmiAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->variableName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Global Variable Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "     ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }

private:
    VirtAddr64 calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 hcAddr = NULLADDR64;

        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                hcAddr = moduleAddr + this->hcOffset;
                this->hcAddrCache[processID] = hcAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return hcAddr;
    }
    VirtAddr64 calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 expAddr = NULLADDR64;

        if (this->exportEntryExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                expAddr = moduleAddr + this->expOffset;
                this->expAddrCache[processID] = expAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return expAddr;
    }
    VirtAddr64 calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 pdbAddr = NULLADDR64;

        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                pdbAddr = moduleAddr + this->pdbOffset;
                this->pdbAddrCache[processID] = pdbAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global variable from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return pdbAddr;
    }
    VirtAddr64 determineAddrViaVMI(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 vmiAddr = NULLADDR64;

        try
        {
            BOOL status = false;

            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            status = drakvuf_get_process_by_pid(drakvuf, processID, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of the given process specified by process ID.");
            }

            vmiAddr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->variableName).c_str());
            if (vmiAddr == NULLADDR64)
            {
                throw VmiException("Could not find the module or the address of global variable in export table of the module.");
            }

            this->vmiAddrCache[processID] = vmiAddr;
        }
        catch (const VmiException& caughtException)
        {
            throw SymbolException("Could not determine the address of global variable from export table.", caughtException, this->getSymbolName());
        }

        return vmiAddr;
    }
};

class KernelSpaceGlobalConstantSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView constantName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    VirtAddr64 pdbAddr;
    VirtAddr64 expAddr;
    VirtAddr64 hcAddr;

    VirtAddr64 vmiAddr;

public:
    constexpr KernelSpaceGlobalConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& constantName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        constantName(constantName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset),
        pdbAddr(NULLADDR64),
        expAddr(NULLADDR64),
        hcAddr(NULLADDR64),
        vmiAddr(NULLADDR64)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of global constant from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->constantName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of global constant in PDB file.", this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->hcAddr = moduleAddr + this->hcOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            if (this->expOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of global constant from export entry offset, "
                                      "because the export entry offset was not determined yet or the "
                                      "export entry does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->expAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            if (this->pdbOffset == UNDEFINED64)
            {
                throw SymbolException("Could not calculate the address of global constant from PDB symbol offset, "
                                      "because the PDB symbol offset was not determined yet or the "
                                      "PDB symbol does not exist.",
                                      this->getSymbolName());
            }

            try
            {
                VirtAddr64 moduleAddr = getKernelModuleAddr(drakvuf, this->moduleSymbols)
                                        THROWS(VmiException, SymbolException);
                this->pdbAddr = moduleAddr + this->pdbOffset;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }
    }
    VOID determineAddrViaVMI(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->moduleSymbols.getType() == MODTYPE_KERNEL)
        {
            try
            {
                VirtAddr64 addr = drakvuf_kernel_symbol_to_va(drakvuf, CppStr(this->constantName).c_str());
                if (addr == NULLADDR64)
                {
                    throw VmiException("Could not determine the address of global constant of the Windows kernel (NtOsKrnl.exe).");
                }

                this->vmiAddr = addr;
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not determine the address of global constant of the Windows kernel (NtOsKrnl.exe) via VMI.",
                                      caughtException, this->getSymbolName());
            }
        }
        else
        {
            // FIX ME
            /*
            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            BOOL status = drakvuf_get_process_by_pid(drakvuf, SYSTEM_PROCESS, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of system process.");
            }

            VirtAddr64 addr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->functionName).c_str());
            if (addr == NULLADDR64)
            {
                throw VmiException("Could not determine the address of function from export table.");
            }

            this->expAddr = addr;
            */
            throw SymbolException("Could not determine the address of global constant of the kernel module, "
                                  "because image base address look up is only supported for NtOsKrnl.exe.",
                                  this->getSymbolName());
        }
    }

    OFFSET64 getOffset()    const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset()  const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of global constant", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr()    const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing address of global constant", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->pdbAddr != NULLADDR64)
        {
            addr = this->pdbAddr;
        }
        else
        {
            throw SymbolException("Missing PDB determined address of global constant", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getExpAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->expAddr != NULLADDR64)
        {
            addr = this->expAddr;
        }
        else
        {
            throw SymbolException("Missing export information (address) of global constant", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getHcAddr()  const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->hcAddr != NULLADDR64)
        {
            addr = this->hcAddr;
        }
        else
        {
            throw SymbolException("Missing hard coded address of global constant", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getVmiAddr() const THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;
        if (this->vmiAddr != NULLADDR64)
        {
            addr = this->vmiAddr;
        }
        else
        {
            throw SymbolException("Missing VMI determined address of global constant", this->getSymbolName());
        }
        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->constantName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Global Constant Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->pdbAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->pdbAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->expAddr;
        else
            stream << "........NA........";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "VirtAddr = ";
        if (this->hcAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->hcAddr;
        else
            stream << "........NA........";
        stream << "   ";

        stream << "VMI based:  ";
        stream << "VirtAddr = ";
        if (this->vmiAddr != NULLADDR64)
            stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->vmiAddr;
        else
            stream << "........NA........";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class UserSpaceGlobalConstantSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView constantName;

    const BOOL exportEntryExists;
    const BOOL debugSymbolExists;

    OFFSET64 pdbOffset;
    OFFSET64 expOffset;
    OFFSET64 hcOffset;

    Map<UINT32, VirtAddr64> pdbAddrCache;
    Map<UINT32, VirtAddr64> expAddrCache;
    Map<UINT32, VirtAddr64> hcAddrCache;

    Map<UINT32, VirtAddr64> vmiAddrCache;

public:
    UserSpaceGlobalConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& constantName,
        IN const BOOL exportEntryExists,
        IN const BOOL debugSymbolExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        constantName(constantName),
        exportEntryExists(exportEntryExists),
        debugSymbolExists(debugSymbolExists),
        pdbOffset(UNDEFINED64),
        expOffset(UNDEFINED64),
        hcOffset(hardCodedOffset)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromExportTable(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->exportEntryExists)
        {
            throw SymbolException("Could not determine offset of global constant from export table of the module, "
                                  "because export table look up is not supported yet.", this->getSymbolName());
        }
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugSymbolExists)
        {
            BOOL status = json_get_symbol_rva(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->constantName).c_str(), &(this->pdbOffset));
            if (!status)
            {
                throw SymbolException("Could not find offset of global constant in PDB file.", this->getSymbolName());
            }
        }
    }

    OFFSET64 getOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getExpOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->expOffset != UNDEFINED64)
        {
            offset = this->expOffset;
        }
        else
        {
            throw SymbolException("Missing export information (offset) of global constant", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of global constant", this->getSymbolName());
        }
        return offset;
    }

    VirtAddr64 getAddr(IN Drakvuf* drakvuf, IN UINT32 processID)    THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        if (addr == NULLADDR64 && this->debugSymbolExists)
        {
            try
            {
                try
                {
                    addr = this->pdbAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64 && this->exportEntryExists)
        {
            try
            {
                try
                {
                    addr = this->expAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->hcAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            try
            {
                try
                {
                    addr = this->vmiAddrCache.at(processID);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
                }
            }
            catch (const SymbolException& caughtException)
            {
                LOG_WARNING_EXCEPTION(caughtException);
            }
        }

        if (addr == NULLADDR64)
        {
            throw SymbolException("Missing address of global constant", this->getSymbolName());
        }
        return addr;
    }
    VirtAddr64 getPdbAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->pdbAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getExpAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->expAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromExportEntryOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getHcAddr(IN Drakvuf* drakvuf, IN UINT32 processID)  THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->hcAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->calculateAddrFromHardCodedOffsetAndImageBaseAddr(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }
    VirtAddr64 getVmiAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 addr = NULLADDR64;

        try
        {
            addr = this->vmiAddrCache.at(processID);
        }
        catch (const OutOfRangeException& caughtException)
        {
            addr = this->determineAddrViaVMI(drakvuf, processID) THROWS(SymbolException);
        }

        return addr;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->constantName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Global Constant Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "exported:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right <<this->expOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(8) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "     ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream = stdout) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }

private:
    VirtAddr64 calculateAddrFromHardCodedOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 hcAddr = NULLADDR64;

        if (this->hcOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                hcAddr = moduleAddr + this->hcOffset;
                this->hcAddrCache[processID] = hcAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from hard coded offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return hcAddr;
    }
    VirtAddr64 calculateAddrFromExportEntryOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 expAddr = NULLADDR64;

        if (this->exportEntryExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                expAddr = moduleAddr + this->expOffset;
                this->expAddrCache[processID] = expAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from export entry offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return expAddr;
    }
    VirtAddr64 calculateAddrFromPDBSymbolOffsetAndImageBaseAddr(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 pdbAddr = NULLADDR64;

        if (this->debugSymbolExists && this->pdbOffset != UNDEFINED64)
        {
            try
            {
                VirtAddr64 moduleAddr = getUserModuleAddr(drakvuf, this->moduleSymbols, processID)
                                        THROWS(VmiException, SymbolException);
                pdbAddr = moduleAddr + this->pdbOffset;
                this->pdbAddrCache[processID] = pdbAddr;
            }
            catch (const SymbolException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
            catch (const VmiException& caughtException)
            {
                throw SymbolException("Could not calculate the address of global constant from PDB symbol offset "
                                      "and image base address, because determination of image base address failed.",
                                      caughtException, this->getSymbolName());
            }
        }

        return pdbAddr;
    }
    VirtAddr64 determineAddrViaVMI(IN Drakvuf* drakvuf, IN UINT32 processID) THROWS(SymbolException)
    {
        VirtAddr64 vmiAddr = NULLADDR64;

        try
        {
            BOOL status = false;

            VirtAddr64 eProcessAddr = NULLADDR64;
            VirtAddr64 pageTableAddr = NULLADDR64;
            status = drakvuf_get_process_by_pid(drakvuf, processID, &eProcessAddr, &pageTableAddr);
            if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
            {
                throw VmiException("Could not determine EPROCESS address of the given process specified by process ID.");
            }

            vmiAddr = drakvuf_exportsym_to_va(drakvuf, eProcessAddr, CppStr(this->moduleSymbols.getName()).c_str(), CppStr(this->constantName).c_str());
            if (vmiAddr == NULLADDR64)
            {
                throw VmiException("Could not find the module or the address of global constant in export table of the module.");
            }

            this->vmiAddrCache[processID] = vmiAddr;
        }
        catch (const VmiException& caughtException)
        {
            throw SymbolException("Could not determine the address of global constant from export table.", caughtException, this->getSymbolName());
        }

        return vmiAddr;
    }
};

class StructSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView structName;

    const BOOL debugInfoExists;

    SIZE64 pdbSize;
    SIZE64 hcSize;

public:
    constexpr StructSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const BOOL debugInfoExists,
        IN SIZE64 hardCodedSize = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        debugInfoExists(debugInfoExists),
        pdbSize(UNDEFINED64),
        hcSize(hardCodedSize)
    {};

public:
    VOID setHardCodedSize(IN SIZE64 hardCodedSize)
    {
        this->hcSize = hardCodedSize;
    }
    VOID determineSizeFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugInfoExists)
        {
            BOOL status = false;

            status = json_get_struct_size(drakvuf, this->moduleSymbols.getSymbols(), CppStr(this->structName).c_str(), &(this->pdbSize));
            if (!status)
            {
                this->pdbSize = UNDEFINED64;
                throw SymbolException("Could not find size of struct in symbol PDB file.", this->getSymbolName());
            }

            /*
            if (this->moduleSymbols.getType() == MODTYPE_KERNEL)
            {
                status = drakvuf_get_kernel_struct_size(drakvuf, CppStr(this->structName).c_str(), &(this->pdbSize));
                if (!status)
                {
                    throw SymbolException("Could not find size of struct in NtOsKrnl.pdb.", this->getSymbolName());
                }
            }
            else
            {
                throw SymbolException("Could not look up size of the struct for the symbol, because PDB look up is only supported for NtOsKrnl.pdb.", this->getSymbolName());
            }
            */
        }
    }

    SIZE64 getSize() const THROWS(SymbolException)
    {
        SIZE64 size = UNDEFINED64;
        if (this->pdbSize != UNDEFINED64)
        {
            size = this->pdbSize;
        }
        else if (this->hcSize != UNDEFINED64)
        {
            size = this->hcSize;
        }
        else
        {
            throw SymbolException("Missing size of struct", this->getSymbolName());
        }
        return size;
    }
    SIZE64 getPdbSize() const THROWS(SymbolException)
    {
        SIZE64 size = UNDEFINED64;
        if (this->pdbSize != UNDEFINED64)
        {
            size = this->pdbSize;
        }
        else
        {
            throw SymbolException("Missing PDB determined size of struct", this->getSymbolName());
        }
        return size;
    }
    SIZE64 getHcSize() const THROWS(SymbolException)
    {
        SIZE64 size = UNDEFINED64;
        if (this->hcSize != UNDEFINED64)
        {
            size =  this->hcSize;
        }
        else
        {
            throw SymbolException("Missing hard coded size of struct", this->getSymbolName());
        }
        return size;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->structName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Struct Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Size = ";
        if (this->pdbSize != UNDEFINED64)
            stream << std::setw(4) << std::right << this->pdbSize;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Size = ";
        if (this->hcSize != UNDEFINED64)
            stream << std::setw(4) << std::right << this->hcSize;
        else
            stream << ".NA.";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class StructMemberSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView structName;
    const CppStrView memberName;

    const BOOL debugInfoExists;

    OFFSET64 pdbOffset;
    OFFSET64 hcOffset;

public:
    constexpr StructMemberSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const CppStrView& memberName,
        IN const BOOL debugInfoExists,
        IN OFFSET64 hardCodedOffset = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        memberName(memberName),
        debugInfoExists(debugInfoExists),
        pdbOffset(UNDEFINED64),
        hcOffset(hardCodedOffset)
    {}

public:
    VOID setHardCodedOffset(IN OFFSET64 hardCodedOffset)
    {
        this->hcOffset = hardCodedOffset;
    }
    VOID determineOffsetFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugInfoExists)
        {
            BOOL status = false;

            status = json_get_struct_member_rva(drakvuf, this->moduleSymbols.getSymbols(),
                                                CppStr(this->structName).c_str(), CppStr(this->memberName).c_str(),
                                                &(this->pdbOffset));
            if (!status)
            {
                this->pdbOffset = UNDEFINED64;
                throw SymbolException("Could not find offset of struct member in PDB symbol file.", this->getSymbolName());
            }

            /*
            if (this->moduleSymbols.getType() == MODTYPE_KERNEL)
            {
                status = drakvuf_get_kernel_struct_member_rva(drakvuf, CppStr(this->structName).c_str(), CppStr(this->memberName).c_str(), &(this->pdbOffset));
                if (!status)
                {
                    this->pdbOffset = UNDEFINED64;
                    throw SymbolException("Could not find offset of struct member in NtOsKrnl.pdb.", this->getSymbolName());
                }
            }
            else
            {
                throw SymbolException("Could not look up offset of the struct member for the symbol, because PDB look up is only supported for NtOsKrnl.pdb.", this->getSymbolName());
            }
            */
        }
    }

    OFFSET64 getOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of struct member", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->pdbOffset != UNDEFINED64)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of struct member", this->getSymbolName());
        }
        return offset;
    }
    OFFSET64 getHcOffset() const THROWS(SymbolException)
    {
        OFFSET64 offset = UNDEFINED64;
        if (this->hcOffset != UNDEFINED64)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of struct member", this->getSymbolName());
        }
        return offset;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->structName) + CppStr(".");
        symbolName += CppStr(this->memberName);
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Struct Member Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED64)
            stream << std::setw(4) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED64)
            stream << std::setw(4) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

enum ParamRegister : ENUM8
{
    PARAM_REG_UNDEFINED,
    PARAM_REG_NOT_USED,
    PARAM_REG_RAX, PARAM_REG_RBX, PARAM_REG_RCX, PARAM_REG_RDX,
    PARAM_REG_RSI, PARAM_REG_RDI,
    PARAM_REG_RBP, PARAM_REG_RSP,
    PARAM_REG_R8,  PARAM_REG_R9,  PARAM_REG_R10, PARAM_REG_R11,
    PARAM_REG_R12, PARAM_REG_R13, PARAM_REG_R14, PARAM_REG_R15,

    __PARAM_REG_MAX
};
inline const CHAR* PARAM_REGISTER_NAMES [__PARAM_REG_MAX] = {
    [PARAM_REG_UNDEFINED] = " na",
    [PARAM_REG_NOT_USED]  = " no",
    [PARAM_REG_RAX] = "RAX", [PARAM_REG_RBX] = "RBX", [PARAM_REG_RCX] = "RCX", [PARAM_REG_RDX] = "RDX",
    [PARAM_REG_RSI] = "RSI", [PARAM_REG_RDI] = "RDI",
    [PARAM_REG_RBP] = "RBP", [PARAM_REG_RSP] = "RSP",
    [PARAM_REG_R8]  = " R8", [PARAM_REG_R9]  = " R9", [PARAM_REG_R10] = "R10", [PARAM_REG_R11] = "R11",
    [PARAM_REG_R12] = "R12", [PARAM_REG_R13] = "R13", [PARAM_REG_R14] = "R14", [PARAM_REG_R15] = "R15"
};
class FunctionParameterSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView functionName;
    const CppStrView parameterName;

    const BOOL debugInfoExists;

    UINT8 pdbNumber;
    UINT8 hcNumber;

    OFFSET16 pdbOffset;
    OFFSET16 hcOffset;

    ParamRegister pdbRegister;
    ParamRegister hcRegister;

public:
    constexpr FunctionParameterSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& functionName,
        IN const CppStrView& parameterName,
        IN const BOOL debugInfoExists,
        IN UINT8         hardCodedNumber   = UNDEFINED8,
        IN OFFSET16      hardCodedOffset   = UNDEFINED16,
        IN ParamRegister hardCodedRegister = PARAM_REG_UNDEFINED
    ) :
        moduleSymbols(moduleSymbols),
        functionName(functionName),
        parameterName(parameterName),
        debugInfoExists(debugInfoExists),
        pdbNumber(UNDEFINED8),
        hcNumber(hardCodedNumber),
        pdbOffset(UNDEFINED16),
        hcOffset(hardCodedOffset),
        pdbRegister(PARAM_REG_UNDEFINED),
        hcRegister(hardCodedRegister)
    {}

public:
    VOID setHardCodedNumberOffsetRegister(IN UINT8 hardCodedNumber, IN OFFSET16 hardCodedOffset, IN ParamRegister hardCodedRegister)
    {
        this->hcNumber   = hardCodedNumber;
        this->hcOffset   = hardCodedOffset;
        this->hcRegister = hardCodedRegister;
    }
    VOID determineNumberOffsetRegisterFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugInfoExists)
        {
            throw SymbolException("Could not look up number, register and offset of function parameter symbol, "
                                  "because look up for function parameters is not supported yet.",
                                  this->getSymbolName());
        }
    }

    UINT8 getNumber() const THROWS(SymbolException)
    {
        UINT8 number = UNDEFINED8;
        if (this->pdbNumber != UNDEFINED8)
        {
            number = this->pdbNumber;
        }
        else if (this->hcNumber != UNDEFINED8)
        {
            number = this->hcNumber;
        }
        else
        {
            throw SymbolException("Missing number of function parameter", this->getSymbolName());
        }
        return number;
    }
    UINT8 getPdbNumber() const THROWS(SymbolException)
    {
        UINT8 number = UNDEFINED8;
        if (this->pdbNumber != UNDEFINED8)
        {
            number = this->pdbNumber;
        }
        else
        {
            throw SymbolException("Missing PDB determined number of function parameter", this->getSymbolName());
        }
        return number;
    }
    UINT8 getHcNumber() const THROWS(SymbolException)
    {
        UINT8 number = UNDEFINED8;
        if (this->hcNumber != UNDEFINED8)
        {
            number =  this->hcNumber;
        }
        else
        {
            throw SymbolException("Missing hard coded number of function parameter", this->getSymbolName());
        }
        return number;
    }

    OFFSET16 getOffset() const THROWS(SymbolException)
    {
        OFFSET16 offset = UNDEFINED16;
        if (this->pdbOffset != UNDEFINED16)
        {
            offset = this->pdbOffset;
        }
        else if (this->hcOffset != UNDEFINED16)
        {
            offset = this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing offset of function parameter", this->getSymbolName());
        }
        return offset;
    }
    OFFSET16 getPdbOffset() const THROWS(SymbolException)
    {
        OFFSET16 offset = UNDEFINED16;
        if (this->pdbOffset != UNDEFINED16)
        {
            offset = this->pdbOffset;
        }
        else
        {
            throw SymbolException("Missing PDB determined offset of function parameter", this->getSymbolName());
        }
        return offset;
    }
    OFFSET16 getHcOffset() const THROWS(SymbolException)
    {
        OFFSET16 offset = UNDEFINED16;
        if (this->hcOffset != UNDEFINED16)
        {
            offset =  this->hcOffset;
        }
        else
        {
            throw SymbolException("Missing hard coded offset of function parameter", this->getSymbolName());
        }
        return offset;
    }

    ParamRegister getReg() const THROWS(SymbolException)
    {
        ParamRegister reg = PARAM_REG_UNDEFINED;
        if (this->pdbRegister != PARAM_REG_UNDEFINED)
        {
            reg = this->pdbRegister;
        }
        else if (this->hcRegister != PARAM_REG_UNDEFINED)
        {
            reg = this->hcRegister;
        }
        else
        {
            throw SymbolException("Missing register of function parameter", this->getSymbolName());
        }
        return reg;
    }
    ParamRegister getPdbReg() const THROWS(SymbolException)
    {
        ParamRegister reg = PARAM_REG_UNDEFINED;
        if (this->pdbRegister != PARAM_REG_UNDEFINED)
        {
            reg = this->pdbRegister;
        }
        else
        {
            throw SymbolException("Missing PDB determined register of function parameter", this->getSymbolName());
        }
        return reg;
    }
    ParamRegister getHcReg() const THROWS(SymbolException)
    {
        ParamRegister reg = PARAM_REG_UNDEFINED;
        if (this->hcRegister != PARAM_REG_UNDEFINED)
        {
            reg =  this->hcRegister;
        }
        else
        {
            throw SymbolException("Missing hard coded register of function parameter", this->getSymbolName());
        }
        return reg;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
        symbolName += CppStr(this->functionName) + CppStr("(..., ");
        symbolName += CppStr(this->parameterName) + CppStr(", ...)");
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Function Parameter Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";

        stream << "from PDB:  ";
        stream << "Number = ";
        if (this->pdbNumber != UNDEFINED8)
            stream << std::setw(2) << std::right << (UINT16) this->pdbNumber;
        else
            stream << "NA";
        stream << "  ";

        stream << "Offset = ";
        if (this->pdbOffset != UNDEFINED16)
            stream << std::setw(4) << std::right << this->pdbOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "Register = ";
        if (this->pdbRegister != PARAM_REG_UNDEFINED)
            stream << PARAM_REGISTER_NAMES[this->pdbRegister];
        else
            stream << ".na";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Number = ";
        if (this->hcNumber != UNDEFINED8)
            stream << std::setw(2) << std::right << (UINT16) this->hcNumber;
        else
            stream << "NA";
        stream << "  ";

        stream << "Offset = ";
        if (this->hcOffset != UNDEFINED16)
            stream << std::setw(4) << std::right << this->hcOffset;
        else
            stream << ".NA.";
        stream << "  ";

        stream << "Register = ";
        if (this->hcRegister != PARAM_REG_UNDEFINED)
            stream << PARAM_REGISTER_NAMES[this->hcRegister];
        else
            stream << ".na";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class FlagConstant
{
private:
    FLAG64 value;

public:
    constexpr FlagConstant() : value(UNDEFINED64) {}
    constexpr FlagConstant(IN FLAG64 value) : value(value) {}

public:
    BOOL test(IN FLAG64 flags)
    {
        return this->testAll(flags);
    }
    BOOL testAny(IN FLAG64 flags)
    {
        return (flags & this->value) > 0;
    }
    BOOL testAll(IN FLAG64 flags)
    {
        return (flags & this->value) == this->value;
    }
};
class FlagConstantSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView structName;
    const CppStrView memberName;
    const CppStrView typeName;
    const CppStrView constantName;

    const UINT8 bitWidth;

    const BOOL debugInfoExists;

    FLAG64 pdbValue;
    FLAG64 hcValue;

public:
    constexpr FlagConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const CppStrView& memberName,
        IN const CppStrView& typeName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN FLAG64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        memberName(memberName),
        typeName(typeName),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

    constexpr FlagConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const CppStrView& memberName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN FLAG64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        memberName(memberName),
        typeName(""),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

    constexpr FlagConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& typeName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN FLAG64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(""),
        memberName(""),
        typeName(typeName),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

public:
    VOID setHardCodedValue(IN FLAG64 hardCodedValue)
    {
        this->hcValue = hardCodedValue;
    }
    VOID determineValueFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugInfoExists)
        {
            throw SymbolException("Could not look up value of flag constant symbol, "
                                  "because PDB look up for flag constants is not supported yet.",
                                  this->getSymbolName());
        }
    }

    FlagConstant getFlagConstant() const THROWS(SymbolException)
    {
        FlagConstant flagConstant;
        if (this->pdbValue != UNDEFINED64)
        {
            flagConstant = FlagConstant(this->pdbValue);
        }
        else if (this->hcValue != UNDEFINED64)
        {
            flagConstant = FlagConstant(this->hcValue);
        }
        else
        {
            throw SymbolException("Missing value of flag constant", this->getSymbolName());
        }
        return flagConstant;
    }
    FlagConstant getPdbFlagConstant() const THROWS(SymbolException)
    {
        FlagConstant flagConstant;
        if (this->pdbValue != UNDEFINED64)
        {
            flagConstant = FlagConstant(this->pdbValue);
        }
        else
        {
            throw SymbolException("Missing PDB determined value of flag constant", this->getSymbolName());
        }
        return flagConstant;
    }
    FlagConstant getHcFlagConstant() const THROWS(SymbolException)
    {
        FlagConstant flagConstant;
        if (this->hcValue != UNDEFINED64)
        {
            flagConstant = FlagConstant(this->hcValue);
        }
        else
        {
            throw SymbolException("Missing hard coded value of flag constant", this->getSymbolName());
        }
        return flagConstant;
    }

    FLAG64 getValue() const THROWS(SymbolException)
    {
        FLAG64 value = UNDEFINED64;
        if (this->pdbValue != UNDEFINED64)
        {
            value = this->pdbValue;
        }
        else if (this->hcValue != UNDEFINED64)
        {
            value = this->hcValue;
        }
        else
        {
            throw SymbolException("Missing value of flag constant", this->getSymbolName());
        }
        return value;
    }
    FLAG64 getPdbValue() const THROWS(SymbolException)
    {
        FLAG64 value = UNDEFINED64;
        if (this->pdbValue != UNDEFINED64)
        {
            value = this->pdbValue;
        }
        else
        {
            throw SymbolException("Missing PDB determined value of flag constant", this->getSymbolName());
        }
        return value;
    }
    FLAG64 getHcValue() const THROWS(SymbolException)
    {
        FLAG64 value = UNDEFINED64;
        if (this->hcValue != UNDEFINED64)
        {
            value =  this->hcValue;
        }
        else
        {
            throw SymbolException("Missing hard coded value of flag constant", this->getSymbolName());
        }
        return value;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        if (this->structName != "" && this->typeName == "")
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->structName) + CppStr(".");
            symbolName += CppStr(this->memberName) + CppStr(" ");
            symbolName += CppStr(this->constantName);
        }
        else if (this->structName == "" && this->typeName != "")
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->typeName)   + CppStr("::");
            symbolName += CppStr(this->constantName);
        }
        else
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->structName) + CppStr(".");
            symbolName += CppStr(this->memberName) + CppStr(" ");
            symbolName += CppStr(this->typeName)   + CppStr("::");
            symbolName += CppStr(this->constantName);
        }
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Flag Constant Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";
        stream << std::setw(2) << ((int) this->bitWidth) << " " << "Bit" << "     ";

        stream << "from PDB:  ";
        stream << "Value = ";
        if (this->pdbValue != UNDEFINED64)
            stream << std::setbase(2) << std::setw(this->bitWidth) << this->pdbValue;
        else
            stream << std::setw(this->bitWidth) << "NA";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Value = ";
        if (this->hcValue != UNDEFINED64)
            stream << std::setbase(2) << std::setw(this->bitWidth) << this->hcValue;
        else
            stream << std::setw(this->bitWidth) << "NA";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};

class EnumConstantSymbol
{
private:
    const ModuleSymbols& moduleSymbols;

    const CppStrView structName;
    const CppStrView memberName;
    const CppStrView typeName;
    const CppStrView constantName;

    const UINT8 bitWidth;

    const BOOL debugInfoExists;

    ENUM64 pdbValue;
    ENUM64 hcValue;

public:
    constexpr EnumConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const CppStrView& memberName,
        IN const CppStrView& typeName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN ENUM64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        memberName(memberName),
        typeName(typeName),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

    constexpr EnumConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& structName,
        IN const CppStrView& memberName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN ENUM64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(structName),
        memberName(memberName),
        typeName(""),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

    constexpr EnumConstantSymbol (
        IN const ModuleSymbols& moduleSymbols,
        IN const CppStrView& typeName,
        IN const CppStrView& constantName,
        IN const UINT8 bitWidth,
        IN const BOOL debugInfoExists,
        IN ENUM64 hardCodedValue = UNDEFINED64
    ) :
        moduleSymbols(moduleSymbols),
        structName(""),
        memberName(""),
        typeName(typeName),
        constantName(constantName),
        bitWidth(bitWidth),
        debugInfoExists(debugInfoExists),
        pdbValue(UNDEFINED64),
        hcValue(hardCodedValue)
    {}

public:
    VOID setHardCodedValue(IN ENUM64 hardCodedValue)
    {
        this->hcValue = hardCodedValue;
    }
    VOID determineValueFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        if (this->debugInfoExists)
        {
            throw SymbolException("Could not look up value of enum constant symbol, "
                                  "because PDB look up for enum constants is not supported yet.",
                                  this->getSymbolName());
        }
    }

    ENUM64 getValue() const THROWS(SymbolException)
    {
        ENUM64 value = UNDEFINED64;
        if (this->pdbValue != UNDEFINED64)
        {
            value = this->pdbValue;
        }
        else if (this->hcValue != UNDEFINED64)
        {
            value = this->hcValue;
        }
        else
        {
            throw SymbolException("Missing value of enum constant", this->getSymbolName());
        }
        return value;
    }
    ENUM64 getPdbValue() const THROWS(SymbolException)
    {
        ENUM64 value = UNDEFINED64;
        if (this->pdbValue != UNDEFINED64)
        {
            value = this->pdbValue;
        }
        else
        {
            throw SymbolException("Missing PDB determined value of enum constant", this->getSymbolName());
        }
        return value;
    }
    ENUM64 getHcValue() const THROWS(SymbolException)
    {
        ENUM64 value = UNDEFINED64;
        if (this->hcValue != UNDEFINED64)
        {
            value =  this->hcValue;
        }
        else
        {
            throw SymbolException("Missing hard coded value of enum constant", this->getSymbolName());
        }
        return value;
    }

    CppStr getSymbolName() const
    {
        CppStr symbolName = "";
        if (this->structName != "" && this->typeName == "")
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->structName) + CppStr(".");
            symbolName += CppStr(this->memberName) + CppStr(" ");
            symbolName += CppStr(this->constantName);
        }
        else if (this->structName == "" && this->typeName != "")
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->typeName)   + CppStr("::");
            symbolName += CppStr(this->constantName);
        }
        else
        {
            symbolName += CppStr(this->moduleSymbols.getName()) + CppStr("!");
            symbolName += CppStr(this->structName) + CppStr(".");
            symbolName += CppStr(this->memberName) + CppStr(" ");
            symbolName += CppStr(this->typeName)   + CppStr("::");
            symbolName += CppStr(this->constantName);
        }
        return symbolName;
    }
    CppStr toString() const
    {
        CppStrStream stream;
        stream << std::setw(30) << std::left << "Enum Constant Symbol";
        stream << std::setw(48) << std::left << this->getSymbolName() << "   ";
        stream << std::setw(2) << ((int) this->bitWidth) << " " << "Bit" << "     ";

        stream << "from PDB:  ";
        stream << "Value = ";
        if (this->pdbValue != UNDEFINED64)
            stream << std::setw(8) << this->pdbValue;
        else
            stream << std::setw(this->bitWidth) << "NA";
        stream << "     ";

        stream << "hard coded:  ";
        stream << "Value = ";
        if (this->hcValue != UNDEFINED64)
            stream << std::setw(8) << this->hcValue;
        else
            stream << std::setw(this->bitWidth) << "NA";
        stream << "   ";

        return stream.str();
    }
    VOID print(MODIFY FILE* stream) const
    {
        fprintf(stream, "%s\n", this->toString().c_str());
    }
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
    {
        LOGF(HEAD | FLUSH, "%s\n", this->toString().c_str());
    }
};



enum ModuleSymbolsName
{
    MODULE_SYM__DUMMY_MOD,

    MODULE_SYM__NT,

    __MODULE_SYM_MAX
};

enum StructMemberSymbolName
{
    MEMBER_SYM__DUMMY_MOD__DUMMY_MEMBER,

    MEMBER_SYM__NT__EPROCESS__PEB,

    MEMBER_SYM__NT__PEB__LDR,

    MEMBER_SYM__NT__PEB_LDR_DATA__IN_LOAD_ORDER_MODULE_LIST,

    MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__BASE_DLL_NAME,
    MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__DLL_BASE,

    __MEMBER_SYM_MAX
};

class Symbols
{
public:
    static ModuleSymbols      MODULES        [__MODULE_SYM_MAX];

    static StructMemberSymbol STRUCT_MEMBERS [__MEMBER_SYM_MAX];

public:
    static VOID init(IN Drakvuf* drakvuf, IN const CppStr& ntOsKrnlSymbolsfilePathName) THROWS(SymbolException)
    {
        MODULES[MODULE_SYM__NT].setRekallSymbolsFile(ntOsKrnlSymbolsfilePathName);
        determineInfosFromPDB(drakvuf) THROWS(SymbolException);
    }
    static VOID determineInfosFromPDB(IN Drakvuf* drakvuf) THROWS(SymbolException)
    {
        for (UINT16 i = 1; i < __MEMBER_SYM_MAX; i++)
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

        for (UINT8 i = 1; i < __MODULE_SYM_MAX; i++)
        {
            MODULES[i].freeSymbols();
        }
    }
};



inline VirtAddr64 getUserModuleAddr(IN Drakvuf* drakvuf, IN const ModuleSymbols& userModuleSymbols, IN UINT32 pid) THROWS(VmiException, SymbolException)
{
    /*
    BOOL status = false;

    if (!userModuleSymbols.isUserModule())
    {
        throw VmiException("Given Symbols are not for a user module.");
    }

    printf("ProcessID: %d\n", pid);
    fflush(stdout);

    VirtAddr64 eProcessAddr = NULLADDR64;
    VirtAddr64 pageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(drakvuf, pid, &eProcessAddr, &pageTableAddr);
    if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address of the given process specified by process ID.", status, pid);
    }

    return getUserModuleAddr(drakvuf, userModuleSymbols, eProcessAddr) THROWS(VmiException);
    */

    if (!userModuleSymbols.isUserModule())
    {
        throw VmiException("Given Symbols are not for a user module.");
    }

    BOOL status = false;
    VmiStatus vmiStatus = VMI_FAILURE;

    VmiLockGuard vmiLock(drakvuf);

    /*
    VirtAddr64 moduleListAddr = NULLADDR64;
    status = drakvuf_get_module_list(drakvuf, eProcessAddr, &moduleListAddr);
    if (!status || moduleListAddr == NULLADDR64)
    {
        throw VmiException("Could not determine module list address of the given process.", status, eProcessAddr);
    }

    VirtAddr64 moduleAddr = NULLADDR64;
    status = drakvuf_get_module_base_addr(drakvuf, moduleListAddr, CppStr(userModuleSymbols.getName()).c_str(), &moduleAddr);
    if (!status || moduleAddr == NULLADDR64)
    {
        throw VmiException("Could not find requested module in module list of the process.", status, moduleListAddr);
    }
    */

    VirtAddr64 eProcessAddr  = NULLADDR64;
    VirtAddr64 pageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(drakvuf, pid, &eProcessAddr, &pageTableAddr);
    if (!status || eProcessAddr == NULLADDR64 || pageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address of the given process specified by process ID.", status);
    }

    VirtAddr64 targetModuleAddr = NULLADDR64;

    VirtAddr64 pebAddr = NULLADDR64;
    VirtAddr64 pebPointerAddr = eProcessAddr + Symbols::STRUCT_MEMBERS[MEMBER_SYM__NT__EPROCESS__PEB].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(vmiLock, pebPointerAddr, pid, &pebAddr);
    if (vmiStatus != VMI_SUCCESS || pebAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PEB address from EPROCESS.Peb", status, pebPointerAddr);
    }

    VirtAddr64 pebLoaderDataAddr = NULLADDR64;
    VirtAddr64 pebLoaderDataPointerAddr = pebAddr + Symbols::STRUCT_MEMBERS[MEMBER_SYM__NT__PEB__LDR].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(vmiLock, pebLoaderDataPointerAddr, pid, &pebLoaderDataAddr);
    if (vmiStatus != VMI_SUCCESS || pebLoaderDataAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PEB_LDR_DATA address from PEB.Ldr", status, pebLoaderDataPointerAddr);
    }

    VirtAddr64 loadedModulesListAddr = pebLoaderDataAddr + Symbols::STRUCT_MEMBERS[MEMBER_SYM__NT__PEB_LDR_DATA__IN_LOAD_ORDER_MODULE_LIST].getOffset() THROWS(SymbolException);

    // https://github.com/conix-security/zer0m0n/blob/master/src/driver/include/nt/structures/LDR_DATA_TABLE_ENTRY.h
    VirtAddr64 loadedModuleAddr = loadedModulesListAddr;
    do
    {
        VirtAddr64 baseDllNameAddr = loadedModuleAddr + Symbols::STRUCT_MEMBERS[MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__BASE_DLL_NAME].getOffset() THROWS(SymbolException);
        /* Caller must free the returned string buffer */
        UnicodeString* moduleNameBuffer = drakvuf_read_unicode_va(drakvuf, baseDllNameAddr, pid);
        if (moduleNameBuffer == nullptr)
        {
            throw VmiException("Could not determine module name from LDR_DATA_TABLE_ENTRY.BaseDllName", status, baseDllNameAddr);
        }
        BOOL foundModule = strcasecmp((const CHAR*) moduleNameBuffer->contents, (const CHAR*) CppStr(userModuleSymbols.getName()).c_str()) == 0;
        delete moduleNameBuffer;

        if (foundModule)
        {
            VirtAddr64 dllBaseAddr = NULLADDR64;
            VirtAddr64 dllBasePointerAddr = loadedModuleAddr + Symbols::STRUCT_MEMBERS[MEMBER_SYM__NT__LDR_DATA_TABLE_ENTRY__DLL_BASE].getOffset() THROWS(SymbolException);
            vmiStatus = vmi_read_addr_va(vmiLock, dllBasePointerAddr, pid, &dllBaseAddr);
            if (vmiStatus != VMI_SUCCESS || dllBaseAddr == NULLADDR64)
            {
                throw VmiException("Could not determine module base address from LDR_DATA_TABLE_ENTRY.DllBase", status, dllBasePointerAddr);
            }

            targetModuleAddr = dllBaseAddr;

            break;
        }

        // goto next module via list entry
        vmiStatus = vmi_read_addr_va(vmiLock, loadedModuleAddr, pid, &loadedModuleAddr);
        if (vmiStatus != VMI_SUCCESS || loadedModuleAddr == NULLADDR64)
        {
            throw VmiException("Could not determine next LDR_DATA_TABLE_ENTRY address from list entry LDR_DATA_TABLE_ENTRY.InLoadOrderModuleList", status, loadedModuleAddr);
        }
    }
    while (loadedModuleAddr != NULLADDR64 && loadedModuleAddr != loadedModulesListAddr);

    if (targetModuleAddr == NULLADDR64)
    {
        throw VmiException("Could not find requested module in module list of the process.", status);
    }

    return targetModuleAddr;
}

inline VirtAddr64 getKernelModuleAddr(IN Drakvuf* drakvuf, IN const ModuleSymbols& kernelModuleSymbols) THROWS(VmiException, SymbolException)
{

    if (!kernelModuleSymbols.isKernelModule())
    {
        throw VmiException("Given Symbols are not for a kernel module.");
    }

    VirtAddr64 moduleAddr = NULLADDR64;
    if (kernelModuleSymbols.getType() == MODTYPE_KERNEL)
    {
        moduleAddr = drakvuf_get_kernel_base(drakvuf);
        if (moduleAddr == NULLADDR64)
        {
            throw VmiException("Could not determine image base address of the Windows kernel (NtOsKrnl.exe).");
        }
    }
    else
    {
        throw VmiException("Could not determine image base address of kernel module, "
                           "because image base address look up is only supported for NtOsKrnl.exe.");
    }

    return moduleAddr;
}


#endif  // SYMBOLS_H

