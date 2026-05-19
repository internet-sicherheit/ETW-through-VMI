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


#include "memoryregion.h"



/**
 * Default constructor needed to use MemoryRegion as template type in C++ std collections (list, map, set, etc.)
 */
MemoryRegion::MemoryRegion() = default;



/**
 * Constructs an new memory region instance and initializes it.
 *
 * @param[in]  drakvuf       pointer to the DRAKVUf instance
 * @param[in]  vadInfo       reference to VadInfo struct returned by DRAKVUFs VAD tree traversal for Windows guests
 *                           (from this VadInfo structure most information of this memory region instance will be
 *                           gained)
 * @param[in]  memSpaceType  enum value that specifies the type of the address space where this memory region
 *                           is a part of (Userspace, Kernelspace)
 * @param[in]  pid           PID of the process which address space contains this memory region
 */
MemoryRegion::MemoryRegion(IN Drakvuf* drakvuf, IN VadInfo& vadInfo, IN MemorySpaceType memSpaceType, IN UINT32 pid)
{
    this->memSpaceType = memSpaceType;
    this->pid          = pid;

    this->startPageNumber = vadInfo.starting_vpn;
    this->endPageNumber   = vadInfo.ending_vpn;
    this->pageCount       = this->endPageNumber - this->startPageNumber + 1;

    /* 12 bits are only correct for 4 KiB pages */
    this->startAddr = this->startPageNumber << 12;
    this->endAddr   = (this->endPageNumber + 1) << 12;
    this->size      = this->endAddr - this->startAddr;

    this->isReadable   = false;
    this->isWriteable  = false;
    this->isExecutable = false;
    this->copyOnWrite  = false;

    GuestVirtAddr64 pathFileNameAddr = vadInfo.file_name_ptr;
    if (pathFileNameAddr != NULLADDR64)
    {
        UnicodeString* unicodePathFileName = drakvuf_read_unicode_va(drakvuf, pathFileNameAddr, this->pid);
        if (unicodePathFileName != nullptr && unicodePathFileName->contents != nullptr)
        {
            /* this is only correct for 8 bit ASCII encoding, which may not always be guaranteed */
            this->pathFileName = CppStr((CHAR*) unicodePathFileName->contents);
            this->fileName = this->pathFileName.substr(this->pathFileName.rfind('\\') + 1);
        }
        else
        {
            this->pathFileName = "NA";
            this->fileName     = "NA";
        }
    }

    this->vadInfo = vadInfo;

    this->toScan = false;

    this->determineType();
}



/**
 * This private methode is called by the constructor to determine the type of the memory region.
 * The determination based on heuristic estimation and might not be correct in every case.
 */
void MemoryRegion::determineType()
{
    if (this->fileName != "")
    {
        if (this->fileName.find(".exe") != CppStr::npos ||
            this->fileName.find(".EXE") != CppStr::npos)
        {
            this->type = MEM_REGION_EXEC_IMAGE;
        }
        else if (this->fileName.find(".dll") != CppStr::npos ||
                 this->fileName.find(".DLL") != CppStr::npos)
        {
            if (this->startAddr > 0x700000000000UL)
            {
                this->type = MEM_REGION_IMAGE;
            }
            else
            {
                this->type = MEM_REGION_IMAGE_RUNTIME_LOADED;
            }
        }
        else
        {
            this->type = MEM_REGION_MAPPED_FILE;
        }
    }
    else if (this->size == 1048576)
    {
        this->type = MEM_REGION_USER_THREAD_STACK;
    }
    else
    {
        this->type = MEM_REGION_OTHER;
    }
}



/**
 * This method marks the this memory region instance to be scanned.
 */
void MemoryRegion::markToScan()
{
    this->toScan = true;
}



/**
 * This method prints a textual representation of this
 * memory region instance to a given output stream.
 *
 * @param[in]  stream  output stream to be printed into
 */
void MemoryRegion::print(IN FILE* stream) const
{
    if (this->toScan)
    {
        fprintf(stream, FMT_SCAN     "[   SCAN   ]" FMT_RESET "   ");
    }
    else
    {
        fprintf(stream, FMT_NOT_SCAN "[ SCAN NOT ]" FMT_RESET "   ");
    }
    fprintf(stream, "%016lX to %016lX   size: %12lu   %c%c%c %s   ",
            this->startAddr,
            this->endAddr,
            this->size,
            this->isReadable ? 'R' : '-',
            this->isWriteable ? 'W' : '-',
            this->isExecutable ? 'X' : '-',
            this->copyOnWrite ? "COW" : "---");

    fprintf(stream, "%s", memRegionTypeToFormattedString(this->type).c_str());

    fprintf(stream, "%s", this->fileName.c_str());

    fprintf(stream, "\n");
}



/**
 * This method returns a C++ string containing a textual representation
 * of this memory region instance.
 *
 * @returns  C++ string containing a textual representation
 *           of this memory region instance
 */
CppStr MemoryRegion::toString() const
{
    #define STRCAP 1024

    char str[STRCAP];
    UINT16 n = 0;

    if (this->toScan)
    {
        n += snprintf(str + n, STRCAP - n, FMT_SCAN     "[   SCAN   ]" FMT_RESET "   ");
    }
    else
    {
        n += snprintf(str + n, STRCAP - n, FMT_NOT_SCAN "[ SCAN NOT ]" FMT_RESET "   ");
    }
    n += snprintf(str + n, STRCAP - n, "%016lX to %016lX   size: %12lu   %c%c%c %s   ",
                  this->startAddr,
                  this->endAddr,
                  this->size,
                  this->isReadable ? 'R' : '-',
                  this->isWriteable ? 'W' : '-',
                  this->isExecutable ? 'X' : '-',
                  this->copyOnWrite ? "COW" : "---");

    n += snprintf(str + n, STRCAP - n, "%s", memRegionTypeToFormattedString(this->type).c_str());

    n += snprintf(str + n, STRCAP - n, "%s", this->fileName.c_str());

    return CppStr(str);
}
