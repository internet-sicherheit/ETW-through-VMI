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



#ifndef MEMORYREGION_H
#define MEMORYREGION_H

#include "libhypersis/types.h"

#include "colors.h"



/**
 * Escape sequences configuration for colored output
 */
#define FMT_RESET       ESC_RESET

#define FMT_STACK       ESC_FG_LIGHT_YELLOW
#define FMT_TEB         ESC_FG_LIGHT_RED
#define FMT_PEB         ESC_FG_LIGHT_RED
#define FMT_HEAP        ESC_FG_DARK_YELLOW
#define FMT_MAPPED_FILE ESC_FG_LIGHT_CYAN
#define FMT_SHARED_MEM  ESC_FG_LIGHT_MAGENTA
#define FMT_CUSTOM      ESC_FG_DARK_CYAN
#define FMT_RL_IMAGE    ESC_FG_DARK_GREEN
#define FMT_EXE         ESC_FG_LIGHT_GREEN
#define FMT_IMAGE       ESC_FG_LIGHT_GREEN
#define FMT_OTHER       ESC_FG_DARK_MAGENTA

#define FMT_SCAN        ESC_FG_LIGHT_GREEN
#define FMT_NOT_SCAN    ESC_FG_LIGHT_RED



/**
 * Enum representing the type of a memory region
 * (e.g. stack, heap, image, image.code, image.data, etc.)
 */
enum MemoryRegionType
{
    MEM_REGION_USER_THREAD_STACK,
    MEM_REGION_USER_THREAD_STACK_RESERVED,
    MEM_REGION_USER_THREAD_STACK_COMMITTED,
    MEM_REGION_USER_THREAD_STACK_GUARD,

    MEM_REGION_TEB,
    MEM_REGION_PEB,

    MEM_REGION_USER_HEAP,
    MEM_REGION_USER_HEAP_RESERVED,
    MEM_REGION_USER_HEAP_COMMITTED,

    MEM_REGION_MAPPED_FILE,

    MEM_REGION_SHARED_MEMORY,

    MEM_REGION_CUSTOM,

    MEM_REGION_IMAGE_RUNTIME_LOADED,
    MEM_REGION_IMAGE_RUNTIME_LOADED_HEADER,
    MEM_REGION_IMAGE_RUNTIME_LOADED_CODE,
    MEM_REGION_IMAGE_RUNTIME_LOADED_DATA,
    MEM_REGION_IMAGE_RUNTIME_LOADED_READ_ONLY_DATA,
    MEM_REGION_IMAGE_RUNTIME_LOADED_PDATA,
    MEM_REGION_IMAGE_RUNTIME_LOADED_DEBUG_SYMBOLS,
    MEM_REGION_IMAGE_RUNTIME_LOADED_RESOURCES,
    MEM_REGION_IMAGE_RUNTIME_LOADED_OTHER,

    MEM_REGION_EXEC_IMAGE,
    MEM_REGION_EXEC_IMAGE_HEADER,
    MEM_REGION_EXEC_IMAGE_CODE,
    MEM_REGION_EXEC_IMAGE_DATA,
    MEM_REGION_EXEC_IMAGE_READ_ONLY_DATA,
    MEM_REGION_EXEC_IMAGE_PDATA,
    MEM_REGION_EXEC_IMAGE_DEBUG_SYMBOLS,
    MEM_REGION_EXEC_IMAGE_RESOURCES,
    MEM_REGION_EXEC_IMAGE_OTHER,

    MEM_REGION_IMAGE,
    MEM_REGION_IMAGE_HEADER,
    MEM_REGION_IMAGE_CODE,
    MEM_REGION_IMAGE_DATA,
    MEM_REGION_IMAGE_READ_ONLY_DATA,
    MEM_REGION_IMAGE_PDATA,
    MEM_REGION_IMAGE_DEBUG_SYMBOLS,
    MEM_REGION_IMAGE_RESOURCES,
    MEM_REGION_IMAGE_OTHER,

    MEM_REGION_OTHER
};

/**
 * This function returns a C++ string containing a
 * describing string or a name of a given memory region
 * type.
 *
 * @param[in]  type  enum value that specifies the type
 *                   of a memory region
 *
 * @returns  C++ string containing a describing string
 *           or a name of the given memory region type.
 */
inline CppStr memRegionTypeToString(IN MemoryRegionType type)
{
    CppStrStream stream;
    switch (type)
    {
    case MEM_REGION_USER_THREAD_STACK:
        stream << "Thread Stack";
        break;
    case MEM_REGION_USER_THREAD_STACK_RESERVED:
        stream << "Thread Stack (reserved)";
        break;
    case MEM_REGION_USER_THREAD_STACK_COMMITTED:
        stream << "Thread Stack (committed)";
        break;
    case MEM_REGION_USER_THREAD_STACK_GUARD:
        stream << "Thread Stack (guard)";
        break;

    case MEM_REGION_TEB:
        stream << "TEB";
        break;

    case MEM_REGION_PEB:
        stream << "PEB";
        break;

    case MEM_REGION_USER_HEAP:
        stream << "Heap";
        break;
    case MEM_REGION_USER_HEAP_RESERVED:
        stream << "Heap (reserved)";
        break;
    case MEM_REGION_USER_HEAP_COMMITTED:
        stream << "Heap (committed)";
        break;

    case MEM_REGION_MAPPED_FILE:
        stream << "Mapped File";
        break;

    case MEM_REGION_SHARED_MEMORY:
        stream << "Shared Memory";
        break;

    case MEM_REGION_CUSTOM:
        stream << "Custom";
        break;

    case MEM_REGION_IMAGE_RUNTIME_LOADED:
        stream << "RL Image";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_HEADER:
        stream << "RL Image [HEADER]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_CODE:
        stream << "RL Image [CODE]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_DATA:
        stream << "RL Image [DATA]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_READ_ONLY_DATA:
        stream << "RL Image [RODATA]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_PDATA:
        stream << "RL Image [PDATA]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_DEBUG_SYMBOLS:
        stream << "RL Image [DEBUG]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_RESOURCES:
        stream << "RL Image [RES]";
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_OTHER:
        stream << "RL Image [OTHER]";
        break;

    case MEM_REGION_EXEC_IMAGE:
        stream << "Executable";
        break;
    case MEM_REGION_EXEC_IMAGE_HEADER:
        stream << "Executable [HEADER]";
        break;
    case MEM_REGION_EXEC_IMAGE_CODE:
        stream << "Executable [CODE]";
        break;
    case MEM_REGION_EXEC_IMAGE_DATA:
        stream << "Executable [DATA]";
        break;
    case MEM_REGION_EXEC_IMAGE_READ_ONLY_DATA:
        stream << "Executable [RODATA]";
        break;
    case MEM_REGION_EXEC_IMAGE_PDATA:
        stream << "Executable [PDATA]";
        break;
    case MEM_REGION_EXEC_IMAGE_DEBUG_SYMBOLS:
        stream << "Executable [DEBUG]";
        break;
    case MEM_REGION_EXEC_IMAGE_RESOURCES:
        stream << "Executable [RES]";
        break;
    case MEM_REGION_EXEC_IMAGE_OTHER:
        stream << "Executable [OTHER]";
        break;

    case MEM_REGION_IMAGE:
        stream << "Image";
        break;
    case MEM_REGION_IMAGE_HEADER:
        stream << "Image [HEADER]";
        break;
    case MEM_REGION_IMAGE_CODE:
        stream << "Image [CODE]";
        break;
    case MEM_REGION_IMAGE_DATA:
        stream << "Image [DATA]";
        break;
    case MEM_REGION_IMAGE_READ_ONLY_DATA:
        stream << "Image [RODATA]";
        break;
    case MEM_REGION_IMAGE_PDATA:
        stream << "Image [PDATA]";
        break;
    case MEM_REGION_IMAGE_DEBUG_SYMBOLS:
        stream << "Image [DEBUG]";
        break;
    case MEM_REGION_IMAGE_RESOURCES:
        stream << "Image [RES]";
        break;
    case MEM_REGION_IMAGE_OTHER:
        stream << "Image [OTHER]";
        break;

    case MEM_REGION_OTHER:
        stream << "Other";
        break;

    default:
        break;
    }
    return stream.str();
};

/**
 * This function returns a color formatted C++ string
 * containing a describing string or a name of a
 * given memory region type.
 *
 * @param[in]  type  enum value that specifies the type
 *                   of a memory region
 *
 * @returns  color formatted C++ string containing a
 *           describing string or a name of the given
 *           memory region type.
 */
inline CppStr memRegionTypeToFormattedString(MemoryRegionType type)
{
    CppStrStream stream;
    switch (type)
    {
    case MEM_REGION_USER_THREAD_STACK:
        stream << FMT_STACK       "Thread Stack             " FMT_RESET;
        break;
    case MEM_REGION_USER_THREAD_STACK_RESERVED:
        stream << FMT_STACK       "Thread Stack (reserved)  " FMT_RESET;
        break;
    case MEM_REGION_USER_THREAD_STACK_COMMITTED:
        stream << FMT_STACK       "Thread Stack (committed) " FMT_RESET;
        break;
    case MEM_REGION_USER_THREAD_STACK_GUARD:
        stream << FMT_STACK       "Thread Stack (guard)     " FMT_RESET;
        break;

    case MEM_REGION_TEB:
        stream << FMT_TEB         "TEB                      " FMT_RESET;
        break;

    case MEM_REGION_PEB:
        stream << FMT_PEB         "PEB                      " FMT_RESET;
        break;

    case MEM_REGION_USER_HEAP:
        stream << FMT_HEAP        "Heap                     " FMT_RESET;
        break;
    case MEM_REGION_USER_HEAP_RESERVED:
        stream << FMT_HEAP        "Heap (reserved)          " FMT_RESET;
        break;
    case MEM_REGION_USER_HEAP_COMMITTED:
        stream << FMT_HEAP        "Heap (committed)         " FMT_RESET;
        break;

    case MEM_REGION_MAPPED_FILE:
        stream << FMT_MAPPED_FILE "Mapped File              " FMT_RESET;
        break;

    case MEM_REGION_SHARED_MEMORY:
        stream << FMT_SHARED_MEM  "Shared Memory            " FMT_RESET;
        break;

    case MEM_REGION_CUSTOM:
        stream << FMT_CUSTOM      "Custom                   " FMT_RESET;
        break;

    case MEM_REGION_IMAGE_RUNTIME_LOADED:
        stream << FMT_RL_IMAGE    "RL Image                 " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_HEADER:
        stream << FMT_RL_IMAGE    "RL Image [HEADER]        " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_CODE:
        stream << FMT_RL_IMAGE    "RL Image [CODE]          " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_DATA:
        stream << FMT_RL_IMAGE    "RL Image [DATA]          " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_READ_ONLY_DATA:
        stream << FMT_RL_IMAGE    "RL Image [RODATA]        " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_PDATA:
        stream << FMT_RL_IMAGE    "RL Image [PDATA]         " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_DEBUG_SYMBOLS:
        stream << FMT_RL_IMAGE    "RL Image [DEBUG]         " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_RESOURCES:
        stream << FMT_RL_IMAGE    "RL Image [RES]           " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RUNTIME_LOADED_OTHER:
        stream << FMT_RL_IMAGE    "RL Image [OTHER]         " FMT_RESET;
        break;

    case MEM_REGION_EXEC_IMAGE:
        stream << FMT_EXE         "Executable               " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_HEADER:
        stream << FMT_EXE         "Executable [HEADER]      " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_CODE:
        stream << FMT_EXE         "Executable [CODE]        " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_DATA:
        stream << FMT_EXE         "Executable [DATA]        " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_READ_ONLY_DATA:
        stream << FMT_EXE         "Executable [RODATA]      " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_PDATA:
        stream << FMT_EXE         "Executable [PDATA]       " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_DEBUG_SYMBOLS:
        stream << FMT_EXE         "Executable [DEBUG]       " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_RESOURCES:
        stream << FMT_EXE         "Executable [RES]         " FMT_RESET;
        break;
    case MEM_REGION_EXEC_IMAGE_OTHER:
        stream << FMT_EXE         "Executable [OTHER]       " FMT_RESET;
        break;

    case MEM_REGION_IMAGE:
        stream << FMT_IMAGE       "Image                    " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_HEADER:
        stream << FMT_IMAGE       "Image [HEADER]           " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_CODE:
        stream << FMT_IMAGE       "Image [CODE]             " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_DATA:
        stream << FMT_IMAGE       "Image [DATA]             " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_READ_ONLY_DATA:
        stream << FMT_IMAGE       "Image [RODATA]           " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_PDATA:
        stream << FMT_IMAGE       "Image [PDATA]            " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_DEBUG_SYMBOLS:
        stream << FMT_IMAGE       "Image [DEBUG]            " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_RESOURCES:
        stream << FMT_IMAGE       "Image [RES]              " FMT_RESET;
        break;
    case MEM_REGION_IMAGE_OTHER:
        stream << FMT_IMAGE       "Image [OTHER]            " FMT_RESET;
        break;

    case MEM_REGION_OTHER:
        stream << FMT_OTHER       "Other                    " FMT_RESET;
        break;

    default:
        break;
    }
    return stream.str();
};



/**
 * Enum that represents the memory space type.
 * (Userspace, Kernelspace)
 */
enum MemorySpaceType
{
    MEM_KERNEL_SPACE,
    MEM_USER_SPACE
};



/**
 * Instances of this class represent memory regions inside address spaces.
 * A memory region is described by location and size inside a
 * virtual process address space.
 * Furthermore it contains information about access permissions,
 * and type.
 * The containing information of an instance of this class
 * will be gained from VAD tree node of the Windows guest os.
 * The a memory region instance of this class can be marked for
 * a YARA scan process.
 */
class MemoryRegion
{
public:
    MemoryRegionType type;

    MemorySpaceType memSpaceType;
    UINT32 pid;

    GuestPageNumber64 startPageNumber;
    GuestPageNumber64 endPageNumber;
    COUNT64 pageCount;

    GuestVirtAddr64 startAddr;
    GuestVirtAddr64 endAddr;
    SIZE64 size;

    bool isReadable;
    bool isWriteable;
    bool isExecutable;
    bool copyOnWrite;

    CppStr fileName;
    CppStr pathFileName;

    VadInfo vadInfo;

    bool toScan;

public:
    MemoryRegion();
    MemoryRegion(IN Drakvuf* drakvuf, IN VadInfo& vadInfo, IN MemorySpaceType memSpaceType, IN UINT32 pid);
private:
    void determineType();

public:
    void markToScan();
    void print(IN FILE* stream) const;
    CppStr toString() const;
};




#endif  // MEMORYREGION_H
