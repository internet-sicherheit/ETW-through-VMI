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
 * HypErSIS DRAKVUF is a fork of the origin DRAKVUF VMI solution
 * by Tamas K Lengyel (github.com/tklengyel/drakvuf)
 */



#ifndef TYPES_H
#define TYPES_H


#include "plugins/plugins_ex.h"

#include <yara.h>

#include <cwchar>
#include <string>
#include <sstream>
#include <fstream>
#include <iostream>
#include <codecvt>
#include <locale>
#include <vector>
#include <list>
#include <set>
#include <regex>

typedef void VOID;

typedef bool BOOL;

typedef uint8_t  BOOL8;
typedef uint16_t BOOL16;
typedef uint32_t BOOL32;
typedef uint64_t BOOL64;

typedef uint8_t BYTE;

typedef uint8_t  UINT8;     // PRIu8    PRIx8   PRIX8   PRIo8
typedef int8_t   SINT8;     // PRId8    PRIx8   PRIX8   PRIo8
typedef uint16_t UINT16;    // PRIu16   PRIx16  PRIX16  PRIo16
typedef int16_t  SINT16;    // PRId16   PRIx16  PRIX16  PRIo16
typedef uint32_t UINT32;    // PRIu32   PRIx32  PRIX32  PRIo32
typedef int32_t  SINT32;    // PRId32   PRIx32  PRIX32  PRIo32
typedef uint64_t UINT64;    // PRIu64   PRIx64  PRIX64  PRIo64
typedef int64_t  SINT64;    // PRId64   PRIx64  PRIX64  PRIo64

typedef uint8_t  SIZE8;
typedef uint8_t  OFFSET8;
typedef uint8_t  COUNT8;
typedef uint8_t  LENGTH8;
typedef uint16_t SIZE16;
typedef uint16_t OFFSET16;
typedef uint16_t COUNT16;
typedef uint16_t LENGTH16;
typedef uint32_t SIZE32;
typedef uint32_t OFFSET32;
typedef uint32_t COUNT32;
typedef uint32_t LENGTH32;
typedef size_t   SIZE64;
typedef size_t   OFFSET64;
typedef size_t   COUNT64;
typedef size_t   LENGTH64;

enum BitWidth {BITWIDTH_8, BITWIDTH_16, BITWIDTH_32, BITWIDTH_64};

typedef uint64_t TIME64;

typedef int STATUS;

constexpr const STATUS STATUS_UNDEFINED = -1;

typedef uint8_t  VAL8;
typedef uint16_t VAL16;
typedef uint32_t VAL32;
typedef uint64_t VAL64;

typedef uint8_t  ENUM8;
typedef uint16_t ENUM16;
typedef uint32_t ENUM32;
typedef uint64_t ENUM64;

typedef uint8_t  FLAG8;
typedef uint16_t FLAG16;
typedef uint32_t FLAG32;
typedef uint64_t FLAG64;

typedef uint8_t  PAD8;
typedef uint16_t PAD16;
typedef uint32_t PAD32;
typedef uint64_t PAD64;

constexpr const UINT8  UNDEFINED8  = 0xFF;
constexpr const UINT16 UNDEFINED16 = 0xFFFF;
constexpr const UINT32 UNDEFINED32 = 0xFFFF'FFFF;
constexpr const UINT64 UNDEFINED64 = 0xFFFF'FFFF'FFFF'FFFF;


typedef float  FLOAT32;
typedef double FLOAT64;


typedef char     CHAR;      //  'x'     // %c
typedef wchar_t  WCHAR;     // L'x'     // %lc
typedef char     CHAR8;     //  'x'     // %c
typedef char16_t CHAR16;    // u'x'     // < not supported >
typedef char32_t CHAR32;    // U'x'     // < not supported >

typedef const CHAR*   CStr;       //  "abc"   // %s
typedef const WCHAR*  CWStr;      // L"abc"   // %ls
typedef const CHAR8*  CStr8;      //  "abc"   // %s
typedef const CHAR16* CStr16;     // u"abc"   // < not supported >
typedef const CHAR32* CStr32;     // U"abc"   // < not supported >

inline LENGTH64 strLen   (const CHAR*   strarg) {const CHAR*   str = strarg; for(; *str; ++str){} return str - strarg;}
inline LENGTH64 wstrLen  (const WCHAR*  strarg) {const WCHAR*  str = strarg; for(; *str; ++str){} return str - strarg;}
inline LENGTH64 str8Len  (const CHAR8*  strarg) {const CHAR8*  str = strarg; for(; *str; ++str){} return str - strarg;}
inline LENGTH64 str16Len (const CHAR16* strarg) {const CHAR16* str = strarg; for(; *str; ++str){} return str - strarg;}
inline LENGTH64 str32Len (const CHAR32* strarg) {const CHAR32* str = strarg; for(; *str; ++str){} return str - strarg;}

inline LENGTH64 strLenSafe   (const CHAR*   strarg, LENGTH64 maxlen) {const CHAR*   str = strarg; for(; *str && (LENGTH64)(str - strarg) < maxlen; ++str){} return str - strarg;}
inline LENGTH64 wstrLenSafe  (const WCHAR*  strarg, LENGTH64 maxlen) {const WCHAR*  str = strarg; for(; *str && (LENGTH64)(str - strarg) < maxlen; ++str){} return str - strarg;}
inline LENGTH64 str8LenSafe  (const CHAR8*  strarg, LENGTH64 maxlen) {const CHAR8*  str = strarg; for(; *str && (LENGTH64)(str - strarg) < maxlen; ++str){} return str - strarg;}
inline LENGTH64 str16LenSafe (const CHAR16* strarg, LENGTH64 maxlen) {const CHAR16* str = strarg; for(; *str && (LENGTH64)(str - strarg) < maxlen; ++str){} return str - strarg;}
inline LENGTH64 str32LenSafe (const CHAR32* strarg, LENGTH64 maxlen) {const CHAR32* str = strarg; for(; *str && (LENGTH64)(str - strarg) < maxlen; ++str){} return str - strarg;}

inline CStr   CSTR   (const CHAR*   str) {LENGTH64 len = strLen(str);   CHAR*   buf = new CHAR   [len + 1]; memcpy(buf, str, len + 1); return buf;}
inline CWStr  CWSTR  (const WCHAR*  str) {LENGTH64 len = wstrLen(str);  WCHAR*  buf = new WCHAR  [len + 1]; memcpy(buf, str, len + 1); return buf;}
inline CStr8  CSTR8  (const CHAR8*  str) {LENGTH64 len = str8Len(str);  CHAR8*  buf = new CHAR8  [len + 1]; memcpy(buf, str, len + 1); return buf;}
inline CStr16 CSTR16 (const CHAR16* str) {LENGTH64 len = str16Len(str); CHAR16* buf = new CHAR16 [len + 1]; memcpy(buf, str, len + 1); return buf;}
inline CStr32 CSTR32 (const CHAR32* str) {LENGTH64 len = str32Len(str); CHAR32* buf = new CHAR32 [len + 1]; memcpy(buf, str, len + 1); return buf;}

typedef std::string               CppStr;
typedef std::wstring              CppWStr;
typedef std::basic_string<CHAR8>  CppStr8;
typedef std::basic_string<CHAR16> CppStr16;
typedef std::basic_string<CHAR32> CppStr32;

typedef std::string_view               CppStrView;
typedef std::wstring_view              CppWStrView;
typedef std::basic_string_view<CHAR8>  CppStr8View;
typedef std::basic_string_view<CHAR16> CppStr16View;
typedef std::basic_string_view<CHAR32> CppStr32View;

typedef std::stringstream               CppStrStream;
typedef std::wstringstream              CppWStrStream;
typedef std::basic_stringstream<CHAR8>  CppStr8Stream;
typedef std::basic_stringstream<CHAR16> CppStr16Stream;
typedef std::basic_stringstream<CHAR32> CppStr32Stream;

typedef std::istringstream               InputCppStrStream;
typedef std::wistringstream              InputCppWStrStream;
typedef std::basic_istringstream<CHAR8>  InputCppStr8Stream;
typedef std::basic_istringstream<CHAR16> InputCppStr16Stream;
typedef std::basic_istringstream<CHAR32> InputCppStr32Stream;
typedef std::ostringstream               OutputCppStrStream;
typedef std::wostringstream              OutputCppWStrStream;
typedef std::basic_ostringstream<CHAR8>  OutputCppStr8Stream;
typedef std::basic_ostringstream<CHAR16> OutputCppStr16Stream;
typedef std::basic_ostringstream<CHAR32> OutputCppStr32Stream;

typedef std::ifstream InputFileStream;
typedef std::ofstream OutputFileStream;
typedef std::istream  InputStream;
typedef std::ostream  OutputStream;

typedef std::wstring_convert<std::codecvt_utf8<CHAR8>,  CHAR8>  CppStr8Converter;
typedef std::wstring_convert<std::codecvt_utf8<CHAR16>, CHAR16> CppStr16Converter;
typedef std::wstring_convert<std::codecvt_utf8<CHAR32>, CHAR32> CppStr32Converter;


typedef unicode_string_t UnicodeString;

constexpr const size_t NPOS = -1;


template <class T1, class T2> using PAIR = std::pair<T1, T2>;
template <class T1, class T2> using Pair = std::pair<T1, T2>;

template <class T, SIZE32 N> using ARRAY = std::array<T, N>;
template <class T, SIZE32 N> using Array = std::array<T, N>;

template <class T> using ARRAYLIST = std::vector<T>;
template <class T> using ArrayList = std::vector<T>;

template <class T> using LINKEDLIST = std::list<T>;
template <class T> using LinkedList = std::list<T>;

template <class T> using SET = std::set<T>;
template <class T> using Set = std::set<T>;
template <class T, class C> using SortedList = std::set<T, C>;

template <class K, class V> using MAP = std::map<K, V>;
template <class K, class V> using Map = std::map<K, V>;

template <class T> using UPTR = std::unique_ptr<T>;
template <class T> using SPTR = std::shared_ptr<T>;


typedef std::__cxx11::regex RegEx;


#define IN
#define OUT
#define INOUT
#define MODIFY
#define OPT     // optional
#define MAN     // mandatory
#define IGN     // ignore

#define THROWS(...)

typedef STATUS         EXCEPTION;
typedef std::exception Exception;

#define STATUS_SUCCESSFUL  0
#define STATUS_FAILURE    -1

typedef std::invalid_argument InvalidArgException;
typedef std::out_of_range     OutOfRangeException;
typedef std::runtime_error    RunTimeException;

struct BREAK_EXCEPTION {BYTE nothing;};

#define PASS

#define BREAK_TRY_BLOCK throw BREAK_EXCEPTION();
#define BREAKABLE_TRY_BLOCK catch (const BREAK_EXCEPTION){PASS}

struct PageFaultRequestedException {BYTE nothing;};


using SyscallHook = libhook::SyscallHook;
enum Lock {UNLOCKED, LOCKED};

typedef pluginex            PluginEx;
typedef drakvuf             Drakvuf;
typedef output_format_t     OutputFormat;
typedef drakvuf_trap_t      TrapConfig;
typedef event_response_t    EventResponse;
typedef drakvuf_trap_info_t TrapInfo;
typedef x86_registers_t     X86Registers;
typedef mmvad_info_t        VadInfo;
typedef access_context_t    AccessContext;

typedef vmi_lock_guard VmiLockGuard;
typedef status_t VmiStatus;

typedef addr_t PhyAddr64;
typedef addr_t VirtAddr64;
typedef addr_t RelVirtAddr64;
typedef addr_t Addr64;

typedef addr_t GuestPageNumber64;
typedef addr_t HostPageNumber64;
typedef addr_t GuestPageFrameNumber64;
typedef addr_t HostPageFrameNumber64;

typedef addr_t GuestPhyAddr64;
typedef addr_t GuestVirtAddr64;
typedef addr_t GuestRelVirtAddr64;
typedef addr_t HostPhyAddr64;
typedef addr_t HostVirtAddr64;
typedef addr_t HostRelVirtAddr64;

inline BOOL isWin64UserSpaceAddress(VirtAddr64 addr)
{
    return addr <= 0x0000'7FFF'FFFF'FFFFUL;
}
inline BOOL isWin64KernelSpaceAddress(VirtAddr64 addr)
{
    return addr >= 0xFFFF'0800'0000'0000UL;
}
inline BOOL isValidWin64Address(VirtAddr64 addr)
{
    return (addr <= 0x0000'07FF'FFFF'FFFFUL) ||
           (addr >= 0xFFFF'0800'0000'0000UL);
}

enum CpuArch {CPUARCH_X86, CPUARCH_IA32, CPUARCH_X64, CPUARCH_X86_64, CPUARCH_AMD64};
enum Platform {PLATFORM_WIN_X86_32BIT, PLATFORM_WIN_X86_64BIT};

enum ModuleType {
    MODTYPE_UNKNOWN,

    __MODTYPE_KERNEL_BEGIN,
    MODTYPE_KERNEL,
    MODTYPE_KERNEL_COMPONENT,
    MODTYPE_KERNEL_MODULE,
    MODTYPE_KERNEL_DRIVER,
    __MODTYPE_KERNEL_END,

    __MODTYPE_USER_BEGIN,
    MODTYPE_USER_MODE_EXE,
    MODTYPE_USER_MODE_DLL,
    __MODTYPE_USER_END
};

// from: http://wiki.osdev.org/Exceptions
//
// x86 IA32 AMD64 Page Fault Exception Error Codes
//
// P 	 0 	0x0000'0001  Present 	                When set, the page fault was caused by a page-protection violation. When not set, it was caused by a non-present page.
// W  	 1 	0x0000'0002  Write 	                    When set, the page fault was caused by a write access. When not set, it was caused by a read access.
// U 	 2 	0x0000'0004  User 	                    When set, the page fault was caused while CPL = 3. This does not necessarily mean that the page fault was a privilege violation.
// R 	 3 	0x0000'0008  Reserved write 	        When set, one or more page directory entries contain reserved bits which are set to 1. This only applies when the PSE or PAE flags in CR4 are set to 1.
// I 	 4 	0x0000'0010  Instruction Fetch 	        When set, the page fault was caused by an instruction fetch. This only applies when the No-Execute bit is supported and enabled.
// PK 	 5 	0x0000'0020  Protection key 	        When set, the page fault was caused by a protection-key violation. The PKRU register (for user-mode accesses) or PKRS MSR (for supervisor-mode accesses) specifies the protection key rights.
// SS 	 6 	0x0000'0040  Shadow stack 	            When set, the page fault was caused by a shadow stack access.
// SGX 	15 	0x0000'8000  Software Guard Extensions 	When set, the fault was due to an SGX violation. The fault is unrelated to ordinary paging.

#define PAGE_FAULT_ERROR_BIT_NONE                       0x0000'0000
#define PAGE_FAULT_ERROR_BIT_PRESENT                    0x0000'0001
#define PAGE_FAULT_ERROR_BIT_WRITE                      0x0000'0002
#define PAGE_FAULT_ERROR_BIT_USER                       0x0000'0004
#define PAGE_FAULT_ERROR_BIT_RESERVED_WRITE             0x0000'0008
#define PAGE_FAULT_ERROR_BIT_INSTRUCTION_FETCH          0x0000'0010
#define PAGE_FAULT_ERROR_BIT_PROTECTION_KEY             0x0000'0020
#define PAGE_FAULT_ERROR_BIT_SHADOW_STACK               0x0000'0040
#define PAGE_FAULT_ERROR_BIT_SOFTWARE_GUARD_EXTENSION   0x0000'8000

#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_READ           (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_USER)
#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_WRITE          (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_USER | PAGE_FAULT_ERROR_BIT_WRITE)
#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_EXECUTE        (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_USER | PAGE_FAULT_ERROR_BIT_INSTRUCTION_FETCH)
#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_KM_READ           (PAGE_FAULT_ERROR_BIT_NONE)
#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_KM_WRITE          (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_WRITE)
#define PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_KM_EXECUTE        (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_INSTRUCTION_FETCH)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_UM_READ       (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT | PAGE_FAULT_ERROR_BIT_USER)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_UM_WRITE      (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT | PAGE_FAULT_ERROR_BIT_USER)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_UM_EXECUTE    (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT | PAGE_FAULT_ERROR_BIT_USER)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_KM_READ       (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_KM_WRITE      (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT | PAGE_FAULT_ERROR_BIT_WRITE)
#define PAGE_FAULT_CAUSE__PROTECTION_VIOLATION_WHILE_KM_EXECUTE    (PAGE_FAULT_ERROR_BIT_NONE | PAGE_FAULT_ERROR_BIT_PRESENT | PAGE_FAULT_ERROR_BIT_INSTRUCTION_FETCH)

typedef json_object JsonObj;
typedef int JsonOutputFlags;

enum YaraRuleKind {
    YARA_SINGLE_RULE,
    YARA_RULESET,
    YARA_AUTOMATON
};

typedef YR_RULES        YaraAutomaton;
typedef YR_SCANNER      YaraProcessor;
typedef YR_COMPILER     YaraCompiler;

typedef YR_MEMORY_BLOCK_ITERATOR YaraMemoryBlockIterator;
typedef YR_MEMORY_BLOCK          YaraMemoryBlockDescriptor;

typedef YR_SCAN_CONTEXT  YaraScanContext;
typedef YR_RULE          YaraRule;
typedef YR_STRING        YaraSearchPattern;
typedef YR_MODULE_IMPORT YaraModuleImport;
typedef YR_MATCHES       YaraFindingList;
typedef YR_MATCH         YaraFinding;


#define SYSTEM_PROCESS 0

constexpr const addr_t NULLADDR64 = 0;


template <typename T>
class BOX
{
private:
    T obj;
public:
    BOX(IN T obj) : obj(obj) {}
    T* addr() {return &obj;}
    T& ref() {return obj;}
};


#endif  // TYPES_H

