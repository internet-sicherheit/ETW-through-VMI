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



#ifndef ETWEVENTMONPROCESSOR_H
#define ETWEVENTMONPROCESSOR_H

#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/stringutils/stringutils.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/datapool/datapool.h"
#include "libhypersis/collections/collectionsoperations.h"

#include "etweventmoninstruction.h"

#include "etwevent.h"

#include "activation/etwproviderclassmanager.h"
#include "eventid/etweventidbuffer.h"



class EtwEventMonProcessor
{

private:
    Drakvuf*     drakvuf;
    VmiLockGuard vmiLock;

    TrapManager* trapManager;

    BOOL  initialized;
    UINT8 initCodeStartIndex;
    UINT8 extractionCodeStartIndex;

    EtwProviderClassManager*           providerClassManager;
    EtwProviderEnableCallbackInjector* providerEnableCallbackInjector;

    TrapInfo* trapInfo;
    SINT32    pid;

    COUNT64 capturedEventCount;
    COUNT64 writtenEventCount;
    COUNT64 faultyEventCount;

    ArrayList<EtwEventMonInstruction> program;
    UINT8 programCounter;

    ArrayList<SINT64>        signedNumbers;         // si_VarName
    ArrayList<Set<SINT64>>   signedNumbersSets;     // siset_VarName
    ArrayList<UINT64>        unsignedNumbers;       // ui_VarName
    ArrayList<Set<UINT64>>   unsignedNumbersSets;   // uiset_VarName
    ArrayList<GUID>          guids;                 // guid_VarName
    ArrayList<Set<GUID>>     guidsSets;             // guidset_VarName
    ArrayList<CppStr8>       strings8;              // str8_VarName
    ArrayList<Set<CppStr8>>  strings8Sets;          // str8set_VarName
    ArrayList<CppStr16>      strings16;             // str16_VarName
    ArrayList<Set<CppStr16>> strings16Sets;         // str16set_VarName
    ArrayList<FLAG64>        flagFields;            // flags_VarName

    EtwEvent event;

    VirtAddr64 kpcrAddr;
    VirtAddr64 kprcbAddr;
    VirtAddr64 eThreadAddr;
    VirtAddr64 eProcessAddr;

    EtwEventDescriptor eventDescriptor;

    DataPool eventHeaderPool;
    DataPool eventPayloadPool;

    OPT FILE* binaryOutStream;

    OutputFormat resultPrintFormat;
    BOOL         printUnusedFields;

    BOOL noBuffering;

    OPT EtwEventIdBuffer* eventIdBuffer;

    OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap;
    BOOL                                     providerHandleZeroingProtectionWarning;


public:
    EtwEventMonProcessor(MODIFY MAN Drakvuf*     drak,
                         MODIFY MAN TrapManager* trapManager,
                         IN     OPT const CppStr& configFilePathName,
                         MODIFY MAN EtwProviderClassManager*           providerClassManager,
                         MODIFY MAN EtwProviderEnableCallbackInjector* providerEnableCallbackInjector,
                         MODIFY OPT FILE*        binaryOutStream   = nullptr,
                         IN     OPT OutputFormat resultPrintFormat = OUTPUT_DEFAULT,
                         IN     OPT BOOL         noBuffering       = true,
                         IN     OPT BOOL         printUnusedFields = false,
                         MODIFY OPT EtwEventIdBuffer* eventIdBuffer = nullptr,
                         MODIFY OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap     = nullptr,
                         IN     OPT BOOL                                 providerHandleZeroingProtectionWarning = true)
                         THROWS(ConfigException);


public:
    VOID initialize(INOUT TrapInfo* trapInformation);

    BOOL execute(INOUT TrapInfo*        trapInformation,
                 IN    ExtractionMethod extractionMethod,
                 IN    TIME64           interceptionTimestamp,
                 OUT   BOOL&            suppressInterceptedApiCall)
                 THROWS(PageFaultRequestedException);

    BOOL isInitialized() const;


private:
    UINT8 executeInstruction(IN EtwEventMonInstruction& instruction, IN UINT8 programCounter)
    THROWS(VmiException, SymbolException, ExecutionException, RunTimeException, PageFaultRequestedException);

    VOID writeEvent();


    VOID determineAll()        THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineAllViaDrak() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);


    /* Context */

    VirtAddr64 getKpcrAddr();
    VirtAddr64 getKprcbAddr();
    VirtAddr64 getEThreadAddr()  THROWS(VmiException, SymbolException);
    VirtAddr64 getEProcessAddr() THROWS(VmiException, SymbolException);

    VOID determineCpuID()           THROWS(VmiException, SymbolException);
    VOID determineIRQL()            THROWS(VmiException, SymbolException);
    VOID determineThreadID()        THROWS(VmiException, SymbolException);
    VOID determineProcessID()       THROWS(VmiException, SymbolException);
    VOID determineParentProcessID() THROWS(VmiException, SymbolException);
    VOID determineProcessName()     THROWS(VmiException, SymbolException, RunTimeException);
    VOID determineImagePathName()   THROWS(VmiException, SymbolException, RunTimeException);

    VOID determineCpuIDViaDrak();
    VOID determineIRQLViaDrak();
    VOID determineThreadIDViaDrak();
    VOID determineProcessIDViaDrak();
    VOID determineParentProcessIDViaDrak();
    VOID determineProcessNameViaDrak();
    VOID determineImagePathNameViaDrak()    THROWS(RunTimeException);


    /* Provider Class */

    VOID determineProviderClassGUID() THROWS(VmiException, SymbolException, RunTimeException);


    /* Event Descriptor */

    EtwEventDescriptor& getEventDescriptor() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);

    VOID determineEventID()       THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventVersion()  THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventChannel()  THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventLevel()    THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventOpcode()   THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventTask()     THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    VOID determineEventKeywords() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);


    /* Payload */

    VOID determinePayload() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);


    /* VMI */

    UINT32  vmiGetProcessIDByPID                    (IN const UINT32 pid)               THROWS(VmiException);
    UINT32  vmiGetProcessIDByHandle                 (IN const UINT64 processHandle)     THROWS(VmiException);
    CppStr8 vmiGetProcessNameByPID                  (IN const UINT32 pid)               THROWS(VmiException);
    CppStr8 vmiGetProcessNameByHandle               (IN const UINT64 processHandle)     THROWS(VmiException);
    CppStr8 vmiGetProcessExecutablePathNameByPID    (IN const UINT32 pid)               THROWS(VmiException);
    CppStr8 vmiGetProcessExecutablePathNameByHandle (IN const UINT64 processHandle)     THROWS(VmiException);
    CppStr8 vmiGetProcessCommandLineByPID           (IN const UINT32 pid)               THROWS(VmiException);
    CppStr8 vmiGetProcessCommandLineByHandle        (IN const UINT64 processHandle)     THROWS(VmiException);
    UINT32  vmiGetProcessUserIDByPID                (IN const UINT32 pid)               THROWS(VmiException);
    UINT32  vmiGetProcessUserIDByHandle             (IN const UINT64 processHandle)     THROWS(VmiException);
    UINT32  vmiGetProcessPPIDByPID                  (IN const UINT32 pid)               THROWS(VmiException);
    UINT32  vmiGetProcessPPIDByHandle               (IN const UINT64 processHandle)     THROWS(VmiException);

    CppStr8 vmiGetRegistryKeyPathNameByHandle       (IN const UINT64 registryKeyHandle) THROWS(VmiException);

    CppStr8 vmiGetFilePathNameByHandle              (IN const UINT64 fileHandle)        THROWS(VmiException);


    /* Provider Handle Zeroing Protection */

    VirtAddr64 getFunctionCallReturnAddr() THROWS(VmiException);


    /* Print */

    VOID printMessage(IN const CppStr8& message);
    VOID printMessage(IN const CppStr8& message, MODIFY FILE* stream);

    VOID printSignedNumber   (IN const SINT64    value, IN const CppStr8& description);
    VOID printSignedNumber   (IN const SINT64    value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printUnsignedNumber (IN const UINT64    value, IN const CppStr8& description);
    VOID printUnsignedNumber (IN const UINT64    value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printGUID           (IN const GUID&     value, IN const CppStr8& description);
    VOID printGUID           (IN const GUID&     value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printString8        (IN const CppStr8&  value, IN const CppStr8& description);
    VOID printString8        (IN const CppStr8&  value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printString16       (IN const CppStr16& value, IN const CppStr8& description);
    VOID printString16       (IN const CppStr16& value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printFlagField      (IN const FLAG64    value, IN const CppStr8& description);
    VOID printFlagField      (IN const FLAG64    value, IN const CppStr8& description, MODIFY FILE* stream);

    VOID printSignedNumberSet   (IN const Set<SINT64>&   value, IN const CppStr8& description);
    VOID printSignedNumberSet   (IN const Set<SINT64>&   value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printUnsignedNumberSet (IN const Set<UINT64>&   value, IN const CppStr8& description);
    VOID printUnsignedNumberSet (IN const Set<UINT64>&   value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printGUIDSet           (IN const Set<GUID>&     value, IN const CppStr8& description);
    VOID printGUIDSet           (IN const Set<GUID>&     value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printString8Set        (IN const Set<CppStr8>&  value, IN const CppStr8& description);
    VOID printString8Set        (IN const Set<CppStr8>&  value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printString16Set       (IN const Set<CppStr16>& value, IN const CppStr8& description);
    VOID printString16Set       (IN const Set<CppStr16>& value, IN const CppStr8& description, MODIFY FILE* stream);

    VOID printBoolean          (IN const UINT64& value, IN const CppStr8& description);
    VOID printBoolean          (IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printLevel            (IN const UINT64& value, IN const CppStr8& description);
    VOID printLevel            (IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream);
    VOID printExtractionMethod (IN const UINT64& value, IN const CppStr8& description);
    VOID printExtractionMethod (IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream);

    VOID printEvent();
    VOID printEvent(MODIFY FILE* stream);

    VOID printState();
    VOID printState(MODIFY FILE* stream);
    VOID printProgram();
    VOID printProgram(MODIFY FILE* stream);

    VOID printAllProviderClasses();
    VOID printAllProviderClasses(MODIFY FILE* stream);
    VOID printProviderClass(IN const EtwProviderClass* providerClass);
    VOID printProviderClass(IN const EtwProviderClass* providerClass, MODIFY FILE* stream);
};


#endif  // ETWEVENTMONPROCESSOR_H
