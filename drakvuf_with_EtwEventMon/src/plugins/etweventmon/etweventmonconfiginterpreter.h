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



#ifndef ETWEVENTMONCONFIGINTERPRETER_H
#define ETWEVENTMONCONFIGINTERPRETER_H

#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/stringutils/stringutils.h"
#include "libhypersis/stringutils/tokenizer.h"
#include "libhypersis/guid/guid.h"
#include "libhypersis/collections/collectionsoperations.h"


#include "etweventmoninstruction.h"
#include "etweventmondatatype.h"
#include "etweventmonlabel.h"



class EtwEventMonConfigInterpreter
{
private:
    ArrayList<EtwEventMonInstruction>& program;

    ArrayList<SINT64>&        signedNumbers;         // si_VarName
    ArrayList<Set<SINT64>>&   signedNumbersSets;     // siset_VarName
    ArrayList<UINT64>&        unsignedNumbers;       // ui_VarName
    ArrayList<Set<UINT64>>&   unsignedNumbersSets;   // uiset_VarName
    ArrayList<GUID>&          guids;                 // guid_VarName
    ArrayList<Set<GUID>>&     guidsSets;             // guidset_VarName
    ArrayList<CppStr8>&       strings8;              // str8_VarName
    ArrayList<Set<CppStr8>>&  strings8Sets;          // str8set_VarName
    ArrayList<CppStr16>&      strings16;             // str16_VarName
    ArrayList<Set<CppStr16>>& strings16Sets;         // str16set_VarName
    ArrayList<FLAG64>&        flagFields;            // flags_VarName

    UINT8& initCodeStartIndex;
    UINT8& extractionCodeStartIndex;

    Map<CppStr, UINT8> labelMap;

    Map<CppStr, UINT8> signedNumberVariableMap;
    Map<CppStr, UINT8> signedNumberSetVariableMap;
    Map<CppStr, UINT8> unsignedNumberVariableMap;
    Map<CppStr, UINT8> unsignedNumberSetVariableMap;
    Map<CppStr, UINT8> guidVariableMap;
    Map<CppStr, UINT8> guidSetVariableMap;
    Map<CppStr, UINT8> string8VariableMap;
    Map<CppStr, UINT8> string8SetVariableMap;
    Map<CppStr, UINT8> string16VariableMap;
    Map<CppStr, UINT8> string16SetVariableMap;
    Map<CppStr, UINT8> flagFieldVariableMap;

    ArrayList<CppStr> currentLineTokens;

public:
    EtwEventMonConfigInterpreter(
        MODIFY ArrayList<EtwEventMonInstruction>& program,
        MODIFY ArrayList<SINT64>&        signedNumbers,
        MODIFY ArrayList<Set<SINT64>>&   signedNumbersSets,
        MODIFY ArrayList<UINT64>&        unsignedNumbers,
        MODIFY ArrayList<Set<UINT64>>&   unsignedNumbersSets,
        MODIFY ArrayList<GUID>&          guids,
        MODIFY ArrayList<Set<GUID>>&     guidsSets,
        MODIFY ArrayList<CppStr8>&       strings8,
        MODIFY ArrayList<Set<CppStr8>>&  strings8Sets,
        MODIFY ArrayList<CppStr16>&      strings16,
        MODIFY ArrayList<Set<CppStr16>>& strings16Sets,
        MODIFY ArrayList<FLAG64>&        flagFields,
        MODIFY UINT8& initCodeStartIndex,
        MODIFY UINT8& extractionCodeStartIndex
    );

public:
    VOID processConfig(IN OPT const CppStr& configFilePathName) THROWS(ConfigException);
    VOID print(MODIFY FILE* stream) const;
    VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const;

private:
    VOID interpretLabels       (MODIFY InputStream& srcCodeStream);
    VOID interpretInstructions (MODIFY InputStream& srcCodeStream) THROWS(ConfigException);


    VOID interpretLine(IN const CppStr& line) THROWS(ConfigException, ParsingException, InvalidDatatypeException);

    VOID interpretStaticVar() THROWS(ConfigException);
    VOID interpretStaticAdd() THROWS(ConfigException);

    VOID interpretDetermine() THROWS(ConfigException);
    VOID interpretChange()    THROWS(ConfigException);
    VOID interpretProvider()  THROWS(ConfigException);

    VOID interpretExtend()    THROWS(ConfigException);
    VOID interpretExtract()   THROWS(ConfigException);
    VOID interpretVMI()       THROWS(ConfigException);

    VOID interpretExtern()    THROWS(ConfigException);

    VOID interpretIf()        THROWS(ConfigException);
    VOID interpretAssign()    THROWS(ConfigException);
    VOID interpretConvert()   THROWS(ConfigException);
    VOID interpretPrint()     THROWS(ConfigException);
    VOID interpretAdd()       THROWS(ConfigException);
    VOID interpretSub()       THROWS(ConfigException);
    VOID interpretMul()       THROWS(ConfigException);
    VOID interpretDiv()       THROWS(ConfigException);
    VOID interpretMod()       THROWS(ConfigException);
    VOID interpretInsert()    THROWS(ConfigException);
    VOID interpretRemove()    THROWS(ConfigException);
    VOID interpretClear()     THROWS(ConfigException);
    VOID interpretMerge()     THROWS(ConfigException);
    VOID interpretDiff()      THROWS(ConfigException);
    VOID interpretIntersect() THROWS(ConfigException);
    VOID interpretCombine()   THROWS(ConfigException);
    VOID interpretErase()     THROWS(ConfigException);
    VOID interpretSetAll()    THROWS(ConfigException);
    VOID interpretClearAll()  THROWS(ConfigException);

    VOID interpretIfEventContextHeader()     THROWS(ConfigException);
    VOID interpretAssignEventContextHeader() THROWS(ConfigException);
    VOID interpretPrintEventContextHeader()  THROWS(ConfigException);
    VOID interpretInsertEventContextHeader() THROWS(ConfigException);
    VOID interpretRemoveEventContextHeader() THROWS(ConfigException);

    VOID interpretIfSignedNumber()      THROWS(ConfigException);
    VOID interpretIfUnsignedNumber()    THROWS(ConfigException);
    VOID interpretIfGuid()              THROWS(ConfigException);
    VOID interpretIfString8()           THROWS(ConfigException);
    VOID interpretIfString16()          THROWS(ConfigException);
    VOID interpretIfFlags()             THROWS(ConfigException);
    VOID interpretIfSignedNumberSet()   THROWS(ConfigException);
    VOID interpretIfUnsignedNumberSet() THROWS(ConfigException);
    VOID interpretIfGuidSet()           THROWS(ConfigException);
    VOID interpretIfString8Set()        THROWS(ConfigException);
    VOID interpretIfString16Set()       THROWS(ConfigException);

    VOID interpretIfHeaderCapturedCount()    THROWS(ConfigException);
    VOID interpretIfHeaderWrittenCount()     THROWS(ConfigException);
    VOID interpretIfHeaderTimestamp()        THROWS(ConfigException);
    VOID interpretIfHeaderExtractionMethod() THROWS(ConfigException);
    VOID interpretIfContextCpuID()           THROWS(ConfigException);
    VOID interpretIfContextIRQL()            THROWS(ConfigException);
    VOID interpretIfContextTID()             THROWS(ConfigException);
    VOID interpretIfContextPID()             THROWS(ConfigException);
    VOID interpretIfContextPPID()            THROWS(ConfigException);
    VOID interpretIfContextProcessName()     THROWS(ConfigException);
    VOID interpretIfContextExePathName()     THROWS(ConfigException);
    VOID interpretIfEventProviderClass()     THROWS(ConfigException);
    VOID interpretIfEventID()                THROWS(ConfigException);
    VOID interpretIfEventVersion()           THROWS(ConfigException);
    VOID interpretIfEventChannel()           THROWS(ConfigException);
    VOID interpretIfEventLevel()             THROWS(ConfigException);
    VOID interpretIfEventOpcode()            THROWS(ConfigException);
    VOID interpretIfEventTask()              THROWS(ConfigException);
    VOID interpretIfEventKeywords()          THROWS(ConfigException);


    UINT8 getInstructionIndex (IN const CppStr& token) const THROWS(ConfigException);

    UINT8 getSignedNumberIndex       (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getSignedNumbersSetIndex   (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getUnsignedNumberIndex     (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getUnsignedNumbersSetIndex (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getGuidIndex               (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getGuidsSetIndex           (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getString8Index            (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getStrings8SetIndex        (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getString16Index           (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getStrings16SetIndex       (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);
    UINT8 getFlagFieldIndex          (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR) THROWS(ConfigException);

    SINT64        getSignedNumber       (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    Set<SINT64>   getSignedNumbersSet   (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    UINT64        getUnsignedNumber     (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    Set<UINT64>   getUnsignedNumbersSet (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    GUID          getGuid               (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    Set<GUID>     getGuidsSet           (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    CppStr8       getString8            (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    Set<CppStr8>  getStrings8Set        (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    CppStr16      getString16           (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    Set<CppStr16> getStrings16Set       (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    FLAG64        getFlagField          (IN const CppStr& token, IN AllowedVariableValueTokens allowedToken = PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
};


#endif  // ETWEVENTMONCONFIGINTERPRETER_H

