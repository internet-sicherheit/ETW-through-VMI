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



#ifndef YARAMATCH_H
#define YARAMATCH_H

#include "libhypersis/types.h"
#include "memoryregion.h"


/**
 * Enum that represents the selection of
 * YARA finding types.
 */
enum YaraFindingType
{
    YARA_FINDING_STR8,
    YARA_FINDING_STR16,
    YARA_FINDING_BINARY
};

/**
 * This function returns a string reprensation of a
 * given YaraFindingType enum value.
 *
 * @param[in]  findingType  enum that specifies the YARA finding type
 *
 * @returns  C string containing the name of the given YARA finding type
 */
inline CStr yaraFindingTypeToString(IN YaraFindingType findingType)
{
    switch (findingType)
    {
        case YARA_FINDING_STR8:
            return "STR8";
            break;
        case YARA_FINDING_STR16:
            return "STR16";
            break;
        case YARA_FINDING_BINARY:
            return "BINARY";
            break;
    }
    return "";
}



/**
 * Struct that represents YARA findings for a
 * specific search pattern (YARA string).
 * It links a list of YARA findings with the
 * corresponding YARA search patten (YARA string).
 * YARA findings are the locations inside the scan
 * target where the YARA search patterns (YARA strings)
 * (part of the rule) match.
 */
struct YaraFindings
{
    YaraSearchPattern* searchPattern;
    YaraFindingList    findings;
};



/**
 * This function creates a C++ string containing a HEX dump
 * of given binary data blob.
 * Example: "A45370AE034F0C"
 *
 * @param[in]  data  pointer to the binary data blob
 * @param[in]  size  size of the data blob in bytes
 *
 * @returns  C++ string containing the HEX dump
 */
inline CppStr getHexDump(IN const BYTE* data, IN SIZE16 size)
{
    char str[1024];
    char* writePtr = str;
    for (UINT16 i = 0; i < size && i < 511; i++)
    {
        BYTE byte = (BYTE) data[i];
        writePtr += sprintf(writePtr, "%02X", byte);
    }
    return CppStr(str);
}



/**
 * Instances of this class represent YARA matches.
 * A YARA match is a YARA rule that has matched on a YARA scan.
 * It links the matching rule, the scan target (part of scan context)
 * and the findings (part of scxan context).
 * Findings are the locations inside the scan target where
 * the YARA search patterns (YARA strings) (part of the rule)
 * match.
 */
class YaraMatch
{
private:
    UINT32 ruleIndex;
    CStr   ruleName;
    CStr   yaraFilename;

    YaraRule* rule;

    Map<UINT32, YaraFindings> findings;

public:
    YaraMatch();
    YaraMatch(IN UINT32 ruleIndex, IN YaraRule* rule, IN YaraScanContext* scanContext);

public:
    void printDebug(IN UINT16 currentProcess, IN UINT16 processCount,
                    IN UINT32 currentPid, IN const CStr currentProcessName,
                    IN const ArrayList<MemoryRegion>& memoryRegionList) const;
    void print(IN UINT16 currentProcess, IN UINT16 processCount,
               IN TIME64 scanTime, IN bool scanOnTrigger,
               IN UINT32 scannedProcessID, IN const CStr scannedProcessName,
               IN const CStr scannedProcessExecutableFilename,
               IN UINT32 scannedProcessParentPID, IN SINT64 scannedProcessUserID,
               IN const ArrayList<MemoryRegion>& scannedProcessMemoryRegionList,
               IN IGN TIME64 triggerTime, IN IGN const CStr syscallName,
               IN IGN UINT32 causingThreadID,
               IN IGN UINT32 causingProcessID, IN IGN const CStr causingProcessName,
               IN IGN const CStr causingProcessExecutableFilename,
               IN IGN UINT32 causingProcessParentPID, IN IGN SINT64 causingUserID,
               IN YaraRuleKind yaraRuleKind, const CStr yaraRulePath,
               IN OutputFormat outputFormat, IN OPT FILE* txtStream, IN OPT FILE* jsonStream,
               IN IGN bool jsonStdoutPretty, IN IGN bool jsonStreamPretty) const;
};


#endif  // YARAMATCH_H
