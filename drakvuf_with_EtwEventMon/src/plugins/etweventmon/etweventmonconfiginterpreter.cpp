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


#include "etweventmonconfiginterpreter.h"

#include "libhypersis/collections/collectionsoperations.h"



EtwEventMonConfigInterpreter::EtwEventMonConfigInterpreter(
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
)
:
    program(program),
    signedNumbers(signedNumbers),
    signedNumbersSets(signedNumbersSets),
    unsignedNumbers(unsignedNumbers),
    unsignedNumbersSets(unsignedNumbersSets),
    guids(guids),
    guidsSets(guidsSets),
    strings8(strings8),
    strings8Sets(strings8Sets),
    strings16(strings16),
    strings16Sets(strings16Sets),
    flagFields(flagFields),
    initCodeStartIndex(initCodeStartIndex),
    extractionCodeStartIndex(extractionCodeStartIndex)
{}


VOID EtwEventMonConfigInterpreter::processConfig(IN OPT const CppStr& configFilePathName) THROWS(ConfigException)
{
    if (configFilePathName.empty())
    {
        InputCppStrStream configStringStream("DETERMINE_ALL_AND_WRITE_EVENT USE_DRAKVUF\n");

        this->interpretInstructions(configStringStream);

        this->initCodeStartIndex       = UNDEFINED8;
        this->extractionCodeStartIndex = 1;
    }
    else
    {
        InputFileStream configFileStream(configFilePathName);

        if (!(configFileStream.is_open()))
        {
            throw ConfigException("Could not open config file! "
                                  "Does the file exists? "
                                  "Is the file path name correct? "
                                  "Are file permissions configured correct?");
        }

        this->interpretLabels(configFileStream);

        configFileStream.clear();
        configFileStream.seekg(0);

        this->interpretInstructions(configFileStream) THROWS(ConfigException);

        configFileStream.close();

        if (contains(this->labelMap, CppStr("init")))
        {
            this->initCodeStartIndex = this->labelMap.at("init");
        }
        else
        {
            this->initCodeStartIndex = UNDEFINED8;
        }

        if (contains(this->labelMap, CppStr("on_event")))
        {
            this->extractionCodeStartIndex = this->labelMap.at("on_event");
        }
        else
        {
            this->extractionCodeStartIndex = 1;
        }
    }
}
VOID EtwEventMonConfigInterpreter::print(MODIFY FILE* stream) const
{
    COUNT8 count;

    fprintf(stream, "[EtwEventMon] \n");
    fprintf(stream, "\n");
    fprintf(stream, "Program:\n");
    count = 0;
    for (const EtwEventMonInstruction& instruction : this->program)
    {
        for (Map<CppStr, UINT8>::const_iterator iter = this->labelMap.begin();
             iter != this->labelMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "   .%s: \n", iter->first.c_str());
            }
        }
        fprintf(stream, "   %03d  ", count);
        instruction.print(stream);
        count++;
    }

    fprintf(stream, "\n");

    if (!(this->signedNumbers.empty()))
        fprintf(stream, "Signed Number Variables:\n");
    count = 0;
    for (SINT64 var : this->signedNumbers)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberVariableMap.begin();
             iter != this->signedNumberVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->signedNumbersSets.empty()))
        fprintf(stream, "Signed Number Set Variables:\n");
    count = 0;
    for (Set<SINT64>& var : this->signedNumbersSets)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberSetVariableMap.begin();
             iter != this->signedNumberSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (SINT_SET)\n", signedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->unsignedNumbers.empty()))
        fprintf(stream, "Unsigned Number Variables:\n");
    count = 0;
    for (UINT64 var : this->unsignedNumbers)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberVariableMap.begin();
             iter != this->unsignedNumberVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->unsignedNumbersSets.empty()))
        fprintf(stream, "Unsigned Number Set Variables:\n");
    count = 0;
    for (const Set<UINT64>& var : this->unsignedNumbersSets)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberSetVariableMap.begin();
             iter != this->unsignedNumberSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->guids.empty()))
        fprintf(stream, "GUID Variables:\n");
    count = 0;
    for (const GUID& var : this->guids)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->guidVariableMap.begin();
             iter != this->guidVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (GUID)\n", guidToCppStr(var).c_str());
        count++;
    }

    if (!(this->guidsSets.empty()))
        fprintf(stream, "GUID Set Variables:\n");
    count = 0;
    for (const Set<GUID>& var : this->guidsSets)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->guidSetVariableMap.begin();
             iter != this->guidSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (GUID_SET)\n", guidSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8.empty()))
        fprintf(stream, "String8 Variables:\n");
    count = 0;
    for (const CppStr8& var : this->strings8)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string8VariableMap.begin();
             iter != this->string8VariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (STR8)\n", string8ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8Sets.empty()))
        fprintf(stream, "String8 Set Variables:\n");
    count = 0;
    for (const Set<CppStr8>& var : this->strings8Sets)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string8SetVariableMap.begin();
             iter != this->string8SetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (STR8_SET)\n", string8SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16.empty()))
        fprintf(stream, "String16 Variables:\n");
    count = 0;
    for (const CppStr16& var : this->strings16)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string16VariableMap.begin();
             iter != this->string16VariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (STR16)\n", string16ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16Sets.empty()))
        fprintf(stream, "String16 Set Variables:\n");
    count = 0;
    for (const Set<CppStr16>& var : this->strings16Sets)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string16SetVariableMap.begin();
             iter != this->string16SetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  (STR16_SET)\n", string16SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->flagFields.empty()))
        fprintf(stream, "Flag Field Variables:\n");
    count = 0;
    for (FLAG64 var : this->flagFields)
    {
        fprintf(stream, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->flagFieldVariableMap.begin();
             iter != this->flagFieldVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                fprintf(stream, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        fprintf(stream, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(var).c_str(), var);
        count++;
    }

    fprintf(stream, "\n");

    if (!(this->labelMap.empty()))
        fprintf(stream, "Labels:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->labelMap.begin();
         iter != this->labelMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    fprintf(stream, "\n");

    if (!(this->signedNumberVariableMap.empty()))
        fprintf(stream, "Signed Number Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberVariableMap.begin();
         iter != this->signedNumberVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->signedNumberSetVariableMap.empty()))
        fprintf(stream, "Signed Number Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberSetVariableMap.begin();
         iter != this->signedNumberSetVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->unsignedNumberVariableMap.empty()))
        fprintf(stream, "Unsigned Number Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberVariableMap.begin();
         iter != this->unsignedNumberVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->unsignedNumberSetVariableMap.empty()))
        fprintf(stream, "Unsigned Number Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberSetVariableMap.begin();
         iter != this->unsignedNumberSetVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->guidVariableMap.empty()))
        fprintf(stream, "GUID Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->guidVariableMap.begin();
         iter != this->guidVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->guidSetVariableMap.empty()))
        fprintf(stream, "GUID Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->guidSetVariableMap.begin();
         iter != this->guidSetVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string8VariableMap.empty()))
        fprintf(stream, "String8 Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string8VariableMap.begin();
         iter != this->string8VariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string8SetVariableMap.empty()))
        fprintf(stream, "String8 Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string8SetVariableMap.begin();
         iter != this->string8SetVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string16VariableMap.empty()))
        fprintf(stream, "String16 Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string16VariableMap.begin();
         iter != this->string16VariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string16SetVariableMap.empty()))
        fprintf(stream, "String16 Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string16SetVariableMap.begin();
         iter != this->string16SetVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->flagFieldVariableMap.empty()))
        fprintf(stream, "Flag Field Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->flagFieldVariableMap.begin();
         iter != this->flagFieldVariableMap.end();
         iter++)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    fprintf(stream, "\n\n");
}
VOID EtwEventMonConfigInterpreter::log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel) const
{
    COUNT8 count;

    LOG(NONE, "\n");
    LOG(HEAD, "Program:\n");
    count = 0;
    for (const EtwEventMonInstruction& instruction : this->program)
    {
        for (Map<CppStr, UINT8>::const_iterator iter = this->labelMap.begin();
             iter != this->labelMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(NONE, "   .%s: \n", iter->first.c_str());
            }
        }
        LOGF(NONE, "   %03d  %s\n", count, instruction.toCppStr().c_str());
        count++;
    }

    LOG(NONE, "\n");

    if (!(this->signedNumbers.empty()))
        LOG(NONE, "Signed Number Variables:\n");
    count = 0;
    for (SINT64 var : this->signedNumbers)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberVariableMap.begin();
             iter != this->signedNumberVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->signedNumbersSets.empty()))
        LOG(NONE, "Signed Number Set Variables:\n");
    count = 0;
    for (Set<SINT64>& var : this->signedNumbersSets)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberSetVariableMap.begin();
             iter != this->signedNumberSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (SINT_SET)\n", signedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->unsignedNumbers.empty()))
        LOG(NONE, "Unsigned Number Variables:\n");
    count = 0;
    for (UINT64 var : this->unsignedNumbers)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberVariableMap.begin();
             iter != this->unsignedNumberVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->unsignedNumbersSets.empty()))
        LOG(NONE, "Unsigned Number Set Variables:\n");
    count = 0;
    for (const Set<UINT64>& var : this->unsignedNumbersSets)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberSetVariableMap.begin();
             iter != this->unsignedNumberSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->guids.empty()))
        LOG(NONE, "GUID Variables:\n");
    count = 0;
    for (const GUID& var : this->guids)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->guidVariableMap.begin();
             iter != this->guidVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (GUID)\n", guidToCppStr(var).c_str());
        count++;
    }

    if (!(this->guidsSets.empty()))
        LOG(NONE, "GUID Set Variables:\n");
    count = 0;
    for (const Set<GUID>& var : this->guidsSets)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->guidSetVariableMap.begin();
             iter != this->guidSetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND , "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (GUID_SET)\n", guidSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8.empty()))
        LOG(NONE, "String8 Variables:\n");
    count = 0;
    for (const CppStr8& var : this->strings8)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string8VariableMap.begin();
             iter != this->string8VariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (STR8)\n", string8ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8Sets.empty()))
        LOG(NONE, "String8 Set Variables:\n");
    count = 0;
    for (const Set<CppStr8>& var : this->strings8Sets)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string8SetVariableMap.begin();
             iter != this->string8SetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (STR8_SET)\n", string8SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16.empty()))
        LOG(NONE, "String16 Variables:\n");
    count = 0;
    for (const CppStr16& var : this->strings16)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string16VariableMap.begin();
             iter != this->string16VariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (STR16)\n", string16ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16Sets.empty()))
        LOG(NONE, "String16 Set Variables:\n");
    count = 0;
    for (const Set<CppStr16>& var : this->strings16Sets)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->string16SetVariableMap.begin();
             iter != this->string16SetVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  (STR16_SET)\n", string16SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->flagFields.empty()))
        LOG(NONE, "Flag Field Variables:\n");
    count = 0;
    for (FLAG64 var : this->flagFields)
    {
        LOGF(NONE, "   %03d:  ", count);
        for (Map<CppStr, UINT8>::const_iterator iter = this->flagFieldVariableMap.begin();
             iter != this->flagFieldVariableMap.end();
             iter++)
        {
            if (iter->second == count)
            {
                LOGF(APPEND, "%40s  :=  ", iter->first.c_str());
                break;
            }
        }
        LOGF(APPEND, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(var).c_str(), var);
        count++;
    }

    LOG(NONE, "\n");

    if (!(this->labelMap.empty()))
        LOG(NONE, "Labels:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->labelMap.begin();
         iter != this->labelMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    LOG(NONE, "\n");

    if (!(this->signedNumberVariableMap.empty()))
        LOG(NONE, "Signed Number Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberVariableMap.begin();
         iter != this->signedNumberVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->signedNumberSetVariableMap.empty()))
        LOG(NONE, "Signed Number Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->signedNumberSetVariableMap.begin();
         iter != this->signedNumberSetVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->unsignedNumberVariableMap.empty()))
        LOG(NONE, "Unsigned Number Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberVariableMap.begin();
         iter != this->unsignedNumberVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->unsignedNumberSetVariableMap.empty()))
        LOG(NONE, "Unsigned Number Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->unsignedNumberSetVariableMap.begin();
         iter != this->unsignedNumberSetVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->guidVariableMap.empty()))
        LOG(NONE, "GUID Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->guidVariableMap.begin();
         iter != this->guidVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->guidSetVariableMap.empty()))
        LOG(NONE, "GUID Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->guidSetVariableMap.begin();
         iter != this->guidSetVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string8VariableMap.empty()))
        LOG(NONE, "String8 Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string8VariableMap.begin();
         iter != this->string8VariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string8SetVariableMap.empty()))
        LOG(NONE, "String8 Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string8SetVariableMap.begin();
         iter != this->string8SetVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string16VariableMap.empty()))
        LOG(NONE, "String16 Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string16VariableMap.begin();
         iter != this->string16VariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->string16SetVariableMap.empty()))
        LOG(NONE, "String16 Set Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->string16SetVariableMap.begin();
         iter != this->string16SetVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    if (!(this->flagFieldVariableMap.empty()))
        LOG(NONE, "Flag Field Variable Map:\n");
    count = 0;
    for (Map<CppStr, UINT8>::const_iterator iter = this->flagFieldVariableMap.begin();
         iter != this->flagFieldVariableMap.end();
         iter++)
    {
        LOGF(NONE, "   %03d:  ", count);
        LOGF(APPEND, "%40s  ->  %03d \n", iter->first.c_str(), iter->second);
        count++;
    }

    LOG(NONE, "\n");
    LOG(FLUSH, "\n");
}


VOID EtwEventMonConfigInterpreter::interpretLabels(MODIFY InputStream& srcCodeStream)
{
    UINT8 instructionIndex = 1;
    CppStr line;
    while (srcCodeStream.rdbuf()->in_avail() > 0) {
        std::getline(srcCodeStream, line);
        strLeftTrim(line);

        if (line[0] == '.')
        {
            this->labelMap[readLabel(line)] = instructionIndex;
        }
        else if (!(line.empty()) && line[0] != '\n' && line[0] != '#' && line[0] != '!')
        {
            ArrayList<CppStr> tokens = tokenize(line, SPACE_TOKENIZER_REGEX);
            if (tokens.size() >= 4 &&
                tokens[0] == "IF" &&
                getDataType(tokens[1], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNDEFINED &&
                getDataType(tokens[3], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNDEFINED)
            {
                instructionIndex += 2;
            }
            else
            {
                instructionIndex += 1;
            }
        }
    }
}

VOID EtwEventMonConfigInterpreter::interpretInstructions(MODIFY InputStream& srcCodeStream) THROWS(ConfigException)
{
    this->program.push_back(EtwEventMonInstruction(ABORT));

    CppStr line;
    UINT8 lineNumber = 1;
    while (srcCodeStream.rdbuf()->in_avail() > 0) {
        std::getline(srcCodeStream, line);
        strLeftTrim(line);

        if (!(line.empty()) && line[0] != '\n' && line[0] != '#' && line[0] != '.')
        {
            try
            {
                try
                {
                    this->interpretLine(line) THROWS(ConfigException, ParsingException, InvalidDatatypeException);
                }
                catch(const ParsingException& caughtException)
                {
                    throw ConfigException("Could not parse literal.", caughtException);
                }
                catch(const InvalidDatatypeException& caughtException)
                {
                    throw ConfigException("Invalid data type qualifier.", caughtException);
                }
            }
            catch (ConfigException& caughtException)
            {
                caughtException.setLine(line.c_str(), lineNumber);
                throw;
            }
        }

        lineNumber++;
    }
}


VOID EtwEventMonConfigInterpreter::interpretLine(IN const CppStr& line) THROWS(ConfigException, ParsingException, InvalidDatatypeException)
{
    this->currentLineTokens = tokenize(line, SPACE_TOKENIZER_REGEX);

    if (this->currentLineTokens.size() < 1)
        throw ConfigException("Line has not enough tokens.");

    switch (strHash(this->currentLineTokens[0]))
    {
        case strHash("!VAR"):                      // VALUE   FLAG   SET
            this->interpretStaticVar() THROWS(ConfigException);
            break;
        case strHash("!ADD"):                      //         FLAG   SET
            this->interpretStaticAdd() THROWS(ConfigException);
            break;

        case strHash("DETERMINE"):                 // VALUE   FLAG   SET
            this->interpretDetermine() THROWS(ConfigException);
            break;

        case strHash("CHANGE"):                    // VALUE   FLAG
            this->interpretChange() THROWS(ConfigException);
            break;

        case strHash("PROVIDER"):                  // VALUE   FLAG
            this->interpretProvider() THROWS(ConfigException);
            break;

        case strHash("EXTEND"):                    // VALUE   FLAG
            this->interpretExtend() THROWS(ConfigException);
            break;
        case strHash("EXTRACT"):                   // VALUE
            this->interpretExtract() THROWS(ConfigException);
            break;
        case strHash("VMI"):                       // VALUE
            this->interpretVMI() THROWS(ConfigException);
            break;

        case strHash("EXTERN"):                    // VALUE
            this->interpretExtern() THROWS(ConfigException);
            break;

        case strHash("IF"):                        // VALUE   FLAG   SET
            this->interpretIf() THROWS(ConfigException);
            break;
        case strHash("ASSIGN"):                    // VALUE   FLAG   SET
            this->interpretAssign() THROWS(ConfigException);
            break;
        case strHash("CONVERT"):                   // VALUE   FLAG   SET
            this->interpretConvert() THROWS(ConfigException);
            break;
        case strHash("PRINT"):                     // VALUE   FLAG   SET
            this->interpretPrint() THROWS(ConfigException);
            break;

        case strHash("ADD"):                       // VALUE
            this->interpretAdd() THROWS(ConfigException);
            break;
        case strHash("SUB"):                       // VALUE
            this->interpretSub() THROWS(ConfigException);
            break;
        case strHash("MUL"):                       // VALUE
            this->interpretMul() THROWS(ConfigException);
            break;
        case strHash("DIV"):                       // VALUE
            this->interpretDiv() THROWS(ConfigException);
            break;
        case strHash("MOD"):                       // VALUE
            this->interpretMod() THROWS(ConfigException);
            break;

        case strHash("INSERT"):                    // SET <- VALUE
            this->interpretInsert() THROWS(ConfigException);
            break;
        case strHash("REMOVE"):                    // SET -> VALUE
            this->interpretRemove() THROWS(ConfigException);
            break;
        case strHash("CLEAR"):                     // SET
            this->interpretClear() THROWS(ConfigException);
            break;
        case strHash("MERGE"):                     // SET <- SET
            this->interpretMerge() THROWS(ConfigException);
            break;
        case strHash("DIFF"):                      // SET -> SET
            this->interpretDiff() THROWS(ConfigException);
            break;
        case strHash("INTERSECT"):                 // SET <> SET
            this->interpretIntersect() THROWS(ConfigException);
            break;

        case strHash("SETALL"):                    // FLAG
            this->interpretSetAll() THROWS(ConfigException);
            break;
        case strHash("CLEARALL"):                  // FLAG
            this->interpretClearAll() THROWS(ConfigException);
            break;
        case strHash("COMBINE"):                   // FLAG <- FLAG
            this->interpretCombine() THROWS(ConfigException);
            break;
        case strHash("ERASE"):                     // FLAG -> FLAG
            this->interpretErase() THROWS(ConfigException);
            break;

        case strHash("NOP"):
            this->program.push_back(EtwEventMonInstruction(NOP));
            break;
        case strHash("JUMP"):
            {
                if (this->currentLineTokens.size() < 2)
                    throw ConfigException("Line has not enough tokens.");
                UINT8 instructionIndex = getInstructionIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            }
            break;
        case strHash("ABORT"):
            if (this->currentLineTokens.size() > 1 && this->currentLineTokens[1] == "SUPPRESS")
            {
                this->program.push_back(EtwEventMonInstruction(ABORT_SUPPRESS));
            }
            else
            {
                this->program.push_back(EtwEventMonInstruction(ABORT));
            }
            break;
        case strHash("INIT_COMPLETE"):
            this->program.push_back(EtwEventMonInstruction(ABORT));
            break;
        case strHash("WRITE_EVENT"):
            if (this->currentLineTokens.size() > 1 && this->currentLineTokens[1] == "SUPPRESS")
            {
                this->program.push_back(EtwEventMonInstruction(WRITE_EVENT_SUPPRESS));
            }
            else
            {
                this->program.push_back(EtwEventMonInstruction(WRITE_EVENT));
            }
            break;

        case strHash("DETERMINE_ALL"):
            if (this->currentLineTokens.size() > 1 && this->currentLineTokens[1] == "USE_DRAKVUF")
            {
                this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL_DRAK));
            }
            else
            {
                this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL));
            }
            break;
        case strHash("DETERMINE_ALL_AND_WRITE_EVENT"):
            if (this->currentLineTokens.size() > 1 && this->currentLineTokens[1] == "USE_DRAKVUF")
            {
                if (this->currentLineTokens.size() > 2 && this->currentLineTokens[2] == "SUPPRESS")
                {
                    this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS));
                }
                else
                {
                    this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL_DRAK_WRITE_EVENT));
                }
            }
            else
            {
                if (this->currentLineTokens.size() > 2 && this->currentLineTokens[2] == "SUPPRESS")
                {
                    this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL_WRITE_EVENT_SUPPRESS));
                }
                else
                {
                    this->program.push_back(EtwEventMonInstruction(DETERMINE_ALL_WRITE_EVENT));
                }
            }
            break;

        case strHash("PRINT_EVENT"):
            this->program.push_back(EtwEventMonInstruction(PRINT_EVENT));
            break;
        case strHash("PRINT_MSG"):
            {
                if (this->currentLineTokens.size() < 2)
                    throw ConfigException("Line has not enough tokens.");
                UINT8 printMessageVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(PRINT_MESSAGE, printMessageVariableIndex));
            }
            break;
        case strHash("PRINT_STATE"):
            this->program.push_back(EtwEventMonInstruction(PRINT_STATE));
            break;
        case strHash("PRINT_PROGRAM"):
            this->program.push_back(EtwEventMonInstruction(PRINT_PROGRAM));
            break;

        default:
            throw ConfigException("Invalid instruction");
            break;
    }

}

VOID EtwEventMonConfigInterpreter::interpretStaticVar() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens.size() > 2 && this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    UINT8 index = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            if (contains(this->signedNumberVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->signedNumbers.size();
            this->signedNumbers.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getSignedNumber(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : 0);
            this->signedNumberVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_SIGNED_NUMBER_SET:
            if (contains(this->signedNumberSetVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->signedNumbersSets.size();
            this->signedNumbersSets.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getSignedNumbersSet(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : Set<SINT64>());
            this->signedNumberSetVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            if (contains(this->unsignedNumberVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->unsignedNumbers.size();
            this->unsignedNumbers.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getUnsignedNumber(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : 0);
            this->unsignedNumberVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            if (contains(this->unsignedNumberSetVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->unsignedNumbersSets.size();
            this->unsignedNumbersSets.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getUnsignedNumbersSet(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : Set<UINT64>());
            this->unsignedNumberSetVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_GUID:
            if (contains(this->guidVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->guids.size();
            this->guids.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getGuid(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : GUID());
            this->guidVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_GUID_SET:
            if (contains(this->guidSetVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->guidsSets.size();
            this->guidsSets.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getGuidsSet(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : Set<GUID>());
            this->guidSetVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_STRING8:
            if (contains(this->string8VariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->strings8.size();
            this->strings8.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getString8(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : CppStr8(""));
            this->string8VariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_STRING8_SET:
            if (contains(this->string8SetVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->strings8Sets.size();
            this->strings8Sets.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getStrings8Set(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : Set<CppStr8>());
            this->string8SetVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_STRING16:
            if (contains(this->string16VariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->strings16.size();
            this->strings16.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getString16(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : CppStr16(u""));
            this->string16VariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_STRING16_SET:
            if (contains(this->string16SetVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->strings16Sets.size();
            this->strings16Sets.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getStrings16Set(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : Set<CppStr16>());
            this->string16SetVariableMap[this->currentLineTokens[1]] = index;
            break;

        case DATATYPE_FLAG_FIELD:
            if (contains(this->flagFieldVariableMap, this->currentLineTokens[1]))
                throw ConfigException("Variable name is already assigned");
            index = this->flagFields.size();
            this->flagFields.push_back(this->currentLineTokens.size() >= 4
                                                    ? this->getFlagField(this->currentLineTokens[3],
                                                        PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException)
                                                    : 0);
            this->flagFieldVariableMap[this->currentLineTokens[1]] = index;
            break;

        default:
            throw ConfigException("Invalid variable name (variable names have to start with a type prefix)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretStaticAdd() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens.size() > 2 && this->currentLineTokens[2] != "<-")
    {
        throw ConfigException("Missing <- (bad syntax)");
    }

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            {
                if (!contains(this->signedNumberSetVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->signedNumberSetVariableMap[this->currentLineTokens[1]];
                Set<SINT64>& signedNumberSet = this->signedNumbersSets[index];
                SINT64 value = this->getSignedNumber(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                                     THROWS(ConfigException);
                signedNumberSet.insert(value);
            }
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            {
                if (!contains(this->unsignedNumberSetVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->unsignedNumberSetVariableMap[this->currentLineTokens[1]];
                Set<UINT64>& unsignedNumberSet = this->unsignedNumbersSets[index];
                UINT64 value = this->getUnsignedNumber(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                                       THROWS(ConfigException);
                unsignedNumberSet.insert(value);
            }
            break;

        case DATATYPE_GUID_SET:
            {
                if (!contains(this->guidSetVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->guidSetVariableMap[this->currentLineTokens[1]];
                Set<GUID>& guidSet = this->guidsSets[index];
                GUID value = this->getGuid(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                           THROWS(ConfigException);
                guidSet.insert(value);
            }
            break;

        case DATATYPE_STRING8_SET:
            {
                if (!contains(this->string8SetVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->string8SetVariableMap[this->currentLineTokens[1]];
                Set<CppStr8>& string8Set = this->strings8Sets[index];
                CppStr8 value = this->getString8(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                                 THROWS(ConfigException);
                string8Set.insert(value);
            }
            break;

        case DATATYPE_STRING16_SET:
            {
                if (!contains(this->string16SetVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->string16SetVariableMap[this->currentLineTokens[1]];
                Set<CppStr16>& string16Set = this->strings16Sets[index];
                CppStr16 value = this->getString16(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                                   THROWS(ConfigException);
                string16Set.insert(value);
            }
            break;

        case DATATYPE_FLAG_FIELD:
            {
                if (!contains(this->flagFieldVariableMap, this->currentLineTokens[1]))
                    throw ConfigException("Variable does not exist");
                UINT8 index = this->flagFieldVariableMap[this->currentLineTokens[1]];
                FLAG64& flagField = this->flagFields[index];
                FLAG64 value = this->getFlagField(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE)
                                                  THROWS(ConfigException);
                flagField |= value;
            }
            break;

        case DATATYPE_SIGNED_NUMBER:
        case DATATYPE_UNSIGNED_NUMBER:
        case DATATYPE_GUID:
        case DATATYPE_STRING8:
        case DATATYPE_STRING16:
            throw ConfigException("Static ADD statement is only supported for set variables and flag field variables.");
            break;

        default:
            throw ConfigException("Invalid variable name (variable names have to start with a type prefix)");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretDetermine() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens.size() > 2 && this->currentLineTokens[2] == "USE_DRAKVUF")
    {
        switch (strHash(this->currentLineTokens[1]))
        {
            case strHash("context.CpuID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_CPU_ID_DRAK));
                break;
            case strHash("context.IRQL"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_IRQL_DRAK));
                break;
            case strHash("context.TID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_THREAD_ID_DRAK));
                break;
            case strHash("context.PID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PROCESS_ID_DRAK));
                break;
            case strHash("context.PPID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PARENT_PROCESS_ID_DRAK));
                break;
            case strHash("context.ProcessName"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PROCESS_NAME_DRAK));
                break;
            case strHash("context.ExePathName"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_IMAGE_PATH_NAME_DRAK));
                break;

            default:
                throw ConfigException("Invalid field qualifier for determination with DRAKVUF");
                break;
        }
    }
    else
    {
        switch (strHash(this->currentLineTokens[1]))
        {
            case strHash("context.CpuID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_CPU_ID));
                break;
            case strHash("context.IRQL"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_IRQL));
                break;
            case strHash("context.TID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_THREAD_ID));
                break;
            case strHash("context.PID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PROCESS_ID));
                break;
            case strHash("context.PPID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PARENT_PROCESS_ID));
                break;
            case strHash("context.ProcessName"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PROCESS_NAME));
                break;
            case strHash("context.ExePathName"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_IMAGE_PATH_NAME));
                break;

            case strHash("event.ProviderClass"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PROVIDER_CLASS_GUID));
                break;

            case strHash("event.ID"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_ID));
                break;
            case strHash("event.Version"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_VERSION));
                break;
            case strHash("event.Channel"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_CHANNEL));
                break;
            case strHash("event.Level"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_LEVEL));
                break;
            case strHash("event.Opcode"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_OPCODE));
                break;
            case strHash("event.Task"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_TASK));
                break;
            case strHash("event.Keywords"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_EVENT_KEYWORDS));
                break;

            case strHash("event.Payload"):
                this->program.push_back(EtwEventMonInstruction(DETERMINE_PAYLOAD));
                break;

            default:
                throw ConfigException("Invalid field qualifier for determination");
                break;
        }
    }
}

VOID EtwEventMonConfigInterpreter::interpretChange() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (strHash(this->currentLineTokens[1]))
    {
        case strHash("header.CapturedCount"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_CAPTURED_EVENT_COUNT, sourceVariableIndex));
            break;
        case strHash("header.WrittenCount"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_WRITTEN_EVENT_COUNT, sourceVariableIndex));
            break;
        case strHash("header.Timestamp"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_TIMESTAMP, sourceVariableIndex));
            break;
        case strHash("header.ExtractionMethod"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EXTRACTION_METHOD, sourceVariableIndex));
            break;

        case strHash("context.CpuID"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_CPU_ID, sourceVariableIndex));
            break;
        case strHash("context.IRQL"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_IRQL, sourceVariableIndex));
            break;
        case strHash("context.TID"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_THREAD_ID, sourceVariableIndex));
            break;
        case strHash("context.PID"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_PROCESS_ID, sourceVariableIndex));
            break;
        case strHash("context.PPID"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_PARENT_PROCESS_ID, sourceVariableIndex));
            break;
        case strHash("context.ProcessName"):
            sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_PROCESS_NAME, sourceVariableIndex));
            break;
        case strHash("context.ExePathName"):
            sourceVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_IMAGE_PATH_NAME, sourceVariableIndex));
            break;

        case strHash("event.ProviderClass"):
            sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_PROVIDER_CLASS_GUID, sourceVariableIndex));;
            break;

        case strHash("event.ID"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_ID, sourceVariableIndex));
            break;
        case strHash("event.Version"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_VERSION, sourceVariableIndex));
            break;
        case strHash("event.Channel"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_CHANNEL, sourceVariableIndex));
            break;
        case strHash("event.Level"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_LEVEL, sourceVariableIndex));
            break;
        case strHash("event.Opcode"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_OPCODE, sourceVariableIndex));
            break;
        case strHash("event.Task"):
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_TASK, sourceVariableIndex));
            break;
        case strHash("event.Keywords"):
            sourceVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_CHANGE_EVENT_KEYWORDS, sourceVariableIndex));
            break;

        default:
            throw ConfigException("Invalid field qualifier for changing");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretProvider() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 3)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "USE_DRAKVUF")
    {
        switch (strHash(this->currentLineTokens[2]))
        {
            case strHash("INIT"):
                if (this->currentLineTokens[1] == "ALL")
                {
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_INIT_ALL_DRAK));
                }
                else
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_INIT_DRAK, providerGuidIndex));
                }
                break;
            case strHash("UPDATE"):
                if (this->currentLineTokens[1] == "ALL")
                {
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_UPDATE_ALL_DRAK));
                }
                else
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_UPDATE_DRAK, providerGuidIndex));
                }
                break;

            default:
                throw ConfigException("Invalid action on provider class for using DRAKVUF");
                break;
        }
    }
    else
    {
        switch (strHash(this->currentLineTokens[2]))
        {
            case strHash("INIT"):
                if (this->currentLineTokens[1] == "ALL")
                {
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_INIT_ALL));
                }
                else
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_INIT, providerGuidIndex));
                }
                break;
            case strHash("UPDATE"):
                if (this->currentLineTokens[1] == "ALL")
                {
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_UPDATE_ALL));
                }
                else
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_UPDATE, providerGuidIndex));
                }
                break;
            case strHash("START_EDIT"):
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_START_EDIT, providerGuidIndex));
                }
                break;
            case strHash("END_EDIT"):
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_END_EDIT, providerGuidIndex));
                }
                break;
            case strHash("ENABLE"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_ENABLE_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_ENABLE_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_ENABLE_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_ENABLE, providerGuidIndex));
                    }
                }
                break;
            case strHash("DISABLE"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_DISABLE_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_DISABLE_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_DISABLE_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_DISABLE, providerGuidIndex));
                    }
                }
                break;
            case strHash("SET"):
                switch (strHash(this->currentLineTokens[3]))
                {
                    if (this->currentLineTokens.size() < 6)
                    {
                        throw ConfigException("Line has not enough tokens.");
                    }
                    if (this->currentLineTokens[4] != ":=")
                    {
                        throw ConfigException("Missing := (bad syntax)");
                    }

                    case strHash("levelFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 levelIndex        = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_LEVEL_START_EDIT, providerGuidIndex, levelIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 levelIndex        = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_LEVEL_END_EDIT, providerGuidIndex, levelIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 levelIndex        = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_LEVEL_COMMIT, providerGuidIndex, levelIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 levelIndex        = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_LEVEL, providerGuidIndex, levelIndex));
                        }
                        break;
                    case strHash("allKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ALL_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ALL_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ALL_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ALL_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;
                    case strHash("anyKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ANY_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ANY_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ANY_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_SET_ANY_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;

                    default:
                        throw ConfigException("Invalid field qualifier for setting flags of special filter variable of provider class");
                        break;
                }
                break;
            case strHash("ADD"):
                switch (strHash(this->currentLineTokens[3]))
                {
                    if (this->currentLineTokens.size() < 6)
                    {
                        throw ConfigException("Line has not enough tokens.");
                    }
                    if (this->currentLineTokens[4] != "<-")
                    {
                        throw ConfigException("Missing <- (bad syntax)");
                    }

                    case strHash("allKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ALL_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ALL_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ALL_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ALL_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;
                    case strHash("anyKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ANY_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ANY_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ANY_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_ADD_ANY_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;

                    default:
                        throw ConfigException("Invalid field qualifier for adding flags to special filter variable of provider class");
                        break;
                }
                break;
            case strHash("DEL"):
                switch (strHash(this->currentLineTokens[3]))
                {
                    if (this->currentLineTokens.size() < 6)
                    {
                        throw ConfigException("Line has not enough tokens.");
                    }
                    if (this->currentLineTokens[4] != "->")
                    {
                        throw ConfigException("Missing -> (bad syntax)");
                    }

                    case strHash("allKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ALL_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ALL_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ALL_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ALL_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;
                    case strHash("anyKeywordsFilter"):
                        if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "START_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ANY_KEYWORDS_START_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "END_EDIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ANY_KEYWORDS_END_EDIT, providerGuidIndex, keywordsIndex));
                        }
                        else if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "COMMIT")
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ANY_KEYWORDS_COMMIT, providerGuidIndex, keywordsIndex));
                        }
                        else
                        {
                            UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            UINT8 keywordsIndex     = this->getFlagFieldIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                            this->program.push_back(EtwEventMonInstruction(PROVIDER_DEL_ANY_KEYWORDS, providerGuidIndex, keywordsIndex));
                        }
                        break;

                    default:
                        throw ConfigException("Invalid field qualifier for removing flags from special filter variable of provider class");
                        break;
                }
                break;
            case strHash("SUPPRESS_POSITIVE_REQUESTS"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_POSITIVE_REQUESTS_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_POSITIVE_REQUESTS_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_POSITIVE_REQUESTS_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_POSITIVE_REQUESTS, providerGuidIndex));
                    }
                }
                break;
            case strHash("NOT_SUPPRESS_POSITIVE_REQUESTS"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS, providerGuidIndex));
                    }
                }
                break;
                case strHash("SUPPRESS_NEGATIVE_REQUESTS"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_SUPPRESS_NEGATIVE_REQUESTS, providerGuidIndex));
                    }
                }
                break;
            case strHash("NOT_SUPPRESS_NEGATIVE_REQUESTS"):
                {
                    if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "START_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_START_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "END_EDIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_END_EDIT, providerGuidIndex));
                    }
                    else if (this->currentLineTokens.size() > 3 && this->currentLineTokens[3] == "COMMIT")
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_COMMIT, providerGuidIndex));
                    }
                    else
                    {
                        UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                        this->program.push_back(EtwEventMonInstruction(PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS, providerGuidIndex));
                    }
                }
                break;

            case strHash("RUNDOWN"):
                {
                    UINT8 providerGuidIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(PROVIDER_RUNDOWN, providerGuidIndex));
                }
                break;

            default:
                throw ConfigException("Invalid action on provider class");
                break;
        }
    }
}

VOID EtwEventMonConfigInterpreter::interpretExtend() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[1] == "event.Payload")
    {
        if (this->currentLineTokens.size() < 4)
            throw ConfigException("Line has not enough tokens.");

        if (this->currentLineTokens[1] != "event.Payload")
        {
            throw ConfigException("Missing event.Payload (bad syntax)");
        }

        if (this->currentLineTokens[2] != "<-")
        {
            throw ConfigException("Missing <- (bad syntax)");
        }

        UINT8 sourceVariableIndex = UNDEFINED8;

        switch (getDataType(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE, false))
        {
            case DATATYPE_SIGNED_NUMBER:
                sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_SIGNED_NUMBER, sourceVariableIndex));
                break;
            case DATATYPE_UNSIGNED_NUMBER:
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UNSIGNED_NUMBER, sourceVariableIndex));
                break;
            case DATATYPE_GUID:
                sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_GUID, sourceVariableIndex));
                break;
            case DATATYPE_STRING8:
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_STRING8, sourceVariableIndex));
                break;
            case DATATYPE_STRING16:
                sourceVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_STRING16, sourceVariableIndex));
                break;
            case DATATYPE_FLAG_FIELD:
                sourceVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_FLAGS, sourceVariableIndex));
                break;

            default:
                throw ConfigException("Event payload can not extended with values of set types.");
                break;
        }
    }
    else
    {
        if (this->currentLineTokens.size() < 5)
            throw ConfigException("Line has not enough tokens.");

        if (this->currentLineTokens[2] != "event.Payload")
        {
            throw ConfigException("Missing event.Payload (bad syntax)");
        }

        if (this->currentLineTokens[3] != "<-")
        {
            throw ConfigException("Missing <- (bad syntax)");
        }

        UINT8 sourceVariableIndex = UNDEFINED8;

        switch (strHash(this->currentLineTokens[1]))
        {
            case strHash("INT8"):
                sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_INT8, sourceVariableIndex));
                break;
            case strHash("UINT8"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UINT8, sourceVariableIndex));
                break;
            case strHash("INT16"):
                sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_INT16, sourceVariableIndex));
                break;
            case strHash("UINT16"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UINT16, sourceVariableIndex));
                break;
            case strHash("INT32"):
                sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_INT32, sourceVariableIndex));
                break;
            case strHash("UINT32"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UINT32, sourceVariableIndex));
                break;
            case strHash("INT64"):
                sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_INT64, sourceVariableIndex));
                break;
            case strHash("UINT64"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UINT64, sourceVariableIndex));
                break;
            case strHash("FLOAT"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_FLOAT, sourceVariableIndex));
                break;
            case strHash("DOUBLE"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_DOUBLE, sourceVariableIndex));
                break;
            case strHash("BOOL"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_BOOLEAN, sourceVariableIndex));
                break;
            case strHash("ANSI_STRING"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_ANSI_STRING, sourceVariableIndex));
                break;
            case strHash("UNICODE_STRING"):
                sourceVariableIndex = this->getString16Index(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UNICODE_STRING, sourceVariableIndex));
                break;
            case strHash("BINARY"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_BINARY, sourceVariableIndex));
                break;
            case strHash("POINTER"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_POINTER, sourceVariableIndex));
                break;
            case strHash("UUID"):
                sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_UUID, sourceVariableIndex));
                break;
            case strHash("SID"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_SID, sourceVariableIndex));
                break;
            case strHash("FILETIME"):
                sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_FILETIME, sourceVariableIndex));
                break;
            case strHash("SYSTEMTIME"):
                sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                this->program.push_back(EtwEventMonInstruction(EXTEND_PAYLOAD_SYSTEMTIME, sourceVariableIndex));
                break;

            default:
                throw ConfigException("Invalid type specifier for payload extension.");
                break;
        }
    }
}
VOID EtwEventMonConfigInterpreter::interpretExtract() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[3] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    if (this->currentLineTokens[4] != "event.Payload[")
    {
        throw ConfigException("Missing event.Payload[ (bad syntax)");
    }

    if (this->currentLineTokens[6] != "]")
    {
        throw ConfigException("Missing ] (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (strHash(this->currentLineTokens[1]))
    {
        case strHash("INT8"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_SIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Int8 value from event payload must be a SignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_INT8, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UINT8"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of UInt8 value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_INT8, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("INT16"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_SIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Int16 value from event payload must be a SignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_INT16, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UINT16"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of UInt16 value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_UINT16, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("INT32"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_SIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Int32 value from event payload must be a SignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_INT32, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UINT32"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of UInt32 value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_UINT32, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("INT64"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_SIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Int64 value from event payload must be a SignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_INT64, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UINT64"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of UInt64 value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_UINT64, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("FLOAT"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                throw ConfigException("The destination for extraction of Float value from event payload must be a String8 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_FLOAT, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("DOUBLE"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                throw ConfigException("The destination for extraction of Double value from event payload must be a String8 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_DOUBLE, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("BOOLEAN"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Boolean value from event payload must be an UnsingedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_BOOLEAN, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("ANSI_STRING"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                throw ConfigException("The destination for extraction of AnsiString value from event payload must be a String8 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_ANSI_STRING, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UNICODE_STRING"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING16)
                throw ConfigException("The destination for extraction of UnicodeString value from event payload must be a String16 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString16Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_UNICODE_STRING, targetVariableIndex, sourceVariableIndex));
            break;

        //case strHash("BINARY"):
        //    we can not do this, because we need three instruction parameters, but we only have two

        case strHash("POINTER"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of Pointer value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_POINTER, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("UUID"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_GUID)
                throw ConfigException("The destination for extraction of GUID value from event payload must be a GUID variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getGuidIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_UUID, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("SID"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                throw ConfigException("The destination for extraction of SID value from event payload must be a String8 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_SID, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("FILETIME"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The destination for extraction of FILETIME value from event payload must be an UnsignedNumber variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_FILETIME, targetVariableIndex, sourceVariableIndex));
            break;

        case strHash("SYSTEMTIME"):
            if (getDataType(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                throw ConfigException("The destination for extraction of SYSTEMTIME value from event payload must be a String8 variable.");
            if (getDataType(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                throw ConfigException("The offset for extraction of data from event payload must be an UnsignedNumber variable or value.");
            targetVariableIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[5], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(EXTRACT_FROM_PAYLOAD_SYSTEMTIME, targetVariableIndex, sourceVariableIndex));
            break;

        default:
            throw ConfigException("Invalid ETW type specifier.");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretVMI() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 6)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (strHash(this->currentLineTokens[3]))
    {
        case strHash("getProcessByPID("):
            switch (strHash(this->currentLineTokens[5]))
            {
                case strHash(").pid"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the process ID (PID) must be a UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_ID_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").name"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the process name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_NAME_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").exePathName"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the executable path name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_EXE_PATH_NAME_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").commandLine"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the command line must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_COMMAND_LINE_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").userID"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the user ID must be an UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_USER_ID_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").parentProcessID"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the parent process ID must be a UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected PID must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_PPID_BY_PID, targetVariableIndex, sourceVariableIndex));
                    break;
                default:
                    throw ConfigException("Invalid process attribute");
                    break;
            }
            break;
        case strHash("getProcessByHandle("):
            switch (strHash(this->currentLineTokens[5]))
            {
                case strHash(").pid"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the process ID (PID) must be a UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_ID_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").name"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the process name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_NAME_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").exePathName"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the executable path name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_EXE_PATH_NAME_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").commandLine"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the command line must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_COMMAND_LINE_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").userID"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the user ID must be an UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_USER_ID_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                case strHash(").parentProcessID"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The destination for the result of VMI determination of the parent process ID must be an UnsignedNumber variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_PROCESS_PPID_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                default:
                    throw ConfigException("Invalid process attribute");
                    break;
            }
            break;
        case strHash("getRegistryKeyByHandle("):
            switch (strHash(this->currentLineTokens[5]))
            {
                case strHash(").pathName"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the registry key path name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected registry key handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_REGISTRY_KEY_PATH_NAME_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                default:
                    throw ConfigException("Invalid registry key attribute");
                    break;
            }
            break;
        case strHash("getFileByHandle("):
            switch (strHash(this->currentLineTokens[5]))
            {
                case strHash(").pathName"):
                    if (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false) != DATATYPE_STRING8)
                        throw ConfigException("The destination for the result of VMI determination of the file path name must be a String8 variable.");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected file handle must be an UnsignedNumber variable or value.");
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VMI_GET_FILE_PATH_NAME_BY_HANDLE, targetVariableIndex, sourceVariableIndex));
                    break;
                default:
                    throw ConfigException("Invalid file attribute");
                    break;
            }
            break;
        default:
            throw ConfigException("Invalid function name for VMI ressource query");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretExtern() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != ".")
    {
        throw ConfigException("Missing . (bad syntax)");
    }

    UINT8 argVariableIndex = UNDEFINED8;

    switch (strHash(this->currentLineTokens[1]))
    {
        case strHash("YaraScanner"):
            switch (strHash(this->currentLineTokens[3]))
            {
                case strHash("scanProcessAddressSpace("):
                    if (this->currentLineTokens.size() < 6)
                        throw ConfigException("Line has not enough tokens.");
                    if (this->currentLineTokens[5] != ")")
                        throw ConfigException("Missing ) (bad syntax)");
                    if (getDataType(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE, false) != DATATYPE_UNSIGNED_NUMBER)
                        throw ConfigException("The expected process id must be an UnsignedNumber variable or value.");
                    argVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[4], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    if (this->currentLineTokens.size() >= 6 && this->currentLineTokens[5] == "ABORT_ON_ERROR")
                        this->program.push_back(EtwEventMonInstruction(EXTERN_YARASCANNER_SCAN_PROC_AOE, argVariableIndex));
                    else
                        this->program.push_back(EtwEventMonInstruction(EXTERN_YARASCANNER_SCAN_PROC, argVariableIndex));
                    break;

                case strHash("scanAllProcessAddressSpaces()"):
                    if (this->currentLineTokens.size() >= 4 && this->currentLineTokens[4] == "ABORT_ON_ERROR")
                        this->program.push_back(EtwEventMonInstruction(EXTERN_YARASCANNER_SCAN_ALL_AOE));
                    else
                        this->program.push_back(EtwEventMonInstruction(EXTERN_YARASCANNER_SCAN_ALL));
                    break;

                default:
                    throw ConfigException("Requested function of external plugin YaraScanner does not exist.");
                    break;
            }
            break;

        default:
            throw ConfigException("Requested external tool does not exist or is not supported.");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretIf() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    switch (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, false))
    {
        case DATATYPE_SIGNED_NUMBER:
            this->interpretIfSignedNumber() THROWS(ConfigException);
            break;

        case DATATYPE_SIGNED_NUMBER_SET:
            this->interpretIfSignedNumberSet() THROWS(ConfigException);
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            this->interpretIfUnsignedNumber() THROWS(ConfigException);
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            this->interpretIfUnsignedNumberSet() THROWS(ConfigException);
            break;

        case DATATYPE_GUID:
            this->interpretIfGuid() THROWS(ConfigException);
            break;

        case DATATYPE_GUID_SET:
            this->interpretIfGuidSet() THROWS(ConfigException);
            break;

        case DATATYPE_STRING8:
            this->interpretIfString8() THROWS(ConfigException);
            break;

        case DATATYPE_STRING8_SET:
            this->interpretIfString8Set() THROWS(ConfigException);
            break;

        case DATATYPE_STRING16:
            this->interpretIfString16() THROWS(ConfigException);
            break;

        case DATATYPE_STRING16_SET:
            this->interpretIfString16Set() THROWS(ConfigException);
            break;

        case DATATYPE_FLAG_FIELD:
            this->interpretIfFlags() THROWS(ConfigException);
            break;

        default:
            this->interpretIfEventContextHeader() THROWS(ConfigException);
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretAssign() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (getDataType(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE, false))
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_ASSIGN_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_ASSIGN_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID:
            targetVariableIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_ASSIGN_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8:
            targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_ASSIGN_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16:
            targetVariableIndex = this->getString16Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_ASSIGN_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_FLAG_FIELD:
            targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_FLAGS,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            this->interpretAssignEventContextHeader() THROWS(ConfigException);
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretConvert() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    DataType sourceDataType = DATATYPE_UNDEFINED;
    DataType targetDataType = DATATYPE_UNDEFINED;
    try
    {
        sourceDataType = getDataType(this->currentLineTokens[3], PRESENT_VAR_OR_NEW_VAR, true) THROWS(InvalidDatatypeException);
        targetDataType = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (sourceDataType)
    {
        case DATATYPE_SIGNED_NUMBER:
            switch (targetDataType)
            {
                case DATATYPE_UNSIGNED_NUMBER:
                    targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_SIGNED_TO_UNSIGNED_NUMBER,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only UnsignedNumber)");
            }
            break;


        case DATATYPE_SIGNED_NUMBER_SET:
            switch (targetDataType)
            {
                case DATATYPE_UNSIGNED_NUMBER_SET:
                    targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_SIGNED_TO_UNSIGNED_NUMBER,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;
                default:
                    throw ConfigException("Invalid type conversion (target type could be only UnsignedNumberSet)");
            }
            break;


        case DATATYPE_UNSIGNED_NUMBER:
            switch (targetDataType)
            {
                case DATATYPE_SIGNED_NUMBER:
                    targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_UNSIGNED_TO_SIGNED_NUMBER,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only SignedNumber)");
            }
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            switch (targetDataType)
            {
                case DATATYPE_SIGNED_NUMBER_SET:
                    targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_UNSIGNED_TO_SIGNED_NUMBER,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only SignedNumberSet)");
            }
            break;

        case DATATYPE_GUID:
            switch (targetDataType)
            {
                case DATATYPE_STRING8:
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_GUID_TO_STRING8,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;
                case DATATYPE_STRING16:
                    targetVariableIndex = this->getString16Index(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_GUID_TO_STRING16,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only Stirng8 or String16)");
            }
            break;

        case DATATYPE_GUID_SET:
            switch (targetDataType)
            {
                case DATATYPE_STRING8_SET:
                    targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_GUID_TO_STRING8,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;
                case DATATYPE_STRING16_SET:
                    targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_GUID_TO_STRING16,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only Strin8Set or String16Set)");
            }
            break;

        case DATATYPE_STRING8:
            switch (targetDataType)
            {
                case DATATYPE_STRING16:
                    targetVariableIndex = this->getString16Index(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getString8Index(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_STRING8_TO_STRING16,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only String16)");
            }
            break;

        case DATATYPE_STRING8_SET:
            switch (targetDataType)
            {
                case DATATYPE_STRING16_SET:
                    targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_STRING8_TO_STRING16,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only String16Set)");
            }
            break;

        case DATATYPE_STRING16:
            switch (targetDataType)
            {
                case DATATYPE_STRING8:
                    targetVariableIndex = this->getString8Index(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getString16Index(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_VALUE_STRING16_TO_STRING8,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only String8)");
            }
            break;

        case DATATYPE_STRING16_SET:
            switch (targetDataType)
            {
                case DATATYPE_STRING8_SET:
                    targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1]) THROWS(ConfigException);
                    sourceVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3]) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(CONVERT_SET_STRING16_TO_STRING8,
                                                                   targetVariableIndex,
                                                                   sourceVariableIndex));
                    break;

                default:
                    throw ConfigException("Invalid type conversion (target type could be only String8Set)");
            }
            break;

        default:
            throw ConfigException("Invalid type conversion");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretPrint() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[1] == "PROVIDER")
    {
        if (this->currentLineTokens.size() >= 3 && this->currentLineTokens[2] == "ALL")
        {
            this->program.push_back(EtwEventMonInstruction(PROVIDER_PRINT_ALL));
        }
        else
        {
            UINT8 printVariableIndex = this->getGuidIndex(this->currentLineTokens[2], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(PROVIDER_PRINT, printVariableIndex));
        }
    }
    else
    {
        UINT8 descriptionStringIndex = UNDEFINED8;
        UINT8 printVariableIndex     = UNDEFINED8;

        if (this->currentLineTokens.size() > 2)
        {
            descriptionStringIndex = this->getString8Index(this->currentLineTokens[2], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
        }

        if (this->currentLineTokens[1] == "BOOL")
        {
            printVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_UNSIGNED_NUMBER_BOOL,
                                                           printVariableIndex,
                                                           descriptionStringIndex));
        }
        else if (this->currentLineTokens[1] == "LEVEL")
        {
            printVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_UNSIGNED_NUMBER_LEVEL,
                                                           printVariableIndex,
                                                           descriptionStringIndex));
        }
        else if (this->currentLineTokens[1] == "EXTRACTION_METHOD")
        {
            printVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_UNSIGNED_NUMBER_EXTR_METH,
                                                           printVariableIndex,
                                                           descriptionStringIndex));
        }
        else
        {
            switch (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, false))
            {
                case DATATYPE_SIGNED_NUMBER:
                    printVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_SIGNED_NUMBER,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_SIGNED_NUMBER_SET:
                    printVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(SET_PRINT_SIGNED_NUMBER,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_UNSIGNED_NUMBER:
                    printVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_UNSIGNED_NUMBER,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_UNSIGNED_NUMBER_SET:
                    printVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(SET_PRINT_UNSIGNED_NUMBER,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_GUID:
                    printVariableIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_GUID,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_GUID_SET:
                    printVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(SET_PRINT_GUID,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_STRING8:
                    printVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_STRING8,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_STRING8_SET:
                    printVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(SET_PRINT_STRING8,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_STRING16:
                    printVariableIndex = this->getString16Index(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_STRING16,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_STRING16_SET:
                    printVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(SET_PRINT_STRING16,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                case DATATYPE_FLAG_FIELD:
                    printVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
                    this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_FLAGS,
                                                                   printVariableIndex,
                                                                   descriptionStringIndex));
                    break;

                default:
                    this->interpretPrintEventContextHeader() THROWS(ConfigException);
                    break;
            }
        }
    }
}
VOID EtwEventMonConfigInterpreter::interpretAdd() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "+=")
    {
        throw ConfigException("Missing += (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name or literal", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ADD_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ADD_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Arithmetic operations can only be applied to variables of datatype SignedNumber or UnsignedNumber");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretSub() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "-=")
    {
        throw ConfigException("Missing -= (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name or literal", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_SUB_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_SUB_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Arithmetic operations can only be applied to variables of datatype SignedNumber or UnsignedNumber");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretMul() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "*=")
    {
        throw ConfigException("Missing *= (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name or literal", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_MUL_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_MUL_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Arithmetic operations can only be applied to variables of datatype SignedNumber or UnsignedNumber");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretDiv() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "/=")
    {
        throw ConfigException("Missing /= (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name or literal", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_DIV_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_DIV_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Arithmetic operations can only be applied to variables of datatype SignedNumber or UnsignedNumber");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretMod() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "%=")
    {
        throw ConfigException("Missing %= (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name or literal", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_MOD_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_MOD_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Arithmetic operations can only be applied to variables of datatype SignedNumber or UnsignedNumber");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretInsert() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "<-")
    {
        throw ConfigException("Missing <- (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (getDataType(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR, false))
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            this->interpretInsertEventContextHeader() THROWS(ConfigException);
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretRemove() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "->")
    {
        throw ConfigException("Missing -> (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    switch (getDataType(this->currentLineTokens[1], PRESENT_VAR, false))
    {
        case DATATYPE_SIGNED_NUMBER:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            this->interpretRemoveEventContextHeader() THROWS(ConfigException);
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretClear() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_SIGNED_NUMBER,
                                                           targetVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_UNSIGNED_NUMBER,
                                                           targetVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_GUID,
                                                           targetVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_STRING8,
                                                           targetVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_STRING16,
                                                           targetVariableIndex));
            break;

        default:
            throw ConfigException("Set operations can only be applied to variables of datatype SignedNumberSet, UnsignedNumberSet, GuidSet, String8Set, String16Set");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretMerge() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "<-")
    {
        throw ConfigException("Missing <- (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_MERGE_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Set operations can only be applied to variables of datatype SignedNumberSet, UnsignedNumberSet, GuidSet, String8Set, String16Set");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretDiff() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "->")
    {
        throw ConfigException("Missing -> (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_DIFF_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_DIFF_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_DIFF_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_DIFF_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_DIFF_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Set operations can only be applied to variables of datatype SignedNumberSet, UnsignedNumberSet, GuidSet, String8Set, String16Set");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIntersect() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "<>")
    {
        throw ConfigException("Missing <> (bad syntax)");
    }

    UINT8 targetVariableIndex = UNDEFINED8;
    UINT8 sourceVariableIndex = UNDEFINED8;

    DataType datatype = DATATYPE_UNDEFINED;
    try
    {
        datatype = getDataType(this->currentLineTokens[1], PRESENT_VAR, true) THROWS(InvalidDatatypeException);
    }
    catch (const InvalidDatatypeException& caughtException)
    {
        throw ConfigException("Invalid variable name", caughtException);
    }

    switch (datatype)
    {
        case DATATYPE_SIGNED_NUMBER_SET:
            targetVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INTERSECT_SIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_UNSIGNED_NUMBER_SET:
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INTERSECT_UNSIGNED_NUMBER,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_GUID_SET:
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INTERSECT_GUID,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING8_SET:
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INTERSECT_STRING8,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        case DATATYPE_STRING16_SET:
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            sourceVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INTERSECT_STRING16,
                                                           targetVariableIndex,
                                                           sourceVariableIndex));
            break;

        default:
            throw ConfigException("Set operations can only be applied to variables of datatype SignedNumberSet, UnsignedNumberSet, GuidSet, String8Set, String16Set");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretCombine() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "<-")
    {
        throw ConfigException("Missing <- (bad syntax)");
    }

    UINT8 targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
    UINT8 sourceVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    this->program.push_back(EtwEventMonInstruction(VALUE_COMBINE_FLAGS,
                                                   targetVariableIndex,
                                                   sourceVariableIndex));
}
VOID EtwEventMonConfigInterpreter::interpretErase() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    if (this->currentLineTokens[2] != "->")
    {
        throw ConfigException("Missing -> (bad syntax)");
    }

    UINT8 targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
    UINT8 sourceVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    this->program.push_back(EtwEventMonInstruction(VALUE_ERASE_FLAGS,
                                                   targetVariableIndex,
                                                   sourceVariableIndex));
}
VOID EtwEventMonConfigInterpreter::interpretSetAll() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
    this->program.push_back(EtwEventMonInstruction(VALUE_SET_ALL_FLAGS,
                                                   targetVariableIndex));
}
VOID EtwEventMonConfigInterpreter::interpretClearAll() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
    this->program.push_back(EtwEventMonInstruction(VALUE_CLEAR_ALL_FLAGS,
                                                   targetVariableIndex));
}

VOID EtwEventMonConfigInterpreter::interpretIfEventContextHeader() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    switch (strHash(this->currentLineTokens[1]))
    {
        case strHash("header.CapturedCount"):
            this->interpretIfHeaderCapturedCount() THROWS(ConfigException);
            break;
        case strHash("header.WrittenCount"):
            this->interpretIfHeaderWrittenCount() THROWS(ConfigException);
            break;
        case strHash("header.Timestamp"):
            this->interpretIfHeaderTimestamp() THROWS(ConfigException);
            break;
        case strHash("header.ExtractionMethod"):
            this->interpretIfHeaderExtractionMethod() THROWS(ConfigException);
            break;

        case strHash("context.CpuID"):
            this->interpretIfContextCpuID() THROWS(ConfigException);
            break;
        case strHash("context.IRQL"):
            this->interpretIfContextIRQL() THROWS(ConfigException);
            break;
        case strHash("context.TID"):
            this->interpretIfContextTID() THROWS(ConfigException);
            break;
        case strHash("context.PID"):
            this->interpretIfContextPID() THROWS(ConfigException);
            break;
        case strHash("context.PPID"):
            this->interpretIfContextPPID() THROWS(ConfigException);
            break;
        case strHash("context.ProcessName"):
            this->interpretIfContextProcessName() THROWS(ConfigException);
            break;
        case strHash("context.ExePathName"):
            this->interpretIfContextExePathName() THROWS(ConfigException);
            break;

        case strHash("event.ProviderClass"):
            this->interpretIfEventProviderClass() THROWS(ConfigException);
            break;

        case strHash("event.ID"):
            this->interpretIfEventID() THROWS(ConfigException);
            break;
        case strHash("event.Version"):
            this->interpretIfEventVersion() THROWS(ConfigException);
            break;
        case strHash("event.Channel"):
            this->interpretIfEventChannel() THROWS(ConfigException);
            break;
        case strHash("event.Level"):
            this->interpretIfEventLevel() THROWS(ConfigException);
            break;
        case strHash("event.Opcode"):
            this->interpretIfEventOpcode() THROWS(ConfigException);
            break;
        case strHash("event.Task"):
            this->interpretIfEventTask() THROWS(ConfigException);
            break;
        case strHash("event.Keywords"):
            this->interpretIfEventKeywords() THROWS(ConfigException);
            break;

        default:
            throw ConfigException("Invalid field qualifier for IF statement");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretAssignEventContextHeader() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = UNDEFINED8;

    if (this->currentLineTokens[2] != ":=")
    {
        throw ConfigException("Missing := (bad syntax)");
    }

    switch (strHash(this->currentLineTokens[3]))
    {
        case strHash("header.CapturedCount"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_CAPTURED_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.WrittenCount"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_WRITTEN_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.Timestamp"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_TIMESTAMP,
                                                           targetVariableIndex));
            break;
        case strHash("header.ExtractionMethod"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EXTRACTION_METHOD,
                                                           targetVariableIndex));
            break;

        case strHash("context.CpuID"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_CPU_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.IRQL"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_IRQL,
                                                           targetVariableIndex));
            break;
        case strHash("context.TID"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_THREAD_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PID"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PPID"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_PARENT_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.ProcessName"):
            targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_PROCESS_NAME,
                                                           targetVariableIndex));
            break;
        case strHash("context.ExePathName"):
            targetVariableIndex = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_IMAGE_PATH_NAME,
                                                           targetVariableIndex));
            break;

        case strHash("event.ProviderClass"):
            targetVariableIndex = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_PROVIDER_CLASS_GUID,
                                                           targetVariableIndex));
            break;

        case strHash("event.ID"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_ID,
                                                           targetVariableIndex));
            break;
        case strHash("event.Version"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_VERSION,
                                                           targetVariableIndex));
            break;
        case strHash("event.Channel"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_CHANNEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Level"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_LEVEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Opcode"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_OPCODE,
                                                           targetVariableIndex));
            break;
        case strHash("event.Task"):
            targetVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_TASK,
                                                           targetVariableIndex));
            break;
        case strHash("event.Keywords"):
            targetVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(VALUE_ASSIGN_EVENT_KEYWORDS,
                                                           targetVariableIndex));
            break;

        default:
            throw ConfigException("Invalid field qualifier for ASSIGN statement");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretPrintEventContextHeader() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 2)
        throw ConfigException("Line has not enough tokens.");

    switch (strHash(this->currentLineTokens[1]))
    {
        case strHash("header.CapturedCount"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_CAPTURED_EVENT_COUNT));
            break;
        case strHash("header.WrittenCount"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_WRITTEN_EVENT_COUNT));
            break;
        case strHash("header.Timestamp"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_TIMESTAMP));
            break;
        case strHash("header.ExtractionMethod"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EXTRACTION_METHOD));
            break;

        case strHash("context.CpuID"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_CPU_ID));
            break;
        case strHash("context.IRQL"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_IRQL));
            break;
        case strHash("context.TID"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_THREAD_ID));
            break;
        case strHash("context.PID"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_PROCESS_ID));
            break;
        case strHash("context.PPID"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_PARENT_PROCESS_ID));
            break;
        case strHash("context.ProcessName"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_PROCESS_NAME));
            break;
        case strHash("context.ExePathName"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_IMAGE_PATH_NAME));
            break;

        case strHash("event.ProviderClass"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_PROVIDER_CLASS_GUID));
            break;

        case strHash("event.ID"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_ID));
            break;
        case strHash("event.Version"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_VERSION));
            break;
        case strHash("event.Channel"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_CHANNEL));
            break;
        case strHash("event.Level"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_LEVEL));
            break;
        case strHash("event.Opcode"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_OPCODE));
            break;
        case strHash("event.Task"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_TASK));
            break;
        case strHash("event.Keywords"):
            this->program.push_back(EtwEventMonInstruction(VALUE_PRINT_EVENT_KEYWORDS));
            break;

        default:
            throw ConfigException("Invalid field qualifier for PRINT statement");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretInsertEventContextHeader() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = UNDEFINED8;

    if (this->currentLineTokens[2] != "<-")
    {
        throw ConfigException("Missing <- (bad syntax)");
    }

    switch (strHash(this->currentLineTokens[3]))
    {
        case strHash("header.CapturedCount"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_CAPTURED_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.WrittenCount"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_WRITTEN_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.Timestamp"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_TIMESTAMP,
                                                           targetVariableIndex));
            break;
        case strHash("header.ExtractionMethod"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EXTRACTION_METHOD,
                                                           targetVariableIndex));
            break;

        case strHash("context.CpuID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_CPU_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.IRQL"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_IRQL,
                                                           targetVariableIndex));
            break;
        case strHash("context.TID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_THREAD_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PPID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_PARENT_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.ProcessName"):
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_PROCESS_NAME,
                                                           targetVariableIndex));
            break;
        case strHash("context.ExePathName"):
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_IMAGE_PATH_NAME,
                                                           targetVariableIndex));
            break;

        case strHash("event.ProviderClass"):
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_PROVIDER_CLASS_GUID,
                                                           targetVariableIndex));
            break;

        case strHash("event.ID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_ID,
                                                           targetVariableIndex));
            break;
        case strHash("event.Version"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_VERSION,
                                                           targetVariableIndex));
            break;
        case strHash("event.Channel"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_CHANNEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Level"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_LEVEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Opcode"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_OPCODE,
                                                           targetVariableIndex));
            break;
        case strHash("event.Task"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_NEW_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_INSERT_EVENT_TASK,
                                                           targetVariableIndex));
            break;

        default:
            throw ConfigException("Invalid field qualifier for INSERT statement");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretRemoveEventContextHeader() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 4)
        throw ConfigException("Line has not enough tokens.");

    UINT8 targetVariableIndex = UNDEFINED8;

    if (this->currentLineTokens[2] != "->")
    {
        throw ConfigException("Missing -> (bad syntax)");
    }

    switch (strHash(this->currentLineTokens[3]))
    {
        case strHash("header.CapturedCount"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_CAPTURED_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.WrittenCount"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_WRITTEN_EVENT_COUNT,
                                                           targetVariableIndex));
            break;
        case strHash("header.Timestamp"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_TIMESTAMP,
                                                           targetVariableIndex));
            break;
        case strHash("header.ExtractionMethod"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EXTRACTION_METHOD,
                                                           targetVariableIndex));
            break;

        case strHash("context.CpuID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_CPU_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.IRQL"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_IRQL,
                                                           targetVariableIndex));
            break;
        case strHash("context.TID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_THREAD_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.PPID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_PARENT_PROCESS_ID,
                                                           targetVariableIndex));
            break;
        case strHash("context.ProcessName"):
            targetVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_PROCESS_NAME,
                                                           targetVariableIndex));
            break;
        case strHash("context.ExePathName"):
            targetVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_IMAGE_PATH_NAME,
                                                           targetVariableIndex));
            break;

        case strHash("event.ProviderClass"):
            targetVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_PROVIDER_CLASS_GUID,
                                                           targetVariableIndex));
            break;

        case strHash("event.ID"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_ID,
                                                           targetVariableIndex));
            break;
        case strHash("event.Version"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_VERSION,
                                                           targetVariableIndex));
            break;
        case strHash("event.Channel"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_CHANNEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Level"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_LEVEL,
                                                           targetVariableIndex));
            break;
        case strHash("event.Opcode"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_OPCODE,
                                                           targetVariableIndex));
            break;
        case strHash("event.Task"):
            targetVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(SET_REMOVE_EVENT_TASK,
                                                           targetVariableIndex));
            break;

        default:
            throw ConfigException("Invalid field qualifier for REMOVE statement");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretIfSignedNumber() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getSignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("=="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("<"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("<="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash(">"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash(">="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type SignedNumber (== != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfUnsignedNumber() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getUnsignedNumberIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("=="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("<"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("<="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash(">"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash(">="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type UnsignedNumber (== != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfGuid() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getGuidIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("=="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type GUID (== !=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfString8() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getString8Index(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("=="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("CONTAIN"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_CONTAINED_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_CONTAINED_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type String8 (== != CONTAIN NOT_CONTAIN)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfString16() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getString16Index(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("=="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("CONTAIN"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_CONTAINED_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_CONTAINED_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type String16 (== != CONTAIN NOT_CONTAIN)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfFlags() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    leftVariableIndex  = this->getFlagFieldIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
    rightVariableIndex = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("MATCH_ALL"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_MATCH_ALL_FLAGS,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("MATCH_ANY"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_MATCH_ANY_FLAGS,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_MATCH_ALL"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_MATCH_ALL_FLAGS,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_MATCH_ANY"):
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_MATCH_ANY_FLAGS,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type FlagField (MATCH_ALL MATCH_ANY NOT_MATCH_ALL NOT_MATCH_ANY)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfSignedNumberSet() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("CONTAIN"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("=="):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_EQUAL_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("SUBSET"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_SUBSET_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_SUBSET"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_SUBSET_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("DISJOINT"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_DISJOINT_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("INTERSECT"):
            leftVariableIndex  = this->getSignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getSignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_DISJOINT_SIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type SignedNumberSet (CONTAIN NOT_CONTAIN == != SUBSET NOT_SUBSET DISJOINT INTERSECT)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfUnsignedNumberSet() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("CONTAIN"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("=="):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_EQUAL_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("SUBSET"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_SUBSET_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_SUBSET"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_SUBSET_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("DISJOINT"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_DISJOINT_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("INTERSECT"):
            leftVariableIndex  = this->getUnsignedNumbersSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_DISJOINT_UNSIGNED_NUMBER,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type UnsignedNumberSet (CONTAIN NOT_CONTAIN == != SUBSET NOT_SUBSET DISJOINT INTERSECT)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfGuidSet() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("CONTAIN"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("=="):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_EQUAL_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_EQUAL_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("SUBSET"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_SUBSET_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_SUBSET"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_SUBSET_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("DISJOINT"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_DISJOINT_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("INTERSECT"):
            leftVariableIndex  = this->getGuidsSetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_DISJOINT_GUID,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type GUIDSet (CONTAIN NOT_CONTAIN == != SUBSET NOT_SUBSET DISJOINT INTERSECT)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfString8Set() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("CONTAIN_EQUAL"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("CONTAIN_SUBSTR"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_SUBSTRING_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN_EQUAL"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN_SUBSTR"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_SUBSTRING_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("ANY_IN"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_ANY_IN_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("ALL_IN"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_ALL_IN_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_ANY_IN"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_ANY_IN_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_ALL_IN"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_ALL_IN_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("=="):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_EQUAL_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("SUBSET"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_SUBSET_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_SUBSET"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_SUBSET_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("DISJOINT"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_DISJOINT_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("INTERSECT"):
            leftVariableIndex  = this->getStrings8SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_DISJOINT_STRING8,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type String8Set (CONTAIN_EQUAL CONTAIN_SUBSTR NOT_CONTAIN_EQUAL NOT_CONTAIN_SUBSTR ANY_IN ALL_IN NOT_ANY_IN NOT_ALL_IN == != SUBSET NOT_SUBSET DISJOINT INTERSECT)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfString16Set() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 leftVariableIndex  = UNDEFINED8;
    UINT8 rightVariableIndex = UNDEFINED8;
    UINT8 instructionIndex   = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("CONTAIN_EQUAL"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("CONTAIN_SUBSTR"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_SUBSTRING_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN_EQUAL"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_CONTAIN_SUBSTR"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_SUBSTRING_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("ANY_IN"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_ANY_IN_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("ALL_IN"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_ALL_IN_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_ANY_IN"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_ANY_IN_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_ALL_IN"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_ALL_IN_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("=="):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("!="):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_EQUAL_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("SUBSET"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_SUBSET_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("NOT_SUBSET"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_SUBSET_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("DISJOINT"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_DISJOINT_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        case strHash("INTERSECT"):
            leftVariableIndex  = this->getStrings16SetIndex(this->currentLineTokens[1], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            rightVariableIndex = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_DISJOINT_STRING16,
                                                           leftVariableIndex,
                                                           rightVariableIndex));
            this->program.push_back(EtwEventMonInstruction(JUMP, instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with comparison arguments of type String16Set (CONTAIN_EQUAL CONTAIN_SUBSTR NOT_CONTAIN_EQUAL NOT_CONTAIN_SUBSTR ANY_IN ALL_IN NOT_ANY_IN NOT_ALL_IN == != SUBSET NOT_SUBSET DISJOINT INTERSECT)");
            break;
    }
}

VOID EtwEventMonConfigInterpreter::interpretIfHeaderCapturedCount() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_CAPTURED_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier header.CapturedCount (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfHeaderWrittenCount() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_WRITTEN_EVENT_COUNT,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier header.WrittenCount (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfHeaderTimestamp() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_TIMESTAMP,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier header.Timestamp (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfHeaderExtractionMethod() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EXTRACTION_METHOD,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier header.ExtractionMethod (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextCpuID() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_CPU_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.CpuID (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextIRQL() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_IRQL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.IRQL (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextTID() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_THREAD_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.TID (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextPID() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.PID (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextPPID() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_PARENT_PROCESS_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.PPID (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextProcessName() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN_EQUAL"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EQUAL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("IN_SUBSTR"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_SUBSTRING_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN_EQUAL"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EQUAL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN_SUBSTR"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_SUBSTRING_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN_ANY"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_ANY_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN_ALL"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_ALL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN_ANY"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_ANY_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN_ALL"):
            variableIndex    = this->getStrings8SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_ALL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN"):
            variableIndex    = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_CONTAINED_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            variableIndex    = this->getString8Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_CONTAINED_PROCESS_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.ProcessName (String8) as comparison argument (IN_EQUAL IN_SUBSTR NOT_IN_EQUAL NOT_IN_SUBSTR CONTAIN_ANY CONTAIN_ALL NOT_CONTAIN_ANY NOT_CONTAIN_ALL == != CONTAIN NOT_CONTAIN)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfContextExePathName() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN_EQUAL"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EQUAL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("IN_SUBSTR"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_SUBSTRING_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN_EQUAL"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EQUAL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN_SUBSTR"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_SUBSTRING_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN_ANY"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_ANY_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN_ALL"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_CONTAINED_ALL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN_ANY"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_ANY_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN_ALL"):
            variableIndex    = this->getStrings16SetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_CONTAINED_ALL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("CONTAIN"):
            variableIndex    = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_CONTAINED_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_CONTAIN"):
            variableIndex    = this->getString16Index(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_CONTAINED_IMAGE_PATH_NAME,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier context.ExePathName (String16) as comparison argument (IN_EQUAL IN_SUBSTR NOT_IN_EQUAL NOT_IN_SUBSTR CONTAIN_ANY CONTAIN_ALL NOT_CONTAIN_ANY NOT_CONTAIN_ALL == != CONTAIN NOT_CONTAIN)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventProviderClass() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_PROVIDER_CLASS_GUID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getGuidsSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_PROVIDER_CLASS_GUID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_PROVIDER_CLASS_GUID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getGuidIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_PROVIDER_CLASS_GUID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.ProviderClass (GUID) as comparison argument (IN NOT_IN == !=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventID() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_ID,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.ID (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventVersion() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_VERSION,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Version (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventChannel() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_CHANNEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Channel (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventLevel() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_LEVEL,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Level (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventOpcode() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_OPCODE,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Opcode (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventTask() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_IN_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_IN"):
            variableIndex    = this->getUnsignedNumbersSetIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_SET_NOT_IN_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("=="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_EQUAL_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("!="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_EQUAL_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("<="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_LESS_EQUAL_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">"):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash(">="):
            variableIndex    = this->getUnsignedNumberIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_GREATER_EQUAL_EVENT_TASK,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Task (UnsignedNumber) as comparison argument (IN NOT_IN == != < <= > >=)");
            break;
    }
}
VOID EtwEventMonConfigInterpreter::interpretIfEventKeywords() THROWS(ConfigException)
{
    if (this->currentLineTokens.size() < 5)
        throw ConfigException("Line has not enough tokens.");

    UINT8 variableIndex    = UNDEFINED8;
    UINT8 instructionIndex = UNDEFINED8;

    if (this->currentLineTokens[4] == "GOTO")
    {
        if (this->currentLineTokens.size() < 6)
            throw ConfigException("Line has not enough tokens.");
        instructionIndex = this->getInstructionIndex(this->currentLineTokens[5]) THROWS(ConfigException);
    }
    else if (this->currentLineTokens[4] == "ABORT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_ABORT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_ABORT;
        }
    }
    else if (this->currentLineTokens[4] == "WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "SUPPRESS")
        {
            instructionIndex = STATUS_WRITE_EVENT_SUPPRESS;
        }
        else
        {
            instructionIndex = STATUS_WRITE_EVENT;
        }
    }
    else if (this->currentLineTokens[4] == "DETERMINE_ALL_AND_WRITE_EVENT")
    {
        if (this->currentLineTokens.size() > 5 && this->currentLineTokens[5] == "USE_DRAKVUF")
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
            }
        }
        else
        {
            if (this->currentLineTokens.size() > 6 && this->currentLineTokens[6] == "SUPPRESS")
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
            }
            else
            {
                instructionIndex = STATUS_DETERMINE_ALL_WRITE_EVENT;
            }
        }
    }
    else
    {
        throw ConfigException("Invalid branch target (missing GOTO, ABORT, WRITE_EVENT, etc.)");
    }

    switch (strHash(this->currentLineTokens[2]))
    {
        case strHash("MATCH_ALL"):
            variableIndex    = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_MATCH_ALL_EVENT_KEYWORDS,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("MATCH_ANY"):
            variableIndex    = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_MATCH_ANY_EVENT_KEYWORDS,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_MATCH_ALL"):
            variableIndex    = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_MATCH_ALL_EVENT_KEYWORDS,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        case strHash("NOT_MATCH_ANY"):
            variableIndex    = this->getFlagFieldIndex(this->currentLineTokens[3], PRESENT_VAR_OR_IMM_VALUE) THROWS(ConfigException);
            this->program.push_back(EtwEventMonInstruction(FILTER_VALUE_NOT_MATCH_ANY_EVENT_KEYWORDS,
                                                           variableIndex,
                                                           instructionIndex));
            break;
        default:
            throw ConfigException("Invalid operator for IF statement with field qualifier event.Keywords (FlagField) as comparison argument (MATCH_ALL MATCH_ANY NOT_MATCH_ALL NOT_MATCH_ANY)");
            break;
    }
}



UINT8 EtwEventMonConfigInterpreter::getInstructionIndex(IN const CppStr& token) const THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->labelMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        CppStr msg = CppStr("Label ") + token + CppStr(" could not be found.");
        throw ConfigException(msg.c_str(), caughtException);
    }

    return index;
}

UINT8 EtwEventMonConfigInterpreter::getSignedNumberIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->signedNumberVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_SIGNED_NUMBER)
            {
                if (contains(this->signedNumberVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->signedNumbers.size();
                this->signedNumbers.push_back(0);
                this->signedNumberVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for SignedNumber \"si_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                SINT64 immValue = readSignedNumber(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameSignedNumber(immValue);
                try
                {
                    index = this->signedNumberVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->signedNumbers.size();
                    this->signedNumbers.push_back(immValue);
                    this->signedNumberVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse SignedNumber literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getSignedNumbersSetIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->signedNumberSetVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_SIGNED_NUMBER_SET)
            {
                if (contains(this->signedNumberSetVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->signedNumbersSets.size();
                this->signedNumbersSets.push_back(Set<SINT64>());
                this->signedNumberSetVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for SignedNumberSet \"siset_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                Set<SINT64> immValue = readSignedNumberSet(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameSignedNumberSet(immValue);
                try
                {
                    index = this->signedNumberSetVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->signedNumbersSets.size();
                    this->signedNumbersSets.push_back(immValue);
                    this->signedNumberSetVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse SignedNumberSet literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getUnsignedNumberIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->unsignedNumberVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_UNSIGNED_NUMBER)
            {
                if (contains(this->unsignedNumberVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->unsignedNumbers.size();
                this->unsignedNumbers.push_back(0);
                this->unsignedNumberVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for UnsignedNumber \"ui_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                UINT64 immValue = readUnsignedNumber(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameUnsignedNumber(immValue);
                try
                {
                    index = this->unsignedNumberVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->unsignedNumbers.size();
                    this->unsignedNumbers.push_back(immValue);
                    this->unsignedNumberVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse UnsignedNumber literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getUnsignedNumbersSetIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->unsignedNumberSetVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_UNSIGNED_NUMBER_SET)
            {
                if (contains(this->unsignedNumberSetVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->unsignedNumbersSets.size();
                this->unsignedNumbersSets.push_back(Set<UINT64>());
                this->unsignedNumberSetVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for UnsignedNumberSet \"uiset_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                Set<UINT64> immValue = readUnsignedNumberSet(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameUnsignedNumberSet(immValue);
                try
                {
                    index = this->unsignedNumberSetVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->unsignedNumbersSets.size();
                    this->unsignedNumbersSets.push_back(immValue);
                    this->unsignedNumberSetVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse UnsignedNumberSet literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getGuidIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->guidVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_GUID)
            {
                if (contains(this->guidVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->guids.size();
                this->guids.push_back(GUID());
                this->guidVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for GUID \"guid_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                GUID immValue = readGuid(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameGUID(immValue);
                try
                {
                    index = this->guidVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->guids.size();
                    this->guids.push_back(immValue);
                    this->guidVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse GUID literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getGuidsSetIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->guidSetVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_GUID_SET)
            {
                if (contains(this->guidSetVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->guidsSets.size();
                this->guidsSets.push_back(Set<GUID>());
                this->guidSetVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for GUIDSet \"guidset_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                Set<GUID> immValue = readGuidSet(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameGUIDSet(immValue);
                try
                {
                    index = this->guidSetVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->guidsSets.size();
                    this->guidsSets.push_back(immValue);
                    this->guidSetVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse GUIDSet literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getString8Index(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->string8VariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_STRING8)
            {
                if (contains(this->string8VariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->strings8.size();
                this->strings8.push_back("");
                this->string8VariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for String8 \"str8_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                CppStr8 immValue = readString8(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameString8(immValue);
                try
                {
                    index = this->string8VariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->strings8.size();
                    this->strings8.push_back(immValue);
                    this->string8VariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse String8 literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getStrings8SetIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->string8SetVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_STRING8_SET)
            {
                if (contains(this->string8SetVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->strings8Sets.size();
                this->strings8Sets.push_back(Set<CppStr8>());
                this->string8SetVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for String8Set \"str8set_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                Set<CppStr8> immValue = readString8Set(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameString8Set(immValue);
                try
                {
                    index = this->string8SetVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->strings8Sets.size();
                    this->strings8Sets.push_back(immValue);
                    this->string8SetVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse String8Set literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getString16Index(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->string16VariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_STRING16)
            {
                if (contains(this->string16VariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->strings16.size();
                this->strings16.push_back(u"");
                this->string16VariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for String16 \"str16_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                CppStr16 immValue = readString16(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameString16(immValue);
                try
                {
                    index = this->string16VariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->strings16.size();
                    this->strings16.push_back(immValue);
                    this->string16VariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse String16 literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getStrings16SetIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->string16SetVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_STRING16_SET)
            {
                if (contains(this->string16SetVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->strings16Sets.size();
                this->strings16Sets.push_back(Set<CppStr16>());
                this->string16SetVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for String16Set \"str16set_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                Set<CppStr16> immValue = readString16Set(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameString16Set(immValue);
                try
                {
                    index = this->string16SetVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->strings16Sets.size();
                    this->strings16Sets.push_back(immValue);
                    this->string16SetVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse String16Set literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}
UINT8 EtwEventMonConfigInterpreter::getFlagFieldIndex(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    UINT8 index = UNDEFINED8;
    try
    {
        index = this->flagFieldVariableMap.at(token) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_NEW_VAR)
        {
            if (getDataType(token, PRESENT_VAR_OR_NEW_VAR, false) == DATATYPE_FLAG_FIELD)
            {
                if (contains(this->flagFieldVariableMap, token))
                    throw ConfigException("Variable name is already assigned");
                index = this->flagFields.size();
                this->flagFields.push_back(0);
                this->flagFieldVariableMap[token] = index;
            }
            else
            {
                throw ConfigException("Invalid variable name (variable name have to start with the type prefix for FlagField \"flags_\")");
            }
        }
        else if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                FLAG64 immValue = readFlagField(token) THROWS(ParsingException);
                CppStr varName = getImmediateVariableNameFlagField(immValue);
                try
                {
                    index = this->flagFieldVariableMap.at(varName);
                }
                catch (const OutOfRangeException& caughtException)
                {
                    index = (UINT8) this->flagFields.size();
                    this->flagFields.push_back(immValue);
                    this->flagFieldVariableMap[varName] = index;
                }
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return index;
}

SINT64 EtwEventMonConfigInterpreter::getSignedNumber(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    SINT64 value = UNDEFINED64;
    try
    {
        UINT8 index = this->signedNumberVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->signedNumbers.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readSignedNumber(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
Set<SINT64> EtwEventMonConfigInterpreter::getSignedNumbersSet(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    Set<SINT64> value;
    try
    {
        UINT8 index = this->signedNumberSetVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->signedNumbersSets.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readSignedNumberSet(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
UINT64 EtwEventMonConfigInterpreter::getUnsignedNumber(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    UINT64 value = UNDEFINED64;
    try
    {
        UINT8 index = this->unsignedNumberVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->unsignedNumbers.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readUnsignedNumber(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
Set<UINT64> EtwEventMonConfigInterpreter::getUnsignedNumbersSet(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    Set<UINT64> value;
    try
    {
        UINT8 index = this->unsignedNumberSetVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->unsignedNumbersSets.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readUnsignedNumberSet(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
GUID EtwEventMonConfigInterpreter::getGuid(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    GUID value = GUID();
    try
    {
        UINT8 index = this->guidVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->guids.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readGuid(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
Set<GUID> EtwEventMonConfigInterpreter::getGuidsSet(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    Set<GUID> value;
    try
    {
        UINT8 index = this->guidSetVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->guidsSets.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readGuidSet(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
CppStr8 EtwEventMonConfigInterpreter::getString8(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    CppStr8 value = "";
    try
    {
        UINT8 index = this->string8VariableMap.at(token) THROWS(OutOfRangeException);
        value = this->strings8.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readString8(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
Set<CppStr8> EtwEventMonConfigInterpreter::getStrings8Set(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    Set<CppStr8> value;
    try
    {
        UINT8 index = this->string8SetVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->strings8Sets.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readString8Set(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
CppStr16 EtwEventMonConfigInterpreter::getString16(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    CppStr16 value = u"";
    try
    {
        UINT8 index = this->string16VariableMap.at(token) THROWS(OutOfRangeException);
        value = this->strings16.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readString16(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
Set<CppStr16> EtwEventMonConfigInterpreter::getStrings16Set(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    Set<CppStr16> value;
    try
    {
        UINT8 index = this->string16SetVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->strings16Sets.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readString16Set(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}
FLAG64 EtwEventMonConfigInterpreter::getFlagField(IN const CppStr& token, IN AllowedVariableValueTokens allowedToken) THROWS(ConfigException)
{
    if (allowedToken != PRESENT_VAR && allowedToken != PRESENT_VAR_OR_IMM_VALUE)
    {
        throw ConfigException("On the right side of a static assignment are only names of present variables or immediate values allowed.");
    }

    FLAG64 value = UNDEFINED64;
    try
    {
        UINT8 index = this->flagFieldVariableMap.at(token) THROWS(OutOfRangeException);
        value = this->flagFields.at(index) THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        if (allowedToken == PRESENT_VAR_OR_IMM_VALUE)
        {
            try
            {
                value = readFlagField(token) THROWS(ParsingException);
            }
            catch (const ParsingException& caughtException)
            {
                throw ConfigException("Could not parse FlagField literal", caughtException);
            }
        }
        else
        {
            CppStr msg = CppStr("Variable ") + token + CppStr(" could not be found.");
            throw ConfigException(msg.c_str(), caughtException);
        }
    }

    return value;
}


