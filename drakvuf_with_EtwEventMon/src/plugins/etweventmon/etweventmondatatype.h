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



#ifndef ETWEVENTMONDATATYPE_H
#define ETWEVENTMONDATATYPE_H

#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/stringutils/stringutils.h"
#include "libhypersis/stringutils/tokenizer.h"
#include "libhypersis/guid/guid.h"

#include "etwproviderclassinfo.h"



enum AllowedVariableValueTokens
{
    PRESENT_VAR,
    PRESENT_VAR_OR_IMM_VALUE,
    PRESENT_VAR_OR_NEW_VAR,
    NEW_VAR
};



enum DataType
{
    DATATYPE_UNDEFINED,
    DATATYPE_SIGNED_NUMBER,
    DATATYPE_SIGNED_NUMBER_SET,
    DATATYPE_UNSIGNED_NUMBER,
    DATATYPE_UNSIGNED_NUMBER_SET,
    DATATYPE_GUID,
    DATATYPE_GUID_SET,
    DATATYPE_STRING8,
    DATATYPE_STRING8_SET,
    DATATYPE_STRING16,
    DATATYPE_STRING16_SET,
    DATATYPE_FLAG_FIELD,

    __DATATYPE_MAX
};

constexpr const CHAR* DATATYPE_NAME[__DATATYPE_MAX] =
{
    [DATATYPE_UNDEFINED]           = "NA",
    [DATATYPE_SIGNED_NUMBER]       = "si",          // 256
    [DATATYPE_SIGNED_NUMBER_SET]   = "siset",       // [125,-26,45,-4789]
    [DATATYPE_UNSIGNED_NUMBER]     = "ui",          // U741
    [DATATYPE_UNSIGNED_NUMBER_SET] = "uiset",       // [U365,U45,U96]
    [DATATYPE_GUID]                = "guid",        // {...}
    [DATATYPE_GUID_SET]            = "guidset",     // [{...},{...},{...},{...}]
    [DATATYPE_STRING8]             = "str8",        // "..."
    [DATATYPE_STRING8_SET]         = "str8set",     // ["...","...","..."]
    [DATATYPE_STRING16]            = "str16",       // W"..."
    [DATATYPE_STRING16_SET]        = "str16set",    // [W"...",W"...",W"..."]
    [DATATYPE_FLAG_FIELD]          = "flags"        // B'--X-'--X-'----'XX-X'-X-X'XXXX'---X'XX--'
                                                    // N'0x10'0x200'0x814'
};



inline DataType getDataType(IN const CppStr& token, IN const AllowedVariableValueTokens allowedTokens, IN BOOL onErrorExcept) THROWS(InvalidDatatypeException)
{
    DataType type = DATATYPE_UNDEFINED;

    if (allowedTokens == PRESENT_VAR_OR_IMM_VALUE)
    {
        switch (token[0])
        {
            case '-':
            case '0': case '1': case '2': case '3': case '4':
            case '5': case '6': case '7': case '8': case '9':
                return DATATYPE_SIGNED_NUMBER;
                break;
            case 'U':
            case 'u':
                return DATATYPE_UNSIGNED_NUMBER;
                break;
            case '{':
                return DATATYPE_GUID;
                break;
            case '\"':
                return DATATYPE_STRING8;
                break;
            case 'W':
                return DATATYPE_STRING16;
                break;
            case '\'':
                return DATATYPE_FLAG_FIELD;
                break;
            case 'N':
                return DATATYPE_FLAG_FIELD;
                break;
            case '[':
                if (token.size() > 1)
                {
                    switch (token[1])
                    {
                        case '-':
                        case '0': case '1': case '2': case '3': case '4':
                        case '5': case '6': case '7': case '8': case '9':
                            return DATATYPE_SIGNED_NUMBER_SET;
                            break;
                        case 'U':
                        case 'u':
                            return DATATYPE_UNSIGNED_NUMBER_SET;
                            break;
                        case '{':
                            return DATATYPE_GUID_SET;
                            break;
                        case '\"':
                            return DATATYPE_STRING8_SET;
                            break;
                        case 'W':
                            return DATATYPE_STRING16_SET;
                            break;
                    }
                }
                break;
        }
    }

    CppStr prefix = token.substr(0, token.find_first_of('_'));
    switch (strHash(prefix))
    {
        case strHash(DATATYPE_NAME[DATATYPE_SIGNED_NUMBER]):
            type = DATATYPE_SIGNED_NUMBER;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_SIGNED_NUMBER_SET]):
            type = DATATYPE_SIGNED_NUMBER_SET;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_UNSIGNED_NUMBER]):
            type = DATATYPE_UNSIGNED_NUMBER;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_UNSIGNED_NUMBER_SET]):
            type = DATATYPE_UNSIGNED_NUMBER_SET;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_GUID]):
            type = DATATYPE_GUID;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_GUID_SET]):
            type = DATATYPE_GUID_SET;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_STRING8]):
            type = DATATYPE_STRING8;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_STRING8_SET]):
            type = DATATYPE_STRING8_SET;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_STRING16]):
            type = DATATYPE_STRING16;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_STRING16_SET]):
            type = DATATYPE_STRING16_SET;
            break;
        case strHash(DATATYPE_NAME[DATATYPE_FLAG_FIELD]):
            type = DATATYPE_FLAG_FIELD;
            break;
        default:
            if (onErrorExcept)
            {
                throw InvalidDatatypeException("Invalid variable name or literal (Token does not match any variable name type prefix or literal type prefix)", token);
            }
            else
            {
                type = DATATYPE_UNDEFINED;
            }
            break;
    }
    return type;
}


inline CppStr getImmediateVariableNameSignedNumber      (IN const SINT64&   immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_SIGNED_NUMBER]) + CppStr("_") + std::to_string(immValue);
}
inline CppStr getImmediateVariableNameUnsignedNumber    (IN const UINT64&   immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_UNSIGNED_NUMBER]) + CppStr("_") + std::to_string(immValue);
}
inline CppStr getImmediateVariableNameGUID              (IN const GUID&     immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_GUID]) + CppStr("_") + immValue.toCppStr();
}
inline CppStr getImmediateVariableNameString8           (IN const CppStr8&  immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_STRING8]) + CppStr("_") + CONV_CPPSTR8_TO_CPPSTR(immValue);
}
inline CppStr getImmediateVariableNameString16          (IN const CppStr16& immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_STRING16]) + CppStr("_") + CONV_CPPSTR16_TO_CPPSTR(immValue);
}
inline CppStr getImmediateVariableNameFlagField         (IN const FLAG64&   immValue)
{
    return CppStr(DATATYPE_NAME[DATATYPE_FLAG_FIELD]) + CppStr("_") + std::to_string(immValue);
}

inline CppStr getImmediateVariableNameSignedNumberSet   (IN const Set<SINT64>&   immValue)
{
    CppStrStream stream;
    for (SINT64 element : immValue)
    {
        stream << '_';
        stream << element;
    }
    if (immValue.empty())
    {
        stream << "_empty";
    }
    return CppStr(DATATYPE_NAME[DATATYPE_SIGNED_NUMBER_SET]) + stream.str();
}
inline CppStr getImmediateVariableNameUnsignedNumberSet (IN const Set<UINT64>&   immValue)
{
    CppStrStream stream;
    for (UINT64 element : immValue)
    {
        stream << '_';
        stream << element;
    }
    if (immValue.empty())
    {
        stream << "_empty";
    }
    return CppStr(DATATYPE_NAME[DATATYPE_UNSIGNED_NUMBER_SET]) + stream.str();
}
inline CppStr getImmediateVariableNameGUIDSet           (IN const Set<GUID>&     immValue)
{
    CppStrStream stream;
    for (const GUID& element : immValue)
    {
        stream << '_';
        stream << element.toCppStr();
    }
    if (immValue.empty())
    {
        stream << "_empty";
    }
    return CppStr(DATATYPE_NAME[DATATYPE_GUID_SET]) + stream.str();
}
inline CppStr getImmediateVariableNameString8Set        (IN const Set<CppStr8>&  immValue)
{
    CppStrStream stream;
    for (const CppStr8& element : immValue)
    {
        stream << '_';
        stream << CONV_CPPSTR8_TO_CPPSTR(element);
    }
    if (immValue.empty())
    {
        stream << "_empty";
    }
    return CppStr(DATATYPE_NAME[DATATYPE_STRING8_SET]) + stream.str();
}
inline CppStr getImmediateVariableNameString16Set       (IN const Set<CppStr16>& immValue)
{
    CppStrStream stream;
    for (const CppStr16& element : immValue)
    {
        stream << '_';
        stream << CONV_CPPSTR16_TO_CPPSTR(element);
    }
    if (immValue.empty())
    {
        stream << "_empty";
    }
    return CppStr(DATATYPE_NAME[DATATYPE_STRING16_SET]) + stream.str();
}


inline SINT64        readSignedNumber      (IN const CppStr& token) THROWS(ParsingException)
{
    SINT64 value = UNDEFINED64;
    try
    {
        CppStr filteredToken = token;
        filteredToken.erase(std::remove(filteredToken.begin(), filteredToken.end(), '\''), filteredToken.end());

        CHAR* strEnd = nullptr;
        value = std::strtoll(filteredToken.c_str(), &strEnd, 0) THROWS(InvalidArgException, OutOfRangeException);
    }
    catch (const InvalidArgException& caughtException)
    {
        throw ParsingException("Could not parse SignedNumber literal.", caughtException, token);
    }
    catch (const OutOfRangeException& caughtException)
    {
        throw ParsingException("Could not parse SignedNumber literal.", caughtException, token);
    }
    return value;
}
inline UINT64        readUnsignedNumber    (IN const CppStr& token) THROWS(ParsingException)
{
    UINT64 value = UNDEFINED64;

    if (token[0] != 'U' && token[0] != 'u')
    {
        throw ParsingException("Could not parse UnsignedNumber literal. (Missing U or u)", token);
    }

    if (token[1] == '_')
    {
        if (token.substr(2, CppStr::npos) == "TRUE")
            value = 1;
        else if (token.substr(2, CppStr::npos) == "FALSE")
            value = 0;
        else if (token.substr(2, CppStr::npos) == "LEVEL_CIRITICAL")
            value = 1;
        else if (token.substr(2, CppStr::npos) == "LEVEL_ERROR")
            value = 2;
        else if (token.substr(2, CppStr::npos) == "LEVEL_WARNING")
            value = 3;
        else if (token.substr(2, CppStr::npos) == "LEVEL_INFORMATION")
            value = 4;
        else if (token.substr(2, CppStr::npos) == "LEVEL_VERBOSE")
            value = 5;
        else if (token.substr(2, CppStr::npos) == "EXTRACTION_METHOD__APPEND")
            value = 0;
        else if (token.substr(2, CppStr::npos) == "EXTRACTION_METHOD__KM__ETW_WRITE_EX__64")
            value = 1;
        else if (token.substr(2, CppStr::npos) == "EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64")
            value = 2;
        else
            throw ParsingException("Could not parse UnsignedNumber literal. (Unknown Constant)", token);
    }
    else
    {
        try
        {
            CppStr filteredToken = token;
            filteredToken.erase(std::remove(filteredToken.begin(), filteredToken.end(), '\''), filteredToken.end());

            CHAR* strEnd = nullptr;
            value = std::strtoull(filteredToken.c_str() + 1, &strEnd, 0) THROWS(InvalidArgException, OutOfRangeException);
        }
        catch (const InvalidArgException& caughtException)
        {
            throw ParsingException("Could not parse UnsignedNumber literal.", caughtException, token);
        }
        catch (const OutOfRangeException& caughtException)
        {
            throw ParsingException("Could not parse UnsignedNumber literal.", caughtException, token);
        }
    }

    return value;
}
inline GUID          readGuid              (IN const CppStr& token) THROWS(ParsingException)
{
    GUID value;
    try
    {
        value = getProviderClassGUID(token);
        if (value.isUndefined())
            value = GUID(token) THROWS(InvalidArgException);
    }
    catch (const InvalidArgException& caughtException)
    {
        throw ParsingException("Could not parse GUID literal.", caughtException, token);
    }
    return value;
}
inline CppStr8       readString8           (IN const CppStr& token) THROWS(ParsingException)
{
    CppStr8 value;

    if (token[0] != '\"')
    {
        throw ParsingException("Could not parse String8 literal. (Missing \")", token);
    }

    if (token[token.size() - 1] != '\"')
    {
        throw ParsingException("Could not parse String8 literal. (Missing \")", token);
    }

    value = CONV_CPPSTR_TO_CPPSTR8(token.substr(1, token.size() - 2));

    return value;
}
inline CppStr16      readString16          (IN const CppStr& token) THROWS(ParsingException)
{
    CppStr16 value;

    if (token[0] != 'W')
    {
        throw ParsingException("Could not parse String16 literal. (Missing W)", token);
    }

    if (token[1] != '\"')
    {
        throw ParsingException("Could not parse String16 literal. (Missing \")", token);
    }

    if (token[token.size() - 1] != '\"')
    {
        throw ParsingException("Could not parse String16 literal. (Missing \")", token);
    }

    value = CONV_CPPSTR_TO_CPPSTR16(token.substr(1, token.size() - 2));

    return value;
}
inline FLAG64        readFlagField         (IN const CppStr& token) THROWS(ParsingException)
{
    FLAG64 value = 0;


    if (token[0] == 'N')
    {
        if (token[1] != '\'')
        {
            throw ParsingException("Could not parse FlagField literal. (Missing \')", token);
        }
        if (token[token.size() - 1] != '\'')
        {
            throw ParsingException("Could not parse FlagField literal. (Missing \')", token);
        }
        UINT16 posBegin = 2;
        UINT64 posEnd   = token.size() - 1;
        value = readUnsignedNumber(CppStr("U") + token.substr(posBegin, posEnd - posBegin)) THROWS(ParsingException);

        //do
        //{
        //    posBegin++;
        //    UINT64 posEnd = token.find('\'', posBegin);
        //    if (posEnd == NPOS)
        //    {
        //        break;
        //    }
        //
        //    value |= readUnsignedNumber(CppStr("U") + token.substr(posBegin, posEnd - posBegin)) THROWS(ParsingException);
        //    posBegin = posEnd;
        //} while(token[posBegin] != '\'' && posBegin < (token.size() - 1));

        return value;
    }


    if (token[0] != 'B')
    {
        throw ParsingException("Could not parse FlagField literal. (Missing N or B')", token);
    }

    if (token[1] != '\'')
    {
        throw ParsingException("Could not parse FlagField literal. (Missing \')", token);
    }

    if (token[token.size() - 1] != '\'')
    {
        throw ParsingException("Could not parse FlagField literal. (Missing \')", token);
    }

    BOOL mustHaveFullLength = token[2] == '\'';

    COUNT8 count = 0;
    for (UINT8 i = 1; i < token.size() - 1; i++)
    {
        if (token[i] == '\'')
        {
            continue;
        }
        else if (token[i] == '-' || token[i] == '0')
        {
            value += 0;
            value <<= 1;
            count++;
        }
        else if (token[i] == 'X' || token[i] == '1')
        {
            value += 1;
            value <<= 1;
            count++;
        }
        else
        {
            throw ParsingException("Could not parse FlagField literal. (use 0 1 X -)", token);
        }
    }

    if (mustHaveFullLength && count < 64)
    {
        throw ParsingException("Could not parse FlagField literal. (not enough bits)", token);
    }

    if (count > 64)
    {
        throw ParsingException("Could not parse FlagField literal. (too many bits)", token);
    }

    return value >> 1;
}

inline Set<SINT64>   readSignedNumberSet   (IN const CppStr& token) THROWS(ParsingException)
{
    Set<SINT64> value;

    if (token[0] != '[')
    {
        throw ParsingException("Could not parse SignedNumberSet literal. (Missing [)", token);
    }

    if (token[token.size() - 1] != ']')
    {
        throw ParsingException("Could not parse SignedNumberSet literal. (Missing ])", token);
    }

    CppStr setStr = token.substr(1, token.size() - 2);

    ArrayList<CppStr> elementTokens = tokenize(setStr, COMMA_TOKENIZER_REGEX);
    for (CppStr elementToken : elementTokens)
    {
        try
        {
            SINT64 element = readSignedNumber(elementToken) THROWS(ParsingException);
            value.insert(element);
        }
        catch(const ParsingException& caughtException)
        {
            throw ParsingException("Could not parse SignedNumberSet literal.", caughtException, token);
        }
    }

    return value;
}
inline Set<UINT64>   readUnsignedNumberSet (IN const CppStr& token) THROWS(ParsingException)
{
    Set<UINT64> value;

    if (token[0] != '[')
    {
        throw ParsingException("Could not parse UnsignedNumberSet literal. (Missing [)", token);
    }

    if (token[token.size() - 1] != ']')
    {
        throw ParsingException("Could not parse UnsignedNumberSet literal. (Missing ])", token);
    }

    CppStr setStr = token.substr(1, token.size() - 2);

    ArrayList<CppStr> elementTokens = tokenize(setStr, COMMA_TOKENIZER_REGEX);

    for (CppStr elementToken : elementTokens)
    {
        try
        {
            UINT64 element = readUnsignedNumber(elementToken) THROWS(ParsingException);
            value.insert(element);
        }
        catch(const ParsingException& caughtException)
        {
            throw ParsingException("Could not parse UnsignedNumberSet literal.", caughtException, token);
        }
    }

    return value;
}
inline Set<GUID>     readGuidSet           (IN const CppStr& token) THROWS(ParsingException)
{
    Set<GUID> value;

    if (token[0] != '[')
    {
        throw ParsingException("Could not parse GUIDSet literal. (Missing [)", token);
    }

    if (token[token.size() - 1] != ']')
    {
        throw ParsingException("Could not parse GUIDSet literal. (Missing ])", token);
    }

    CppStr setStr = token.substr(1, token.size() - 2);

    ArrayList<CppStr> elementTokens = tokenize(setStr, COMMA_TOKENIZER_REGEX);

    for (CppStr elementToken : elementTokens)
    {
        try
        {
            GUID element = readGuid(elementToken) THROWS(ParsingException);
            value.insert(element);
        }
        catch(const ParsingException& caughtException)
        {
            throw ParsingException("Could not parse GUIDSet literal.", caughtException, token);
        }
    }

    return value;
}
inline Set<CppStr8>  readString8Set        (IN const CppStr& token) THROWS(ParsingException)
{
    Set<CppStr8> value;

    if (token[0] != '[')
    {
        throw ParsingException("Could not parse String8Set literal. (Missing [)", token);
    }

    if (token[token.size() - 1] != ']')
    {
        throw ParsingException("Could not parse String8Set literal. (Missing ])", token);
    }

    CppStr setStr = token.substr(1, token.size() - 2);

    ArrayList<CppStr> elementTokens = tokenize(setStr, COMMA_TOKENIZER_REGEX);

    for (CppStr elementToken : elementTokens)
    {
        try
        {
            CppStr8 element = readString8(elementToken) THROWS(ParsingException);
            value.insert(element);
        }
        catch(const ParsingException& caughtException)
        {
            throw ParsingException("Could not parse String8Set literal.", caughtException, token);
        }
    }

    return value;
}
inline Set<CppStr16> readString16Set       (IN const CppStr& token) THROWS(ParsingException)
{
    Set<CppStr16> value;

    if (token[0] != '[')
    {
        throw ParsingException("Could not parse String16Set literal. (Missing [)", token);
    }

    if (token[token.size() - 1] != ']')
    {
        throw ParsingException("Could not parse String16Set literal. (Missing ])", token);
    }

    CppStr setStr = token.substr(1, token.size() - 2);

    ArrayList<CppStr> elementTokens = tokenize(setStr, COMMA_TOKENIZER_REGEX);

    for (CppStr elementToken : elementTokens)
    {
        try
        {
            CppStr16 element = readString16(elementToken) THROWS(ParsingException);
            value.insert(element);
        }
        catch(const ParsingException& caughtException)
        {
            throw ParsingException("Could not parse String16Set literal.", caughtException, token);
        }
    }

    return value;
}


inline CppStr signedNumberToCppStr   (IN const SINT64&   value)
{
    return std::to_string(value);
}
inline CppStr unsignedNumberToCppStr (IN const UINT64&   value)
{
    return std::to_string(value);
}
inline CppStr guidToCppStr           (IN const GUID&     value)
{
    CppStr providerClassName = getProviderClassName(value);
    if (providerClassName != "NA")
    {
        return CppStr("{") + providerClassName + CppStr("}");
    }
    else
    {
        return value.toCppStr();
    }
}
inline CppStr string8ToCppStr        (IN const CppStr8&  value)
{
    CppStrStream stream;
    stream << '\"' << CONV_CPPSTR8_TO_CPPSTR(value) << '\"';
    return stream.str();
}
inline CppStr string16ToCppStr       (IN const CppStr16& value)
{
    CppStrStream stream;
    stream << '\"' << CONV_CPPSTR16_TO_CPPSTR(value) << '\"';
    return stream.str();
}
inline CppStr flagFieldToCppStr      (IN const FLAG64&   value)
{
    FLAG64 flags = value;
    CppStrStream stream;
    stream << '\'';
    for (UINT8 i = 64; i > 0; i--)
    {
        if (i % 8 == 0 && i != 64)
        {
            stream << ' ';
        }
        if ((flags & 0x8000'0000'0000'0000) > 0)
        {
            stream << 'X';
        }
        else
        {
            stream << '-';
        }
        flags <<= 1;
    }
    stream << '\'';
    return stream.str();
}

inline CppStr signedNumberSetToCppStr   (IN const Set<SINT64>&   value)
{
    CppStrStream stream;
    stream << "[";
    for (SINT64 element : value)
    {
        stream << " " << element << " ";
    }
    stream << "]";
    return stream.str();
}
inline CppStr unsignedNumberSetToCppStr (IN const Set<UINT64>&   value)
{
    CppStrStream stream;
    stream << "[";
    for (UINT64 element : value)
    {
        stream << " " << element << " ";
    }
    stream << "]";
    return stream.str();
}
inline CppStr guidSetToCppStr           (IN const Set<GUID>&     value)
{
    CppStrStream stream;
    stream << "[";
    for (const GUID& element : value)
    {
        stream << " " << guidToCppStr(element) << " ";
    }
    stream << "]";
    return stream.str();
}
inline CppStr string8SetToCppStr        (IN const Set<CppStr8>&  value)
{
    CppStrStream stream;
    stream << "[";
    for (const CppStr8& element : value)
    {
        stream << " " << '\"' << CONV_CPPSTR8_TO_CPPSTR(element) << '\"' << " ";
    }
    stream << "]";
    return stream.str();
}
inline CppStr string16SetToCppStr       (IN const Set<CppStr16>& value)
{
    CppStrStream stream;
    stream << "[";
    for (const CppStr16& element : value)
    {
        stream << " " << '\"' << CONV_CPPSTR16_TO_CPPSTR(element) << '\"' << " ";
    }
    stream << "]";
    return stream.str();
}


#endif  // ETWEVENTMONDATATYPE_H

