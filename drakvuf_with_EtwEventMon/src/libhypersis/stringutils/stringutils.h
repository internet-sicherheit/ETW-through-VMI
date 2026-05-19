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



#ifndef STRINGUTILS_H
#define STRINGUTILS_H



#include "libhypersis/types.h"

#include <algorithm>
#include <cctype>
#include <locale>



/*********************************************
 *     S T R I N G   C O N V E R S I O N     *
 *********************************************/

//inline CppStr8Converter  CPPSTR8_CONVERTER;
//inline CppStr16Converter CPPSTR16_CONVERTER;
//inline CppStr32Converter CPPSTR32_CONVERTER;

inline CppStr convertToCppStr(IN const CppStr8& str)
{
    //static CppStr8Converter CPPSTR8_CONVERTER;
    //return CPPSTR8_CONVERTER.to_bytes(str);
    return str;
}
inline CppStr8 convertToCppStr8(IN const CppStr& str)
{
    //static CppStr8Converter CPPSTR8_CONVERTER;
    //return CPPSTR8_CONVERTER.from_bytes(str);
    return str;
}
inline CppStr convertToCppStr(IN const CppStr16& str)
{
    static CppStr16Converter CPPSTR16_CONVERTER;
    return CPPSTR16_CONVERTER.to_bytes(str);
}
inline CppStr16 convertToCppStr16(IN const CppStr& str)
{
    static CppStr16Converter CPPSTR16_CONVERTER;
    return CPPSTR16_CONVERTER.from_bytes(str);
}
inline CppStr convertToCppStr(IN const CppStr32& str)
{
    static CppStr32Converter CPPSTR32_CONVERTER;
    return CPPSTR32_CONVERTER.to_bytes(str);
}
inline CppStr32 convertToCppStr32(IN const CppStr& str)
{
    static CppStr32Converter CPPSTR32_CONVERTER;
    return CPPSTR32_CONVERTER.from_bytes(str);
}

#define CONV_CPPSTR8_TO_CPPSTR(STR)  convertToCppStr(STR)
#define CONV_CPPSTR_TO_CPPSTR8(STR)  convertToCppStr8(STR)
#define CONV_CPPSTR16_TO_CPPSTR(STR) convertToCppStr(STR)
#define CONV_CPPSTR_TO_CPPSTR16(STR) convertToCppStr16(STR)
#define CONV_CPPSTR32_TO_CPPSTR(STR) convertToCppStr(STR)
#define CONV_CPPSTR_TO_CPPSTR32(STR) convertToCppStr32(STR)

#undef CONV_CPPSTR8_TO_CPPSTR
#define CONV_CPPSTR8_TO_CPPSTR(STR) STR
#undef CONV_CPPSTR_TO_CPPSTR8
#define CONV_CPPSTR_TO_CPPSTR8(STR) STR

#define CONV_CPPSTR8_TO_CPPSTR16(STR)  convertToCppStr16(convertToCppStr(STR))
#define CONV_CPPSTR8_TO_CPPSTR32(STR)  convertToCppStr32(convertToCppStr(STR))
#define CONV_CPPSTR16_TO_CPPSTR8(STR)  convertToCppStr8(convertToCppStr(STR))
#define CONV_CPPSTR16_TO_CPPSTR32(STR) convertToCppStr32(convertToCppStr(STR))
#define CONV_CPPSTR32_TO_CPPSTR8(STR)  convertToCppStr8(convertToCppStr(STR))
#define CONV_CPPSTR32_TO_CPPSTR16(STR) convertToCppStr16(convertToCppStr(STR))





/*********************************************
 *            H E X   S T R I N G            *
 *********************************************/

constexpr UINT8 getValueFromHexDigit(IN CHAR hexDigit) THROWS(InvalidArgException)
{
    switch(hexDigit)
    {
    case '0':
        return 0;
        break;
    case '1':
        return 1;
        break;
    case '2':
        return 2;
        break;
    case '3':
        return 3;
        break;
    case '4':
        return 4;
        break;
    case '5':
        return 5;
        break;
    case '6':
        return 6;
        break;
    case '7':
        return 7;
        break;
    case '8':
        return 8;
        break;
    case '9':
        return 9;
        break;
    case 'a':
    case 'A':
        return 10;
        break;
    case 'b':
    case 'B':
        return 11;
        break;
    case 'c':
    case 'C':
        return 12;
        break;
    case 'd':
    case 'D':
        return 13;
        break;
    case 'e':
    case 'E':
        return 14;
        break;
    case 'f':
    case 'F':
        return 15;
        break;
    default:
        throw InvalidArgException("given HEX string contains an invalid digit");
        return UNDEFINED8;
        break;
    }

    throw InvalidArgException("given HEX string contains an invalid digit");
    return UNDEFINED8;
}
constexpr UINT8 getValueFromHexDigit(IN WCHAR hexDigit) THROWS(InvalidArgException)
{
    switch(hexDigit)
    {
    case L'0':
        return 0;
        break;
    case L'1':
        return 1;
        break;
    case L'2':
        return 2;
        break;
    case L'3':
        return 3;
        break;
    case L'4':
        return 4;
        break;
    case L'5':
        return 5;
        break;
    case L'6':
        return 6;
        break;
    case L'7':
        return 7;
        break;
    case L'8':
        return 8;
        break;
    case L'9':
        return 9;
        break;
    case L'a':
    case L'A':
        return 10;
        break;
    case L'b':
    case L'B':
        return 11;
        break;
    case L'c':
    case L'C':
        return 12;
        break;
    case L'd':
    case L'D':
        return 13;
        break;
    case L'e':
    case L'E':
        return 14;
        break;
    case L'f':
    case L'F':
        return 15;
        break;
    default:
        throw InvalidArgException("given HEX string contains an invalid digit");
        return UNDEFINED8;
        break;
    }

    throw InvalidArgException("given HEX string contains an invalid digit");
    return UNDEFINED8;
}
constexpr UINT8 getValueFromHexDigit8(IN CHAR8 hexDigit) THROWS(InvalidArgException)
{
    switch(hexDigit)
    {
    case '0':
        return 0;
        break;
    case '1':
        return 1;
        break;
    case '2':
        return 2;
        break;
    case '3':
        return 3;
        break;
    case '4':
        return 4;
        break;
    case '5':
        return 5;
        break;
    case '6':
        return 6;
        break;
    case '7':
        return 7;
        break;
    case '8':
        return 8;
        break;
    case '9':
        return 9;
        break;
    case 'a':
    case 'A':
        return 10;
        break;
    case 'b':
    case 'B':
        return 11;
        break;
    case 'c':
    case 'C':
        return 12;
        break;
    case 'd':
    case 'D':
        return 13;
        break;
    case 'e':
    case 'E':
        return 14;
        break;
    case 'f':
    case 'F':
        return 15;
        break;
    default:
        throw InvalidArgException("given HEX string contains an invalid digit");
        return UNDEFINED8;
        break;
    }

    throw InvalidArgException("given HEX string contains an invalid digit");
    return UNDEFINED8;
}
constexpr UINT8 getValueFromHexDigit16(IN CHAR16 hexDigit) THROWS(InvalidArgException)
{
    switch(hexDigit)
    {
    case u'0':
        return 0;
        break;
    case u'1':
        return 1;
        break;
    case u'2':
        return 2;
        break;
    case u'3':
        return 3;
        break;
    case u'4':
        return 4;
        break;
    case u'5':
        return 5;
        break;
    case u'6':
        return 6;
        break;
    case u'7':
        return 7;
        break;
    case u'8':
        return 8;
        break;
    case u'9':
        return 9;
        break;
    case u'a':
    case u'A':
        return 10;
        break;
    case u'b':
    case u'B':
        return 11;
        break;
    case u'c':
    case u'C':
        return 12;
        break;
    case u'd':
    case u'D':
        return 13;
        break;
    case u'e':
    case u'E':
        return 14;
        break;
    case u'f':
    case u'F':
        return 15;
        break;
    default:
        throw InvalidArgException("given HEX string contains an invalid digit");
        return UNDEFINED8;
        break;
    }

    throw InvalidArgException("given HEX string contains an invalid digit");
    return UNDEFINED8;
}
constexpr UINT8 getValueFromHexDigit32(IN CHAR32 hexDigit) THROWS(InvalidArgException)
{
    switch(hexDigit)
    {
    case U'0':
        return 0;
        break;
    case U'1':
        return 1;
        break;
    case U'2':
        return 2;
        break;
    case U'3':
        return 3;
        break;
    case U'4':
        return 4;
        break;
    case U'5':
        return 5;
        break;
    case U'6':
        return 6;
        break;
    case U'7':
        return 7;
        break;
    case U'8':
        return 8;
        break;
    case U'9':
        return 9;
        break;
    case U'a':
    case U'A':
        return 10;
        break;
    case U'b':
    case U'B':
        return 11;
        break;
    case U'c':
    case U'C':
        return 12;
        break;
    case U'd':
    case U'D':
        return 13;
        break;
    case U'e':
    case U'E':
        return 14;
        break;
    case U'f':
    case U'F':
        return 15;
        break;
    default:
        throw InvalidArgException("given HEX string contains an invalid digit");
        return UNDEFINED8;
        break;
    }

    throw InvalidArgException("given HEX string contains an invalid digit");
    return UNDEFINED8;
}

inline VOID getBytesFromHexStr(OUT BYTE* buffer, IN SIZE8 bufferSize, IN const CHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT8 bufferIndex = 0;
    UINT8 strIndex    = 0;
    while (str[strIndex] != '\0' && bufferIndex < bufferSize && strIndex < strLength)
    {
        BYTE byte = 0;
        byte += getValueFromHexDigit(str[strIndex]) THROWS(InvalidArgException);
        byte *= 0x10;
        byte += getValueFromHexDigit(str[strIndex + 1]) THROWS(InvalidArgException);;

        buffer[bufferIndex] = byte;

        bufferIndex += 1;
        strIndex    += 2;
    }
    if (strIndex < strLength || bufferIndex < bufferSize)
        throw InvalidArgException("given HEX string is to short for the requested ByteArray");
}
constexpr UINT16 getUInt16FromHexStr(IN const CHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT16 value      = 0;
    UINT8  strIndex   = 0;
    UINT16 multiplier = 0x10'00;
    while (str[strIndex] != '\0' && strIndex < strLength && strIndex < 4)
    {
        value      +=  getValueFromHexDigit(str[strIndex]) * multiplier THROWS(InvalidArgException);
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 4)
        throw InvalidArgException("given HEX string is to short for 16 Bit integer (it has to be 4 characters long)");
    return value;
}
constexpr UINT32 getUInt32FromHexStr(IN const CHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT32 value      = 0;
    UINT8  strIndex   = 0;
    UINT32 multiplier = 0x10'00'00'00;
    while (str[strIndex] != '\0' && strIndex < strLength && strIndex < 8)
    {
        value      +=  getValueFromHexDigit(str[strIndex]) * multiplier THROWS(InvalidArgException);
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 8)
        throw InvalidArgException("given HEX string is to short for 32 Bit integer (it has to be 8 characters long)");
    return value;
}

inline VOID getBytesFromHexStr(OUT BYTE* buffer, IN SIZE8 bufferSize, IN const WCHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT8 bufferIndex = 0;
    UINT8 strIndex    = 0;
    while (str[strIndex] != L'\0' && bufferIndex < bufferSize && strIndex < strLength)
    {
        BYTE byte = 0;
        byte += getValueFromHexDigit(str[strIndex]) THROWS(InvalidArgException);
        byte *= 0x10;
        byte += getValueFromHexDigit(str[strIndex + 1]) THROWS(InvalidArgException);;

        buffer[bufferIndex] = byte;

        bufferIndex += 1;
        strIndex    += 2;
    }
    if (strIndex < strLength || bufferIndex < bufferSize)
        throw InvalidArgException("given HEX string is to short for the requested ByteArray");
}
constexpr UINT16 getUInt16FromHexStr(IN const WCHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT16 value      = 0;
    UINT8  strIndex   = 0;
    UINT16 multiplier = 0x10'00;
    while (str[strIndex] != L'\0' && strIndex < strLength && strIndex < 4)
    {
        value      +=  getValueFromHexDigit(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 4)
        throw InvalidArgException("given HEX string is to short for 16 Bit integer (it has to be 4 characters long)");
    return value;
}
constexpr UINT32 getUInt32FromHexStr(IN const WCHAR* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT32 value      = 0;
    UINT8  strIndex   = 0;
    UINT32 multiplier = 0x10'00'00'00;
    while (str[strIndex] != L'\0' && strIndex < strLength && strIndex < 8)
    {
        value      +=  getValueFromHexDigit(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 8)
        throw InvalidArgException("given HEX string is to short for 32 Bit integer (it has to be 8 characters long)");
    return value;
}

inline VOID getBytesFromHexStr8(OUT BYTE* buffer, IN SIZE8 bufferSize, IN const CHAR8* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT8 bufferIndex = 0;
    UINT8 strIndex    = 0;
    while (str[strIndex] != '\0' && bufferIndex < bufferSize && strIndex < strLength)
    {
        BYTE byte = 0;
        byte += getValueFromHexDigit8(str[strIndex]) THROWS(InvalidArgException);
        byte *= 0x10;
        byte += getValueFromHexDigit8(str[strIndex + 1]) THROWS(InvalidArgException);;

        buffer[bufferIndex] = byte;

        bufferIndex += 1;
        strIndex    += 2;
    }
    if (strIndex < strLength || bufferIndex < bufferSize)
        throw InvalidArgException("given HEX string is to short for the requested ByteArray");
}
constexpr UINT16 getUInt16FromHexStr8(IN const CHAR8* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT16 value      = 0;
    UINT8  strIndex   = 0;
    UINT16 multiplier = 0x10'00;
    while (str[strIndex] != '\0' && strIndex < strLength && strIndex < 4)
    {
        value      +=  getValueFromHexDigit8(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 4)
        throw InvalidArgException("given HEX string is to short for 16 Bit integer (it has to be 4 characters long)");
    return value;
}
constexpr UINT32 getUInt32FromHexStr8(IN const CHAR8* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT32 value      = 0;
    UINT8  strIndex   = 0;
    UINT32 multiplier = 0x10'00'00'00;
    while (str[strIndex] != '\0' && strIndex < strLength && strIndex < 8)
    {
        value      +=  getValueFromHexDigit8(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 8)
        throw InvalidArgException("given HEX string is to short for 32 Bit integer (it has to be 8 characters long)");
    return value;
}

inline VOID getBytesFromHexStr16(OUT BYTE* buffer, IN SIZE8 bufferSize, IN const CHAR16* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT8 bufferIndex = 0;
    UINT8 strIndex    = 0;
    while (str[strIndex] != u'\0' && bufferIndex < bufferSize && strIndex < strLength)
    {
        BYTE byte = 0;
        byte += getValueFromHexDigit16(str[strIndex]) THROWS(InvalidArgException);
        byte *= 0x10;
        byte += getValueFromHexDigit16(str[strIndex + 1]) THROWS(InvalidArgException);;

        buffer[bufferIndex] = byte;

        bufferIndex += 1;
        strIndex    += 2;
    }
    if (strIndex < strLength || bufferIndex < bufferSize)
        throw InvalidArgException("given HEX string is to short for the requested ByteArray");
}
constexpr UINT16 getUInt16FromHexStr16(IN const CHAR16* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT16 value      = 0;
    UINT8  strIndex   = 0;
    UINT16 multiplier = 0x10'00;
    while (str[strIndex] != u'\0' && strIndex < strLength && strIndex < 4)
    {
        value      +=  getValueFromHexDigit16(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 4)
        throw InvalidArgException("given HEX string is to short for 16 Bit integer (it has to be 4 characters long)");
    return value;
}
constexpr UINT32 getUInt32FromHexStr16(IN const CHAR16* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT32 value      = 0;
    UINT8  strIndex   = 0;
    UINT32 multiplier = 0x10'00'00'00;
    while (str[strIndex] != u'\0' && strIndex < strLength && strIndex < 8)
    {
        value      +=  getValueFromHexDigit16(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 8)
        throw InvalidArgException("given HEX string is to short for 32 Bit integer (it has to be 8 characters long)");
    return value;
}

inline VOID getBytesFromHexStr32(OUT BYTE* buffer, IN SIZE8 bufferSize, IN const CHAR32* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT8 bufferIndex = 0;
    UINT8 strIndex    = 0;
    while (str[strIndex] != U'\0' && bufferIndex < bufferSize && strIndex < strLength)
    {
        BYTE byte = 0;
        byte += getValueFromHexDigit32(str[strIndex]) THROWS(InvalidArgException);
        byte *= 0x10;
        byte += getValueFromHexDigit32(str[strIndex + 1]) THROWS(InvalidArgException);;

        buffer[bufferIndex] = byte;

        bufferIndex += 1;
        strIndex    += 2;
    }
    if (strIndex < strLength || bufferIndex < bufferSize)
        throw InvalidArgException("given HEX string is to short for the requested ByteArray");
}
constexpr UINT16 getUInt16FromHexStr32(IN const CHAR32* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT16 value      = 0;
    UINT8  strIndex   = 0;
    UINT16 multiplier = 0x10'00;
    while (str[strIndex] != U'\0' && strIndex < strLength && strIndex < 4)
    {
        value      +=  getValueFromHexDigit32(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 4)
        throw InvalidArgException("given HEX string is to short for 16 Bit integer (it has to be 4 characters long)");
    return value;
}
constexpr UINT32 getUInt32FromHexStr32(IN const CHAR32* str, IN LENGTH8 strLength) THROWS(InvalidArgException)
{
    UINT32 value      = 0;
    UINT8  strIndex   = 0;
    UINT32 multiplier = 0x10'00'00'00;
    while (str[strIndex] != U'\0' && strIndex < strLength && strIndex < 8)
    {
        value      +=  getValueFromHexDigit32(str[strIndex]) THROWS(InvalidArgException);
        value      *=  multiplier;
        multiplier >>= 4;
        strIndex   +=  1;
    }
    if (strIndex < 8)
        throw InvalidArgException("given HEX string is to short for 32 Bit integer (it has to be 8 characters long)");
    return value;
}



/*********************************************
 *         S T R I N G   L E N G T H         *
 *********************************************/

constexpr LENGTH64 strLength(IN const CHAR* str)
{
   LENGTH64 count = 0;
   while(*str != '\0')
   {
      count++;
      str++;
   }
   return count;
}
constexpr LENGTH64 strLengthTermIncluded(IN const CHAR* str)
{
    return strLength(str) + 1;
}
constexpr LENGTH64 strLength(IN const WCHAR* str)
{
   LENGTH64 count = 0;
   while(*str != L'\0')
   {
      count++;
      str++;
   }
   return count;
}
constexpr LENGTH64 strLengthTermIncluded(IN const WCHAR* str)
{
    return strLength(str) + 1;
}
constexpr LENGTH64 strLength8(IN const CHAR8* str)
{
   LENGTH64 count = 0;
   while(*str != '\0')
   {
      count++;
      str++;
   }
   return count;
}
constexpr LENGTH64 strLength8TermIncluded(IN const CHAR8* str)
{
    return strLength8(str) + 1;
}
constexpr LENGTH64 strLength16(IN const CHAR16* str)
{
   LENGTH64 count = 0;
   while(*str != u'\0')
   {
      count++;
      str++;
   }
   return count;
}
constexpr LENGTH64 strLength16TermIncluded(IN const CHAR16* str)
{
    return strLength16(str) + 1;
}
constexpr LENGTH64 strLength32(IN const CHAR32* str)
{
   LENGTH64 count = 0;
   while(*str != U'\0')
   {
      count++;
      str++;
   }
   return count;
}
constexpr LENGTH64 strLength32TermIncluded(IN const CHAR32* str)
{
    return strLength32(str) + 1;
}

inline LENGTH64 strLength(IN const CppStr& str)
{
   return str.length();
}
inline LENGTH64 strLengthTermIncluded(IN const CppStr& str)
{
    return str.length() + 1;
}
inline LENGTH64 strLength(IN const CppWStr& str)
{
   return str.length();
}
inline LENGTH64 strLengthTermIncluded(IN const CppWStr& str)
{
    return str.length() + 1;
}
inline LENGTH64 strLength8(IN const CppStr8& str)
{
   return str.length();
}
inline LENGTH64 strLength8TermIncluded(IN const CppStr8& str)
{
    return str.length() + 1;
}
inline LENGTH64 strLength16(IN const CppStr16& str)
{
   return str.length();
}
inline LENGTH64 strLength16TermIncluded(IN const CppStr16& str)
{
    return str.length() + 1;
}
inline LENGTH64 strLength32(IN const CppStr32& str)
{
   return str.length();
}
inline LENGTH64 strLength32TermIncluded(IN const CppStr32& str)
{
    return str.length() + 1;
}



/*********************************************
 *       S T R I N G   T R I M M I N G       *
 *********************************************/

inline VOID strLeftTrim(MODIFY CppStr& str)
{
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}
inline VOID strLeftTrim(MODIFY CppWStr& str)
{
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}
inline VOID strLeftTrim8(MODIFY CppStr8& str)
{
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}
inline VOID strLeftTrim16(MODIFY CppStr16& str)
{
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}
inline VOID strLeftTrim32(MODIFY CppStr32& str)
{
    str.erase(str.begin(), std::find_if(str.begin(), str.end(), [](unsigned char ch) {
        return !std::isspace(ch);
    }));
}

inline VOID strRightTrim(MODIFY CppStr& str)
{
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}
inline VOID strRightTrim(MODIFY CppWStr& str)
{
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}
inline VOID strRightTrim8(MODIFY CppStr8& str)
{
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}
inline VOID strRightTrim16(MODIFY CppStr16& str)
{
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}
inline VOID strRightTrim32(MODIFY CppStr32& str)
{
    str.erase(std::find_if(str.rbegin(), str.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
    }).base(), str.end());
}

inline const CHAR* getFirstSearchChar(IN const CHAR* str, IN CHAR searchChar)
{
    while (*str != '\0')
    {
        if (*str == searchChar)
            break;
        str++;
    }
    return str;
}
inline const WCHAR* getFirstSearchWChar(IN const WCHAR* wstr, IN WCHAR searchWChar)
{
    while (*wstr != L'\0')
    {
        if (*wstr == searchWChar)
            break;
        wstr++;
    }
    return wstr;
}
inline const CHAR8* getFirstSearchChar8(IN const CHAR8* str8, IN CHAR8 searchChar8)
{
    while (*str8 != '\0')
    {
        if (*str8 == searchChar8)
            break;
        str8++;
    }
    return str8;
}
inline const CHAR16* getFirstSearchChar16(IN const CHAR16* str16, IN CHAR16 searchChar16)
{
    while (*str16 != u'\0')
    {
        if (*str16 == searchChar16)
            break;
        str16++;
    }
    return str16;
}
inline const CHAR32* getFirstSearchChar32(IN const CHAR32* str32, IN CHAR32 searchChar32)
{
    while (*str32 != U'\0')
    {
        if (*str32 == searchChar32)
            break;
        str32++;
    }
    return str32;
}

inline const CHAR* getLastSearchChar(IN const CHAR* str, IN CHAR searchChar)
{
    const CHAR* pstr = str + (strLength(str) - 1);
    while (pstr > str)
    {
        if (*pstr == searchChar)
            break;
        pstr--;
    }
    return pstr;
}
inline const WCHAR* getLastSearchWChar(IN const WCHAR* wstr, IN WCHAR searchWChar)
{
    const WCHAR* pwstr = wstr + (strLength(wstr) - 1);
    while (pwstr > wstr)
    {
        if (*pwstr == searchWChar)
            break;
        pwstr--;
    }
    return pwstr;
}
inline const CHAR8* getLastSearchChar8(IN const CHAR8* str8, IN CHAR8 searchChar8)
{
    const CHAR* pstr8 = str8 + (strLength8(str8) - 1);
    while (pstr8 > str8)
    {
        if (*pstr8 == searchChar8)
            break;
        pstr8--;
    }
    return pstr8;
}
inline const CHAR16* getLastSearchChar16(IN const CHAR16* str16, IN CHAR16 searchChar16)
{
    const CHAR16* pstr16 = str16 + (strLength16(str16) - 1);
    while (pstr16 > str16)
    {
        if (*pstr16 == searchChar16)
            break;
        pstr16--;
    }
    return pstr16;
}
inline const CHAR32* getLastSearchChar32(IN const CHAR32* str32, IN CHAR32 searchChar32)
{
    const CHAR32* pstr32 = str32 + (strLength32(str32) - 1);
    while (pstr32 > str32)
    {
        if (*pstr32 == searchChar32)
            break;
        pstr32--;
    }
    return pstr32;
}



/*********************************************
 *        S T R I N G   H A S H I N G        *
 *********************************************/

constexpr UINT32 strHash(IN const CHAR* str, IN UINT32 h = 0)
{
    return !str[h] ? 5381 : (strHash(str, h + 1) * 33) ^ str[h];
}
constexpr UINT32 strHash(IN const WCHAR* str, IN UINT32 h = 0)
{
    return !str[h] ? 5381 : (strHash(str, h + 1) * 33) ^ str[h];
}
constexpr UINT32 strHash8(IN const CHAR8* str, IN UINT32 h = 0)
{
    return !str[h] ? 5381 : (strHash8(str, h + 1) * 33) ^ str[h];
}
constexpr UINT32 strHash16(IN const CHAR16* str, IN UINT32 h = 0)
{
    return !str[h] ? 5381 : (strHash16(str, h + 1) * 33) ^ str[h];
}
constexpr UINT32 strHash32(IN const CHAR32* str, IN UINT32 h = 0)
{
    return !str[h] ? 5381 : (strHash32(str, h + 1) * 33) ^ str[h];
}

inline UINT32 strHash(IN const CppStr& str)
{
    return strHash(str.c_str());
}
inline UINT32 strHash(IN const CppWStr& str)
{
    return strHash(str.c_str());
}
inline UINT32 strHash8(IN const CppStr8& str)
{
    return strHash8(str.c_str());
}
inline UINT32 strHash16(IN const CppStr16& str)
{
    return strHash16(str.c_str());
}
inline UINT32 strHash32(IN const CppStr32& str)
{
    return strHash32(str.c_str());
}


#endif  // STRINGUTILS_H

