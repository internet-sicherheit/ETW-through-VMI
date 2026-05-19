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



#ifndef GUID_H
#define GUID_H

#include "libhypersis/types.h"
#include "libhypersis/stringutils/stringutils.h"
#include <iomanip>


struct GUID
{
    union
    {
        BYTE guid[16];
        struct
        {
            UINT32 group0;
            UINT16 group1;
            UINT16 group2;
            BYTE   group3[8];
        };
    };

    inline GUID();
    inline GUID(IN const CppStr& str) THROWS(InvalidArgException);

    inline bool isUndefined() const;

    inline bool operator == (IN const GUID& other) const;
    inline bool operator != (IN const GUID& other) const;
    inline bool operator <  (IN const GUID& other) const;
    inline bool operator >  (IN const GUID& other) const;
    inline bool operator <= (IN const GUID& other) const;
    inline bool operator >= (IN const GUID& other) const;

    inline CppStr   toCppStr()   const;
    inline CppStr8  toCppStr8()  const;
    inline CppStr16 toCppStr16() const;
};

inline GUID::GUID()
{
    memset(this->guid, 0, 16);
}
inline GUID::GUID(IN const CppStr& str) THROWS(InvalidArgException)
{
    if (str[0]  != '{' ||
        str[9]  != '-' ||
        str[14] != '-' ||
        str[19] != '-' ||
        str[24] != '-' ||
        str[37] != '}')
    {
        throw InvalidArgException("given GUID string is malformed");
    }

    try
    {
        this->group0 = getUInt32FromHexStr(str.c_str() + 1,  8) THROWS(InvalidArgException);
        this->group1 = getUInt16FromHexStr(str.c_str() + 10, 4) THROWS(InvalidArgException);
        this->group2 = getUInt16FromHexStr(str.c_str() + 15, 4) THROWS(InvalidArgException);
        getBytesFromHexStr(this->group3 + 0, 2, str.c_str() + 20,  4) THROWS(InvalidArgException);
        getBytesFromHexStr(this->group3 + 2, 6, str.c_str() + 25, 12) THROWS(InvalidArgException);
    }
    catch (const InvalidArgException& caughtException)
    {
        throw InvalidArgException(CppStr("given GUID string is malformed (") + caughtException.what() + CppStr(")"));
    }
}

inline bool GUID::isUndefined() const
{
    BYTE ZERO[16] = {0};
    return memcmp(this->guid, ZERO, 16) == 0;
}

inline bool GUID::operator == (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) == 0;
}
inline bool GUID::operator != (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) != 0;
}
inline bool GUID::operator <  (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) < 0;
}
inline bool GUID::operator >  (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) > 0;
}
inline bool GUID::operator <= (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) <= 0;
}
inline bool GUID::operator >= (const GUID& other) const
{
    return memcmp(this->guid, other.guid, 16) >= 0;
}

inline CppStr GUID::toCppStr() const
{
    CppStrStream stream;
    stream << '{';
    stream << std::setfill('0') << std::setw(8) << std::uppercase << std::hex << (SINT32) this->group0;
    stream << '-';
    stream << std::setfill('0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group1;
    stream << '-';
    stream << std::setfill('0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group2;
    stream << '-';
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[0];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[1];
    stream << '-';
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[2];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[3];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[4];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[5];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[6];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[7];
    stream << '}';
    return stream.str();
}
inline CppStr8 GUID::toCppStr8() const
{
    CppStr8Stream stream;
    stream << '{';
    stream << std::setfill('0') << std::setw(8) << std::uppercase << std::hex << (SINT32) this->group0;
    stream << '-';
    stream << std::setfill('0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group1;
    stream << '-';
    stream << std::setfill('0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group2;
    stream << '-';
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[0];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[1];
    stream << '-';
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[2];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[3];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[4];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[5];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[6];
    stream << std::setfill('0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[7];
    stream << '}';
    return stream.str();
}
inline CppStr16 GUID::toCppStr16() const
{
    CppStr16Stream stream;
    stream << u'{';
    stream << std::setfill(u'0') << std::setw(8) << std::uppercase << std::hex << (SINT32) this->group0;
    stream << u'-';
    stream << std::setfill(u'0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group1;
    stream << u'-';
    stream << std::setfill(u'0') << std::setw(4) << std::uppercase << std::hex << (SINT32) this->group2;
    stream << u'-';
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[0];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[1];
    stream << u'-';
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[2];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[3];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[4];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[5];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[6];
    stream << std::setfill(u'0') << std::setw(2) << std::uppercase << std::hex << (SINT32) this->group3[7];
    stream << u'}';
    return stream.str();
}


#endif  // GUID_H
