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



#ifndef ETWPROVIDERCLASSINFO_H
#define ETWPROVIDERCLASSINFO_H


#include "libhypersis/types.h"
#include "libhypersis/guid/guid.h"



enum EtwProviderClassType
{
    ETW_UNKNOWN_PROVIDER_CLASS,
    ETW_MOF_PROVIDER_CLASS,
    ETW_MANIFEST_PROVIDER_CLASS,

    __ETW_PROVIDER_CLASS_TYPE_MAX
};

inline const CHAR8* ETW_PROVIDER_CLASS_TYPE_STRING[__ETW_PROVIDER_CLASS_TYPE_MAX] = {
    [ETW_UNKNOWN_PROVIDER_CLASS]  = "unknown",
    [ETW_MOF_PROVIDER_CLASS]      = "MOF",
    [ETW_MANIFEST_PROVIDER_CLASS] = "MANIFEST"
};

struct EtwProviderClassInfo
{
    EtwProviderClassType    type;
    CppStr8                 name;
};


extern Map<CppStr8, GUID> ETW_PROVIDER_CLASS_GUIDS;
extern const Map<GUID, EtwProviderClassInfo> ETW_PROVIDER_CLASS_INFOS;

inline VOID initProviderClassGUID()
{
    for (const std::pair<const GUID, EtwProviderClassInfo>& entry : ETW_PROVIDER_CLASS_INFOS)
    {
        ETW_PROVIDER_CLASS_GUIDS[entry.second.name] = entry.first;
    }
}

inline CppStr8 getProviderClassName(IN const GUID& guid)
{
    try
    {
        return ETW_PROVIDER_CLASS_INFOS.at(guid).name THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        return "unknown";
    }
}

inline EtwProviderClassType getProviderClassType(IN const GUID& guid)
{
    try
    {
        return ETW_PROVIDER_CLASS_INFOS.at(guid).type THROWS(OutOfRangeException);
    }
    catch (const OutOfRangeException& caughtException)
    {
        return ETW_UNKNOWN_PROVIDER_CLASS;
    }
}

inline GUID getProviderClassGUID(IN const CppStr& name)
{
    try
    {
        if (name.at(0) == '{')
        {
            return ETW_PROVIDER_CLASS_GUIDS.at(name.substr(1, name.length() - 2)) THROWS(OutOfRangeException);
        }
        else
        {
            return ETW_PROVIDER_CLASS_GUIDS.at(name) THROWS(OutOfRangeException);
        }
    }
    catch (const OutOfRangeException& caughtException)
    {
        return GUID();
    }
}



#endif  // ETWPROVIDERCLASSINFO_H
