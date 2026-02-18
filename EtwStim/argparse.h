



#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <ctype.h>
#include <string.h>
#include <limits.h>
#include <algorithm>
#include <Windows.h>
#include <exception>

#define THROWS(EXCEPTION)


inline CONST CHAR** find(IN CONST CHAR** strArrayBegin, IN CONST CHAR** strArrayEnd, IN CONST CHAR* targetStr)
{
    if (targetStr == NULL || strArrayBegin == NULL || strArrayEnd == NULL)
        return NULL;

    UINT16 targetStrLength = strlen(targetStr);

    while (strArrayBegin < strArrayEnd)
    {
        if (strcmp(*strArrayBegin, targetStr) == 0)
            break;

        strArrayBegin++;
    }

    return strArrayBegin;
}


inline INT64 parseInt(IN CONST CHAR* str) THROWS(std::exception)
{
    CHAR* endptr = NULL;
    errno = 0;
    INT64 value = strtol(str, &endptr, 0);

    if (errno != 0 || endptr == NULL || *endptr != '\0')
    {
        if (endptr == NULL)
            throw std::exception("cloud not parse integer CLI argument: string is not a valid integer number");
        if (endptr == str)
            throw std::exception("cloud not parse integer CLI argument: string is not a valid integer number");
        while (*endptr == '\0') {
            if (!isspace(*endptr))
                throw std::exception("cloud not parse integer CLI argument: invalid trailing characters");
            endptr++;
        }
        if (errno == ERANGE)
            throw std::exception("cloud not parse integer CLI argument: given number is too big or to small (Overflow/Underflow)");
    }

    return value;
}

inline DOUBLE parseFloat(IN CONST CHAR* str) THROWS(std::exception)
{
    CHAR* endptr = NULL;
    errno = 0;
    DOUBLE value = strtod(str, &endptr);

    if (errno != 0 || endptr == NULL || endptr == str)
    {
        if (endptr == NULL)
            throw std::exception("cloud not parse float CLI argument: string is not a valid float number");
        if (endptr == str)
            throw std::exception("cloud not parse float CLI argument: string is not a valid float number");
        while (*endptr == '\0') {
            if (!isspace(*endptr))
                throw std::exception("cloud not parse float CLI argument: invalid trailing characters");
            endptr++;
        }
        if (errno == ERANGE)
            throw std::exception("cloud not parse float CLI argument: given number is too big or to small (Overflow/Underflow)");
    }

    return value;
}

inline WCHAR* strToWStr(IN CONST CHAR* input) THROWS(std::exception)
{
    UINT   format       = CP_UTF8;
    UINT16 bufferLength = MultiByteToWideChar(format, 0, input, -1, NULL, 0);
    if (bufferLength == 0)
    {
        // If UTF8-to-UTF16LE conversion failed, we try ACP-to-UTF16LE conversion (with local ANSI-Codepage)
        format       = CP_ACP;
        bufferLength = MultiByteToWideChar(format, 0, input, -1, NULL, 0);
        if (bufferLength == 0)
            throw std::exception("could not convert UTF8/ACP CLI argument to an UTF16LE wide string");
    }

    WCHAR* buffer = (WCHAR*) malloc(bufferLength * sizeof(WCHAR));


    UINT16 bytesConverted = MultiByteToWideChar(format, 0, input, -1, buffer, bufferLength);
    if (bytesConverted == 0)
    {
        free(buffer);
        throw std::exception("could not convert UTF8/ACP CLI argument to an UTF16LE wide string");
    }

    return buffer;
}

inline CHAR* wstrToStr(IN CONST WCHAR* input) THROWS(std::exception)
{
    UINT   format = CP_UTF8;
    UINT16 bufferLength = WideCharToMultiByte(format, 0, input, -1, NULL, 0, NULL, NULL);
    if (bufferLength == 0)
    {
        // If UTF16LE-to-UTF8 conversion failed, we try UTF16LE-to-ACP conversion (with local ANSI-Codepage)
        format = CP_ACP;
        bufferLength = WideCharToMultiByte(format, 0, input, -1, NULL, 0, NULL, NULL);
        if (bufferLength == 0)
            throw std::exception("could not convert UTF16LE CLI argument to an UTF8/ACP string");
    }

    CHAR* buffer = (CHAR*) malloc(bufferLength * sizeof(CHAR));


    UINT16 bytesConverted = WideCharToMultiByte(format, 0, input, -1, buffer, bufferLength, NULL, NULL);
    if (bytesConverted == 0)
    {
        free(buffer);
        throw std::exception("could not convert UTF16LE CLI argument to an UTF8/ACP string");
    }

    return buffer;
}


inline CONST CHAR* getCliOptionStr(IN CONST CHAR** cliArgArray,    IN       UINT32 cliArgArrayLength,
                                   IN CONST CHAR*  optionStrShort, IN CONST CHAR*  optionStrLong,     IN BOOL   optionRequired,
                                   IN       UINT8  valueIndex,     IN       BOOL   valueRequired,     IN UINT16 valueStrMaxLength,
                                   IN CONST CHAR*  defaultStr)
                                   THROWS(std::exception)
{
    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iter = NULL;
    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterShort;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterLong;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }
    else
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultStr;
    }

    if ((iter + (valueIndex + 1)) >= end)
    {
        if (valueRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultStr;
    }

    CONST CHAR* valueStr = *(iter + (valueIndex + 1));
    if (strlen(valueStr) > valueStrMaxLength)
    {
        throw std::exception("cloud not parse CLI arguments: argument string to long");
    }

    return valueStr;
}

inline CONST WCHAR* getCliOptionWStr(IN CONST CHAR** cliArgArray,   IN       UINT32 cliArgArrayLength,
                                     IN CONST CHAR* optionStrShort, IN CONST CHAR* optionStrLong,      IN BOOL   optionRequired,
                                     IN       UINT8  valueIndex,    IN       BOOL   valueRequired,     IN UINT16 valueStrMaxLength,
                                     IN CONST WCHAR* defaultWStr)
                                     THROWS(std::exception)
{
    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iter      = NULL;
    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterShort;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterLong;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }
    else
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultWStr;
    }

    if ((iter + (valueIndex + 1)) >= end)
    {
        if (valueRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultWStr;
    }

    CONST WCHAR* valueWStr = strToWStr(*(iter + (valueIndex + 1))) THROWS(std::exception);
    if (wcslen(valueWStr) > valueStrMaxLength)
    {
        throw std::exception("cloud not parse CLI arguments: argument string to long");
    }

    return valueWStr;
}

inline INT64 getCliOptionInt(IN CONST CHAR** cliArgArray,    IN       UINT32 cliArgArrayLength,
                             IN CONST CHAR*  optionStrShort, IN CONST CHAR*  optionStrLong,     IN BOOL optionRequired,
                             IN       UINT8  valueIndex,     IN       BOOL   valueRequired,
                             IN       INT64  defaultValue)
                             THROWS(std::exception)
{
    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iter = NULL;
    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterShort;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterLong;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }
    else
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultValue;
    }

    if ((iter + (valueIndex + 1)) >= end)
    {
        if (valueRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultValue;
    }

    return parseInt(*(iter + (valueIndex + 1))) THROWS(std::exception);
}

inline DOUBLE getCliOptionFloat(IN CONST CHAR** cliArgArray,    IN       UINT32 cliArgArrayLength,
                                IN CONST CHAR*  optionStrShort, IN CONST CHAR*  optionStrLong,     IN BOOL optionRequired,
                                IN       UINT8  valueIndex,     IN       BOOL   valueRequired,
                                IN       DOUBLE defaultValue)
                                THROWS(std::exception)
{
    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iter = NULL;
    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (std::find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterShort;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (std::find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterLong;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }
    else
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultValue;
    }

    if ((iter + (valueIndex + 1)) >= end)
    {
        if (valueRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultValue;
    }

    return parseFloat(*(iter + (valueIndex + 1))) THROWS(std::exception);
}

inline UINT16 getCliOptionMapIndex(IN CONST CHAR** cliArgArray,    IN       UINT32 cliArgArrayLength,
                                   IN CONST CHAR*  optionStrShort, IN CONST CHAR*  optionStrLong,     IN BOOL   optionRequired,
                                   IN       UINT8  valueIndex,     IN       BOOL   valueRequired,
                                   IN CONST CHAR** map,            IN       UINT16 mapLength,         IN UINT16 defaultIndex)
                                   THROWS(std::exception)
{
    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iter = NULL;
    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterShort;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        iter = iterLong;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }
    else
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultIndex;
    }

    if ((iter + (valueIndex + 1)) >= end)
    {
        if (valueRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");
        return defaultIndex;
    }

    CONST CHAR* argStr = *(iter + (valueIndex + 1));
    UINT16 index = 0xFFFF;
    for (UINT16 i = 0; i < mapLength; i++)
    {
        if (strcmp(map[i], argStr) == 0)
        {
            index = i;
            break;
        }
    }

    if (index == 0xFFFF)
    {
        throw std::exception("cloud not parse CLI ENUM argument: invalid identifier");
    }

    return index;
}

inline BOOL getCliOptionBool(IN CONST CHAR** cliArgArray,         IN       UINT32 cliArgArrayLength,
                             IN CONST CHAR*  trueOptionStrShort,  IN CONST CHAR* trueOptionStrLong,
                             IN CONST CHAR*  falseOptionStrShort, IN CONST CHAR* falseOptionStrLong, IN BOOL optionRequired,
                             IN       BOOL   defaultState)
                             THROWS(std::exception)
{
    BOOL trueShortExists  = false;
    BOOL trueLongExists   = false;
    BOOL falseShortExists = false;
    BOOL falseLongExists  = false;

    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iterTrueShort  = find(begin, end, trueOptionStrShort);
    CONST CHAR** iterTrueLong   = find(begin, end, trueOptionStrLong);
    CONST CHAR** iterFalseShort = find(begin, end, falseOptionStrShort);
    CONST CHAR** iterFalseLong  = find(begin, end, falseOptionStrLong);

    if (iterTrueShort != NULL && iterTrueShort != end)
    {
        if (find(iterTrueShort + 1, end, trueOptionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        trueShortExists = true;
    }
    if (iterTrueLong != NULL && iterTrueLong != end)
    {
        if (find(iterTrueLong + 1, end, trueOptionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        trueLongExists = true;
    }
    if (iterFalseShort != NULL && iterFalseShort != end)
    {
        if (find(iterFalseShort + 1, end, falseOptionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        falseShortExists = true;
    }
    if (iterFalseLong != NULL && iterFalseLong != end)
    {
        if (find(iterFalseLong + 1, end, falseOptionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        falseLongExists = true;
    }

    BOOL result = defaultState;
    if (!trueShortExists && !trueLongExists && !falseShortExists && !falseLongExists)
    {
        if (optionRequired)
            throw std::exception("cloud not parse CLI arguments: missing CLI argument");

        result = defaultState;
    }
    else if (trueShortExists && !trueLongExists && !falseShortExists && !falseLongExists)
    {
        result = true;
    }
    else if (!trueShortExists && trueLongExists && !falseShortExists && !falseLongExists)
    {
        result = true;
    }
    else if (!trueShortExists && !trueLongExists && falseShortExists && !falseLongExists)
    {
        result = false;
    }
    else if (!trueShortExists && !trueLongExists && !falseShortExists && falseLongExists)
    {
        result = false;
    }
    else
    {
        throw std::exception("cloud not parse CLI arguments: multiple CLI option");
    }

    return result;
}

inline BOOL cliOptionExists(IN CONST CHAR** cliArgArray,    IN       UINT32 cliArgArrayLength,
                            IN CONST CHAR*  optionStrShort, IN CONST CHAR*  optionStrLong,     IN BOOL multipleExistencesPermitted = false)
                            THROWS(std::exception)
{
    BOOL exists = false;

    CONST CHAR** begin = cliArgArray;
    CONST CHAR** end   = cliArgArray + cliArgArrayLength;

    CONST CHAR** iterShort = find(begin, end, optionStrShort);
    CONST CHAR** iterLong  = find(begin, end, optionStrLong);
    if ((iterShort != NULL && iterShort != end) && (iterLong == NULL || iterLong == end))
    {
        if (!multipleExistencesPermitted && find(iterShort + 1, end, optionStrShort) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        exists = true;
    }
    else if ((iterShort == NULL || iterShort == end) && (iterLong != NULL && iterLong != end))
    {
        if (!multipleExistencesPermitted && find(iterLong + 1, end, optionStrLong) != end)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        exists = true;
    }
    else if ((iterShort != NULL && iterShort != end) || (iterLong != NULL && iterLong != end))
    {
        if (!multipleExistencesPermitted)
        {
            throw std::exception("cloud not parse CLI arguments: multiple CLI option");
        }
        exists = true;
    }

    return exists;
}


