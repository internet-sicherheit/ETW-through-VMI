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



#ifndef ETWEVENT_H
#define ETWEVENT_H

#include "libhypersis/types.h"
#include "libhypersis/logging/logger.h"
#include "libhypersis/exception/exception.h"
#include "libhypersis/stringutils/stringutils.h"
#include "libhypersis/alignment/alignment.h"
#include "libhypersis/guid/guid.h"

#include "etweventmondatatype.h"

#include "etwproviderclassinfo.h"

#include <cstring>
#include <cwchar>
#include <string>



enum ExtractionMethod : ENUM8
{
    EXTRACTION_METHOD__APPEND                        = 0,
    EXTRACTION_METHOD__KM__ETW_WRITE_EX__64          = 1,
    EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64 = 2,

    __EXTRACTION_METHOD_MAX
};
typedef ExtractionMethod ENUM8_EM;

static const CHAR* EXTRACTION_METHOD_STRING[__EXTRACTION_METHOD_MAX] = {
    [EXTRACTION_METHOD__APPEND]                        = "APPEND",
    [EXTRACTION_METHOD__KM__ETW_WRITE_EX__64]          = "KM__ETW_WRITE_EX__64",
    [EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64] = "UM__ETWP_EVENT_WRITE_FULL__64"
};


struct SystemTime
{
    // see Alexander's master's thesis page 82

    UINT16 year;
    UINT16 month;
    UINT16 dayOfWeek;
    UINT16 day;
    UINT16 hour;
    UINT16 minute;
    UINT16 second;
    UINT16 millisecond;

    inline SystemTime()
    {
        this->year        = UNDEFINED16;
        this->month       = UNDEFINED16;
        this->dayOfWeek   = UNDEFINED16;
        this->day         = UNDEFINED16;
        this->hour        = UNDEFINED16;
        this->minute      = UNDEFINED16;
        this->second      = UNDEFINED16;
        this->millisecond = UNDEFINED16;
    }

    inline SystemTime(IN const CppStr8& systemTimeString)
    {
        if (systemTimeString[0] == 'M' && systemTimeString[1] == 'o' && systemTimeString[2] == 'n')
        {
            this->dayOfWeek = 1;
        }
        else if (systemTimeString[0] == 'T' && systemTimeString[1] == 'u' && systemTimeString[2] == 'e')
        {
            this->dayOfWeek = 2;
        }
        else if (systemTimeString[0] == 'W' && systemTimeString[1] == 'e' && systemTimeString[2] == 'd')
        {
            this->dayOfWeek = 3;
        }
        else if (systemTimeString[0] == 'T' && systemTimeString[1] == 'h' && systemTimeString[2] == 'u')
        {
            this->dayOfWeek = 4;
        }
        else if (systemTimeString[0] == 'F' && systemTimeString[1] == 'r' && systemTimeString[2] == 'i')
        {
            this->dayOfWeek = 5;
        }
        else if (systemTimeString[0] == 'S' && systemTimeString[1] == 'a' && systemTimeString[2] == 't')
        {
            this->dayOfWeek = 6;
        }
        else if (systemTimeString[0] == 'S' && systemTimeString[1] == 'u' && systemTimeString[2] == 'n')
        {
            this->dayOfWeek = 7;
        }
        else
        {
            throw ParsingException("Invalid SystemTime string. \n"
                                   "SystemTime string has to start with three character acronym representing the day of week.",
                                   systemTimeString);
        }

        try
        {
            OFFSET64 pos = 0;
            pos = systemTimeString.find(' ', pos);
            this->year = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->year < 1600 || this->year > 3000)
                throw OutOfRangeException("Year out of range.");
            pos = systemTimeString.find('-', pos);
            this->month = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->month < 1 || this->month > 12)
                throw OutOfRangeException("Month out of range.");
            pos = systemTimeString.find('-', pos);
            this->day = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->day < 1 || this->day > 31)
                throw OutOfRangeException("Day out of range.");
            pos = systemTimeString.find(' ', pos);
            this->hour = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->hour < 0 || this->hour > 23)
                throw OutOfRangeException("Hour out of range.");
            pos = systemTimeString.find(':', pos);
            this->minute = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->minute < 0 || this->minute > 59)
                throw OutOfRangeException("Minute out of range.");
            pos = systemTimeString.find(':', pos);
            this->second = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            if (this->second < 0 || this->second > 59)
                throw OutOfRangeException("Second out of range.");
            pos = systemTimeString.find('\'', pos);
            this->millisecond = (UINT16) std::stoi(systemTimeString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
        }
        catch (const InvalidArgException& caughtException)
        {
            throw ParsingException("Invalid SystemTime string. \n"
                                   "Character not allowed.",
                                   systemTimeString);
        }
        catch (const OutOfRangeException& caughtException)
        {
            throw ParsingException("Invalid SystemTime string. \n"
                                   "Number is out of range.",
                                   systemTimeString);
        }
    }

    inline CppStr8 toString() const
    {
        CppStr8Stream strStream;
        switch (this->dayOfWeek)
        {
            case 1:
                strStream << "Mon";
                break;
            case 2:
                strStream << "Tue";
                break;
            case 3:
                strStream << "Wed";
                break;
            case 4:
                strStream << "Thu";
                break;
            case 5:
                strStream << "Fri";
                break;
            case 6:
                strStream << "Sat";
                break;
            case 7:
                strStream << "Sun";
                break;
            default:
                strStream << "---";
                break;
        }
        strStream << "  ";
        strStream << this->year << "-" << this->month << "-" << this->day;
        strStream << "  ";
        strStream << this->hour << ":" << this->minute << ":" << this->second << "'" << this->millisecond;
        return strStream.str();
    }
};


struct SID
{
    // see Alexander's master's thesis page 80

    UINT8  revision;
    UINT8  subAuthorityCount;
    UINT64 indentifierAuthority;
    ArrayList<UINT32> subAuthrorities;

    inline SID(IN const BYTE* buffer, IN SIZE64 bufferSize)
    THROWS(OutOfRangeException)
    {
        if (bufferSize < 8)
            throw OutOfRangeException("you have tried to read data from a location out of buffer range");

        // see Alexander's master's thesis page 80
        this->revision = *((const UINT8*)(buffer + 0));
        this->subAuthorityCount = *((const UINT8*)(buffer + 1));
        this->indentifierAuthority = 0;
        // conversion big endian -> little endian
        *(((BYTE*)&(this->indentifierAuthority)) + 0) = *((const BYTE*)(buffer + 7));
        *(((BYTE*)&(this->indentifierAuthority)) + 1) = *((const BYTE*)(buffer + 6));
        *(((BYTE*)&(this->indentifierAuthority)) + 2) = *((const BYTE*)(buffer + 5));
        *(((BYTE*)&(this->indentifierAuthority)) + 3) = *((const BYTE*)(buffer + 4));
        *(((BYTE*)&(this->indentifierAuthority)) + 4) = *((const BYTE*)(buffer + 3));
        *(((BYTE*)&(this->indentifierAuthority)) + 5) = *((const BYTE*)(buffer + 2));

        if (bufferSize < (8 + this->subAuthorityCount * 4))
            throw OutOfRangeException("you have tried to read data from a location out of buffer range");

        const BYTE* subAuthorityBuffer = buffer + 8;
        for (UINT8 i = 0; i < this->subAuthorityCount; i++)
        {
            subAuthrorities.push_back(*reinterpret_cast<const UINT32*>(subAuthorityBuffer));
            subAuthorityBuffer += 4;
        }
    }

    inline SID(IN const CppStr8& sidString)
    THROWS(ParsingException)
    {
        if (sidString[0] != 'S' || sidString[1] != '-')
        {
            throw ParsingException("Invalid SID string. \n"
                                   "SID string has to start with \'S-\' character sequence.",
                                   sidString);
        }

        try
        {
            OFFSET64 pos = 0;
            pos = sidString.find('-', pos);
            this->revision = (UINT8) std::stoi(sidString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
            pos = sidString.find('-', pos);
            this->indentifierAuthority = (UINT64) std::stoi(sidString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);

            pos = sidString.find('-', pos);
            while (pos != CppStr8::npos)
            {
                UINT32 subAuthority = (UINT32) std::stoi(sidString.substr(pos + 1, CppStr8::npos)) THROWS(InvalidArgException, OutOfRangeException);
                this->subAuthrorities.push_back(subAuthority);
                pos = sidString.find('-', pos);
            }
        }
        catch (const InvalidArgException& caughtException)
        {
            throw ParsingException("Invalid SID string. \n"
                                   "Character not allowed.",
                                   sidString);
        }
        catch (const OutOfRangeException& caughtException)
        {
            throw ParsingException("Invalid SID string. \n"
                                   "Number to big.",
                                   sidString);
        }

        this->subAuthorityCount = this->subAuthrorities.size();
    }

    inline CppStr8 toString() const
    {
        CppStr8Stream strStream;
        strStream << "S";
        strStream << "-" << this->revision;
        strStream << "-" << this->indentifierAuthority;
        for (UINT32 subAuthrority : this->subAuthrorities)
        {
            strStream << "-" << subAuthrority;
        }
        return strStream.str();
    }

    inline SIZE8 getSize() const
    {
        return 8 + subAuthrorities.size() * sizeof(UINT32);
    }

    inline COUNT8 writeToBuffer(OUT BYTE* buffer, IN SIZE8 bufferSize)
    {
        if (bufferSize < this->getSize())
        {
            return 0;
        }

        // see Alexander's master's thesis page 80
        buffer[0] = (BYTE) this->revision;
        buffer[1] = (BYTE) this->subAuthorityCount;

        // conversion little endian -> big endian
        buffer[3] = *(((const BYTE*) this->indentifierAuthority) + 5);
        buffer[4] = *(((const BYTE*) this->indentifierAuthority) + 4);
        buffer[5] = *(((const BYTE*) this->indentifierAuthority) + 3);
        buffer[6] = *(((const BYTE*) this->indentifierAuthority) + 2);
        buffer[7] = *(((const BYTE*) this->indentifierAuthority) + 1);
        buffer[8] = *(((const BYTE*) this->indentifierAuthority) + 0);

        UINT32* subAuthorityBuffer = reinterpret_cast<UINT32*>(buffer + 8);
        for (UINT32 subAuthority : subAuthrorities)
        {
            *subAuthorityBuffer = subAuthority;
            subAuthorityBuffer++;
        }

        return this->getSize();
    }
};


struct UsedFlagField
{
    BOOL providerClassGUID : 1;     //  0

    BOOL eventID       : 1;         //  1
    BOOL eventVersion  : 1;         //  2
    BOOL eventChannel  : 1;         //  3
    BOOL eventLevel    : 1;         //  4
    BOOL eventOpcode   : 1;         //  5
    BOOL eventTask     : 1;         //  6
    BOOL eventKeywords : 1;         //  7

    BOOL cpuID           : 1;       //  8
    BOOL irql            : 1;       //  9
    BOOL threadID        : 1;       // 10
    BOOL processID       : 1;       // 11
    BOOL parentProcessID : 1;       // 12
    BOOL processName     : 1;       // 13
    BOOL imagePathName   : 1;       // 14

    BOOL payload : 1;               // 15
};
typedef UsedFlagField FLAG16_USED;



/*  ETW Event Header Struct Layout  (96 Bytes)
 *
 *       |=========================================|=========================================|
 *    0  | size               .                    | headerSize         .                    |
 *       |--------------------|--------------------|-----------------------------------------|
 *    4  | extractionMethod   | <reserved>         | used               .                    |
 *       |--------------------|--------------------|-----------------------------------------|
 *    8  | writtenEventCount  .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   16  | capturedEventCount .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   24  | timestamp          .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |===================================================================================|
 *   32  | providerClassGUID  .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------|--------------------|--------------------|
 *   48  | eventID            .                    | eventVersion       | eventChannel       |
 *       |--------------------|--------------------|--------------------|--------------------|
 *   52  | eventLevel         | eventOpcode        | eventTask          .                    |
 *       |--------------------|--------------------|-----------------------------------------|
 *   56  | eventKeywords      .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   64  | threadID           .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   72  | processID          .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   80  | parentProcessID    .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 *   88  | cpuID              .                    .                    .                    |
 *       |--------------------|--------------------|-----------------------------------------|
 *   92  | irql               | <reserved>         | payloadSize        .                    |
 *       |====================|====================|=========================================|
 */

class EtwEvent
{
private:
    struct EtwEventHeader {
        SIZE16      size;                   //  0
        SIZE16      headerSize;             //  2
        ENUM8_EM    extractionMethod;       //  4       UnsignedNumber   < special values >
        PAD8        reserved1;              //  5
        FLAG16_USED used;                   //  6
        COUNT64     writtenEventCount;      //  8       UnsignedNumber
        COUNT64     capturedEventCount;     // 16       UnsignedNumber
        TIME64      timestamp;              // 24       UnsignedNumber   < time >

        GUID providerClassGUID;             // 32       GUID

        UINT16 eventID;                     // 48       UnsignedNumber
        UINT8  eventVersion;                // 50       UnsignedNumber
        UINT8  eventChannel;                // 51       UnsignedNumber
        UINT8  eventLevel;                  // 52       UnsignedNumber   < special values >
        UINT8  eventOpcode;                 // 53       UnsignedNumber
        UINT16 eventTask;                   // 54       UnsignedNumber
        FLAG64 eventKeywords;               // 56       FlagField

        UINT64 threadID;                    // 64       UnsignedNumber
        UINT64 processID;                   // 72       UnsignedNumber
        UINT64 parentProcessID;             // 80       UnsignedNumber
        UINT32 cpuID;                       // 88       UnsignedNumber
        UINT8  irql;                        // 92       UnsignedNumber
        PAD8   reserved2;                   // 93

        SIZE16 payloadSize;                 // 94
    } header;

    const CHAR8*  processName;              //          String8
    const CHAR16* imagePathName;            //          String16
    const BYTE*   payload;

    CppStr8  cachedProcessName;
    CppStr16 cachedImagePathName;

public:
    inline EtwEvent()
    {
        this->reset(0, 0, EXTRACTION_METHOD__APPEND, 0);
    }
    inline VOID reset(COUNT64 capturedEventCount, COUNT64 writtenEventCount,
                      ExtractionMethod extractionMethod, TIME64 interceptionTimestamp)
    {
        this->header.extractionMethod   = extractionMethod;
        this->header.capturedEventCount = capturedEventCount;
        this->header.writtenEventCount  = writtenEventCount;
        this->header.timestamp          = interceptionTimestamp;

        ((BYTE*) &(this->header.used))[0] = '\0';
        ((BYTE*) &(this->header.used))[1] = '\0';

        this->processName   = nullptr;
        this->imagePathName = nullptr;
        this->payload       = nullptr;

        this->cachedProcessName   = CppStr8();
        this->cachedImagePathName = CppStr16();
    }

public:
    inline VOID setCapturedEventCount(IN COUNT64 capturedEventCount)
    {
        this->header.capturedEventCount = capturedEventCount;
    }
    inline VOID setWrittenEventCount(IN COUNT64 writtenEventCount)
    {
        this->header.writtenEventCount = writtenEventCount;
    }
    inline VOID setExtractionMethod(IN ExtractionMethod extractionMethod)
    {
        this->header.extractionMethod = extractionMethod;
    }
    inline VOID setTimestamp(IN TIME64 timestamp)
    {
        this->header.timestamp = timestamp;
    }

    inline VOID setProviderClassGUID(IN GUID providerClassGUID)
    {
        this->header.providerClassGUID = providerClassGUID;
        this->header.used.providerClassGUID = true;
    }

    inline VOID setEventID(IN UINT16 eventID)
    {
        this->header.eventID = eventID;
        this->header.used.eventID = true;
    }
    inline VOID setEventVersion(IN UINT8 eventVersion)
    {
        this->header.eventVersion = eventVersion;
        this->header.used.eventVersion = true;
    }
    inline VOID setEventChannel(IN UINT8 eventChannel)
    {
        this->header.eventChannel = eventChannel;
        this->header.used.eventChannel = true;
    }
    inline VOID setEventLevel(IN UINT8 eventLevel)
    {
        this->header.eventLevel = eventLevel;
        this->header.used.eventLevel = true;
    }
    inline VOID setEventOpcode(IN UINT8 eventOpcode)
    {
        this->header.eventOpcode = eventOpcode;
        this->header.used.eventOpcode = true;
    }
    inline VOID setEventTask(IN UINT16 eventTask)
    {
        this->header.eventTask = eventTask;
        this->header.used.eventTask = true;
    }
    inline VOID setEventKeywords(IN FLAG64 eventKeywords)
    {
        this->header.eventKeywords = eventKeywords;
        this->header.used.eventKeywords = true;
    }

    inline VOID setCpuID(IN UINT32 cpuID)
    {
        this->header.cpuID = cpuID;
        this->header.used.cpuID = true;
    }
    inline VOID setIrql(IN UINT8 irql)
    {
        this->header.irql = irql;
        this->header.used.irql = true;
    }
    inline VOID setThreadID(IN UINT64 threadID)
    {
        this->header.threadID = threadID;
        this->header.used.threadID = true;
    }
    inline VOID setProcessID(IN UINT64 processID)
    {
        this->header.processID = processID;
        this->header.used.processID = true;
    }
    inline VOID setParentProcessID(IN UINT64 parentProcessID)
    {
        this->header.parentProcessID = parentProcessID;
        this->header.used.parentProcessID = true;
    }
    inline VOID setProcessName(IN const CHAR8* processNameStr)
    {
        this->processName = processNameStr;
        this->header.used.processName = true;
    }
    inline VOID setImagePathName(IN const CHAR16* imagePathNameStr)
    {
        this->imagePathName = imagePathNameStr;
        this->header.used.imagePathName = true;
    }

    inline VOID setPayload(IN const BYTE* payloadData, IN UINT16 payloadSize)
    {
        this->payload = payloadData;
        this->header.payloadSize = payloadSize;
        this->header.used.payload = true;
    }


    inline BOOL isProviderClassGuidAlreadyDetermined()
    {
        return this->header.used.providerClassGUID;
    }

    inline BOOL isEventIdAlreadyDetermined()
    {
        return this->header.used.eventID;
    }
    inline BOOL isEventVersionAlreadyDetermined()
    {
        return this->header.used.eventVersion;
    }
    inline BOOL isEventChannelAlreadyDetermined()
    {
        return this->header.used.eventChannel;
    }
    inline BOOL isEventLevelAlreadyDetermined()
    {
        return this->header.used.eventLevel;
    }
    inline BOOL isEventOpcodeAlreadyDetermined()
    {
        return this->header.used.eventOpcode;
    }
    inline BOOL isEventTaskAlreadyDetermined()
    {
        return this->header.used.eventTask;
    }
    inline BOOL areEventKeywordsAlreadyDetermined()
    {
        return this->header.used.eventKeywords;
    }

    inline BOOL isCpuIdAlreadyDetermined()
    {
        return this->header.used.cpuID;
    }
    inline BOOL isIrqlAlreadyDetermined()
    {
        return this->header.used.irql;
    }
    inline BOOL isThreadIdAlreadyDetermined()
    {
        return this->header.used.threadID;
    }
    inline BOOL isProcessIdAlreadyDetermined()
    {
        return this->header.used.processID;
    }
    inline BOOL isParentProcessIdAlreadyDetermined()
    {
        return this->header.used.parentProcessID;
    }
    inline BOOL isProcessNameAlreadyDetermined()
    {
        return this->header.used.processName;
    }
    inline BOOL isImagePathNameAlreadyDetermined()
    {
        return this->header.used.imagePathName;
    }

    inline BOOL isPayloadAlreadyDetermined()
    {
        return this->header.used.payload;
    }


    inline ExtractionMethod getExtractionMethod()
    {
        return this->header.extractionMethod;
    }
    inline COUNT64 getCapturedEventCount()
    {
        return this->header.capturedEventCount;
    }
    inline COUNT64 getWrittenEventCount()
    {
        return this->header.writtenEventCount;
    }
    inline TIME64 getTimestamp()
    {
        return this->header.timestamp;
    }

    inline GUID getProviderClassGUID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.providerClassGUID)
            throw EventFieldNotAvailableException("you have tried to access event.ProviderClass but it is not determined yet");
        return this->header.providerClassGUID;
    }

    inline UINT16 getEventID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventID)
            throw EventFieldNotAvailableException("you have tried to access event.ID but it is not determined yet");
        return this->header.eventID;
    }
    inline UINT8 getEventVersion() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventVersion)
            throw EventFieldNotAvailableException("you have tried to access event.Version but it is not determined yet");
        return this->header.eventVersion;
    }
    inline UINT8 getEventChannel() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventChannel)
            throw EventFieldNotAvailableException("you have tried to access event.Channel but it is not determined yet");
        return this->header.eventChannel;
    }
    inline UINT8 getEventLevel() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventLevel)
            throw EventFieldNotAvailableException("you have tried to access event.Level but it is not determined yet");
        return this->header.eventLevel;
    }
    inline UINT8 getEventOpcode() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventOpcode)
            throw EventFieldNotAvailableException("you have tried to access event.Opcode but it is not determined yet");
        return this->header.eventOpcode;
    }
    inline UINT16 getEventTask() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventTask)
            throw EventFieldNotAvailableException("you have tried to access event.Task but it is not determined yet");
        return this->header.eventTask;
    }
    inline FLAG64 getEventKeywords() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.eventKeywords)
            throw EventFieldNotAvailableException("you have tried to access event.Keywords but it is not determined yet");
        return this->header.eventKeywords;
    }

    inline UINT32 getCpuID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.cpuID)
            throw EventFieldNotAvailableException("you have tried to access context.CpuID but it is not determined yet");
        return this->header.cpuID;
    }
    inline UINT8 getIrql() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.irql)
            throw EventFieldNotAvailableException("you have tried to access context.IRQL but it is not determined yet");
        return this->header.irql;
    }
    inline UINT64 getThreadID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.threadID)
            throw EventFieldNotAvailableException("you have tried to access context.TID but it is not determined yet");
        return this->header.threadID;
    }
    inline UINT64 getProcessID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.processID)
            throw EventFieldNotAvailableException("you have tried to access context.PID but it is not determined yet");
        return this->header.processID;
    }
    inline UINT64 getParentProcessID() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.parentProcessID)
            throw EventFieldNotAvailableException("you have tried to access context.PPID but it is not determined yet");
        return this->header.parentProcessID;
    }
    inline const CppStr8& getProcessName() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.processName)
            throw EventFieldNotAvailableException("you have tried to access context.ProcessName but it is not determined yet");
        if (this->cachedProcessName.empty())
        {
            this->cachedProcessName = CppStr8(this->processName);
        }
        return this->cachedProcessName;
    }
    inline const CppStr16& getImagePathName() THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.imagePathName)
            throw EventFieldNotAvailableException("you have tried to access context.ExePathName but it is not determined yet");
        if (this->cachedImagePathName.empty())
        {
            this->cachedImagePathName = CppStr16(this->imagePathName);
        }
        return this->cachedImagePathName;
    }


    inline VOID extendPayload(IN UINT16 size)
    THROWS(EventFieldNotAvailableException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to extend event.Payload but it is not determined yet");
        this->header.payloadSize += size;
    }

    inline SINT8 extractInt8FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 1 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const SINT8*>(this->payload + offset);
    }
    inline UINT8 extractUInt8FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 1 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const UINT8*>(this->payload + offset);
    }
    inline SINT16 extractInt16FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 2 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const SINT16*>(this->payload + offset);
    }
    inline UINT16 extractUInt16FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 2 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const UINT16*>(this->payload + offset);
    }
    inline SINT32 extractInt32FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 4 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const SINT32*>(this->payload + offset);
    }
    inline UINT32 extractUInt32FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 4 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const UINT32*>(this->payload + offset);
    }
    inline SINT64 extractInt64FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 8 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const SINT64*>(this->payload + offset);
    }
    inline UINT64 extractUInt64FromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 8 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const UINT64*>(this->payload + offset);
    }
    inline FLOAT32 extractFloatFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 4 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const FLOAT32*>(this->payload + offset);
    }
    inline FLOAT64 extractDoubleFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 8 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const FLOAT64*>(this->payload + offset);
    }
    inline BOOL extractBooleanFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 4 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const BOOL*>(this->payload + offset);
    }
    inline CppStr8 extractAnsiStringFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + str8LenSafe(reinterpret_cast<const CHAR8*>(this->payload + offset), this->header.payloadSize - offset) > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return CppStr8(reinterpret_cast<const CHAR8*>(this->payload + offset));
    }
    inline CppStr16 extractUnicodeStringFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + str16LenSafe(reinterpret_cast<const CHAR16*>(this->payload + offset), this->header.payloadSize - offset) > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return CppStr16(reinterpret_cast<const CHAR16*>(this->payload + offset));
    }
    inline VirtAddr64 extractPointerFromPayload(IN OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 4 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const VirtAddr64*>(this->payload + offset);
    }
    inline SIZE16 extractBinaryFromPayload(OUT BYTE* buffer, IN OFFSET16 offset, IN SIZE16 blobSize)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + blobSize > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        memcpy(buffer, this->payload + offset, blobSize);
        return blobSize;
    }
    inline GUID extractGUIDFromPayload(OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 16 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const GUID*>(this->payload + offset);
    }
    inline SID extractSIDFromPayload(OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        return SID(this->payload + offset, this->header.payloadSize - offset) THROWS(OutOfRangeException);
    }
    inline TIME64 extractFILETIMEFromPayload(OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 8 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const TIME64*>(this->payload + offset);
    }
    inline SystemTime extractSYSTEMTIMEFromPayload(OFFSET16 offset)
    THROWS(EventFieldNotAvailableException, OutOfRangeException)
    {
        if (!this->header.used.payload)
            throw EventFieldNotAvailableException("you have tried to access event.Payload but it is not determined yet");
        if (offset + 16 > this->header.payloadSize)
            throw OutOfRangeException("you have tried to read data from a location out of event.Payload buffer");
        return *reinterpret_cast<const SystemTime*>(this->payload + offset);
    }


    inline SIZE16 write(MODIFY FILE* stream, IN BOOL autoFlush = false)
    {
        this->determineSize();

        SIZE16 size = 0;

        size += fwrite(&(this->header), sizeof(EtwEventHeader), 1, stream) * sizeof(EtwEventHeader);

        if (this->header.used.processName)
        {
            const CHAR8* str = this->processName;
            while (*str != '\0')
            {
                size += fwrite(str, sizeof(CHAR8), 1, stream) * sizeof(CHAR8);
                str++;
            }
            size += fwrite(str, sizeof(CHAR8), 1, stream) * sizeof(CHAR8);
        }
        if (this->header.used.imagePathName)
        {
            size += writeAlignmentBytes(stream, size, 2);

            const CHAR16* str = this->imagePathName;
            while (*str != u'\0')
            {
                size += fwrite(str, sizeof(CHAR16), 1, stream) * sizeof(CHAR16);
                str++;
            }
            size += fwrite(str, sizeof(CHAR16), 1, stream) * sizeof(CHAR16);
        }

        if (this->header.used.payload)
        {
            size += writeAlignmentBytes(stream, size, 8);

            size += fwrite(this->payload, sizeof(BYTE), this->header.payloadSize, stream) * sizeof(BYTE);
        }

        size += writeAlignmentBytes(stream, size, 8);

        if (autoFlush)
            fflush(stream);

        return size;
    }


    inline VOID print(MODIFY FILE* stream = stdout, IN OutputFormat outputFormat = OUTPUT_JSON, IN BOOL printUnusedFields = true, IN BOOL autoFlush = false)
    {
        this->determineSize();

        if (outputFormat == OUTPUT_TXT || outputFormat == OUTPUT_DEFAULT)
        {
            fprintf(stream, "[EtwEventMon]\n");

            fprintf(stream, "Event: %" PRIu64 " \n", (UINT64) this->header.writtenEventCount);
            fprintf(stream, "   header: \n");
            fprintf(stream, "      UINT64 WrittenCount:     %" PRIu64 "      \n", (UINT64) this->header.writtenEventCount);
            fprintf(stream, "      UINT64 CapturedCount:    %" PRIu64 "      \n", (UINT64) this->header.capturedEventCount);
            fprintf(stream, "      TIME64 Timestamp:        %" PRIu64 " µs   \n", (UINT64) this->header.timestamp);
            fprintf(stream, "      ENUM8  ExtractionMethod: %s (0x%" PRIX8 ")  \n", EXTRACTION_METHOD_STRING[this->header.extractionMethod], (UINT8) this->header.extractionMethod);
            fprintf(stream, "      SIZE16 Size:             %" PRIu16 " Byte \n", (UINT16) this->header.size);
            fprintf(stream, "      SIZE16 HeaderSize:       %" PRIu16 " Byte \n", (UINT16) this->header.headerSize);

            fprintf(stream, "   event: \n");

            if (this->header.used.providerClassGUID)
                fprintf(stream, "      GUID   ProviderClass:    %s   %s\n",
                        this->header.providerClassGUID.toCppStr().c_str(),
                        getProviderClassName(this->header.providerClassGUID).c_str());
            else if (printUnusedFields)
                fprintf(stream, "      GUID   ProviderClass:    NA \n");

            if (this->header.used.eventID)
                fprintf(stream, "      UINT16 ID:               %" PRIu16 " \n", (UINT16) this->header.eventID);
            else if (printUnusedFields)
                fprintf(stream, "      UINT16 ID:               NA \n");

            if (this->header.used.eventVersion)
                fprintf(stream, "      UINT8  Version:          %" PRIu8  " \n", (UINT8)  this->header.eventVersion);
            else if (printUnusedFields)
                fprintf(stream, "      UINT8  Version:          NA \n");

            if (this->header.used.eventChannel)
                fprintf(stream, "      UINT8  Channel:          %" PRIu8  " \n", (UINT8)  this->header.eventChannel);
            else if (printUnusedFields)
                fprintf(stream, "      UINT8  Channel:          NA \n");

            if (this->header.used.eventLevel)
                fprintf(stream, "      UINT8  Level:            %" PRIu8  " \n", (UINT8)  this->header.eventLevel);
            else if (printUnusedFields)
                fprintf(stream, "      UINT8  Level:            NA \n");

            if (this->header.used.eventOpcode)
                fprintf(stream, "      UINT8  OpCode:           %" PRIu8  " \n", (UINT8)  this->header.eventOpcode);
            else if (printUnusedFields)
                fprintf(stream, "      UINT8  OpCode:           NA \n");

            if (this->header.used.eventTask)
                fprintf(stream, "      UINT16 Task:             %" PRIu16 " \n", (UINT16) this->header.eventTask);
            else if (printUnusedFields)
                fprintf(stream, "      UINT16 Task:             NA \n");

            if (this->header.used.eventKeywords)
                fprintf(stream, "      FLAG64 Keywords:         %s  (0x%" PRIX64 ")\n",
                        flagFieldToCppStr(this->header.eventKeywords).c_str(), this->header.eventKeywords);
            else if (printUnusedFields)
                fprintf(stream, "      FLAG64 Keywords:         NA \n");

            fprintf(stream, "   context: \n");

            if (this->header.used.cpuID)
                fprintf(stream, "      UINT32 CpuID:            %" PRIu32 " \n", (UINT32) this->header.cpuID);
            else if (printUnusedFields)
                fprintf(stream, "      UINT32 CpuID:            NA \n");

            if (this->header.used.irql)
                fprintf(stream, "      UINT8  IRQL:             %" PRIu8  " \n", (UINT8)  this->header.irql);
            else if (printUnusedFields)
                fprintf(stream, "      UINT8  IRQL:             NA \n");

            if (this->header.used.threadID)
                fprintf(stream, "      UINT64 TID:              %" PRIu64 " \n", (UINT64) this->header.threadID);
            else if (printUnusedFields)
                fprintf(stream, "      UINT64 TID:              NA \n");

            if (this->header.used.processID)
                fprintf(stream, "      UINT64 PID:              %" PRIu64 " \n", (UINT64) this->header.processID);
            else if (printUnusedFields)
                fprintf(stream, "      UINT64 PID:              NA \n");

            if (this->header.used.parentProcessID)
                fprintf(stream, "      UINT64 PPID:             %" PRIu64 " \n", (UINT64) this->header.parentProcessID);
            else if (printUnusedFields)
                fprintf(stream, "      UINT64 PPID:             NA \n");

            if (this->header.used.processName)
                fprintf(stream, "      STR8   ProcessName:      %s \n", CONV_CPPSTR8_TO_CPPSTR(this->getProcessName()).c_str());
            else if (printUnusedFields)
                fprintf(stream, "      STR8   ProcessName:      NA \n");

            if (this->header.used.imagePathName)
                fprintf(stream, "      STR16  ExePathName:      %s \n", CONV_CPPSTR16_TO_CPPSTR(this->getImagePathName()).c_str());
            else if (printUnusedFields)
                fprintf(stream, "      STR16  ExePathName:      NA \n");

            fprintf(stream, "\n");
        }
        else if (outputFormat == OUTPUT_JSON)
        {
            fprintf(stream, "{");

            fprintf(stream, "\"Plugin\":\"EtwEventMon\", ");
            fprintf(stream, "\"Event\":\"EVENT_CAPTURED\", ");
            fprintf(stream, "\"WrittenCount\":%" PRIu64 ", ",this->header.writtenEventCount);
            fprintf(stream, "\"CapturedCount\":%" PRIu64 ", ",this->header.capturedEventCount);
            fprintf(stream, "\"Time\":%" PRIu64 ", ", this->header.timestamp);
            fprintf(stream, "\"ExtractionMethod\":\"%s\", ", EXTRACTION_METHOD_STRING[this->header.extractionMethod]);

            if (this->header.used.providerClassGUID)
                fprintf(stream, "\"ProviderClass\":\"%s\", ", this->header.providerClassGUID.toCppStr().c_str());
            else if (printUnusedFields)
                fprintf(stream, "\"ProviderClass\":\"NA\", ");

            if (this->header.used.eventID)
                fprintf(stream, "\"EventTypeID\":%" PRIu16 ", ", (UINT16) this->header.eventID);
            else if (printUnusedFields)
                fprintf(stream, "\"EventTypeID\":\"NA\", ");

            if (this->header.used.eventChannel)
                fprintf(stream, "\"EventTypeVerson\":%" PRIu8 ", ", (UINT8) this->header.eventVersion);
            else if (printUnusedFields)
                fprintf(stream, "\"EventTypeVerson\":\"NA\", ");

            if (this->header.used.eventChannel)
                fprintf(stream, "\"Channel\":%" PRIu8 ", ", (UINT8) this->header.eventChannel);
            else if (printUnusedFields)
                fprintf(stream, "\"Channel\":\"NA\", ");

            if (this->header.used.eventLevel)
                fprintf(stream, "\"Level\":%" PRIu8 ", ", (UINT8) this->header.eventLevel);
            else if (printUnusedFields)
                fprintf(stream, "\"Level\":\"NA\", ");

            if (this->header.used.eventOpcode)
                fprintf(stream, "\"OpCode\":%" PRIu8 ", ", (UINT8) this->header.eventOpcode);
            else if (printUnusedFields)
                fprintf(stream, "\"OpCode\":\"NA\", ");

            if (this->header.used.eventTask)
                fprintf(stream, "\"Task\":%" PRIu16 ", ", (UINT16) this->header.eventTask);
            else if (printUnusedFields)
                fprintf(stream, "\"Task\":\"NA\", ");

            if (this->header.used.eventKeywords)
                fprintf(stream, "\"Keywords\":%" PRIu64 ", ", (UINT64) this->header.eventKeywords);
            else if (printUnusedFields)
                fprintf(stream, "\"Keywords\":\"NA\", ");

            if (this->header.used.cpuID)
                fprintf(stream, "\"CpuID\":%" PRIu32 ", ", (UINT32) this->header.cpuID);
            else if (printUnusedFields)
                fprintf(stream, "\"CpuID\":\"NA\", ");

            if (this->header.used.irql)
                fprintf(stream, "\"IRQL\":%" PRIu8 ", ", (UINT8) this->header.irql);
            else if (printUnusedFields)
                fprintf(stream, "\"IRQL\":\"NA\", ");

            if (this->header.used.threadID)
                fprintf(stream, "\"TID\":%" PRIu64 ", ", (UINT64) this->header.threadID);
            else if (printUnusedFields)
                fprintf(stream, "\"TID\":\"NA\", ");

            if (this->header.used.processID)
                fprintf(stream, "\"PID\":%" PRIu64 ", ", (UINT64) this->header.processID);
            else if (printUnusedFields)
                fprintf(stream, "\"PID\":\"NA\", ");

            if (this->header.used.parentProcessID)
                fprintf(stream, "\"PPID\":%" PRIu64 ", ", (UINT64) this->header.parentProcessID);
            else if (printUnusedFields)
                fprintf(stream, "\"PPID\":\"NA\", ");

            if (this->header.used.processName)
                fprintf(stream, "\"ProcessName\":\"%s\", ", CONV_CPPSTR8_TO_CPPSTR(this->getProcessName()).c_str());
            else if (printUnusedFields)
                fprintf(stream, "\"ProcessName\":\"NA\", ");

            if (this->header.used.imagePathName)
                fprintf(stream, "\"ExePathName\":\"%s\"", CONV_CPPSTR16_TO_CPPSTR(this->getImagePathName()).c_str());
            else if (printUnusedFields)
                fprintf(stream, "\"ExePathName\":\"NA\"");

            fprintf(stream, "} \n");
        }

        if (autoFlush)
            fflush(stream);
    }
    inline VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel, IN BOOL isChild, IN UINT8 indentLevel,
                    IN OutputFormat outputFormat = OUTPUT_JSON, IN BOOL printUnusedFields = true)
    {
        this->determineSize();

        if (outputFormat == OUTPUT_TXT || outputFormat == OUTPUT_DEFAULT)
        {
            LOGF(HEAD, "Event: %" PRIu64 " \n", (UINT64) this->header.writtenEventCount);
            LOG (NONE, "   header: \n");
            LOGF(NONE, "      UINT64 WrittenCount:     %" PRIu64 "      \n", (UINT64) this->header.writtenEventCount);
            LOGF(NONE, "      UINT64 CapturedCount:    %" PRIu64 "      \n", (UINT64) this->header.capturedEventCount);
            LOGF(NONE, "      TIME64 Timestamp:        %" PRIu64 " µs   \n", (UINT64) this->header.timestamp);
            LOGF(NONE, "      ENUM8  ExtractionMethod: %s (0x%" PRIX8 ")  \n", EXTRACTION_METHOD_STRING[this->header.extractionMethod], (UINT8) this->header.extractionMethod);
            LOGF(NONE, "      SIZE16 Size:             %" PRIu16 " Byte \n", (UINT16) this->header.size);
            LOGF(NONE, "      SIZE16 HeaderSize:       %" PRIu16 " Byte \n", (UINT16) this->header.headerSize);

            LOG (NONE, "   event: \n");

            if (this->header.used.providerClassGUID)
                LOGF(NONE, "      GUID   ProviderClass:    %s   %s\n",
                    this->header.providerClassGUID.toCppStr().c_str(),
                    getProviderClassName(this->header.providerClassGUID).c_str());
            else if (printUnusedFields)
                LOG (NONE, "      GUID   ProviderClass:    NA \n");

            if (this->header.used.eventID)
                LOGF(NONE, "      UINT16 ID:               %" PRIu16 " \n", (UINT16) this->header.eventID);
            else if (printUnusedFields)
                LOG (NONE, "      UINT16 ID:               NA \n");

            if (this->header.used.eventVersion)
                LOGF(NONE, "      UINT8  Version:          %" PRIu8  " \n", (UINT8)  this->header.eventVersion);
            else if (printUnusedFields)
                LOG (NONE, "      UINT8  Version:          NA \n");

            if (this->header.used.eventChannel)
                LOGF(NONE, "      UINT8  Channel:          %" PRIu8  " \n", (UINT8)  this->header.eventChannel);
            else if (printUnusedFields)
                LOG (NONE, "      UINT8  Channel:          NA \n");

            if (this->header.used.eventLevel)
                LOGF(NONE, "      UINT8  Level:            %" PRIu8  " \n", (UINT8)  this->header.eventLevel);
            else if (printUnusedFields)
                LOG (NONE, "      UINT8  Level:            NA \n");

            if (this->header.used.eventOpcode)
                LOGF(NONE, "      UINT8  OpCode:           %" PRIu8  " \n", (UINT8)  this->header.eventOpcode);
            else if (printUnusedFields)
                LOG (NONE, "      UINT8  OpCode:           NA \n");

            if (this->header.used.eventTask)
                LOGF(NONE, "      UINT16 Task:             %" PRIu16 " \n", (UINT16) this->header.eventTask);
            else if (printUnusedFields)
                LOG (NONE, "      UINT16 Task:             NA \n");

            if (this->header.used.eventKeywords)
                LOGF(NONE, "      FLAG64 Keywords:         %s  (0x%" PRIX64 ")\n",
                        flagFieldToCppStr(this->header.eventKeywords).c_str(), this->header.eventKeywords);
            else if (printUnusedFields)
                LOG (NONE, "      FLAG64 Keywords:         NA \n");

            LOG(NONE, "   context: \n");

            if (this->header.used.cpuID)
                LOGF(NONE, "      UINT32 CpuID:            %" PRIu32 " \n", (UINT32) this->header.cpuID);
            else if (printUnusedFields)
                LOG (NONE, "      UINT32 CpuID:            NA \n");

            if (this->header.used.irql)
                LOGF(NONE, "      UINT8  IRQL:             %" PRIu8  " \n", (UINT8)  this->header.irql);
            else if (printUnusedFields)
                LOG (NONE, "      UINT8  IRQL:             NA \n");

            if (this->header.used.threadID)
                LOGF(NONE, "      UINT64 TID:              %" PRIu64 " \n", (UINT64) this->header.threadID);
            else if (printUnusedFields)
                LOG (NONE, "      UINT64 TID:              NA \n");

            if (this->header.used.processID)
                LOGF(NONE, "      UINT64 PID:              %" PRIu64 " \n", (UINT64) this->header.processID);
            else if (printUnusedFields)
                LOG (NONE, "      UINT64 PID:              NA \n");

            if (this->header.used.parentProcessID)
                LOGF(NONE, "      UINT64 PPID:             %" PRIu64 " \n", (UINT64) this->header.parentProcessID);
            else if (printUnusedFields)
                LOG (NONE, "      UINT64 PPID:             NA \n");

            if (this->header.used.processName)
                LOGF(NONE, "      STR8   ProcessName:      %s \n", CONV_CPPSTR8_TO_CPPSTR(this->getProcessName()).c_str());
            else if (printUnusedFields)
                LOG (NONE, "      STR8   ProcessName:      NA \n");

            if (this->header.used.imagePathName)
                LOGF(NONE, "      STR16  ExePathName:      %s \n", CONV_CPPSTR16_TO_CPPSTR(this->getImagePathName()).c_str());
            else if (printUnusedFields)
                LOG (NONE, "      STR16  ExePathName:      NA \n");

            LOG(FLUSH, "\n");
        }
        else if (outputFormat == OUTPUT_JSON)
        {
            LOG (APPEND, "{");

            LOG (APPEND, "\"Plugin\":\"EtwEventMon\", ");
            LOG (APPEND, "\"Event\":\"EVENT_CAPTURED\", ");
            LOGF(APPEND, "\"WrittenCount\":%" PRIu64 ", ",this->header.writtenEventCount);
            LOGF(APPEND, "\"CapturedCount\":%" PRIu64 ", ",this->header.capturedEventCount);
            LOGF(APPEND, "\"Time\":%" PRIu64 ", ", this->header.timestamp);
            LOGF(APPEND, "\"ExtractionMethod\":\"%s\", ", EXTRACTION_METHOD_STRING[this->header.extractionMethod]);

            if (this->header.used.providerClassGUID)
                LOGF(APPEND, "\"ProviderClass\":\"%s\", ", this->header.providerClassGUID.toCppStr().c_str());
            else if (printUnusedFields)
                LOG (APPEND, "\"ProviderClass\":\"NA\", ");

            if (this->header.used.eventID)
                LOGF(APPEND, "\"EventTypeID\":%" PRIu16 ", ", (UINT16) this->header.eventID);
            else if (printUnusedFields)
                LOG (APPEND, "\"EventTypeID\":\"NA\", ");

            if (this->header.used.eventChannel)
                LOGF(APPEND, "\"EventTypeVerson\":%" PRIu8 ", ", (UINT8) this->header.eventVersion);
            else if (printUnusedFields)
                LOG (APPEND, "\"EventTypeVerson\":\"NA\", ");

            if (this->header.used.eventChannel)
                LOGF(APPEND, "\"Channel\":%" PRIu8 ", ", (UINT8) this->header.eventChannel);
            else if (printUnusedFields)
                LOG (APPEND, "\"Channel\":\"NA\", ");

            if (this->header.used.eventLevel)
                LOGF(APPEND, "\"Level\":%" PRIu8 ", ", (UINT8) this->header.eventLevel);
            else if (printUnusedFields)
                LOG (APPEND, "\"Level\":\"NA\", ");

            if (this->header.used.eventOpcode)
                LOGF(APPEND, "\"OpCode\":%" PRIu8 ", ", (UINT8) this->header.eventOpcode);
            else if (printUnusedFields)
                LOG (APPEND, "\"OpCode\":\"NA\", ");

            if (this->header.used.eventTask)
                LOGF(APPEND, "\"Task\":%" PRIu16 ", ", (UINT16) this->header.eventTask);
            else if (printUnusedFields)
                LOG (APPEND, "\"Task\":\"NA\", ");

            if (this->header.used.eventKeywords)
                LOGF(APPEND, "\"Keywords\":%" PRIu64 ", ", (UINT64) this->header.eventKeywords);
            else if (printUnusedFields)
                LOG (APPEND, "\"Keywords\":\"NA\", ");

            if (this->header.used.cpuID)
                LOGF(APPEND, "\"CpuID\":%" PRIu32 ", ", (UINT32) this->header.cpuID);
            else if (printUnusedFields)
                LOG (APPEND, "\"CpuID\":\"NA\", ");

            if (this->header.used.irql)
                LOGF(APPEND, "\"IRQL\":%" PRIu8 ", ", (UINT8) this->header.irql);
            else if (printUnusedFields)
                LOG (APPEND, "\"IRQL\":\"NA\", ");

            if (this->header.used.threadID)
                LOGF(APPEND, "\"TID\":%" PRIu64 ", ", (UINT64) this->header.threadID);
            else if (printUnusedFields)
                LOG (APPEND, "\"TID\":\"NA\", ");

            if (this->header.used.processID)
                LOGF(APPEND, "\"PID\":%" PRIu64 ", ", (UINT64) this->header.processID);
            else if (printUnusedFields)
                LOG (APPEND, "\"PID\":\"NA\", ");

            if (this->header.used.parentProcessID)
                LOGF(APPEND, "\"PPID\":%" PRIu64 ", ", (UINT64) this->header.parentProcessID);
            else if (printUnusedFields)
                LOG (APPEND, "\"PPID\":\"NA\", ");

            if (this->header.used.processName)
                LOGF(APPEND, "\"ProcessName\":\"%s\", ", CONV_CPPSTR8_TO_CPPSTR(this->getProcessName()).c_str());
            else if (printUnusedFields)
                LOG (APPEND, "\"ProcessName\":\"NA\", ");

            if (this->header.used.imagePathName)
                LOGF(APPEND, "\"ExePathName\":\"%s\"", CONV_CPPSTR16_TO_CPPSTR(this->getImagePathName()).c_str());
            else if (printUnusedFields)
                LOG (APPEND, "\"ExePathName\":\"NA\"");

            LOG (APPEND | FLUSH, "} \n");
        }
    }

private:
    inline VOID determineSize()
    {
        SIZE16 headerSize = 0;
        SIZE16 eventSize  = 0;

        headerSize += sizeof(EtwEventHeader);

        if (this->header.used.processName)
        {
            headerSize += strLength8TermIncluded(this->processName) * sizeof(CHAR8);
        }
        if (this->header.used.imagePathName)
        {
            headerSize += getNumberOfAlignmentBytes(headerSize, 2);
            headerSize += strLength16TermIncluded(this->imagePathName) * sizeof(CHAR16);
        }

        eventSize = headerSize;

        if (this->header.used.payload)
        {
            eventSize += getNumberOfAlignmentBytes(eventSize, 8);
            eventSize += this->header.payloadSize;
        }

        eventSize += getNumberOfAlignmentBytes(eventSize, 8);

        this->header.size       = eventSize;
        this->header.headerSize = headerSize;
    }
};


#endif  // ETWEVENT_H
