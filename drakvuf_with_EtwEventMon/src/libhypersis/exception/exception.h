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



#ifndef EXCEPTION_H
#define EXCEPTION_H



#include "libhypersis/types.h"
#include <iomanip>


static const CHAR* EXCEPTION_MSG_PREFIX_STR = "";
static const CHAR* EXCEPTION_MSG_INDENT_STR = "";      // "[EtwEventMon] " 14 sapces

static const Exception NULL_EXCEPTION;


class ConfigException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT       UINT16     valLineNumber;
    OPT       CppStr     valLine;

    CppStr msg;
    CppStr childMsg;

public:
    ConfigException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT       UINT16     lineNumber     = UNDEFINED16,
        IN OPT       CppStr     line           = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valLineNumber(lineNumber),
        valLine(line)
    {
        this->childMsg = childException.what();
    }
    ConfigException (
        IN MAN const CHAR*      message,
        IN OPT       UINT16     lineNumber     = UNDEFINED16,
        IN OPT       CppStr     line           = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valLineNumber(lineNumber),
        valLine(line)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "ConfigException: ";
        if (this->valLineNumber != UNDEFINED16)
            stream << "[line: " << std::setfill('0') << std::setw(3) << this->valLineNumber << "] ";
        stream << this->ptrMessage;
        if (this->valLine != "")
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->valLine;
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<ConfigException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }

    VOID setLineNumber(IN UINT16 lineNumber)
    {
        this->valLineNumber = lineNumber;
    }

    VOID setLine(IN const CppStr& line, IN UINT16 lineNumber)
    {
        this->valLine       = line;
        this->valLineNumber = lineNumber;
    }
};


class ParsingException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT       CppStr     valToken;

    CppStr msg;
    CppStr childMsg;

public:
    ParsingException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT       CppStr     token          = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valToken(token)
    {
        this->childMsg = childException.what();
    }
    ParsingException (
        IN MAN const CHAR*      message,
        IN OPT       CppStr     token          = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valToken(token)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "ParsingException: ";
        stream << this->ptrMessage;
        if (this->valToken != "")
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << "( Token: " << this->valToken  << " )";
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<ParsingException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }

    VOID setToken(IN const CppStr& token)
    {
        this->valToken = token;
    }
};


class InvalidDatatypeException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT       CppStr     valToken;

    CppStr msg;
    CppStr childMsg;

public:
    InvalidDatatypeException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT       CppStr     token          = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valToken(token)
    {
        this->childMsg = childException.what();
    }
    InvalidDatatypeException (
        IN MAN const CHAR*      message,
        IN OPT       CppStr     token          = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valToken(token)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "InvalidDatatypeException: ";
        stream << this->ptrMessage;

        if (this->valToken != "")
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << "( Token: " << this->valToken << " )";
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<InvalidDatatypeException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }

    VOID setToken(IN const CppStr& token)
    {
        this->valToken = token;
    }
};


class EventFieldNotAvailableException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    CppStr msg;
    CppStr childMsg;

public:
    EventFieldNotAvailableException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        refChildException(childException)
    {
        this->childMsg = childException.what();
    }
    EventFieldNotAvailableException (
        IN MAN const CHAR*      message
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "EventFieldNotAvailableException: ";
        stream << this->ptrMessage;
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<EventFieldNotAvailableException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class VmiException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT const STATUS     valVmiStatus;
    OPT const VirtAddr64 valAccessAddr;

    CppStr msg;
    CppStr childMsg;

public:
    VmiException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const STATUS     vmiStatus      = STATUS_UNDEFINED,
        IN OPT const VirtAddr64 accessAddr     = UNDEFINED64
    ) :
        ptrMessage(message),
        refChildException(childException),
        valVmiStatus(vmiStatus),
        valAccessAddr(accessAddr)
    {
        this->childMsg = childException.what();
    }
    VmiException (
        IN MAN const CHAR*      message,
        IN OPT const STATUS     vmiStatus      = STATUS_UNDEFINED,
        IN OPT const VirtAddr64 accessAddr     = UNDEFINED64
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valVmiStatus(vmiStatus),
        valAccessAddr(accessAddr)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "VmiException: ";
        stream << this->ptrMessage;
        if (this->valVmiStatus != STATUS_UNDEFINED)
            stream << " (Error: " << this->valVmiStatus << ")";
        if (this->valAccessAddr != UNDEFINED64)
            stream << " (Address: " << "0x" << std::hex << this->valAccessAddr << ")";
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<VmiException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class ExecutionException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT       UINT16     valProgramCounter;
    OPT       CppStr     valInstructionString;

    CppStr msg;
    CppStr childMsg;

public:
    ExecutionException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT       UINT16     programCounter    = UNDEFINED16,
        IN OPT       CppStr     instructionString = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valProgramCounter(programCounter),
        valInstructionString(instructionString)
    {
        this->childMsg = childException.what();
    }
    ExecutionException (
        IN MAN const CHAR*      message,
        IN OPT       UINT16     programCounter    = UNDEFINED16,
        IN OPT       CppStr     instructionString = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valProgramCounter(programCounter),
        valInstructionString(instructionString)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "ExecutionException: ";
        stream << this->ptrMessage;
        if (this->valProgramCounter != UNDEFINED16 && this->valInstructionString != "")
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << "( Instruction:  [" << std::setfill('0') << std::setw(3) << this->valProgramCounter << "]  ";
            stream << this->valInstructionString;
            stream << " )";
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<ExecutionException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }

    VOID setInstructionInfo(IN UINT16 programCounter, IN const CppStr& instructionString)
    {
        this->valProgramCounter    = programCounter;
        this->valInstructionString = instructionString;
    }
};


class SymbolException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT const CppStr     valSymbolString;

    CppStr msg;
    CppStr childMsg;

public:
    SymbolException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     symbolString = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valSymbolString(symbolString)
    {
        this->childMsg = childException.what();
    }
    SymbolException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     symbolString = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valSymbolString(symbolString)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "SymbolException: ";
        stream << this->ptrMessage;
        if (this->valSymbolString != "")
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << "( Symbol:  " << this->valSymbolString << " )";
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<SymbolException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class EtwProviderClassException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT const CppStr     valProviderClassGuidString;
    OPT const CppStr     valProviderClassNameString;

    CppStr msg;
    CppStr childMsg;

public:
    EtwProviderClassException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     providerClassGuidString = "",
        IN OPT const CppStr     providerClassNameString = ""
    ) :
        ptrMessage(message),
        refChildException(childException),
        valProviderClassGuidString(providerClassGuidString),
        valProviderClassNameString(providerClassNameString)
    {
        this->childMsg = childException.what();
    }
    EtwProviderClassException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     providerClassGuidString = "",
        IN OPT const CppStr     providerClassNameString = ""
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valProviderClassGuidString(providerClassGuidString),
        valProviderClassNameString(providerClassNameString)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "EtwProviderClassException: ";
        stream << this->ptrMessage;
        if (this->valProviderClassGuidString != "")
        {
            stream << "   "  << this->valProviderClassGuidString;
        }
        if (this->valProviderClassNameString != "")
        {
            stream << "   "  << this->valProviderClassNameString;
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<EtwProviderClassException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class EtwEventIdException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    CppStr msg;
    CppStr childMsg;

public:
    EtwEventIdException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        refChildException(childException)
    {
        this->childMsg = childException.what();
    }
    EtwEventIdException (
        IN MAN const CHAR*      message
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "EtwEventIdException: ";
        stream << this->ptrMessage;
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<EtwEventIdException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class TrapManagerException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const Exception& refChildException;

    OPT const CppStr     valTrapName;
    OPT const Addr64     valTrapAddr;
    OPT const BOOL       valTrapAddrIsPhy;
    OPT const UINT32     valProcessID;
    OPT const PhyAddr64  valRootPageTableAddr;
    OPT const UINT32     valThreadID;
    OPT const UINT8      valIRQL;

    CppStr msg;
    CppStr childMsg;

public:
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}
        TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(threadID),
        valIRQL(irql)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}

    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}
        TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(threadID),
        valIRQL(irql)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}


    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
        TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}

    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const UINT32     processID
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(processID),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
        TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy,
        IN OPT const PhyAddr64  rootPageTableAddr
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(rootPageTableAddr),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Addr64     trapAddr,
        IN OPT const BOOL       trapAddrIsPhy
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(trapAddr),
        valTrapAddrIsPhy(trapAddrIsPhy),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}


    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {}
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(""),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(""),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}
        TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException,
        IN OPT const CppStr     trapName,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(childException),
        valTrapName(trapName),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(UNDEFINED32),
        valIRQL(UNDEFINED8)
    {
        this->childMsg = childException.what();
    }
    TrapManagerException (
        IN MAN const CHAR*      message,
        IN OPT const CppStr     trapName,
        IN OPT const UINT32     threadID,
        IN OPT const UINT8      irql
    ) :
        ptrMessage(message),
        refChildException(NULL_EXCEPTION),
        valTrapName(trapName),
        valTrapAddr(NULLADDR64),
        valTrapAddrIsPhy(false),
        valProcessID(UNDEFINED32),
        valRootPageTableAddr(NULLADDR64),
        valThreadID(threadID),
        valIRQL(irql)
    {}


    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "TrapHandleException: ";
        stream << this->ptrMessage;

        if (this->valTrapName != "" ||
            this->valTrapAddr != NULLADDR64 ||
            this->valProcessID != UNDEFINED32 ||
            this->valRootPageTableAddr != NULLADDR64 ||
            this->valThreadID != UNDEFINED32 ||
            this->valIRQL != UNDEFINED8)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
        }

        if (this->valTrapName != "")
        {
            stream << "    " << this->valTrapName;
        }

        if (this->valTrapAddr != NULLADDR64)
        {
            stream << "    " << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->valTrapAddr;
            if (this->valTrapAddrIsPhy)
            {
                stream << " (PhyAddr)";
            }
            else
            {
                stream << " (VirtAddr)";
            }
        }
        if (this->valProcessID != UNDEFINED32 || this->valRootPageTableAddr != NULLADDR64)
        {
            stream << "    " << "AddressSpace:";
            if (this->valProcessID != UNDEFINED32)
            {
                stream << "  pid = " << std::dec << (UINT32) this->valProcessID;
            }
            if (this->valRootPageTableAddr != NULLADDR64)
            {
                stream << "  rootPageTableAddr = ";
                stream << "0x" << std::hex << std::setw(16) << std::right << std::setfill('0') << this->valRootPageTableAddr << " (PhyAddr)";
            }
        }

        if (this->valThreadID != UNDEFINED32 || this->valIRQL != UNDEFINED8)
        {
            stream << "    " << "ExecutionContext:";
            if (this->valThreadID != UNDEFINED32)
            {
                stream << "  tid = " << std::dec << (UINT32) this->valThreadID;
            }
            if (this->valIRQL != UNDEFINED8)
            {
                stream << "  irql = " << std::dec << (UINT32) this->valIRQL;
            }
        }

        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<TrapManagerException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


class PluginCallException : public Exception
{
private:
    MAN const CppStr     ptrMessage;
    OPT const STATUS     errorCode;
    OPT const UINT8      pluginID;
    OPT const CppStr     pluginName;
    OPT const UINT8      functionID;
    OPT const CppStr     functionName;
    OPT const Exception& refChildException;

    CppStr msg;
    CppStr childMsg;

public:
    PluginCallException (
        IN MAN const CHAR*      message,
        IN OPT const STATUS     errorCode,
        IN OPT const UINT8      pluginID,
        IN OPT const CHAR*      pluginName,
        IN OPT const UINT8      functionID,
        IN OPT const CHAR*      functionName,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        errorCode(errorCode),
        pluginID(pluginID),
        pluginName(pluginName),
        functionID(functionID),
        functionName(functionName),
        refChildException(childException)
    {
        this->childMsg = childException.what();
    }
    PluginCallException (
        IN MAN const CHAR*  message,
        IN OPT const STATUS errorCode,
        IN OPT const UINT8  pluginID,
        IN OPT const CHAR*  pluginName,
        IN OPT const UINT8  functionID,
        IN OPT const CHAR*  functionName
    ) :
        ptrMessage(message),
        errorCode(errorCode),
        pluginID(pluginID),
        pluginName(pluginName),
        functionID(functionID),
        functionName(functionName),
        refChildException(NULL_EXCEPTION)
    {}
    PluginCallException (
        IN MAN const CHAR*      message,
        IN OPT const UINT8      pluginID,
        IN OPT const CHAR*      pluginName,
        IN OPT const UINT8      functionID,
        IN OPT const CHAR*      functionName,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        errorCode(0),
        pluginID(pluginID),
        pluginName(pluginName),
        functionID(functionID),
        functionName(functionName),
        refChildException(childException)
    {
        this->childMsg = childException.what();
    }
    PluginCallException (
        IN MAN const CHAR* message,
        IN OPT const UINT8 pluginID,
        IN OPT const CHAR* pluginName,
        IN OPT const UINT8 functionID,
        IN OPT const CHAR* functionName
    ) :
        ptrMessage(message),
        errorCode(0),
        pluginID(pluginID),
        pluginName(pluginName),
        functionID(functionID),
        functionName(functionName),
        refChildException(NULL_EXCEPTION)
    {}
    PluginCallException (
        IN MAN const CHAR*      message,
        IN OPT const Exception& childException
    ) :
        ptrMessage(message),
        errorCode(0),
        pluginID(UNDEFINED8),
        pluginName(""),
        functionID(UNDEFINED8),
        functionName(""),
        refChildException(childException)
    {
        this->childMsg = childException.what();
    }
    PluginCallException (
        IN MAN const CHAR* message
    ) :
        ptrMessage(message),
        errorCode(0),
        pluginID(UNDEFINED8),
        pluginName(""),
        functionID(UNDEFINED8),
        functionName(""),
        refChildException(NULL_EXCEPTION)
    {}

    virtual const CHAR* what() const noexcept
    {
        CppStrStream stream;
        stream << EXCEPTION_MSG_PREFIX_STR;
        stream << "PluginCallException: ";
        stream << this->ptrMessage;
        if (this->pluginID != UNDEFINED8 && this->functionID != UNDEFINED8)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << "( ";
            if (this->errorCode != 0)
                stream << "Error: " << this->errorCode << "   ";
            stream << "Plugin: " << this->pluginName << " (" << (UINT32) this->pluginID << ")";
            stream << "   ";
            stream << "Function: " << this->functionName << " (" << (UINT32) this->functionID << ")";
            stream << " )";
        }
        if (&(this->refChildException) != &NULL_EXCEPTION)
        {
            stream << "\n";
            stream << EXCEPTION_MSG_INDENT_STR;
            stream << this->childMsg;
        }
        const_cast<PluginCallException*>(this)->msg = stream.str();

        return this->msg.c_str();
    }
};


#endif  // EXCEPTION_H

