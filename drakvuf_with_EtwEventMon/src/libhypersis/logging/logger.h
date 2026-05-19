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



#ifndef LOGGER_H
#define LOGGER_H


#include "libhypersis/types.h"



typedef FLAG8 LoggerWriteControl;

inline const LoggerWriteControl NONE         = 0x00;  // --------
inline const LoggerWriteControl HEAD         = 0x01;  // -------X
inline const LoggerWriteControl FLUSH        = 0x02;  // ------X-
inline const LoggerWriteControl APPEND       = 0x04;  // -----X--
inline const LoggerWriteControl INSERT       = 0x08;  // ----X---
inline const LoggerWriteControl INDENT_INC   = 0x10;  // ---X----
inline const LoggerWriteControl INDENT_DEC   = 0x20;  // --X-----
inline const LoggerWriteControl INDENT_RESET = 0x40;  // -X------
inline const LoggerWriteControl RESERVED_7   = 0x80;  // X-------



enum LoggingType : ENUM8
{
    LOGGING_RESULT,
    LOGGING_DEBUG,
    LOGGING_ERROR,
    LOGGING_WARNING
};



static inline const UINT8 VERBOSITY_NONE = UNDEFINED8;

static inline const UINT8 VERBOSITY_0 = 0;      // no debug output
static inline const UINT8 VERBOSITY_1 = 1;      // only PRINT instructions
static inline const UINT8 VERBOSITY_2 = 2;      // Debug Verbosity 1
static inline const UINT8 VERBOSITY_3 = 3;      // Debug Verbosity 2
static inline const UINT8 VERBOSITY_4 = 4;      // Debug Verbosity 3



class Logger
{
private:
    static FILE* outStream;
    static FILE* errStream;
    static FILE* logStream;

    static UINT8 verbosityLevelOutStream;
    static UINT8 verbosityLevelLogStream;
    static BOOL  logResultsOutStream;
    static BOOL  logResultsLogStream;
    static BOOL  autoFlushOutStream;
    static BOOL  autoFlushLogStream;

    static const CHAR* prefixStr;
    static const CHAR* prefixIndentStr;
    static       UINT8 prefixLength;

    static const CHAR* indentStr;
    static       UINT8 indentLength;



public:
    static inline VOID init(IN OPT FILE* stdoutStream, IN OPT FILE* stderrStream, IN OPT FILE* logFileStream,
                            IN MAN UINT8 verbosityLevelOut, IN MAN UINT8 verbosityLevelLog,
                            IN MAN BOOL  logResultsOut,     IN MAN BOOL  logResultsLog,
                            IN MAN BOOL  autoFlushOut,      IN MAN BOOL  autoFlushLog,
                            IN MAN const CHAR* prefixString,
                            IN MAN const CHAR* prefixIndentString,
                            IN MAN const CHAR* indentString)
    {
        Logger::outStream = stdoutStream;
        Logger::errStream = stderrStream;
        Logger::logStream = logFileStream;

        Logger::verbosityLevelOutStream = verbosityLevelOut;
        Logger::verbosityLevelLogStream = verbosityLevelLog;
        Logger::logResultsOutStream     = logResultsOut;
        Logger::logResultsLogStream     = logResultsLog;
        Logger::autoFlushOutStream      = autoFlushOut;
        Logger::autoFlushLogStream      = autoFlushLog;

        Logger::prefixStr       = prefixString;
        Logger::prefixIndentStr = prefixIndentString;
        Logger::prefixLength    = strlen(prefixIndentString);

        Logger::indentStr    = indentString;
        Logger::indentLength = strlen(indentString);
    }


public:
    static inline BOOL shouldResultBeLogged()
    {
        return (Logger::outStream != nullptr && Logger::logResultsOutStream) ||
               (Logger::logStream != nullptr && Logger::logResultsLogStream);
    }
    static inline BOOL shouldDebugMessageBeLogged(UINT8 verbosityLevel)
    {
        return (Logger::outStream != nullptr && verbosityLevel <= Logger::verbosityLevelOutStream) ||
               (Logger::logStream != nullptr && verbosityLevel <= Logger::verbosityLevelLogStream);
    }
    static inline BOOL shouldErrorBeLogged()
    {
        return true;
    }
    static inline BOOL shouldWarningBeLogged()
    {
        return true;
    }

    static inline VOID log(IN LoggingType loggingType, IN UINT8 verbosityLevel,
                           IN UINT8 indentLevel,
                           IN LoggerWriteControl writeControl, IN const CHAR* formatStr, ...)
    {
        va_list args;
        va_start(args, formatStr);

        switch (loggingType)
        {
            case LOGGING_RESULT:
                Logger::logResult(indentLevel, writeControl, formatStr, args);
                break;

            case LOGGING_DEBUG:
                Logger::logDebugMessage(verbosityLevel, indentLevel, writeControl, formatStr, args);
                break;

            case LOGGING_ERROR:
                Logger::logError(indentLevel, writeControl, formatStr, args);
                break;

            case LOGGING_WARNING:
                Logger::logWarning(indentLevel, writeControl, formatStr, args);
                break;

            default:
                // pass
                break;
        }

        va_end(args);
    }

    static inline VOID logResult(IN LoggerWriteControl writeControl, IN const CHAR* formatStr, ...)
    {
        va_list args;
        va_start(args, formatStr);

        Logger::logResult(0, writeControl, formatStr, args);

        va_end(args);
    }
    static inline VOID logDebugMessage(IN UINT8 verbosityLevel,
                                       IN LoggerWriteControl writeControl, IN const CHAR* formatStr, ...)
    {
        va_list args;
        va_start(args, formatStr);

        Logger::logDebugMessage(verbosityLevel, 0, writeControl, formatStr, args);

        va_end(args);
    }
    static inline VOID logError(IN LoggerWriteControl writeControl, IN const CHAR* formatStr, ...)
    {
        va_list args;
        va_start(args, formatStr);

        Logger::logError(0, writeControl, formatStr, args);

        va_end(args);
    }
    static inline VOID logWarning(IN LoggerWriteControl writeControl, IN const CHAR* formatStr, ...)
    {
        va_list args;
        va_start(args, formatStr);

        Logger::logWarning(0, writeControl, formatStr, args);

        va_end(args);
    }


private:
    static inline VOID logResult(IN UINT8 indentLevel,
                                 IN LoggerWriteControl writeControl, IN const CHAR* formatStr, IN va_list args)
    {
        if (Logger::logResultsOutStream)
        {
            Logger::write(Logger::outStream, Logger::autoFlushOutStream, indentLevel, writeControl, formatStr, args);
        }

        if (Logger::logResultsLogStream)
        {
            Logger::write(Logger::logStream, Logger::autoFlushLogStream, indentLevel, writeControl, formatStr, args);
        }
    }
    static inline VOID logDebugMessage(IN UINT8 verbosityLevel,
                                       IN UINT8 indentLevel,
                                       IN LoggerWriteControl writeControl, IN const CHAR* formatStr, IN va_list args)
    {
        if (verbosityLevel <= Logger::verbosityLevelOutStream)
        {
            Logger::write(Logger::outStream, Logger::autoFlushOutStream, indentLevel, writeControl, formatStr, args);
        }

        if (verbosityLevel <= Logger::verbosityLevelLogStream)
        {
            Logger::write(Logger::logStream, Logger::autoFlushLogStream, indentLevel, writeControl, formatStr, args);
        }
    }
    static inline VOID logError(IN UINT8 indentLevel,
                                IN LoggerWriteControl writeControl, IN const CHAR* formatStr, IN va_list args)
    {
        Logger::write(Logger::errStream, true, indentLevel, writeControl, formatStr, args);

        Logger::write(Logger::logStream, true, indentLevel, writeControl, formatStr, args);
    }
    static inline VOID logWarning(IN UINT8 indentLevel,
                                  IN LoggerWriteControl writeControl, IN const CHAR* formatStr, IN va_list args)
    {
        Logger::write(Logger::errStream, true, indentLevel, writeControl, formatStr, args);

        Logger::write(Logger::logStream, true, indentLevel, writeControl, formatStr, args);
    }



    static inline VOID write(MODIFY FILE* stream, IN BOOL flush,
                             IN UINT8 indentLevel,
                             IN LoggerWriteControl writeControl, IN const CHAR* formatStr, IN va_list args)
    {
        if (stream != nullptr)
        {
            if ((writeControl & HEAD) > 0)
            {
                fprintf(stream, "%s ", Logger::prefixStr);
            }
            else if ((writeControl & APPEND) == 0)
            {
                fprintf(stream, "%s ", Logger::prefixIndentStr);
            }

            for (UINT8 i = 0; i < indentLevel; i++)
            {
                fprintf(stream, "%s", Logger::indentStr);
            }

            if ((writeControl & INSERT) > 0)
            {
                CHAR* resultStr                    = (CHAR*) alloca(4096);
                CHAR* resultStrWithInsertedIndents = (CHAR*) alloca(4096);
                va_list strargs;
                va_copy(strargs, args);
                vsnprintf(resultStr, 4096, formatStr, strargs);
                Logger::insertIndent(resultStrWithInsertedIndents, 4096, resultStr, indentLevel);
                fprintf(stream, "%s", resultStrWithInsertedIndents);
            }
            else
            {
                va_list strargs;
                va_copy(strargs, args);
                vfprintf(stream, formatStr, strargs);
            }

            if ((writeControl & FLUSH) > 0 && flush)
            {
                fflush(stream);
            }
        }
    }

    static inline SIZE32 determineStringSizeWithInsertedIndents(IN const CHAR* str)
    {
        SIZE32 strSize = 0;
        while (*str != '\0')
        {
            if (*str == '\n')
            {
                strSize += Logger::prefixLength;
            }
            strSize++;
            str++;
        }
        return strSize + 1;
    }

    static inline VOID insertIndent(OUT CHAR* outStr, IN UINT16 outStrSize, IN const CHAR* inStr, IN UINT8 indentLevel)
    {
        outStrSize--;
        while (*inStr != '\0' && outStrSize > 0)
        {
            *outStr = *inStr;
            if (*inStr == '\n' && *(inStr + 1) != '\0'
                && outStrSize > (Logger::prefixLength + 1 + Logger::indentLength * indentLevel))
            {
                *(outStr + 1) = '\0';
                strcat(outStr, Logger::prefixIndentStr);
                strcat(outStr, " ");
                outStr     += Logger::prefixLength + 1;
                outStrSize -= Logger::prefixLength + 1;
                for (UINT8 i = 0; i < indentLevel; i++)
                {
                    strcat(outStr, Logger::indentStr);
                    outStr     += Logger::indentLength;
                    outStrSize -= Logger::indentLength;
                }
            }
            inStr++;
            outStr++;
            outStrSize--;
        }
        *outStr = '\0';
    }
};



#define LOG_RESULT(WRITE_CTRL, FORMAT_STR)                                                  \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            Logger::logResult(WRITE_CTRL, FORMAT_STR);                                      \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR)                                  \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            Logger::logDebugMessage(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR);               \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR(WRITE_CTRL, FORMAT_STR)                                                   \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            Logger::logError(WRITE_CTRL, FORMAT_STR);                                       \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING(WRITE_CTRL, FORMAT_STR)                                                 \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            Logger::logWarning(WRITE_CTRL, FORMAT_STR);                                     \
        }                                                                                   \
    } while (false)                                                                         \



#define LOGF_RESULT(WRITE_CTRL, FORMAT_STR, ...)                                            \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            Logger::logResult(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                         \
        }                                                                                   \
    } while (false)                                                                         \


#define LOGF_DEBUG(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR, ...)                            \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            Logger::logDebugMessage(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR, __VA_ARGS__);  \
        }                                                                                   \
    } while (false)                                                                         \


#define LOGF_ERROR(WRITE_CTRL, FORMAT_STR, ...)                                             \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            Logger::logError(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                          \
        }                                                                                   \
    } while (false)                                                                         \


#define LOGF_WARNING(WRITE_CTRL, FORMAT_STR, ...)                                           \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            Logger::logWarning(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                        \
        }                                                                                   \
    } while (false)                                                                         \



#define LOG_RESULT_FAST(WRITE_CTRL, FORMAT_STR)                                             \
    do {                                                                                    \
        Logger::logResult(WRITE_CTRL, FORMAT_STR);                                          \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR)                             \
    do {                                                                                    \
        Logger::logDebugMessage(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR);                   \
    } while (false)                                                                         \


#define LOG_ERROR_FAST(WRITE_CTRL, FORMAT_STR)                                              \
    do {                                                                                    \
        Logger::logError(WRITE_CTRL, FORMAT_STR);                                           \
    } while (false)                                                                         \


#define LOG_WARNING_FAST(WRITE_CTRL, FORMAT_STR)                                            \
    do {                                                                                    \
        Logger::logWarning(WRITE_CTRL, FORMAT_STR);                                         \
    } while (false)                                                                         \



#define LOGF_RESULT_FAST(WRITE_CTRL, FORMAT_STR, ...)                                       \
    do {                                                                                    \
        Logger::logResult(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                             \
    } while (false)                                                                         \


#define LOGF_DEBUG_FAST(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR, ...)                       \
    do {                                                                                    \
        Logger::logDebugMessage(VERBOSITY_LEVEL, WRITE_CTRL, FORMAT_STR, __VA_ARGS__);      \
    } while (false)                                                                         \


#define LOGF_ERROR_FAST(WRITE_CTRL, FORMAT_STR, ...)                                        \
    do {                                                                                    \
        Logger::logError(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                              \
    } while (false)                                                                         \


#define LOGF_WARNING_FAST(WRITE_CTRL, FORMAT_STR, ...)                                      \
    do {                                                                                    \
        Logger::logWarning(WRITE_CTRL, FORMAT_STR, __VA_ARGS__);                            \
    } while (false)                                                                         \



#define LOG_DEBUG_EXCEPTION(VERBOSITY_LEVEL, EXCEPTION)                                     \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            Logger::logDebugMessage(VERBOSITY_LEVEL,                                        \
                                    HEAD | INSERT | FLUSH, "%s\n", EXCEPTION.what());       \
        }                                                                                   \
    } while (false)


#define LOG_ERROR_EXCEPTION(EXCEPTION)                                                      \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            Logger::logError(HEAD | INSERT | FLUSH, "%s\n", EXCEPTION.what());              \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_EXCEPTION(EXCEPTION)                                                    \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            Logger::logWarning(HEAD | INSERT | FLUSH, "%s\n", EXCEPTION.what());            \
        }                                                                                   \
    } while (false)                                                                         \



#define LOG_RESULT_OBJ(OBJ)                                                                 \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            OBJ.log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                              \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_RESULT_OBJ_PTR(OBJ_PTR)                                                         \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                         \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_RESULT_CLASS(CLASS)                                                             \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            CLASS::log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                           \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_OBJ(OBJ, VERBOSITY_LEVEL)                                                 \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            OBJ.log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                              \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_OBJ_PTR(OBJ_PTR, VERBOSITY_LEVEL)                                         \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                         \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_CLASS(CLASS, VERBOSITY_LEVEL)                                             \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            CLASS::log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                           \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_OBJ(OBJ)                                                                  \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            OBJ.log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                               \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_OBJ_PTR(OBJ_PTR)                                                          \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                          \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_CLASS(CLASS)                                                              \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            CLASS::log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                            \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_OBJ(OBJ)                                                                \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            OBJ.log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                             \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_OBJ_PTR(OBJ_PTR)                                                        \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                        \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_CLASS(CLASS)                                                            \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            CLASS::log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                          \
        }                                                                                   \
    } while (false)                                                                         \



#define LOG_RESULT_OBJ_EX(OBJ, ...)                                                         \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            OBJ.log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);                 \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_RESULT_OBJ_PTR_EX(OBJ_PTR, ...)                                                 \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);            \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_RESULT_CLASS_EX(CLASS, ...)                                                     \
    do {                                                                                    \
        if (Logger::shouldResultBeLogged())                                                 \
        {                                                                                   \
            CLASS::log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);              \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_OBJ_EX(OBJ, VERBOSITY_LEVEL, ...)                                         \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            OBJ.log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);                 \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_OBJ_PTR_EX(OBJ_PTR, VERBOSITY_LEVEL, ...)                                 \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);            \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_DEBUG_CLASS_EX(CLASS, VERBOSITY_LEVEL, ...)                                     \
    do {                                                                                    \
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_LEVEL))                            \
        {                                                                                   \
            CLASS::log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);              \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_OBJ_EX(OBJ, ...)                                                          \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            OBJ.log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);                  \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_OBJ_PTR_EX(OBJ_PTR, ...)                                                  \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);             \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_ERROR_CLASS_EX(CLASS, ...)                                                      \
    do {                                                                                    \
        if (Logger::shouldErrorBeLogged())                                                  \
        {                                                                                   \
            CLASS::log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);               \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_OBJ_EX(OBJ, ...)                                                        \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            OBJ.log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);                \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_OBJ_PTR_EX(OBJ_PTR, ...)                                                \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            OBJ_PTR->log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);           \
        }                                                                                   \
    } while (false)                                                                         \


#define LOG_WARNING_CLASS_EX(CLASS, ...)                                                    \
    do {                                                                                    \
        if (Logger::shouldWarningBeLogged())                                                \
        {                                                                                   \
            CLASS::log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);             \
        }                                                                                   \
    } while (false)                                                                         \



#define LOG_RESULT_FAST_OBJ(OBJ)                                                            \
    do {                                                                                    \
        OBJ.log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                                  \
    } while (false)                                                                         \


#define LOG_RESULT_FAST_OBJ_PTR(OBJ_PTR)                                                    \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                             \
    } while (false)                                                                         \


#define LOG_RESULT_FAST_CLASS(CLASS)                                                        \
    do {                                                                                    \
        CLASS::log(LOGGING_RESULT, VERBOSITY_NONE, false, 0);                               \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_OBJ(OBJ, VERBOSITY_LEVEL)                                            \
    do {                                                                                    \
        OBJ.log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                                  \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_OBJ_PTR(OBJ_PTR, VERBOSITY_LEVEL)                                    \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                             \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_CLASS(CLASS, VERBOSITY_LEVEL)                                        \
    do {                                                                                    \
        CLASS::log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0);                               \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_OBJ(OBJ)                                                             \
    do {                                                                                    \
        OBJ.log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                                   \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_OBJ_PTR(OBJ_PTR)                                                     \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                              \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_CLASS(CLASS)                                                         \
    do {                                                                                    \
        CLASS::log(LOGGING_ERROR, VERBOSITY_NONE, false, 0);                                \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_OBJ(OBJ)                                                           \
    do {                                                                                    \
        OBJ.log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                                 \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_OBJ_PTR(OBJ_PTR)                                                   \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                            \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_CLASS(CLASS)                                                       \
    do {                                                                                    \
        CLASS::log(LOGGING_WARNING, VERBOSITY_NONE, false, 0);                              \
    } while (false)                                                                         \



#define LOG_RESULT_FAST_OBJ_EX(OBJ, ...)                                                    \
    do {                                                                                    \
        OBJ.log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);                     \
    } while (false)                                                                         \


#define LOG_RESULT_FAST_OBJ_PTR_EX(OBJ_PTR, ...)                                            \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);                \
    } while (false)                                                                         \


#define LOG_RESULT_FAST_CLASS_EX(CLASS, ...)                                                \
    do {                                                                                    \
        CLASS::log(LOGGING_RESULT, VERBOSITY_NONE, false, 0, __VA_ARGS__);                  \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_OBJ_EX(OBJ, VERBOSITY_LEVEL, ...)                                    \
    do {                                                                                    \
        OBJ.log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);                     \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_OBJ_PTR_EX(OBJ_PTR, VERBOSITY_LEVEL, ...)                            \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);                \
    } while (false)                                                                         \


#define LOG_DEBUG_FAST_CLASS_EX(CLASS, VERBOSITY_LEVEL, ...)                                \
    do {                                                                                    \
        CLASS::log(LOGGING_DEBUG, VERBOSITY_LEVEL, false, 0, __VA_ARGS__);                  \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_OBJ_EX(OBJ, ...)                                                     \
    do {                                                                                    \
        OBJ.log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);                      \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_OBJ_PTR_EX(OBJ_PTR, ...)                                             \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);                 \
    } while (false)                                                                         \


#define LOG_ERROR_FAST_CLASS_EX(CLASS, ...)                                                 \
    do {                                                                                    \
        CLASS::log(LOGGING_ERROR, VERBOSITY_NONE, false, 0, __VA_ARGS__);                   \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_OBJ_EX(OBJ, ...)                                                   \
    do {                                                                                    \
        OBJ.log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);                    \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_OBJ_PTR_EX(OBJ_PTR, ...)                                           \
    do {                                                                                    \
        OBJ_PTR->log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);               \
    } while (false)                                                                         \


#define LOG_WARNING_FAST_CLASS_EX(CLASS, ...)                                               \
    do {                                                                                    \
        CLASS::log(LOGGING_WARNING, VERBOSITY_NONE, false, 0, __VA_ARGS__);                 \
    } while (false)                                                                         \



#define LOG(WRITE_CTRL, FORMAT_STR)                                                         \
    do {                                                                                    \
        Logger::log(loggingType, verbosityLevel, indentLevel,                               \
                    isChild ? ((WRITE_CTRL) & ~(HEAD | FLUSH)) : (WRITE_CTRL),              \
                    FORMAT_STR);                                                            \
    } while (false)                                                                         \


#define LOGF(WRITE_CTRL, FORMAT_STR, ...)                                                   \
    do {                                                                                    \
        Logger::log(loggingType, verbosityLevel, indentLevel,                               \
                    isChild ? ((WRITE_CTRL) & ~(HEAD | FLUSH)) : (WRITE_CTRL),              \
                    FORMAT_STR, __VA_ARGS__);                                               \
    } while (false)                                                                         \



#define LOG_OBJ(OBJ)                                                                        \
    do {                                                                                    \
        OBJ.log(loggingType, verbosityLevel, true, indentLevel + 1);                        \
    } while (false)                                                                         \


#define LOG_OBJ_PTR(OBJ_PTR)                                                                \
    do {                                                                                    \
        OBJ_PTR->log(loggingType, verbosityLevel, true, indentLevel + 1);                   \
    } while (false)                                                                         \


#define LOG_CLASS(CLASS)                                                                    \
    do {                                                                                    \
        CLASS::log(loggingType, verbosityLevel, true, indentLevel + 1);                     \
    } while (false)                                                                         \



#define LOG_OBJ_EX(OBJ, ...)                                                                \
    do {                                                                                    \
        OBJ.log(loggingType, verbosityLevel, true, indentLevel + 1, __VA_ARGS__);           \
    } while (false)                                                                         \


#define LOG_OBJ_PTR_EX(OBJ_PTR, ...)                                                        \
    do {                                                                                    \
        OBJ_PTR->log(loggingType, verbosityLevel, true, indentLevel + 1, __VA_ARGS__);      \
    } while (false)                                                                         \


#define LOG_CLASS_EX(CLASS, ...)                                                            \
    do {                                                                                    \
        CLASS::log(loggingType, verbosityLevel, true, indentLevel + 1, __VA_ARGS__);        \
    } while (false)                                                                         \



#endif  // LOGGER_H

