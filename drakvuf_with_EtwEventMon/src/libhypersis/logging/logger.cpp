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



#include "logger.h"


FILE* Logger::outStream;
FILE* Logger::errStream;
FILE* Logger::logStream;

UINT8 Logger::verbosityLevelOutStream;   // --etw-out-verbose  -v  --verbose
UINT8 Logger::verbosityLevelLogStream;   // --etw-log-verbose
BOOL  Logger::logResultsOutStream;       // --etw-out-suppress-results
BOOL  Logger::logResultsLogStream;       // --etw-log-suppress-results
BOOL  Logger::autoFlushOutStream;        // --etw-out-auto-flush
BOOL  Logger::autoFlushLogStream;        // --etw-log-auto-flush

const CHAR* Logger::prefixStr;
const CHAR* Logger::prefixIndentStr;
      UINT8 Logger::prefixLength;

const CHAR* Logger::indentStr;
      UINT8 Logger::indentLength;

