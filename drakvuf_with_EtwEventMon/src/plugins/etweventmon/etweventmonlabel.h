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



#ifndef ETWEVENTMONLABEL_H
#define ETWEVENTMONLABEL_H

#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"



inline CppStr8 readLabel(IN const CppStr& token) THROWS(ParsingException)
{
    if (token.size() <= 3)
    {
        throw ParsingException("Invalid label identifier (has to start with . and has to end with :)");
    }

    if (token[0] != '.')
    {
        throw ParsingException("Invalid label identifier (has to start with . and has to end with :)");
    }

    if (token[token.size() - 1] != ':')
    {
        throw ParsingException("Invalid label identifier (has to start with . and has to end with :)");
    }

    CppStr labelName = token.substr(1, token.size() - 2);

    if (labelName.find(' ') != NPOS || labelName.find('.') != NPOS || labelName.find(':') != NPOS)
    {
        throw ParsingException("Invalid label identifier (use only alpha numeric chars without space)");
    }

    return labelName;
}


#endif  // ETWEVENTMONLABEL_H

