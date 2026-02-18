



#ifndef ETWEVENTMONLABEL_H
#define ETWEVENTMONLABEL_H

#include "libxxx/types.h"
#include "libxxx/exception/exception.h"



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

