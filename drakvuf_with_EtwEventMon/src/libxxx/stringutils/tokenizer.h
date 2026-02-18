



#ifndef TOKENIZER_H
#define TOKENIZER_H


#include "libxxx/types.h"



inline const RegEx SPACE_TOKENIZER_REGEX = std::regex{R"(\s+)"};
inline const RegEx COMMA_TOKENIZER_REGEX = std::regex{R"(,)"};

inline ArrayList<CppStr> tokenize(IN const CppStr& str, IN const RegEx& regex)
{
    return ArrayList<CppStr> (
        std::sregex_token_iterator{begin(str), end(str), regex, -1},
        std::sregex_token_iterator{}
    );
}


#endif  // TOKENIZER_H
