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



#ifndef TOKENIZER_H
#define TOKENIZER_H


#include "libhypersis/types.h"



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
