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



#ifndef ALIGNMENT_H
#define ALIGNMENT_H



#include "libhypersis/types.h"



constexpr SIZE8 getNumberOfAlignmentBytes(IN OFFSET64 offset, IN SIZE8 alignment)
{
    return (UINT8) (offset % alignment > 0) ? (alignment - (offset % alignment)) : 0;
}

inline SIZE8 writeAlignmentBytes(MODIFY FILE* stream, IN OFFSET64 offset, IN SIZE8 alignment)
{
    SIZE8 numberOfAlignmentBytes = getNumberOfAlignmentBytes(offset, alignment);
    for (UINT8 i = 0; i < numberOfAlignmentBytes; i++)
    {
        fputc('\0', stream);
    }
    return numberOfAlignmentBytes;
}



#endif  // ALIGNMENT_H

