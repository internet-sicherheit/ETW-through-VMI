



#ifndef ALIGNMENT_H
#define ALIGNMENT_H



#include "libxxx/types.h"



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

