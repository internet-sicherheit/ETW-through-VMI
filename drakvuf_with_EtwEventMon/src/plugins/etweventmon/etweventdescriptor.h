



#ifndef ETWEVENTDESCRIPTOR_H
#define ETWEVENTDESCRIPTOR_H

#include "libxxx/types.h"



/* ETW Event Descriptor Struct Layout  (16 Bytes)
 *
 *       |-----------------------------------------|--------------------|--------------------|
 *    0  | eventID            .                    | eventVersion       | eventChannel       |
 *       |--------------------|--------------------|--------------------|--------------------|
 *    4  | eventLevel         | eventOpcode        | eventTask          .                    |
 *       |--------------------|--------------------|-----------------------------------------|
 *    8  | eventKeywords      .                    .                    .                    |
 *       |                                                                                   |
 *       |                    .                    .                    .                    |
 *       |-----------------------------------------------------------------------------------|
 */

struct EtwEventDescriptor
{
    UINT16 eventID;             // 0
    UINT8  eventVersion;        // 2
    UINT8  eventChannel;        // 3
    UINT8  eventLevel;          // 4
    UINT8  eventOpcode;         // 5
    UINT16 eventTask;           // 6
    FLAG64 eventKeywords;       // 8
};


#endif  // ETWEVENTDESCRIPTOR_H

