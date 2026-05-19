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



#ifndef ETWEVENTDESCRIPTOR_H
#define ETWEVENTDESCRIPTOR_H

#include "libhypersis/types.h"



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

