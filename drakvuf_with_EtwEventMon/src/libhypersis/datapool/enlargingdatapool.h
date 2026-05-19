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



#ifndef ENLARGINGDATAPOOL_H
#define ENLARGINGDATAPOOL_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"



typedef BYTE*    POOLPTR;
typedef BYTE*    POOLPTR_BYTE;
typedef CHAR8*   POOLPTR_CHAR8;
typedef CHAR16*  POOLPTR_CHAR16;



class DataPool
{
private:
    BYTE*  buffer;
    SIZE32 capacity;
    SIZE32 used;

    BOOL   autoEnlargement;
    SIZE32 maxCapacity;
    SIZE32 enlargementStepSize;
    BOOL   capacityFixed;

public:
    inline DataPool(IN SIZE32 capacity)
    {
        this->buffer   = (BYTE*) malloc(capacity);
        this->capacity = capacity;
        this->used     = 0;

        this->autoEnlargement = false;
        this->maxCapacity     = capacity;
        this->enlargementStep = 0;
        this->capacityFixed   = false;
    }
    inline DataPool(IN SIZE32 initCapacity,
                    IN SIZE32 maxCapacity,
                    IN SIZE32 enlargementStepSize)
    {
        this->buffer   = (BYTE*) malloc(initCapacity);
        this->capacity = initCapacity;
        this->used     = 0;

        this->autoEnlargement     = true;
        this->maxCapacity         = maxCapacity;
        this->enlargementStepSize = enlargementStepSize;
        this->capacityFixed       = false;
    }

    inline ~DataPool()
    {
        free(this->buffer);
    }

public:
    inline SIZE32 getCapacity() const
    {
        return this->maxCapacity;
    }
    inline SIZE32 getUsedSpaceSize() const
    {
        return this->used;
    }
    inline SIZE32 getFreeSpaceSize() const
    {
        return this->maxCapacity - this->used;
    }
    inline BYTE* getBuffer() const
    {
        this->capacityFixed = true;
        return this->buffer;
    }
    inline OFFSET32 getOffset(IN POOLPTR ptr) const THROWS(OutOfRangeException)
    {
        if (ptr > this->capacity)
            throw OutOfRangeException("The given pointer does not reference any data in this DataPool.");

        return (OFFSET32) ptr;
    }
    inline BOOL isCapacityFixed() const
    {
        return this->autoEnlargement ? this->capacityFixed : true;
    }

    inline VOID clear()
    {
        this->used = 0;
        this->capacityFixed = false;
    }
    inline POOLPTR_BYTE insertData(IN const BYTE* data, IN SIZE64 size) THROWS(RunTimeException)
    {
        if (size > UNDEFINED32 || size > this->capacity - this->used)
        {
            this->enlarge() THROWS(RunTimeException);
            return this->insertData(data, size) THROWS(RunTimeException);
        }

        memcpy(this->buffer + this->used, data, size);

        POOLPTR_BYTE ptr = (POOLPTR_BYTE) this->used;

        this->used += size;

        return ptr;
    }
    inline POOLPTR_CHAR8 insertString8(IN const CHAR8* str, IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR8) > this->capacity - this->used)
        {
            this->enlarge() THROWS(RunTimeException);
            return this->insertData(str, length) THROWS(RunTimeException);
        }

        memcpy(this->buffer + this->used, data, (length + 1) * sizeof(CHAR8));

        POOLPTR_CHAR8 ptr = (POOLPTR_CHAR8) this->used;

        this->used += (length + 1) * sizeof(CHAR8);

        return ptr;
    }
    inline POOLPTR_CHAR16 insertString16(IN const CHAR16* str, IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR16) > this->capacity - this->used)
        {
            this->enlarge() THROWS(RunTimeException);
            return this->insertData(str, length) THROWS(RunTimeException);
        }

        memcpy(this->buffer + this->used, data, (length + 1) * sizeof(CHAR16));

        POOLPTR_CHAR16 ptr = (POOLPTR_CHAR16) this->used;

        this->used += (length + 1) * sizeof(CHAR16);

        return ptr;
    }
    inline BYTE* getBytePtr(IN POOLPTR_BYTE ptr) THROWS(OutOfRangeException)
    {
        if (ptr > this->capacity)
            throw OutOfRangeException("The given pointer does not reference any data in this DataPool.");

        this->capacityFixed = true;

        return reinterpret_cast<BYTE*>(this->buffer + ptr);
    }
    inline CHAR8* getString8Ptr(IN POOLPTR_CHAR8 ptr) THROWS(OutOfRangeException)
    {
        if (ptr > this->capacity)
            throw OutOfRangeException("The given pointer does not reference any data in this DataPool.");

        this->capacityFixed = true;

        return reinterpret_cast<CHAR8*>(this->buffer + ptr);
    }
    inline CHAR16* getString16Ptr(IN POOLPTR_CHAR16 ptr) THROWS(OutOfRangeException)
    {
        if (ptr > this->capacity)
            throw OutOfRangeException("The given pointer does not reference any data in this DataPool.");

        this->capacityFixed = true;

        return reinterpret_cast<CHAR16*>(this->buffer + ptr);
    }

private:
    inline VOID enlarge() THROWS(RunTimeException)
    {
        if (!(this->autoEnlargement))
            throw RunTimeException("Can not enlarge DataPool because auto enlargement is disabled");
        if (this->capacityFixed)
            throw RunTimeException("Can not enlarge DataPool because buffer is exposed for usage and so DataPool capacity is fixed");
        if (this->capacity + this->enlargementStepSize > this->maxCapacity)
            throw RunTimeException("Can not enlarge DataPool because capacity limit is exceeded");

        this->buffer = realloc(this->buffer, this->capacity + this->enlargementStepSize);

        this->capacity += this->enlargementStepSize;
    }
};


#endif  // ENLARGINGDATAPOOL_H
