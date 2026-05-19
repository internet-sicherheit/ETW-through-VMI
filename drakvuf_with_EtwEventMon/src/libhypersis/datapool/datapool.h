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



#ifndef DATAPOOL_H
#define DATAPOOL_H


#include "libhypersis/types.h"
#include "libhypersis/exception/exception.h"



class DataPool
{
private:
    BYTE* buffer;
    SIZE32 capacity;
    SIZE32 used;

public:
    inline DataPool(IN SIZE32 capacity)
    {
        this->buffer = (BYTE*) malloc(capacity);
        this->capacity = capacity;
        this->used = 0;
    }

    inline ~DataPool()
    {
        free(this->buffer);
    }

public:
    inline SIZE32 getCapacity() const
    {
        return this->capacity;
    }
    inline SIZE32 getUsedSpaceSize() const
    {
        return this->used;
    }
    inline SIZE32 getFreeSpaceSize() const
    {
        return this->capacity - this->used;
    }
    inline BYTE* getBuffer() const
    {
        return this->buffer;
    }
    inline OFFSET32 getOffset(IN BYTE* ptr) const THROWS(OutOfRangeException)
    {
        if (ptr < this->buffer || ptr > this->buffer + this->capacity)
            throw OutOfRangeException("The given pointer does not reference any data in this DataPool.");

        return ptr - this->buffer;
    }

    inline VOID clear()
    {
        this->used = 0;
    }
    inline BYTE* allocate(IN SIZE64 size) THROWS(RunTimeException)
    {
        if (size > UNDEFINED32 || size > this->capacity - this->used)
            throw RunTimeException("Can not allocate from DataPool because capacity limit is exceeded");

        BYTE* addr = reinterpret_cast<BYTE*>(this->buffer + this->used);

        this->used += size;

        return addr;
    }
    inline CHAR8* allocateString8(IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR8) > this->capacity - this->used)
            throw RunTimeException("Can not allocate from DataPool because capacity limit is exceeded");

        CHAR8* addr = reinterpret_cast<CHAR8*>(this->buffer + this->used);

        this->used += (length + 1) * sizeof(CHAR8);

        return addr;
    }
    inline CHAR16* allocateString16(IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR16) > this->capacity - this->used)
            throw RunTimeException("Can not allocate from DataPool because capacity limit is exceeded");

        CHAR16* addr = reinterpret_cast<CHAR16*>(this->buffer + this->used);

        this->used += (length + 1) * sizeof(CHAR16);

        return addr;
    }
    inline BYTE* insertData(IN const BYTE* data, IN SIZE64 size) THROWS(RunTimeException)
    {
        if (size > UNDEFINED32 || size > this->capacity - this->used)
            throw RunTimeException("Can not insert into DataPool because capacity limit is exceeded");

        memcpy(this->buffer + this->used, data, size);

        BYTE* addr = reinterpret_cast<BYTE*>(this->buffer + this->used);

        this->used += size;

        return addr;
    }
    inline CHAR8* insertString8(IN const CHAR8* str, IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR8) > this->capacity - this->used)
            throw RunTimeException("Can not insert into DataPool because capacity limit is exceeded");

        memcpy(this->buffer + this->used, str, (length + 1) * sizeof(CHAR8));

        CHAR8* addr = reinterpret_cast<CHAR8*>(this->buffer + this->used);

        this->used += (length + 1) * sizeof(CHAR8);

        return addr;
    }
    inline CHAR16* insertString16(IN const CHAR16* str, IN LENGTH64 length) THROWS(RunTimeException)
    {
        if (length > UNDEFINED32 || (length + 1) * sizeof(CHAR16) > this->capacity - this->used)
            throw RunTimeException("Can not insert into DataPool because capacity limit is exceeded");

        memcpy(this->buffer + this->used, str, (length + 1) * sizeof(CHAR16));

        CHAR16* addr = reinterpret_cast<CHAR16*>(this->buffer + this->used);

        this->used += (length + 1) * sizeof(CHAR16);

        return addr;
    }
};


#endif  // DATAPOOL_H
