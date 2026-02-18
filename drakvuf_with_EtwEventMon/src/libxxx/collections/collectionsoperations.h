



#ifndef COLLECTIONSOPERATIONS_H
#define COLLECTIONSOPERATIONS_H


#include "libxxx/types.h"


template <typename K, typename V>
inline BOOL contains(const Map<K, V>& mapObj, const K& key)
{
    return (mapObj.find(key) != mapObj.end());
}

template <typename T>
inline Set<T> intersect(const Set<T>& leftSet, const Set<T>& rightSet)
{
    Set<T> result;
    set_intersection(
        leftSet.begin(), leftSet.end(),
        rightSet.begin(), rightSet.end(),
        std::inserter(result, result.begin())
    );
    return result;
}

template <typename T>
inline BOOL contains(const Set<T>& leftSet, const T rightValue)
{
    return leftSet.find(rightValue) != leftSet.end();
}

template <typename T>
inline BOOL intersects(const Set<T>& leftSet, const Set<T>& rightSet)
{
    for (T element : rightSet)
    {
        if (leftSet.find(element) != leftSet.end())
        {
            return true;
        }
    }
    return false;
}

template <typename T>
inline BOOL isSubset(const Set<T>& leftSet, Set<T>& rightSet)
{
    for (T element : leftSet)
    {
        if (rightSet.find(element) == rightSet.end())
        {
            return false;
        }
    }
    return true;
}

inline BOOL containsSubstr8(const Set<CppStr8>& leftSet, const CppStr8& rightValue)
{
    for (CppStr8 element : leftSet)
    {
        if (element.find(rightValue) != NPOS)
        {
            return true;
        }
    }
    return false;
}

inline BOOL containsSubstr16(const Set<CppStr16>& leftSet, const CppStr16& rightValue)
{
    for (CppStr16 element : leftSet)
    {
        if (element.find(rightValue) != NPOS)
        {
            return true;
        }
    }
    return false;
}

inline BOOL allInStr8(const Set<CppStr8>& leftSet, const CppStr8& rightValue)
{
    for (CppStr8 element : leftSet)
    {
        if (rightValue.find(element) == NPOS)
        {
            return false;
        }
    }
    return true;
}

inline BOOL anyInStr8(const Set<CppStr8>& leftSet, const CppStr8& rightValue)
{
    for (CppStr8 element : leftSet)
    {
        if (rightValue.find(element) != NPOS)
        {
            return true;
        }
    }
    return false;
}

inline BOOL allInStr16(const Set<CppStr16>& leftSet, const CppStr16& rightValue)
{
    for (CppStr16 element : leftSet)
    {
        if (rightValue.find(element) == NPOS)
        {
            return false;
        }
    }
    return true;
}

inline BOOL anyInStr16(const Set<CppStr16>& leftSet, const CppStr16& rightValue)
{
    for (CppStr16 element : leftSet)
    {
        if (rightValue.find(element) != NPOS)
        {
            return true;
        }
    }
    return false;
}


#endif  // COLLECTIONSOPERATIONS_H
