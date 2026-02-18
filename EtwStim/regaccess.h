



#pragma once

#include <windows.h>

#define THROWS(EXCEPTION)



enum RootRegKey : UINT8
{
    ROOT_REG_HKEY_CLASSES_ROOT    = 0,  // HKEY_CLASSES_ROOT   = 0
    ROOT_REG_HKEY_CURRENT_USER    = 1,  // HKEY_CURRENT_USER   = 1
    ROOT_REG_HKEY_LOCAL_MACHINE   = 2,  // HKEY_LOCAL_MACHINE  = 2
    ROOT_REG_HKEY_USERS           = 3,  // HKEY_USERS          = 3
    ROOT_REG_HKEY_CURRENT_CONFIG  = 4,  // HKEY_CURRENT_CONFIG = 4

    __ROOT_REG_MAX
};

static CONST UINT8 ROOT_REG_KEY_STR_MAP_MAX = __ROOT_REG_MAX;
static CONST CHAR* ROOT_REG_KEY_STR_MAP[__ROOT_REG_MAX] =
{
    "HKEY_CLASSES_ROOT",       // HKEY_CLASSES_ROOT   = 0
    "HKEY_CURRENT_USER",       // HKEY_CURRENT_USER   = 1
    "HKEY_LOCAL_MACHINE",      // HKEY_LOCAL_MACHINE  = 2
    "HKEY_USERS",              // HKEY_USERS          = 3
    "HKEY_CURRENT_CONFIG"      // HKEY_CURRENT_CONFIG = 4
};

static CONST UINT8  ROOT_REG_KEY_WSTR_MAP_MAX = __ROOT_REG_MAX;
static CONST WCHAR* ROOT_REG_KEY_WSTR_MAP[__ROOT_REG_MAX] =
{
    L"HKEY_CLASSES_ROOT",       // HKEY_CLASSES_ROOT   = 0
    L"HKEY_CURRENT_USER",       // HKEY_CURRENT_USER   = 1
    L"HKEY_LOCAL_MACHINE",      // HKEY_LOCAL_MACHINE  = 2
    L"HKEY_USERS",              // HKEY_USERS          = 3
    L"HKEY_CURRENT_CONFIG"      // HKEY_CURRENT_CONFIG = 4
};

inline HKEY getHKeyFromRootRegKeyIndex(UINT8 rootRegKeyIndex)
{
    return (HKEY) (((UINT32) rootRegKeyIndex) | 0x80000000U);
}

inline UINT8 getRootRegKeyIndexFromHKey(HKEY rootRegKey)
{
    return ((UINT8) rootRegKey) & 0x1;
}

inline CONST CHAR* getRootRegKeyStr(IN HKEY rootRegKey)
{
    return ROOT_REG_KEY_STR_MAP[getRootRegKeyIndexFromHKey(rootRegKey)];
}

inline CONST WCHAR* getRootRegKeyWStr(IN HKEY rootRegKey)
{
    return ROOT_REG_KEY_WSTR_MAP[getRootRegKeyIndexFromHKey(rootRegKey)];
}




// KEY_READ
//   KEY_ENUMERATE_SUB_KEYS  enumerate sub key
//   KEY_QUERY_VALUE         read value
//   KEY_NOTIFY
// KEY_WRITE
//   KEY_CREATE_SUB_KEY      create / delete sub key
//   KEY_SET_VALUE           create / delete / write value


/* createRegKey:
   - root:        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, ...
   - keyPathName: z.B. L"Software\\example\\example"
   - returns opened key in *outKey (must be closed by caller), or NULL on failure
*/
extern BOOL createRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, OUT HKEY* hKey) THROWS(std::exception);

/* deleteRegKey:
   L�scht einen Unterschl�ssel (inklusive aller Unterschl�ssel, wenn rekursiv=TRUE)
   R�ckgabewert: TRUE bei Erfolg, FALSE bei Fehler.
*/
extern BOOL deleteRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, IN BOOL recursive) THROWS(std::exception);

/* renameRegKey:

   R�ckgabewert: TRUE bei Erfolg, FALSE bei Fehler.
*/
extern BOOL renameRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, IN CONST WCHAR* newRegKeyName) THROWS(std::exception);

/* openRegKey:
   - root: HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, ...
   - subKey: L"Software\\MyCompany\\MyApp"
   - samDesired: e.g. KEY_READ | KEY_WOW64_64KEY
   - returns opened HKEY in *outKey (caller must RegCloseKey), or NULL on failure
*/
extern BOOL openRegKey(IN HKEY rootRegKey, IN CONST WCHAR* regKeyPathName, OUT HKEY* hKey) THROWS(std::exception);

/* closeRegKey
*/
extern BOOL closeRegKey(IN HKEY hKey) THROWS(std::exception);


/* setStrRegVal:
   setzt einen REG_SZ
   R�ckgabewert: TRUE bei Erfolg, FALSE bei Fehler.
*/
extern BOOL setStrRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, IN CONST WCHAR* value) THROWS(std::exception);

/* setDwRegVal:
   setzt einen REG_DWORD
   R�ckgabewert: TRUE bei Erfolg, FALSE bei Fehler.
*/
extern BOOL setDwRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, IN DWORD value) THROWS(std::exception);

/* getStrRegVal
 */
extern BOOL getStrRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, OUT WCHAR* valueBuffer, IN UINT32 valueBufferSize) THROWS(std::exception);

/* getDwRegVal:
 */
extern BOOL getDwRegVal(IN HKEY hKey, IN CONST WCHAR* regValName, OUT DWORD* value) THROWS(std::exception);

/* deleteRegVal:
   L�scht einen bestimmten Wert (Value) innerhalb eines vorhandenen Schl�ssels.
   R�ckgabewert: TRUE bei Erfolg, FALSE bei Fehler.
*/
extern BOOL deleteRegVal(IN HKEY hKey, IN CONST WCHAR* regValName) THROWS(std::exception);

