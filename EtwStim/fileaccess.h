



#pragma once

#include <windows.h>

#define THROWS(EXCEPTION)


/* Create a new file (returns TRUE on success) */
extern BOOL createFile(IN CONST WCHAR* filePathName, OUT HANDLE* hFile) THROWS(std::exception);

/* Delete a file (returns TRUE on success) */
extern BOOL deleteFile(IN CONST WCHAR* filePathName) THROWS(std::exception);

/* Rename a file (returns TRUE on success) */
extern BOOL renameFile(IN CONST WCHAR* filePathName, IN CONST WCHAR* newFileName) THROWS(std::exception);

/* Move a file (returns TRUE on success) */
extern BOOL moveFile(IN CONST WCHAR* filePathName, IN CONST WCHAR* newFilePathName) THROWS(std::exception);

/* Open an existing file (returns TRUE on success) */
extern BOOL openFile(IN CONST WCHAR* filePathName, OUT HANDLE* hFile) THROWS(std::exception);

/* Close an opened file (returns TRUE on success) */
extern BOOL closeFile(IN HANDLE hFile) THROWS(std::exception);

/* Write into an opened file (returns TRUE on success) */
extern BOOL writeFile(IN HANDLE hFile, IN CONST BYTE* content, IN UINT32 contentLength) THROWS(std::exception);

/* Read from an opened file (returns TRUE on success) */
extern BOOL readFile(IN HANDLE hFile, OUT BYTE* buffer, IN UINT32 numberOfBytes) THROWS(std::exception);



/* Create a directory (returns TRUE on success) */
extern BOOL createDir(IN CONST WCHAR* dirPathName) THROWS(std::exception);

/* Delete an empty directory (returns TRUE on success) */
extern BOOL deleteDir(IN CONST WCHAR* dirPathName) THROWS(std::exception);

/* Rename a directory (returns TRUE on success) */
extern BOOL renameDir(IN CONST WCHAR* dirPathName, IN CONST WCHAR* newDirName) THROWS(std::exception);

/* Move a directory (returns TRUE on success) */
extern BOOL moveDir(IN CONST WCHAR* dirPathName, IN CONST WCHAR* newDirPathName) THROWS(std::exception);

/* Enumerate a directory (returns TRUE on success) */
extern BOOL enumDir(IN CONST WCHAR* dirPathName) THROWS(std::exception);



extern BOOL dirExists(IN CONST WCHAR* dirPathName);

extern VOID deleteDirContentRecursive(IN CONST WCHAR* dirPathName) THROWS(std::exception);

extern VOID createDirPath(IN CONST WCHAR* dirPath) THROWS(std::exception);

