# EtwEventMon Plugin — New Vulnerability & Bug Report

**Date:** 2026-04-09
**Scope:** `src/plugins/etweventmon/` — all `.cpp` and `.h` files
**Context:** HypErSIS DRAKVUF fork, ETW event monitoring plugin for virtual machine introspection
**Prior Report:** BUG_REPORT.md (2026-04-08) — items 1-3, 4-8, 11, 14 confirmed fixed in current branch

---

## CRITICAL

### 1. `&imageFileNameCStr16` Writes VMI Data to Stack Pointer, Not Buffer — Stack Corruption

**File:** `activation/etwprovider.cpp:311`

```cpp
CHAR16* imageFileNameCStr16 = (CHAR16*) alloca(imageFileNameSize);
status = vmi_read_va(vmiLock, imageFileNameAddr, SYSTEM_PROCESS, imageFileNameSize, &imageFileNameCStr16, nullptr);
```

`&imageFileNameCStr16` is `CHAR16**` — VMI writes `imageFileNameSize` bytes starting at the address of the pointer variable on the stack, **not** into the `alloca` buffer. The `alloca` buffer is never written to. This overwrites adjacent stack variables with guest-controlled data, corrupting local state and potentially crashing the hypervisor.

**Fix:** Remove `&` — use `imageFileNameCStr16` (the buffer pointer).

---

### 2. `UNICODE_STRING.Length` Read as 64-bit — Wrong Size, Stack Overflow Risk

**File:** `activation/etwprovider.cpp:293-294`

```cpp
SIZE64 imageFileNameSize;
status = vmi_read_64_va(vmiLock, imageFileNameSizeAddr, SYSTEM_PROCESS, &imageFileNameSize);
```

`UNICODE_STRING.Length` is `USHORT` (2 bytes). Reading 8 bytes pulls in `MaximumLength` and `Buffer` pointer bytes, producing a size orders of magnitude too large. This oversized value is passed to `alloca()` (line 310), which can overflow the stack.

**Fix:** Read as `UINT16`:
```cpp
UINT16 imageFileNameSize;
status = vmi_read_16_va(vmiLock, imageFileNameSizeAddr, SYSTEM_PROCESS, &imageFileNameSize);
```

---

### 3. `getUseQuota()` Returns Wrong Field — Copy-Paste Bug

**File:** `eventid/etwpoolallocationinjector.h:123-126`

```cpp
BOOL getUseQuota() const
{
    return this->cacheAlignment;  // BUG: should be this->useQuota
}
```

Returns `cacheAlignment` instead of `useQuota`. While `getPoolAllocationFlags()` uses `this->useQuota` directly (correct), any external caller using `getUseQuota()` gets the wrong value, causing incorrect `POOL_FLAG_USE_QUOTA` behavior.

**Fix:** Change to `return this->useQuota;`

---

### 4. Guest State Corruption on Exception During `injectFunctionCall()` — No Rollback

**File:** `eventid/etwpoolallocationinjector.h:386-403` and `activation/etwproviderenablecallbackinjector.h:490-508`

If `injectFunctionCall()` modifies guest registers/stack (steps 2-8) and a later step throws (e.g., breakpoint registration), the guest thread is left with corrupted state — registers backed up but never restored, stack manipulated, RIP redirected. The catch blocks push the request back for retry but the guest is already in a broken state, likely causing a BSOD.

**Fix:** Implement rollback logic that restores guest registers and stack from the backup in exception handlers before re-queuing the request.

---

### 5. Global Injector Lock Permanently Stuck on Exception

**File:** `eventid/etwpoolallocationinjector.h:436,391-399` and `activation/etwproviderenablecallbackinjector.h:552,494-506`

If `injectFunctionCall()` sets `globalInjectorLock = LOCKED` (step 1) and then throws, the lock is never released. All future injection attempts check the lock at entry and return immediately, making the injector permanently non-functional.

**Fix:** Add lock release in exception handlers, or use RAII for lock management.

---

## HIGH

### 6. `delete` vs `delete[]` Mismatch — Undefined Behavior

**File:** `activation/etwprovider.cpp:172-173`

```cpp
delete this->userModeProviderAttributes.processName;
delete this->userModeProviderAttributes.executablePathName;
```

`CSTR()` allocates with `new CHAR[len+1]` (array new). Freeing with scalar `delete` is undefined behavior per the C++ standard. For `char` types this typically works in practice, but it is technically UB.

**Fix:** Use `delete[] this->userModeProviderAttributes.processName;`

---

### 7. `EtwRegisterTrapContext` Memory Leak on `TrapManagerException`

**File:** `etweventmon.cpp:870-877,887-890` and `1028-1037,1047-1055`

When `registerKernelSpaceBreakpointTrap` or `registerUserSpaceBreakpointTrap` throws `TrapManagerException`, the catch block logs the exception but does **not** `delete trapContext`. The early-return error paths (lines 853, 865, 1008, 1023) do delete it, but the trap registration exception path misses it.

**Fix:** Add `delete trapContext;` in the `TrapManagerException` catch blocks.

---

### 8. `lastPageFaultThread` Assigned `.pid` Instead of `.tid` — Copy-Paste Bug

**File:** `etweventmon.cpp:959`

```cpp
lastPageFaultThread = trapInfo->proc_data.pid;  // BUG: should be .tid
```

Compared on line 946 as `lastPageFaultThread == trapInfo->proc_data.tid`. The page-fault deduplication logic never correctly matches threads, causing either repeated unnecessary page fault injection or premature error throwing.

**Fix:** Change to `lastPageFaultThread = trapInfo->proc_data.tid;`

---

### 9. `EPROCESS.UniqueProcessId` Double-Dereference — Wrong PID

**File:** `activation/etwprovider.cpp:260-268`

The code reads `UniqueProcessId` as an 8-byte pointer, then dereferences that value as an address to read a 4-byte PID. `UniqueProcessId` is a `HANDLE` (the PID itself, not a pointer to it). This double-dereference reads from an arbitrary guest address determined by the PID value.

This only affects the `useDrakvuf == false` code path; the `useDrakvuf == true` path uses `drakvuf_get_process_pid` correctly.

**Fix:** Read the PID directly:
```cpp
UINT64 pidHandle;
status = vmi_read_64_va(vmiLock, eProcessPidPointerAddr, SYSTEM_PROCESS, &pidHandle);
this->userModeProviderAttributes.pid = (UINT32) pidHandle;
```

---

### 10. Constructor Not Exception-Safe — Resource Leaks

**File:** `etweventmon.cpp:25-222`

The constructor allocates multiple heap objects and opens file handles. If any later step throws (e.g., step 6 PDB resolution, step 11 config parsing), all previously allocated resources (`trapManager`, `providerClassManager`, `providerEnableCallbackInjector`, `poolAllocationInjector`, `eventIdBuffer`, `logStream`, `binaryOutStream`) are leaked because the destructor never runs on a partially-constructed object.

**Fix:** Use `std::unique_ptr` members or wrap construction in a try-catch that cleans up partial allocations before re-throwing.

---

### 11. `injectionInfo` Memory Leak + Permanent Lock on Exception in Pool Allocator

**File:** `eventid/etwpoolallocationinjector.h:438-440,391-399`

If `injectFunctionCall()` creates a `PoolAllocationInjectionInfo` and inserts it into `activeInjectionInfos`, then throws, the catch block in `inject()` pushes the request back but doesn't remove or delete the `injectionInfo`. The global lock stays permanently locked.

**Fix:** In the exception handler, remove `injectionInfo` from `activeInjectionInfos`, delete it, and unlock the global lock.

---

### 12. Memory Leak on Duplicate GUID Insertion in `EtwProviderClassManager::init()`

**File:** `activation/etwproviderclassmanager.cpp:91-92`

If two `EtwProviderClass` objects share the same GUID (possible when traversing the linked list), `providerClassGuidMap[guid] = providerClass` overwrites the previous pointer without deleting it. The overwritten pointer remains in `providerClassNameMap`, causing a memory leak.

**Fix:** Check for existing GUID before insertion and delete the old pointer.

---

## MEDIUM

### 13. Unbounded Linked-List Traversal — Potential Infinite Loop

**File:** `activation/etwproviderclassmanager.cpp:86-99`

The `while` loop traverses a linked list in guest memory with no maximum iteration count. A corrupted or malicious guest with a circular `Flink` chain would cause the introspection tool to hang indefinitely.

**Fix:** Add a `MAX_ETW_GUID_ENTRIES` iteration limit.

---

### 14. Hardcoded Offset `0` for `EtwTraceGuids` in `ETW_HASH_BUCKET`

**File:** `activation/etwproviderclassmanager.cpp:76`

`etwTraceGuidsOffset = 0` is hardcoded while all other offsets are resolved dynamically from PDB symbols. A Windows kernel update that moves `EtwTraceGuids` to a non-zero offset would silently break all provider discovery.

---

### 15. Kernel-Mode `regHandle` Not Validated as Guest Address

**File:** `activation/etwproviderclassmanager.cpp:395-414, 612-632`

The kernel-mode path casts `regHandle` directly to `VirtAddr64` without validating it's in kernel space. A malicious guest could supply an arbitrary value. The user-mode path masks with `0x0000FFFFFFFFFFFF` but kernel-mode applies no sanitization.

---

### 16. Ring Buffer Wraps Too Early — Off-by-One

**File:** `eventid/etweventidbuffer.h:95`

```cpp
this->eventIdAddr = ((idAddr + (2 * sizeof(EtwEventIdBytes))) < (this->eventIdBufferAddr + this->eventIdBufferSize))
```

The `<` should be `<=`, and the lookahead of 2 entries wastes the last slot. With a 4096-byte buffer and 16-byte entries, this wastes up to 16 bytes of capacity.

**Fix:** Change to `(idAddr + sizeof(EtwEventIdBytes)) <= (this->eventIdBufferAddr + this->eventIdBufferSize)`.

---

### 17. Static Locals in Trap Callback — Data Race

**File:** `etweventmon.cpp:938-940`

`static VirtAddr64 lastPageFaultAddr`, `static SINT32 lastPageFaultAddressSpace`, and `static UINT32 lastPageFaultThread` are accessed without synchronization. Trap callbacks can fire simultaneously on multiple vCPUs, causing data races.

**Fix:** Use `std::atomic` or per-vCPU state.

---

### 18. Return Trap Unconditionally Sets `RAX = 1` Without Thread Verification

**File:** `activation/etwproviderclassmanager.cpp:786`

The return trap handler forces `RAX = 1` (TRUE) regardless of which thread triggered it. If a different thread returns at the same address, the trap incorrectly modifies that thread's return value.

---

### 19. `alloca()` With Untrusted Guest Size — Stack Overflow

**File:** `activation/etwprovider.cpp:310`

`imageFileNameSize` (read from guest memory, potentially huge due to bug #2) is passed to `alloca()` with no bounds check. A large value crashes the hypervisor.

**Fix:** Validate size before `alloca()`, or use heap allocation with a size limit.

---

### 20. No Rollback on Partial `init()` Failure

**File:** `activation/etwproviderclassmanager.cpp:52-103`

If `init()` throws mid-way through populating the maps, partially-populated maps are left in an inconsistent state.

---

## LOW

### 21. Typo: "Cloud not" → "Could not"

**File:** `etweventmon.cpp:1093, 1271`

---

### 22. Typo: "Unkown" → "Unknown"

**File:** `activation/etwprovider.cpp:507, 533`

---

### 23. Typo: `gloablInjectorLock` Parameter Name

**File:** `eventid/etwpoolallocationinjector.h:285`

---

### 24. Exception Caught by Value (Object Slicing Risk)

**File:** `eventid/etwpoolallocationinjector.h:424`

```cpp
catch (const TrapManagerException caughtException)  // should be const&
```

---

### 25. Off-by-One in Stack Capacity Check

**File:** `eventid/etwpoolallocationinjector.h:485` and `activation/etwproviderenablecallbackinjector.h:627`

```cpp
if (pageCapacity <= SIZE_REQUIREMENT)  // should be <
```

When `pageCapacity == SIZE_REQUIREMENT`, there is exactly enough room. The condition should use `<`.

---

### 26. PID Used for Kernel-Space VMI Reads

**File:** `activation/etwproviderclassmanager.cpp:401, 410`

Kernel-space memory reads use `pid` (user-mode process) instead of `SYSTEM_PROCESS`. This may fail with KVAS shadow (Meltdown mitigation) enabled.

---

## Summary

| # | Severity | Category | File | Description | Status |
|---|----------|----------|------|-------------|--------|
| 1 | Critical | Stack Corruption | etwprovider.cpp:311 | `&imageFileNameCStr16` writes to pointer, not buffer | ✅ Fixed |
| 2 | Critical | Wrong Type Read | etwprovider.cpp:293-294 | `UNICODE_STRING.Length` read as SIZE64 | ✅ Fixed |
| 3 | Critical | Copy-Paste Bug | etwpoolallocationinjector.h:123-126 | `getUseQuota()` returns `cacheAlignment` | ✅ Fixed |
| 4 | Critical | Guest Corruption | etwpoolallocationinjector.h, etwproviderenablecallbackinjector.h | No rollback on injection exception | ✅ Fixed |
| 5 | Critical | Lock Stuck | etwpoolallocationinjector.h, etwproviderenablecallbackinjector.h | Global lock stuck on exception | ✅ Fixed |
| 6 | High | Undefined Behavior | etwprovider.cpp:172-173 | `delete` vs `delete[]` mismatch | ✅ Fixed |
| 7 | High | Memory Leak | etweventmon.cpp:870-877, 1028-1037 | `EtwRegisterTrapContext` leak on TrapManagerException | ✅ Fixed |
| 8 | High | Copy-Paste Bug | etweventmon.cpp:959 | `lastPageFaultThread` assigned `.pid` not `.tid` | ✅ Fixed |
| 9 | High | Logic Error | etwprovider.cpp:260-268 | `UniqueProcessId` double-dereference | ✅ Fixed |
| 10 | High | Resource Leak | etweventmon.cpp:25-222 | Constructor not exception-safe | ✅ Fixed |
| 11 | High | Memory Leak + Lock | etwpoolallocationinjector.h:438-440 | `injectionInfo` leak + permanent lock on exception | ✅ Fixed |
| 12 | High | Memory Leak | etwproviderclassmanager.cpp:91-92 | Duplicate GUID insertion leaks old pointer | ✅ Fixed |
| 13 | Medium | Infinite Loop | etwproviderclassmanager.cpp:86-99 | Unbounded linked-list traversal | ✅ Fixed |
| 14 | Medium | Version Fragility | etwproviderclassmanager.cpp:76 | Hardcoded offset 0 for `EtwTraceGuids` | ⚠️ Noted |
| 15 | Medium | Missing Validation | etwproviderclassmanager.cpp:395-414 | Kernel `regHandle` not validated | ⚠️ Noted |
| 16 | Medium | Off-by-One | etweventidbuffer.h:95 | Ring buffer wraps too early | ✅ Fixed |
| 17 | Medium | Data Race | etweventmon.cpp:938-940 | Static locals without synchronization | ⚠️ Noted |
| 18 | Medium | Logic | etwproviderclassmanager.cpp:786 | Return trap sets RAX=1 without thread check | ⚠️ Noted |
| 19 | Medium | Stack Overflow | etwprovider.cpp:310 | `alloca()` with untrusted size | ✅ Fixed |
| 20 | Medium | Exception Safety | etwproviderclassmanager.cpp:52-103 | No rollback on partial `init()` failure | ✅ Fixed |
| 21 | Low | Typo | etweventmon.cpp:1093,1271 | "Cloud not" → "Could not" | ✅ Fixed |
| 22 | Low | Typo | etwprovider.cpp:507,533 | "Unkown" → "Unknown" | ✅ Fixed |
| 23 | Low | Typo | etwpoolallocationinjector.h:285 | `gloablInjectorLock` | ✅ Fixed |
| 24 | Low | Object Slicing | etwpoolallocationinjector.h:424 | Exception caught by value | ✅ Fixed |
| 25 | Low | Off-by-One | etwpoolallocationinjector.h:485 | `<=` should be `<` in capacity check | ✅ Fixed |
| 26 | Low | Wrong PID | etwproviderclassmanager.cpp:401,410 | User-mode PID for kernel reads | ⚠️ Noted |