# EtwEventMon Plugin — Vulnerability & Bug Report

**Date:** 2026-04-08  
**Scope:** `src/plugins/etweventmon/` — all `.cpp` and `.h` files  
**Context:** HypErSIS DRAKVUF fork, ETW event monitoring plugin for virtual machine introspection

---

## 🔴 CRITICAL

### 1. String Filter Copy-Paste Bugs — All String Filters Are Broken

**File:** `etweventmonprocessor.cpp`, `executeInstruction()`  
**Cases:** `FILTER_VALUE_EQUAL_STRING8`, `FILTER_VALUE_CONTAINED_STRING8`, `FILTER_VALUE_NOT_EQUAL_STRING8`, `FILTER_VALUE_NOT_CONTAINED_STRING8`, and all `STRING16` equivalents

Every string comparison/containment filter uses `firstParamIndex` for **both** the left-hand and right-hand operand:

```cpp
// FILTER_VALUE_EQUAL_STRING8
if (this->strings8[instruction.firstParamIndex] == this->strings8[instruction.firstParamIndex])
//                                        ^^^^^^^^^^^^^^^^^^              ^^^^^^^^^^^^^^^^^^
//                                        SHOULD BE secondParamIndex
```

**Same bug in all 8 string filter cases.**

**Impact:**
- `EQUAL` always returns true (a string equals itself)
- `NOT_EQUAL` always returns false
- `CONTAINED` always finds itself (true)
- `NOT_CONTAINED` is always false

**All string-based event filtering is completely non-functional.**

**Fix:** Replace `firstParamIndex` with `secondParamIndex` on the right-hand side of all string comparisons.

---

### 2. SET_DIFF Operations Don't Compute Set Difference

**File:** `etweventmonprocessor.cpp`  
**Cases:** `SET_DIFF_SIGNED_NUMBER`, `SET_DIFF_UNSIGNED_NUMBER`, `SET_DIFF_GUID`, `SET_DIFF_STRING8`, `SET_DIFF_STRING16`

```cpp
case SET_DIFF_SIGNED_NUMBER:
    this->signedNumbersSets[instruction.firstParamIndex].erase(this->signedNumbersSets[instruction.secondParamIndex].cbegin());
    return currentProgramCounter + 1;
```

This erases **one element** (`cbegin()`) from the second set out of the first set. It does NOT compute a set difference — it removes a single arbitrary element.

**Impact:** Set difference operations produce wrong results.

**Fix:** Iterate over all elements of the second set and erase matching ones from the first:
```cpp
for (const auto& elem : this->signedNumbersSets[instruction.secondParamIndex])
    this->signedNumbersSets[instruction.firstParamIndex].erase(elem);
```

---

### 3. Use-After-Free in `cleanFunctionCallInjection()`

**File:** `etwproviderenablecallbackinjector.h`, `cleanFunctionCallInjection()`  
**Also:** `etwpoolallocationinjector.h`, `cleanFunctionCallInjection()`

```cpp
delete injectionInfo;
this->activeInjectionInfos.erase(injectionInfo);  // Use after free!
```

The `injectionInfo` is deleted, then its address is used as a key to find and erase it from the set. If the set implementation reads the object's memory for comparison or hashing, this is undefined behavior.

**Impact:** Heap corruption, crash, or security vulnerability in hypervisor context.

**Fix:** Swap the order — erase from set first, then delete:
```cpp
this->activeInjectionInfos.erase(injectionInfo);
delete injectionInfo;
```

---

## 🟠 HIGH

### 4. Typo in Exception Specification: `TrapManagerEsception`

**File:** `etwproviderclassmanager.cpp`, `on_return_triggered()`

```cpp
this->unregisterEnabledReturnTrap(trapInfo, threadID, irql) THROWS(TrapManagerEsception);
//                                                                       ^^^^^^^^^^^
//                                                               Should be TrapManagerException
```

**Impact:** If the macro doesn't validate the type name at compile time, exception handling silently fails at runtime. The `catch` block for `TrapManagerException` won't catch the misspelled variant.

**Fix:** `TrapManagerEsception` → `TrapManagerException`

---

### 5. Copy-Paste Bug in `resetPreperation()` — Negative Suppression Uses Wrong Variable

**File:** `etwproviderclass.cpp`, `resetPreperation()`

```cpp
this->prepSuppressNegativeEnableRequestCalls = this->suppressPositiveEnableRequestCalls;
//                                                     ^^^^^^^
//                                              Should be suppressNegativeEnableRequestCalls
```

After any `commit()`, the preparation state for negative suppression is incorrectly reset to the value of positive suppression.

**Impact:** Provider enable/disable request suppression logic is corrupted after the first commit cycle. Negative suppression will mirror positive suppression state instead of its own.

**Fix:** `suppressPositiveEnableRequestCalls` → `suppressNegativeEnableRequestCalls`

---

### 6. Memory Leak: `EtwRegisterTrapContext` Never Freed

**File:** `etweventmon.cpp`, `on_NTOSKRNL_EtwRegister_triggered()` and `on_NTDLL_EtwEventRegister_triggered()`

```cpp
EtwRegisterTrapContext* trapContext = new EtwRegisterTrapContext();
```

- If an exception occurs after allocation but before trap registration, the memory is leaked
- The `_return_triggered` callbacks never `delete` the `trapContext` from the `payload`
- The `payload` (VOID*) is never freed in any code path

**Impact:** Persistent memory leak every time a provider registers. Accumulates over long monitoring sessions.

**Fix:** Ensure `trapContext` is deleted in the return callback and in exception handlers.

---

### 7. Typo in User-Facing Messages

**Files:** `etweventmon.cpp`, `etweventmonprocessor.cpp`

- `"propvider"` → `"provider"` (appears in `on_NTDLL_EtwEventRegister_triggered`, `on_NTDLL_EtwEventUnregister_triggered`)
- `"bianry"` → `"binary"` (appears in constructor error message for binary output file)

**Fix:** Correct the spelling.

---

## 🟡 MEDIUM

### 8. Uninitialized `spoofedSessionGuid` Pushed to Guest Stack

**File:** `etwproviderenablecallbackinjector.h`, `injectFunctionCall()`

```cpp
GUID spoofedSessionGuid;  // Default-constructed
stackPtr -= sizeof(GUID);
status = vmi_write_va(this->vmiLock, stackPtr, pid, sizeof(GUID), &spoofedSessionGuid, nullptr);
```

If `GUID`'s default constructor doesn't zero-initialize, heap/stack data leaks into guest memory. Even if zero-filled, a NULL GUID as `SourceId` in `EtwEnableCallback` may cause unexpected callback behavior.

**Fix:** Explicitly zero-initialize: `GUID spoofedSessionGuid = {0};`

---

### 9. Hardcoded Struct Offsets — Version Fragility

**File:** `etwsymbols.cpp`

All struct member offsets are hardcoded constants (e.g., `0x360`, `0x1D0`, `0x28`). These are specific to a single Windows build. Any kernel update that changes struct layout silently breaks all VMI reads.

**Impact:** Plugin produces incorrect results or crashes the guest after Windows updates.

**Recommendation:** Add runtime validation (e.g., verify known magic values at expected offsets) or use PDB symbol resolution at runtime.

---

### 10. No Bounds Checking on Instruction Parameter Indices

**File:** `etweventmonprocessor.cpp`, `executeInstruction()`

Indices like `instruction.firstParamIndex` and `instruction.secondParamIndex` are used directly to index into arrays without bounds checking. A malformed config file could cause out-of-bounds access.

**Impact:** Buffer over-read leading to crash or information leak.

**Recommendation:** Add bounds checks before array access.

---

### 11. Integer Division by Zero

**File:** `etweventmonprocessor.cpp`  
**Cases:** `VALUE_DIV_SIGNED_NUMBER`, `VALUE_DIV_UNSIGNED_NUMBER`, `VALUE_MOD_SIGNED_NUMBER`, `VALUE_MOD_UNSIGNED_NUMBER`

No zero-check before division. If the divisor is 0, this is undefined behavior (crash).

**Fix:** Check for zero before dividing and throw an `ExecutionException` if zero.

---

### 12. Integer Overflow in Arithmetic Operations

**File:** `etweventmonprocessor.cpp`  
**Cases:** `VALUE_ADD_*`, `VALUE_MUL_*`, `VALUE_SUB_*`

No overflow checking. For unsigned numbers, overflow wraps silently. In a security monitoring context, this could lead to incorrect filter evaluations.

**Recommendation:** Add overflow checking or use saturating arithmetic.

---

### 13. Race Condition in Injection Request Counters

**File:** `etwproviderenablecallbackinjector.h`

`requestsCount`, `kernelModeRequestsCount`, and `userModeRequestsCount` are maintained separately from the `requests` list. When `inject()` calls itself recursively (which it does when conditions aren't met), these counters can desync from the actual list state — especially when requests are re-enqueued via `push_back()`.

**Impact:** `hasPendingRequests()` may return true when no requests exist, or false when requests do exist.

---

## 🟢 LOW

### 14. Uninitialized `sourceGUID` Used on Read Failure

**File:** `etwproviderclass.cpp`, `on_providerEnableCallback_triggered()`

```cpp
GUID sourceGUID;
vmi_read_va(..., &sourceGUID, nullptr);  // return value not checked
LOGF_DEBUG(..., sourceGUID.toCppStr8().c_str(), ...);  // used regardless
```

If `vmi_read_va` fails, `sourceGUID` is uninitialized but still logged.

**Fix:** Check return value before using `sourceGUID`.

---

### 15. `dummyProcessID` Remains `UNDEFINED32` if `explorer.exe` Not Found

**File:** `etweventmon.cpp`, `getDummyProcessID()`

If `explorer.exe` isn't found (Server Core, embedded scenarios), the function returns `UNDEFINED32`. This value is used for user-space breakpoint registration, which will silently fail or produce incorrect trap placements.

**Recommendation:** Fall back to another process (e.g., `svchost.exe`) or throw an error.

---

## Summary

| # | Severity | Category | Description | Status |
|---|----------|----------|-------------|--------|
| 1 | 🔴 Critical | Logic Bug | String filters: `firstParamIndex` used for both operands | ✅ Fixed |
| 2 | 🔴 Critical | Logic Bug | `SET_DIFF_*` only erases one element | ✅ Fixed |
| 3 | 🔴 Critical | Use-After-Free | `delete` then `erase` in both injectors | ✅ Fixed |
| 4 | 🟠 High | Typo | `TrapManagerEsception` in exception spec | ✅ Fixed |
| 5 | 🟠 High | Copy-Paste | `resetPreperation()` copies wrong variable | ✅ Fixed |
| 6 | 🟠 High | Memory Leak | `EtwRegisterTrapContext` leak on exception paths | ✅ Fixed |
| 7 | 🟠 High | Typo | "propvider" / "bianry" in log messages | ✅ Fixed |
| 8 | 🟡 Medium | Uninitialized Data | `spoofedSessionGuid` pushed to guest | ✅ Fixed |
| 9 | 🟡 Medium | Version Fragility | Hardcoded struct offsets | ⚠️ Noted |
| 10 | 🟡 Medium | No Bounds Check | Instruction parameter indices | ⚠️ Noted |
| 11 | 🟡 Medium | Div by Zero | DIV/MOD lack zero-check | ✅ Fixed |
| 12 | 🟡 Medium | Integer Overflow | Arithmetic ops lack overflow checking | ⚠️ Noted |
| 13 | 🟡 Medium | Race Condition | Request counters can desync | ⚠️ Noted |
| 14 | 🟢 Low | Uninitialized Read | `sourceGUID` used on read failure | ✅ Fixed |
| 15 | 🟢 Low | Missing Fallback | `dummyProcessID` with no explorer.exe | ⚠️ Noted |