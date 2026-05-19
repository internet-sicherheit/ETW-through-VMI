# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

HypErSIS DRAKVUF is a fork of the DRAKVUF virtualization-based agentless black-box binary analysis system, extended by the HypErSIS research project at the Institut fuer Internet-Sicherheit. It uses Intel VT-x with EPT to perform stealthy malware analysis and execution tracing of VMs without installing any agent inside the guest.

- **Upstream**: https://github.com/tklengyel/drakvuf
- **HypErSIS**: https://threatlab.if-is.net/hypersis
- **License**: GPL v2 with special clarifications — incompatible with plain GPL software
- **Guests**: Windows 7-10 (32/64-bit), Linux 2.6.x-6.x (32/64-bit)
- **Hardware**: Requires Intel CPU with VT-x and EPT

## Build Commands

**Meson (primary/recommended):**
```bash
meson setup build --native-file llvm.ini
ninja -C build
```

**Development build (uses `drakvuf_dev_build.sh`):**
```bash
sudo ./drakvuf_dev_build.sh   # deletes build/, exports CC=clang CXX=clang++, runs meson setup with --debug, then ninja
```

**Autotools (alternate):**
```bash
./autogen.sh
./configure
make -j$(nproc)
```

**Clean rebuild:**
```bash
sudo rm -rf build && meson setup build --native-file llvm.ini && ninja -C build
```

**Plugin toggles** — enable/disable individual plugins at configure time:
- Meson: `-Dplugin-<name>=true/false` (e.g., `-Dplugin-yarascanner=false`)
- Autotools: `--enable-plugin-<name>` / `--disable-plugin-<name>`

## Testing

Integration tests require a running Xen hypervisor and VMs:
```bash
sudo ./drakvuf_test.sh
```

Autotools supports unit tests via the `check` library (>= 0.9.4) when configured with `--enable-tests`.

## Code Style

- **Allman/BSD brace style** (enforced by `.astylerc`)
- **4-space indentation**, no tabs
- **Pointer/reference aligns with type**: `int* ptr`, `std::string& ref`
- **Space after if/for/while** (pad-header)
- Clang preferred; C++17 required (`-std=gnu++17` autotools, `cpp_std=c++17` meson)
- `-Werror` enabled in meson builds
- Never include `libdrakvuf/private.h` in plugins (enforced by `#error` guard)

**Naming conventions:**
- C code: `snake_case` functions (`drakvuf_add_trap`, `vmi_lock_guard`)
- C++ plugins: `PascalCase` classes (`YaraScanner`, `pluginex`)
- HypErSIS types: `UPPER_CASE` typedefs (`UINT32`, `STATUS`, `Drakvuf`)
- Parameter direction annotations: `IN`, `OUT`, `INOUT`, `OPT`, `MAN` (from `libhypersis/types.h`)
- Every source file has the DRAKVUF license header block

## Architecture

### Core Libraries

| Library | Language | Purpose |
|---------|----------|---------|
| `src/libdrakvuf/` | C | Core VMI engine — wraps libvmi, OS-agnostic and OS-specific (win.c, linux.c) abstractions |
| `src/libinjector/` | C | Code injection into guest VMs |
| `src/libhook/` | C++ | RAII hook/trap wrappers (SyscallHook, ReturnHook, Cr3Hook, CpuIdHook, MemAccessHook, CatchAllHook, ManualHook) |
| `src/libusermode/` | C++ | User-mode hooking |
| `src/libhypersis/` | C++ | HypErSIS extensions — type system, logging, trap management, inter-plugin communication, symbol definitions |
| `src/xen_helper/` | C | Xen hypervisor helper |

### Plugin System

Plugins are the core extensibility mechanism (~50 plugins in `src/plugins/<name>/`). Each plugin directory typically contains `<pluginname>.cpp` and `<pluginname>.h`.

**Two base classes:**
- `plugin` (`plugins.h`) — minimal base with `stop()` virtual method
- `pluginex` (`plugins_ex.h`) — extended base with RAII hook management via libhook, auto-cleanup on destruction

**Registering a new plugin requires:**
1. Create `src/plugins/<name>/` with implementation inheriting `pluginex` (preferred) or `plugin`
2. Add enum entry in `drakvuf_plugin_t` (`plugins.h`)
3. Add string name in `drakvuf_plugin_names[]` (`plugins.h`)
4. Add OS support row in `drakvuf_plugin_os_support[]` (`plugins.h`)
5. Add config fields to `plugins_options` struct if needed (`plugins.h`)
6. Add meson build entry in `src/plugins/meson.build`
7. Add meson option in `meson_options.txt`
8. Add autotools configure flag in `configure.ac`
9. Add autotools Makefile.am in the plugin directory
10. Register startup in `src/plugins/plugins.cpp`

### HypErSIS-Specific Additions

These are not in upstream DRAKVUF:
- **`src/libhypersis/`** — Rich type system (`types.h`), logging, trap management, inter-plugin communication (`plugincall/`), symbol definitions
- **Plugins**: `helloworld` (minimal example), `etweventmon` (ETW event monitoring), `yarascanner` (YARA scanning with inter-plugin calls), `mockbreakpoint` (breakpoint simulation for testing)

**Inter-plugin communication** (`libhypersis/plugincall/`): `PluginCallHandler<CLASS, PARAMS>` template enables typed callbacks between plugins. Used by yarascanner to expose `scanProcessAddressSpace` and `scanAllProcessAddressSpaces`.

### Key Dependencies (Git Submodules)

- `libvmi/` — Virtual Machine Introspection library (DRAKVUF wraps this)
- `xen/` — Hypervisor
- `dwarf2json/` — DWARF debug info to JSON converter for kernel symbol resolution
- `volatility3/` — Memory forensics framework

### Executables

- `drakvuf` — Main analysis binary
- `injector` — Process injection tool
- `proc_stat` — Process statistics tool
- `xtf` — Xen Test Framework (optional, `-Dxtf=true`)
- `repl` — Python REPL (optional, `-Drepl=true`)

## Working Principles

### 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

### 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

### 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

### 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

## CI

GitHub Actions workflows in `.github/workflows/`:
- `ci.yml` — Full pipeline: Xen+LibVMI build, meson compile, autotools tarball, CodeQL, scan-build, Facebook Infer, cognitive complexity
- `astyle.yml` — Code formatting check using `.astylerc`
- `cpplint.yml` / `cppcheck.yml` — Static analysis
- `whitespace.yml` — Trailing whitespace check on PRs