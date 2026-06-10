# Rekall profiles in DRAKVUF 

DRAKVUF uses Rekall profiles (http://www.rekall-forensic.com/) as part of Volatility framework to get the offsets of data structures in the virtual address spaces of Windows guests. Rekall profiles are JSON representations of PDB data that will be provided by Microsoft for debugging. 

You can load debug symbols for Windows kernel components (ntoskrnl.exe, hal.dll, win32k.sys, ...), user mode API libraries (kernel32.dll, user32.dll, ...) and Windows user mode system apps (csrss.exe, explorer.exe, ...) from the Microsoft symbol server (https://msdl.microsoft.com/download/symbols). Debug symbols are provided as PDB files (Program Database) by Microsoft.

The PDB files could be converted into JSON based Rekall profiles. For that the Volatility framework provides an Rekall converter app.


## Files 

```
DLL = NamedTuple("DLL", [("path", str), ("dest", str), ("arg", Optional[str])])

# profile file list, without 'C:\' and with '/' instead of '\'
# something is wrong if these DLLs fail
required_dll_file_list = [
    DLL("Windows/System32/ntdll.dll",    "amd64_ntdll_profile",    "--json-ntdll"),
    DLL("Windows/SysWOW64/ntdll.dll",    "wow64_ntdll_profile",    "--json-wow"),
    DLL("Windows/System32/win32k.sys",   "amd64_win32k_profile",   "--json-win32k"),
    DLL("Windows/System32/kernel32.dll", "amd64_kernel32_profile", "--json-kernel32"),
    DLL("Windows/SysWOW64/kernel32.dll", "wow64_kernel32_profile", "--json-wow-kernel32"),
]

# profile file list, without 'C:\' and with '/' instead of '\'
unrequired_dll_file_list = [
    DLL("Windows/System32/drivers/tcpip.sys", "amd64_tcpip_profile",      "--json-tcpip"),
    DLL("Windows/System32/sspicli.dll",       "amd64_sspicli_profile",    "--json-sspicli"),
    DLL("Windows/System32/KernelBase.dll",    "amd64_kernelbase_profile", "--json-kernelbase"),
    DLL("Windows/System32/IPHLPAPI.DLL",      "amd64_iphlpapi_profile",   "--json-iphlpapi"),
    DLL("Windows/SysWOW64/IPHLPAPI.DLL",      "x86_iphlpapi_profile",     None),
    DLL("Windows/System32/mpr.dll",           "amd64_mpr_profile",        "--json-mpr"),
    DLL("Windows/SysWOW64/mpr.dll",           "x86_mpr_profile",          None),
    DLL("Windows/System32/ole32.dll",         "amd64_ole32_profile",      None),
    DLL("Windows/SysWOW64/ole32.dll",         "x86_ole32_profile",        None),
    # wasn't able to find this file in our snapshot - should be investigated at some point

    DLL("Windows/System32/combase.dll",       "amd64_combase_profile",    None),

    # .NET DLLs aren't present in winsxs and are 32-bit, use x86_prefix
    DLL("Windows/Microsoft.NET/Framework/v4.0.30319/clr.dll",      "x86_clr_profile",      "--json-clr"),
    DLL("Windows/Microsoft.NET/Framework/v2.0.50727/mscorwks.dll", "x86_mscorwks_profile", "--json-mscorwks"),
    DLL("Windows/winsxs/amd64_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.7601.17514_none_2b24536c71ed437a/GdiPlus.dll", "amd64_gdiplus_profile", None),
    DLL("Windows/winsxs/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.7601.17514_none_72d18a4386696c80/GdiPlus.dll", "x86_gdiplus_profile", None),

    DLL("Windows/System32/Wldap32.dll",  "amd64_Wldap32_profile",  None),
    DLL("Windows/SysWOW64/Wldap32.dll",  "x86_Wldap32_profile",    None),
    DLL("Windows/System32/advapi32.dll", "amd64_advapi32_profile", None),
    DLL("Windows/SysWOW64/advapi32.dll", "x86_advapi32_profile",   None),
    DLL("Windows/System32/comctl32.dll", "amd64_comctl32_profile", None),
    DLL("Windows/SysWOW64/comctl32.dll", "x86_comctl32_profile",   None),
    DLL("Windows/System32/crypt32.dll",  "amd64_crypt32_profile",  None),
    DLL("Windows/SysWOW64/crypt32.dll",  "x86_crypt32_profile",    None),
    DLL("Windows/System32/dnsapi.dll",   "amd64_dnsapi_profile",   None),
    DLL("Windows/SysWOW64/dnsapi.dll",   "wow64_dnsapi_profile",   None),
    DLL("Windows/System32/gdi32.dll",    "amd64_gdi32_profile",    None),
    DLL("Windows/SysWOW64/gdi32.dll",    "wow64_gdi32_profile",    None),
    DLL("Windows/System32/imagehlp.dll", "amd64_imagehlp_profile", None),
    DLL("Windows/SysWOW64/imagehlp.dll", "wow64_imagehlp_profile", None),
    DLL("Windows/System32/imm32.dll",    "amd64_imm32_profile",    None),
    DLL("Windows/SysWOW64/imm32.dll",    "wow64_imm32_profile",    None),
    DLL("Windows/System32/msacm32.dll",  "amd64_msacm32_profile",  None),
    DLL("Windows/SysWOW64/msacm32.dll",  "x86_msacm32_profile",    None),
    DLL("Windows/System32/msvcrt.dll",   "amd64_msvcrt_profile",   None),
    DLL("Windows/SysWOW64/msvcrt.dll",   "x86_msvcrt_profile",     None),
    DLL("Windows/System32/netapi32.dll", "amd64_netapi32_profile", None),
    DLL("Windows/SysWOW64/netapi32.dll", "x86_netapi32_profile",   None),
    DLL("Windows/System32/oleaut32.dll", "amd64_oleaut32_profile", None),
    DLL("Windows/SysWOW64/oleaut32.dll", "wow64_oleaut32_profile", None),
    DLL("Windows/System32/powrprof.dll", "amd64_powrprof_profile", None),
    DLL("Windows/SysWOW64/powrprof.dll", "x86_powrprof_profile",   None),
    DLL("Windows/System32/psapi.dll",    "amd64_psapi_profile",    None),
    DLL("Windows/SysWOW64/psapi.dll",    "x86_psapi_profile",      None),
    DLL("Windows/System32/rpcrt4.dll",   "amd64_rpcrt4_profile",   None),
    DLL("Windows/SysWOW64/rpcrt4.dll",   "wow64_rpcrt4_profile",   None),
    DLL("Windows/System32/secur32.dll",  "amd64_secur32_profile",  None),
    DLL("Windows/SysWOW64/secur32.dll",  "wow64_secur32_profile",  None),
    DLL("Windows/System32/SensApi.dll",  "amd64_SensApi_profile",  None),
    DLL("Windows/SysWOW64/SensApi.dll",  "x86_SensApi_profile",    None),
    DLL("Windows/System32/shell32.dll",  "amd64_shell32_profile",  None),
    DLL("Windows/SysWOW64/shell32.dll",  "wow64_shell32_profile",  None),
    DLL("Windows/System32/shlwapi.dll",  "amd64_shlwapi_profile",  None),
    DLL("Windows/SysWOW64/shlwapi.dll",  "x86_shlwapi_profile",    None),
    DLL("Windows/System32/urlmon.dll",   "amd64_urlmon_profile",   None),
    DLL("Windows/SysWOW64/urlmon.dll",   "x86_urlmon_profile",     None),
    DLL("Windows/System32/user32.dll",   "amd64_user32_profile",   None),
    DLL("Windows/SysWOW64/user32.dll",   "wow64_user32_profile",   None),
    DLL("Windows/System32/userenv.dll",  "amd64_userenv_profile",  None),
    DLL("Windows/SysWOW64/userenv.dll",  "x86_userenv_profile",    None),
    DLL("Windows/System32/version.dll",  "amd64_version_profile",  None),
    DLL("Windows/SysWOW64/version.dll",  "x86_version_profile",    None),
    DLL("Windows/System32/winhttp.dll",  "amd64_winhttp_profile",  None),
    DLL("Windows/SysWOW64/winhttp.dll",  "wow64_winhttp_profile",  None),
    DLL("Windows/System32/wininet.dll",  "amd64_wininet_profile",  None),
    DLL("Windows/SysWOW64/wininet.dll",  "x86_wininet_profile",    None),
    DLL("Windows/System32/winmm.dll",    "amd64_winmm_profile",    None),
    DLL("Windows/SysWOW64/winmm.dll",    "x86_winmm_profile",      None),
    DLL("Windows/System32/winspool.drv", "amd64_winspool_profile", None),
    DLL("Windows/SysWOW64/winspool.drv", "x86_winspool_profile",   None),
    DLL("Windows/System32/ws2_32.dll",   "amd64_ws2_32_profile",   None),
    DLL("Windows/SysWOW64/ws2_32.dll",   "x86_ws2_32_profile",     None),
    DLL("Windows/System32/wsock32.dll",  "amd64_wsock32_profile",  None),
    DLL("Windows/SysWOW64/wsock32.dll",  "x86_wsock32_profile",    None),
    DLL("Windows/System32/wtsapi32.dll", "amd64_wtsapi32_profile", None),
    DLL("Windows/SysWOW64/wtsapi32.dll", "x86_wtsapi32_profile",   None),
]

```

## Script 

from `drakvuf-sandbox/drakrun/drakrun/draksetup.py`
```python
def create_rekall_profile(injector: Injector, file: DLL, raise_on_error=False):
    pdb_tmp_filepath = None
    cmd = None
    out = None
    try:
        logging.info(f"Fetching rekall profile for {file.path}")

        local_dll_path = os.path.join(PROFILE_DIR, file.dest)
        guest_dll_path = str(PureWindowsPath("C:/", file.path))

        cmd = injector.read_file(guest_dll_path, local_dll_path)
        out = json.loads(cmd.stdout.decode())
        if out["Status"] == "Error" and out["Error"] in [
            "ERROR_FILE_NOT_FOUND",
            "ERROR_PATH_NOT_FOUND",
        ]:
            raise FileNotFoundError
        if out["Status"] != "Success":
            logging.debug("stderr: " + cmd.stderr.decode())
            logging.debug(out)
            # Take care if the error message is changed
            raise Exception("Some error occurred in injector")

        static_apiscout_dll_profile = make_static_apiscout_profile_for_dll(
            local_dll_path
        )
        with open(os.path.join(APISCOUT_PROFILE_DIR, f"{file.dest}.json"), "w") as f:
            f.write(json.dumps(static_apiscout_dll_profile, indent=4, sort_keys=True))

        codeview_data = pe_codeview_data(local_dll_path)
        pdb_tmp_filepath = fetch_pdb(
            codeview_data["filename"], codeview_data["symstore_hash"], PROFILE_DIR
        )

        logging.debug("Parsing PDB into JSON profile...")
        profile = make_pdb_profile(
            pdb_tmp_filepath,
            dll_origin_path=guest_dll_path,
            dll_path=local_dll_path,
            dll_symstore_hash=codeview_data["symstore_hash"],
        )
        with open(os.path.join(PROFILE_DIR, f"{file.dest}.json"), "w") as f:
            f.write(profile)
    except json.JSONDecodeError:
        logging.debug(f"stdout: {cmd.stdout}")
        logging.debug(f"stderr: {cmd.stderr}")
        logging.debug(traceback.format_exc())
        raise Exception(f"Failed to parse json response on {file.path}")
    except FileNotFoundError as e:
        on_create_rekall_profile_failure(
            f"Failed to copy file {file.path}", raise_on_error, e
        )
    except RuntimeError as e:
        on_create_rekall_profile_failure(
            f"Failed to fetch profile for {file.path}", raise_on_error, e
        )
    except subprocess.TimeoutExpired as e:
        on_create_rekall_profile_failure(
            f"Injector timed out for {file.path}", raise_on_error, e
        )
    except Exception as e:
        # Take care if the error message is changed
        if str(e) == "Some error occurred in injector":
            raise
        else:
            # Can help in debugging
            if cmd:
                logging.debug("stdout: " + cmd.stdout.decode())
                logging.debug("stderr: " + cmd.stderr.decode())
                logging.debug("rc: " + str(cmd.returncode))
            logging.debug(traceback.format_exc())
            on_create_rekall_profile_failure(
                f"Unexpected exception while creating rekall profile for {file.path}",
                raise_on_error,
                e,
            )
    finally:
        safe_delete(local_dll_path)
        # was crashing here if the first file reached some exception
        if pdb_tmp_filepath is not None:
            safe_delete(os.path.join(PROFILE_DIR, pdb_tmp_filepath))

```

```python
# copy executable (exe, dll, sys, ...) from guest to host
def copy_dll_file_from_vm():
    local_dll_path = os.path.join(PROFILE_DIR, file.dest)
    guest_dll_path = str(PureWindowsPath("C:/", file.path))

    cmd = injector.read_file(guest_dll_path, local_dll_path)
    out = json.loads(cmd.stdout.decode())

    if out["Status"] == "Error" and out["Error"] in [
        "ERROR_FILE_NOT_FOUND",
        "ERROR_PATH_NOT_FOUND",
    ]:
        raise FileNotFoundError
    if out["Status"] != "Success":
        logging.debug("stderr: " + cmd.stderr.decode())
        logging.debug(out)
        # Take care if the error message is changed
        raise Exception("Some error occurred in injector")

    return



# make static API scout
def make_static_apiscout_profile_for_dll(filepath: str) -> Dict[str, Any]:
    """
    Based on https://github.com/danielplohmann/apiscout/blob/0fca2eefa5b557b05eb77ab7a3246825f7aa71c3/apiscout/db_builder/DatabaseBuilder.py#L99-L127
    """
    pe = pefile.PE(filepath, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ]
    )

    dll_entry = {}
    dll_entry["base_address"] = pe.OPTIONAL_HEADER.ImageBase
    dll_entry["bitness"] = get_bitness(pe)
    dll_entry["version"] = get_product_version(pe) or "0.0.0.0"
    dll_entry["filepath"] = filepath
    dll_entry["aslr_offset"] = 0
    dll_entry["exports"] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        if pe.is_driver():
            return dll_entry
        raise RuntimeError(f"DIRECTORY_ENTRY_EXPORT not found in '{filepath}'")
    for exp in sorted(pe.DIRECTORY_ENTRY_EXPORT.symbols, key=attrgetter("address")):
        export_info = {}

        export_info["address"] = exp.address
        if exp.name is None:
            export_info["name"] = "None"
        else:
            export_info["name"] = exp.name.decode()
        export_info["ordinal"] = exp.ordinal
        dll_entry["exports"].append(export_info)

    return dll_entry



# get PE filename and PE symstore hash
def pe_codeview_data(filepath):
    pe = pefile.PE(filepath, fast_load=True)
    pe.parse_data_directories()
    try:
        codeview = next(
            filter(
                lambda x: x.struct.Type
                == pefile.DEBUG_TYPE["IMAGE_DEBUG_TYPE_CODEVIEW"],
                pe.DIRECTORY_ENTRY_DEBUG,
            )
        )
    except StopIteration:
        print("Failed to find CodeView in pdb")
        raise RuntimeError("Failed to find GUID age")

    offset = codeview.struct.PointerToRawData
    size = codeview.struct.SizeOfData
    codeview_struct = CV_RSDS_HEADER.parse(pe.__data__[offset : offset + size])
    return {
        "pdb_filename":      codeview_struct.Filename,
        "symbol_store_hash": make_symstore_hash(codeview_struct),
    }



# download PDB file from Microsoft symbol server
def fetch_pdb(pdb_filename, symbol_store_hash, destdir=".") -> os.path:
    url = "https://msdl.microsoft.com/download/symbols/{}/{}/{}".format(
        pdb_filename, symbol_store_hash.lower(), pdbname
    )

    try:
        with requests.get(url, stream=True) as res:
            res.raise_for_status()
            total_size = int(res.headers.get("content-length", 0))
            dest = os.path.join(destdir, os.path.basename(pdbname))

            with tqdm(total=total_size, unit="iB", unit_scale=True) as pbar:
                with open(dest, "wb") as f:
                    for chunk in res.iter_content(chunk_size=1024 * 8):
                        if chunk:
                            f.write(chunk)
                            pbar.update(len(chunk))
    except HTTPError as e:
        print("Failed to download from: {}, reason: {}".format(url, str(e)))
        raise RuntimeError("Failed to fetch PDB")

    return dest



# convert PDB file into JSON based Rekall profile file
def make_rekall_profile(pdb_filepath, dll_origin_path=None, dll_path=None, dll_symstore_hash=None) -> json:

    pdb = pdbparse.parse(pdb_filepath)

    try:
        sects = pdb.STREAM_SECT_HDR_ORIG.sections
        omap = pdb.STREAM_OMAP_FROM_SRC
    except AttributeError:
        # In this case there is no OMAP, so we use the given section
        # headers and use the identity function for omap.remap
        sects = pdb.STREAM_SECT_HDR.sections
        omap = DummyOmap()

    gsyms = pdb.STREAM_GSYM
    profile = {"$FUNCTIONS": {}, "$CONSTANTS": {}, "$STRUCTS": {}}
    struct_specs = {
        name: info for name, info in traverse_tree(pdb.STREAM_TPI.structures.values())
    }

    for structName, structFields in struct_specs.items():
        if structFields != [0, {}]:
            profile["$STRUCTS"][structName] = structFields

    mapped_syms = {"$CONSTANTS": {}, "$FUNCTIONS": {}}

    for sym in gsyms.globals:
        try:
            off = sym.offset
            sym_name = sym.name
            virt_base = sects[sym.segment - 1].VirtualAddress
            mapped = omap.remap(off + virt_base)
            if (sym.symtype & 2) == 2:
                target_key = "$FUNCTIONS"
            else:
                target_key = "$CONSTANTS"
        except IndexError:
            # skip symbol because segment was not found
            continue
        except AttributeError:
            # missing offset in symbol?
            continue

        sym_name = Demangler().DemangleName(sym_name)

        if sym_name not in mapped_syms[target_key]:
            mapped_syms[target_key][sym_name] = list()

        mapped_syms[target_key][sym_name].append(mapped)

    for target_key, sym_dict in mapped_syms.items():
        for sym_name, value_set in sym_dict.items():
            ndx = 0

            for mapped in sorted(value_set):
                if ndx == 0:
                    next_sym_name = sym_name
                else:
                    next_sym_name = "{}_{}".format(sym_name, ndx)

                ndx += 1
                profile[target_key][next_sym_name] = mapped

    del mapped_syms
    pdb_symstore_hash = make_symstore_hash(pdb.STREAM_PDB)
    base_filename = os.path.splitext(os.path.basename(pdb_filepath))[0]

    profile["$METADATA"] = {
        "DLL_GUID_AGE": dll_symstore_hash,
        "GUID_AGE": pdb_symstore_hash,
        "PDBFile": os.path.basename(filepath),
        "ProfileClass": base_filename[0].upper() + base_filename[1:].lower(),
        "Timestamp": pdb.STREAM_PDB.TimeDateStamp.replace(tzinfo=None).strftime(
            "%Y-%m-%d %H:%M:%SZ"
        ),
        "Type": "Profile",
        "Version": pdb.STREAM_PDB.Version,
    }

    # Additional metadata requested by the ApiVectors developers
    profile["$EXTRAS"] = {}
    if dll_origin_path:
        profile["$EXTRAS"]["DLLPath"] = str(dll_origin_path)

    if dll_path:
        try:
            pe = pefile.PE(dll_path, fast_load=True)
            profile["$EXTRAS"]["ImageBase"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        except AttributeError:
            # I think that DLLs have some sanity and the optional header is
            # always present. Ignore this error if it happens
            pass

    return json.dumps(profile, indent=4, sort_keys=True)
```

```python
for pe in pe_list:
    pe_path   = copy_pe_file_from_vm(pe.name, pe.origin_path)
    pe_info   = pe_codeview_data(pe_path)
    pdb_path  = download_pdb(pe_info.name, pe_info.hash)
    json_path = create_rekall_profile(pdb_path, pe_path, pe.origin_path, pe_info.hash)
```

## Inspired

CERT-Polska DRAKVUF Sandbox has an automation for downloading PDBs and creating Rekall profiles of them.

https://github.com/CERT-Polska/drakvuf-sandbox/blob/master/drakrun/drakrun/drakpdb.py
