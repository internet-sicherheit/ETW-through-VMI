#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from Logging import logger

from SubProcessRunner import run

import json
from DrakvufVmInfo import VmInfo
from pathlib import Path
from pathlib import PureWindowsPath
from typing import List



def copy_pe_file_from_vm(pe_name: str, pe_suffix: str, pe_origin_path: Path, vm_info: VmInfo, dest_dir_path: Path) -> Path:

    logger.debug(f"    copy_pe_file_from_vm\n"                  + \
                 f"        pe_name        = {pe_name}\n"        + \
                 f"        pe_path        = {pe_suffix}\n"      + \
                 f"        pe_origin_path = {pe_origin_path}\n" + \
                 f"        vm_info        = \n"                 + \
                 vm_info.__str__("            ")                + \
                 f"        dest_dir_path  = {dest_dir_path}\n")

    host_pe_path = dest_dir_path / Path(pe_name + "." + pe_suffix)
    guest_pe_path = str(PureWindowsPath("C:/", pe_origin_path))
    logger.debug(f"        host_pe_path  = {host_pe_path}\n" + \
                 f"        guest_pe_path = {guest_pe_path}\n")
                     
    command : List[str]
    retcode : int
    stdout  : str
    stderr  : str

    command = [
        "injector",
        "-o", "json",
        "-d", vm_info.vm_name,
        "-r", vm_info.ntoskrnl_json_path,
        "-i", str(vm_info.injection_pid),
        "-k", hex(vm_info.kpgd_offset),
        "-m", "readfile",
        "-e", guest_pe_path,
        "-B", host_pe_path,
        "-v"
    ]
    logger.debug(f"        command = {str(command)}\n")

    retcode, stdout, stderr = run(command)
    if retcode != 0 and retcode != 1:
        raise Exception("execution of DRAKVUF injector failed (error code: {})\n\n{}{}".format(retcode, stdout, stderr))

    out = json.loads(stdout)

    if out["Status"] == "Error" and out["Error"] in ["ERROR_FILE_NOT_FOUND", "ERROR_PATH_NOT_FOUND"]:
        raise Exception("DRAKVUF injector could not find the requested file {}".format(guest_pe_path))
    if out["Status"] != "Success":
        raise Exception("Some error occurred in DRAKVUF injector (error code: {})\n\n{}{}".format(retcode, stdout, stderr))

    return host_pe_path