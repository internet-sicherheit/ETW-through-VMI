#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

import Config
from Logging import logger

from SubProcessRunner import run
from PdbDownloader import download_pdb
from Pdb2RekallConverter import convert_pdb_to_rekall_profile

from typing import List
from pathlib import Path



class PdbInfo:

    pe_name      : str
    pdb_filename : str
    pe_hash      : str

    def __init__(self, pe_name: str, pdb_filename: str, pe_hash: str) -> None:
        self.pe_name      = pe_name
        self.pdb_filename = pdb_filename
        self.pe_hash      = pe_hash

    def __str__(self, indent_str: str = "") -> str:
        string : str = ""
        string += indent_str + "PDB_INFO:\n"
        string += indent_str + "    pe_name:      " + str(self.pe_name)      + "\n"
        string += indent_str + "    pdb_filename: " + str(self.pdb_filename) + "\n"
        string += indent_str + "    pe_hash:      " + str(self.pe_hash)      + "\n"
        return string



class VmInfo:

    vm_name : str

    ntoskrnl_pdb_info  : PdbInfo
    ntoskrnl_pdb_path  : Path
    ntoskrnl_json_path : Path
    
    kpgd_offset : int

    injection_pid : int

    def __init__(self, vm_name: str) -> None:
        logger.info(f"\nDetermine initial PDB information of DRAKVUF VMs guest OS Windows kernel\n")
        ntoskrnl_pdb_info     = get_ntoskrnl_pdb_info (
                                    vm_name = vm_name
                                )
        logger.debug(f"PDB information were successfully extracted from VM memory\n"            + \
                     f"    ntoskrnl_pdb_info.pe_name      = {ntoskrnl_pdb_info.pe_name}\n"      + \
                     f"    ntoskrnl_pdb_info.pdb_filename = {ntoskrnl_pdb_info.pdb_filename}\n" + \
                     f"    ntoskrnl_pdb_info.pe_hash      = {ntoskrnl_pdb_info.pe_hash}\n")
        
        logger.info(f"\nDownload PDB file of DRAKVUF VMs guest OS Windows kernel from Microsoft symbol server\n")
        ntoskrnl_pdb_path     = download_pdb (
                                    pdb_file_name       = ntoskrnl_pdb_info.pdb_filename,
                                    pe_name             = ntoskrnl_pdb_info.pe_name,
                                    pe_symbolstore_hash = ntoskrnl_pdb_info.pe_hash,
                                    dest_dir_path       = Config.temp_dir_path
                                )
        logger.debug(f"PDB file was successfully downloaded (local location: {ntoskrnl_pdb_path})\n")
        
        logger.info(f"\nConvert the downloaded PDB file to JSON based Rekall profile file\n")
        ntoskrnl_json_path    = convert_pdb_to_rekall_profile (
                                    pdb_path            = ntoskrnl_pdb_path, 
                                    pe_name             = ntoskrnl_pdb_info.pe_name,
                                    pe_symbolstore_hash = ntoskrnl_pdb_info.pe_hash, 
                                    pe_path             = None,
                                    pe_origin_path      = None,
                                    dest_dir_path       = Config.temp_dir_path
                                )
        logger.debug(f"PDB file was successfully converted to a JSON formatted Rekall profile file (local location: {ntoskrnl_json_path})\n")
        
        logger.info(f"\nDetermine Kernel Page Global Directory (KPGD) offset of DRAKVUF VMs Windows guest OS\n")
        kpgd_offset   = get_kpgd_offset (
                            vm_name                      = vm_name,
                            ntoskrnl_rekall_profile_path = ntoskrnl_json_path
                        )
        logger.debug(f"KPGD offset was successfully determined\n" + \
                     f"    kpgd_offset = {kpgd_offset}\n")
        
        logger.info(f"\nDetermine PID of the injection process\n")
        injection_pid = get_pid (
                            vm_name                      = vm_name,
                            process_name                 = Config.injection_process_name,
                            ntoskrnl_rekall_profile_path = ntoskrnl_json_path
                        )
        logger.debug(f"The injection process PID was successfully determined\n"        + \
                     f"    injection_process_name = {Config.injection_process_name}\n" + \
                     f"    injection_pid          = {kpgd_offset}\n")
        
        self.vm_name = vm_name

        self.ntoskrnl_pdb_info  = ntoskrnl_pdb_info
        self.ntoskrnl_pdb_path  = ntoskrnl_pdb_path
        self.ntoskrnl_json_path = ntoskrnl_json_path

        self.kpgd_offset = kpgd_offset
    
        self.injection_pid = injection_pid 

    def __str__(self, indent_str: str = "") -> str:
        string : str = ""
        string += indent_str + "DRAKVUF_VM_INFO:\n"
        string += indent_str + "    vm_name:            " + str(self.vm_name)               + "\n"
        string += indent_str + "    ntoskrnl_pdb_info:  "                                + "\n"
        string += self.ntoskrnl_pdb_info.__str__(indent_str + "        ")
        string += indent_str + "    ntoskrnl_pdb_path:  " + str(self.ntoskrnl_pdb_path)  + "\n"
        string += indent_str + "    ntoskrnl_json_path: " + str(self.ntoskrnl_json_path) + "\n"
        string += indent_str + "    kpgd_offset:        " + str(self.kpgd_offset)        + "\n"
        string += indent_str + "    injection_pid:      " + str(self.injection_pid)      + "\n"
        return string



def get_kpgd_offset(vm_name: str, ntoskrnl_rekall_profile_path: Path) -> int:

    logger.debug(f"    get_kpgd_offset\n"                                                   + \
                 f"        vm_name                      = {vm_name}\n"                      + \
                 f"        ntoskrnl_rekall_profile_path = {ntoskrnl_rekall_profile_path}\n")
    
    command : List[str]
    retcode : int
    stdout  : str
    stderr  : str

    command = [
        "vmi-win-offsets",
        "-n", vm_name,
        "-r", ntoskrnl_rekall_profile_path.absolute()
    ]
    logger.debug(f"        command = {str(command)}\n")

    retcode, stdout, stderr = run(command)
    if retcode != 0:
        raise Exception("execution of vmi-win-offset failed (error code: {})\n\n{}{}".format(retcode, stdout, stderr))

    kpgd_offset : int = 0
    for line in stdout.splitlines():
        if "kpgd" in line:
            kpgd_offset = int(line[5:], base = 16)
            logger.debug(f"        kpgd_offset_line = \"{line}\"\n")
            logger.debug(f"        kpgd_offset      = {kpgd_offset}\n")
    if kpgd_offset == 0:
        raise Exception("could not find KPGD offset in output of vmi-win-guid")
    
    return kpgd_offset



def get_ntoskrnl_pdb_info(vm_name: str) -> PdbInfo:

    logger.debug(f"    get_ntoskrnl_pdb_info\n"   + \
                 f"        vm_name = {vm_name}\n")
    
    command : List[str]
    retcode : int
    stdout  : str
    stderr  : str

    command = [
        "vmi-win-guid",
        "name", vm_name
    ]
    logger.debug(f"        command = {str(command)}\n")

    retcode, stdout, stderr = run(command)
    if retcode != 0:
        raise Exception("execution of vmi-win-guid failed (error code: {})\n\n{}{}".format(retcode, stdout, stderr))

    hash         : str = ""
    pdb_filename : str = ""
    for line in stdout.splitlines():
        if "PDB GUID" in line:
            hash         = line[11:]
            logger.debug(f"        hash_line = \"{line}\"\n")
            logger.debug(f"        hash      = {hash}\n")
        if "Kernel filename" in line:
            pdb_filename = line[18:]
            logger.debug(f"        pdb_filename_line = \"{line}\"\n")
            logger.debug(f"        pdb_filename      = {pdb_filename}\n")
    if hash == "":
        raise Exception("could not find PDB symbol store hash in output of vmi-win-guid")
    if pdb_filename == "":
        raise Exception("could not find PDB filename in output of vmi-win-guid")

    pdb_info : PdbInfo    = PdbInfo(
                                pe_name      = pdb_filename[:-4],
                                pdb_filename = pdb_filename,
                                pe_hash      = hash
                            )
    return pdb_info



def get_pid(vm_name: str, process_name: str, ntoskrnl_rekall_profile_path: Path) -> int:

    logger.debug(f"    get_pid\n"                                                           + \
                 f"        vm_name                      = {vm_name}\n"                      + \
                 f"        process_name                 = {process_name}\n"                 + \
                 f"        ntoskrnl_rekall_profile_path = {ntoskrnl_rekall_profile_path}\n")
    
    command : List[str]
    retcode : int
    stdout  : str
    stderr  : str

    command = [
        "vmi-process-list",
        "--name", vm_name,
        "--json", ntoskrnl_rekall_profile_path
    ]
    logger.debug(f"        command = {str(command)}\n")

    retcode, stdout, stderr = run(command)
    if retcode != 0:
        raise Exception("execution of vmi-process-list failed (error code: {})\n\n{}{}".format(retcode, stdout, stderr))

    pid : int = 0
    for line in stdout.splitlines():
        if process_name in line:
            pid = int(line[1:6])
            logger.debug(f"        pid_line = \"{line}\"\n")
            logger.debug(f"        pid      = {pid}\n")
    if pid == 0:
        raise Exception("could not find process {} in output of vmi-process-list".format(process_name))

    return pid

