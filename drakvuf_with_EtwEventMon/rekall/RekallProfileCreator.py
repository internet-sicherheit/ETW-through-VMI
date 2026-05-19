#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from Logging import logger, setVerbose, FMT_LIGHT_RED, FMT_LIGHT_GREEN, FMT_RESET

from PeList import pe_list
from DrakvufVmInfo import VmInfo
from PdbDownloader import download_pdb
from Pdb2RekallConverter import convert_pdb_to_rekall_profile
from PeExtractor import copy_pe_file_from_vm
from PeAnalyzer import PdbInfo, get_pdb_info_from_pe_file

import sys
import signal
from pathlib import Path
import argparse
from typing import Any, Tuple, List



def main() -> None:
    vm_name       : str 
    dest_dir_path : Path

    vm_name, dest_dir_path, verbose_output = get_cli_args()

    if verbose_output:
        setVerbose()

    create_rekall_profiles (
        vm_name       = vm_name, 
        dest_dir_path = dest_dir_path
    )



def create_rekall_profiles(vm_name: str, dest_dir_path: Path) -> None:

    logger.info(f"\nBefore we can start creating the Rekall profiles, \n" + \
                f"a few required values must first be determined \n" + \
                f"from VM's memory.\n")
    
    vm_info : VmInfo
    try:
        vm_info = VmInfo(vm_name) 
    except Exception as e:
        logger.critical(f"    Critical Error: {e}\n")
        sys.exit(-1)
    
    logger.info(f"\nThe initial VM information were successfully determined.\n")
    logger.info(f"\n{vm_info}\n".format(vm_info = vm_info.__str__("    ")))
    
    logger.info(f"\nNow we are ready to create the Rekall profiles.\n")

    processed_pe_module_list : List[Tuple[bool, str, str]] = []

    count : int = 1
    size  : int = len(pe_list)
    for pe in pe_list:
        logger.info(f"\n\n{count:0>3d}/{size:0>3d} [{pe.name:^20}]:\n")
        try:
            logger.info(f"\n    Copy PE file from DRAKVUF VM\n" + \
                        f"        ({pe.origin_path})\n")
            pe_path   : Path      = copy_pe_file_from_vm (
                                        pe_name        = pe.name, 
                                        pe_suffix      = pe.suffix,
                                        pe_origin_path = pe.origin_path, 
                                        vm_info        = vm_info, 
                                        dest_dir_path  = dest_dir_path
                                    )
            logger.debug(f"    PE file was successfully fetched from DRAKVUF VM (local location: {pe_path})\n")

            logger.info(f"\n    Determine PDB information from fetched PE file\n")
            pdb_info  : PdbInfo   = get_pdb_info_from_pe_file (
                                        pe_file_path = pe_path
                                    )
            logger.debug(f"    PDB information were successfully extracted\n")

            logger.info(f"\n    Download PDB file from Microsoft symbol server\n")
            pdb_path  : Path      = download_pdb (
                                        pdb_file_name       = pdb_info.pdb_file_name, 
                                        pe_name             = pe.name,
                                        pe_symbolstore_hash = pdb_info.pe_symbolstore_hash, 
                                        dest_dir_path       = dest_dir_path
                                    )
            logger.debug(f"    PDB file was successfully downloaded (local location: {pdb_path})\n")

            logger.info(f"\n    Convert PDB file to Rekall profile file (JSON)\n")
            json_path : Path      = convert_pdb_to_rekall_profile (
                                        pdb_path            = pdb_path, 
                                        pe_name             = pe.name,
                                        pe_symbolstore_hash = pdb_info.pe_symbolstore_hash,
                                        pe_path             = pe_path, 
                                        pe_origin_path      = pe.origin_path,
                                        dest_dir_path       = dest_dir_path
                                    )
            logger.debug(f"    PDB file was successfully converted to a JSON formatted Rekall profile file (local location: {json_path})\n")

            processed_pe_module_list.append((True, pe.name, str(json_path))) 

        except Exception as e:
            processed_pe_module_list.append((False, pe.name, str(e).partition('\n')[0])) 
            logger.error(f"    Error: {e}\n")

        count += 1

    logger.info(f"\n\nProcessed PE modules:\n")
    for processed_pe_module in processed_pe_module_list:
        if processed_pe_module[0]:
            logger.info(f"    "
                        f"[{FMT_LIGHT_GREEN}   OK   {FMT_RESET}] "
                        f"{processed_pe_module[1]:<28} "
                        f"{processed_pe_module[2]}\n")
        else:
            logger.info(f"    "
                        f"[{FMT_LIGHT_RED  } FAILED {FMT_RESET}] "
                        f"{processed_pe_module[1]:<28} "
                        f"{FMT_LIGHT_RED}Error: {processed_pe_module[2]}{FMT_RESET}\n")    



def get_cli_args() -> Tuple[str, Path, bool]:
    cli_arg_parser : argparse.ArgumentParser
    
    cli_arg_parser = argparse.ArgumentParser (
        prog            = "RekallProfileCreator",
        description     = "This program creates Rekall profiles for a set of\n"
                        + "specified PE files (PeList.py) from Windows guest OS\n"
                        + "of a DRAKVUF VM.\n"
                        + "\n"
                        + "PE file list:  PeList.py  (edit yourself)\n"
                        + "config file:   config.py  (edit yourself)\n"
                        + "\n",
        epilog          = "How it works:\n"
                        + "   - determines symbol store hash value of NtOsKrnl.exe\n"
                        + "     (uses LibVMI vmi-win-guid)\n"
                        + "   - downloads the right PDB file for the Windows kernel\n"
                        + "     specified by the determined symbol store hash value\n"
                        + "   - converts the PDB file to a Rekall profile file (JSON)\n"
                        + "   - determines KPGD offset (uses LibVMI wmi-win-offsets)\n"
                        + "   - determines injection PID\n"
                        + "     (PID of explorer.exe process that will be hijacked by\n"
                        + "     DRAKVUF injector in the next steps)\n"
                        + "   - loops over all specifies PE files:\n"
                        + "       - fetches the PE file by copying it from target VM to Dom0\n"
                        + "         (uses DRAKVUF injector)\n"
                        + "       - analyses the PE file and determines the symbol store\n"
                        + "         hash value\n"
                        + "       - downloads the corresponding PDB file specified by the\n"
                        + "         symbol store hash value from the Microsoft symbol server\n"
                        + "       - converts the PDB file to a Rekall profile file (JSON)\n",
        formatter_class = argparse.RawDescriptionHelpFormatter 
    )

    cli_arg_parser.add_argument (
        dest = "vm_name",
        help = "name of the virtual machine (XEN domain name)" 
    )

    cli_arg_parser.add_argument (
        dest = "dest_dir_path",
        help = "path of the destination directory where the resulting PE, "
             + "PDB and Rekall JSON files will be stored" 
    )

    cli_arg_parser.add_argument (
        "-v", "--verbose",
        dest    = "verbose_output",
        help    = "turn on verbose (debug) output",
        action  = 'store_true',
        default = False
    )

    args : argparse.Namespace
    args = cli_arg_parser.parse_args()

    return (str(args.vm_name), Path(args.dest_dir_path), bool(args.verbose_output))



def signal_term_handler(signal: signal, frame: Any) -> None:
    logger.info(f"\n\nProcess terminated by Ctrl+C\n")
    sys.exit(1)
 

if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal_term_handler)
    try:
        main()
        sys.exit(0)
    except KeyboardInterrupt:
        logger.info(f"\n\nProcess terminated by Ctrl+C\n")
        sys.exit(1)

