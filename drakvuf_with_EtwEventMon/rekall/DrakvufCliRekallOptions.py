#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from pathlib import Path
from typing import List, Tuple
import sys
import argparse



class DrakvufRekallOption:
    long_option_string  : str
    short_option_string : str
    rekall_profile_name : str

    def __init__(self, long_option_string: str, short_option_string: str, rekall_profile_name: str) -> None:
        self.long_option_string  = long_option_string
        self.short_option_string = short_option_string   
        self.rekall_profile_name = rekall_profile_name
    


option_list : List[DrakvufRekallOption] = [
    # KM Windows Kernel
    DrakvufRekallOption("--json-kernel",       "-r", "Krnl_NtOsKrnl"),
    DrakvufRekallOption("--json-win32k",       "-W", "Krnl_Win32K"),
    DrakvufRekallOption("--json-hal",          None, "Krnl_Hal"),
    DrakvufRekallOption("--json-ci",           None, "Krnl_Ci"),
    # KM Kernel Driver
    DrakvufRekallOption("--json-tcpip",        "-T", "KrnlDrv_TcpIp"),
    DrakvufRekallOption("--json-netio",        None, "KrnlDrv_NetIo"),
    DrakvufRekallOption("--json-ndis",         None, "KrnlDrv_Ndis"),
    DrakvufRekallOption("--json-fltmgr",       None, "KrnlDrv_FltMgr"),
    DrakvufRekallOption("--json-fwpkclnt",     None, "KrnlDrv_FwpKClnt"),
    # UM Windows API
    DrakvufRekallOption("--json-ntdll",        None, "UserLib_NtDll"),
    DrakvufRekallOption("--json-wow",          "-w", "UserLib_NtDll_WOW"),
    DrakvufRekallOption("--json-kernel32",     None, "UserLib_Kernel32"),
    DrakvufRekallOption("--json-wow-kernel32", None, "UserLib_Kernel32_WOW"),
    DrakvufRekallOption("--json-kernelbase",   None, "UserLib_KernelBase"),
    DrakvufRekallOption("--json-ole32",        None, "UserLib_Ole32"),
    DrakvufRekallOption("--json-wow-ole32",    None, "UserLib_Ole32_WOW"),
    DrakvufRekallOption("--json-combase",      None, "UserLib_ComBase"),
    DrakvufRekallOption("--json-sspicli",      None, "UserLib_SspiCli"),
    DrakvufRekallOption("--json-iphlpapi",     None, "UserLib_IpHlpApi"),
    DrakvufRekallOption("--json-mpr",          None, "UserLib_MPR"),
    # UM .NET
    DrakvufRekallOption("--json-clr",          None, "UserLib_Clr_NET"),
    DrakvufRekallOption("--json-mscorwks",     None, "UserLib_MsCoreWks_NET"),
    # UM System Apps
    DrakvufRekallOption("--json-services",     None, "UserApp_Services")
]



def main() -> None:
    rekall_dir_path   : Path 
    use_short_options : bool

    rekall_dir_path, use_short_options = get_cli_args()

    cli_arg_string : str  = get_cli_arg_string (
                                rekall_dir_path   = rekall_dir_path, 
                                use_short_options = use_short_options
                            )
    
    print(cli_arg_string)



def get_cli_arg_string(rekall_dir_path: Path, use_short_options: bool) -> str:
    
    cli_arg_string : str = ""
    for option in option_list:
        rekall_file_path : Path = Path.joinpath(rekall_dir_path.absolute(), \
                                  Path(option.rekall_profile_name + ".json"))
        if rekall_file_path.exists():
            if use_short_options and option.short_option_string is not None:
                cli_arg_string += option.short_option_string + " " + str(rekall_file_path)
            else:
                cli_arg_string += option.long_option_string + " " + str(rekall_file_path)
            cli_arg_string += " "
    
    return cli_arg_string



def get_cli_args() -> Tuple[Path, bool]:
    cli_arg_parser : argparse.ArgumentParser
    
    cli_arg_parser = argparse.ArgumentParser(
        prog            = "DrakvufCliRekallOptions",
        description     = "This program returns a string with the Rekall options\n"
                        + "to use inside the DRAKVUF CLI command\n"
                        + "\n",
        epilog          = "Example:\n"
                        + "  command:\n"  
                        + "    DrakvufCliRekallOptions ~/VMs/Win10_Pro_64/PDB\n"
                        + "  output:\n"
                        + "    --json-kernel /home/user/VMs/Win10_Pro_64/PDB/Krnl_NtOsKrnl.json\n"
                        + "    --json-win32k /home/user/VMs/Win10_Pro_64/PDB/Krnl_Win32K.json\n" 
                        + "    --json-hal /home/user/VMs/Win10_Pro_64/PDB/Krnl_Hal.json\n"
                        + "    --json-ci /home/user/VMs/Win10_Pro_64/PDB/Krnl_Ci.json\n" 
                        + "    --json-tcpip /home/user/VMs/Win10_Pro_64/PDB/KrnlDrv_TcpIp.json\n" 
                        + "    --json-netio /home/user/VMs/Win10_Pro_64/PDB/KrnlDrv_NetIo.json\n" 
                        + "    --json-ndis /home/user/VMs/Win10_Pro_64/PDB/KrnlDrv_Ndis.json\n" 
                        + "    --json-fltmgr /home/user/VMs/Win10_Pro_64/PDB/KrnlDrv_FltMgr.json\n" 
                        + "    --json-fwpkclnt /home/user/VMs/Win10_Pro_64/PDB/KrnlDrv_FwpKClnt.json\n" 
                        + "    --json-ntdll /home/user/VMs/Win10_Pro_64/PDB/UserLib_NtDll.json\n" 
                        + "    --json-wow /home/user/VMs/Win10_Pro_64/PDB/UserLib_NtDll_WOW.json\n" 
                        + "    --json-kernel32 /home/user/VMs/Win10_Pro_64/PDB/UserLib_Kernel32.json\n" 
                        + "    --json-wow-kernel32 /home/user/VMs/Win10_Pro_64/PDB/UserLib_Kernel32_WOW.json\n" 
                        + "    --json-kernelbase /home/user/VMs/Win10_Pro_64/PDB/UserLib_KernelBase.json\n" 
                        + "    --json-ole32 /home/user/VMs/Win10_Pro_64/PDB/UserLib_Ole32.json\n" 
                        + "    --json-wow-ole32 /home/user/VMs/Win10_Pro_64/PDB/UserLib_Ole32_WOW.json\n" 
                        + "    --json-combase /home/user/VMs/Win10_Pro_64/PDB/UserLib_ComBase.json\n" 
                        + "    --json-sspicli /home/user/VMs/Win10_Pro_64/PDB/UserLib_SspiCli.json\n" 
                        + "    --json-iphlpapi /home/user/VMs/Win10_Pro_64/PDB/UserLib_IpHlpApi.json\n" 
                        + "    --json-mpr /home/user/VMs/Win10_Pro_64/PDB/UserLib_MPR.json\n" 
                        + "    --json-clr /home/user/VMs/Win10_Pro_64/PDB/UserLib_Clr_NET.json\n" 
                        + "    --json-mscorwks /home/user/VMs/Win10_Pro_64/PDB/UserLib_MsCoreWks_NET.json\n" 
                        + "    --json-services /home/user/VMs/Win10_Pro_64/PDB/UserApp_Services.json\n" 
                        + "\n"
                        + "You can use this script as an argument macro inside the DRAKVUF command:\n"
                        + "  macro (add to .bash_aliases):\n"
                        + "    rekallArgs()\n"
                        + "    {\n"
                        + "        <path_to_repo>/hypersis-drakvuf/rekall/getDrakRekallOptions.sh $@\n"
                        + "    }\n"
                        + "  command:\n"
                        + "    drakvuf -o <vm_name> $(RekallArgs <path_to_rekall_profiles> [-s --short]) -v\n"
                        + "  example:\n"
                        + "    drakvuf -o Win10_Pro_64_instance $(RekallArgs ~/VMs/Win10_Pro_64/PDB) -v\n"
                        + "\n",
        formatter_class = argparse.RawDescriptionHelpFormatter 
    )

    cli_arg_parser.add_argument(
        dest = "rekall_dir_path",
        help = "path to the directory that contains all Rekall profile files of the "
             + "DRAKVUF VM guest software (you can specify it as a relative path; "
             + "all printed pathes will be absolute ones safe for use in the DRAKVUF "
             + "CLI command)" 
    )

    cli_arg_parser.add_argument(
        "-s", "--short",
        dest    = "use_short_options",
        help    = "use short CLI option flags instead of the long ones if available",
        action  = 'store_true',
        default = False
    )

    args : argparse.Namespace
    args = cli_arg_parser.parse_args()

    return (Path(args.rekall_dir_path), bool(args.use_short_options))



if __name__ == '__main__':
    main()
    sys.exit(0)
