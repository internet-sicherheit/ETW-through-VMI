#!/usr/bin/env python3

from os import path



log_to_file            : bool = True
log_path               : str  = str(path.join(path.dirname(path.realpath(__file__)), "debug.log"))

temp_dir_path          : str  = "/tmp"

injection_process_name : str  = "explorer.exe"

symbol_server_url      : str  = "https://msdl.microsoft.com/download/symbols/{}/{}/{}"
