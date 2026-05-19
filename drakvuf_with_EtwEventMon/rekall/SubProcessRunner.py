#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from typing import List, Tuple
import subprocess
from subprocess import PIPE



def run(command: List[str]) -> Tuple[int, str, str]:
    sub_proc  = subprocess.Popen (
                    args     = command, 
                    stdout   = PIPE, 
                    stderr   = PIPE, 
                    encoding = 'utf8'
                )
    stdout, stderr = sub_proc.communicate()
    retcode = sub_proc.poll()
    return (retcode, stdout, stderr)

