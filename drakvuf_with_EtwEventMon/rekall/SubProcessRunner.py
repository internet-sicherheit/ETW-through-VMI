#!/usr/bin/env python3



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

