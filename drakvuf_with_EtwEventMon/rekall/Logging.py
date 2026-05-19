#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

import Config

import logging
from logging import Formatter, LogRecord
import sys
from typing import Any, Dict, Iterable, TextIO



class UnbufferedStream(object):
   
   stream : TextIO

   def __init__(self, stream: TextIO):
       self.stream = stream

   def write(self, data: str):
       self.stream.write(data)
       self.stream.flush()

   def writelines(self, datas: Iterable[str]):
       self.stream.writelines(datas)
       self.stream.flush()

   def __getattr__(self, attr: str) -> Any:
       return getattr(self.stream, attr)
   


# |    log level     | value |  console  | stdout | stdout  | stderr | stderr  | log  |
# |                  |       |           |        | verbose |        | verbose | file |
# |------------------|-------|-----------|--------|---------|--------|---------|------|
# | logging.NOTSET   |     0 |    -      |   -    |    -    |   -    |    -    |   -  |
# | logging.DEBUG    |    10 | stdout -v |   -    |   yes   |   -    |    -    |  yes |
# | logging.INFO     |    20 | stdout    |  yes   |   yes   |   -    |    -    |  yes |
# | logging.WARNING  |    30 | stderr -v |   -    |    -    |   -    |   yes   |  yes |
# | logging.ERROR    |    40 | stderr    |   -    |    -    |  yes   |   yes   |  yes |
# | logging.CRITICAL |    50 | stderr    |   -    |    -    |  yes   |   yes   |  yes |

class OutFilter(logging.Filter):
    def filter(self, record) -> bool:
        return record.levelno < logging.WARNING
    
class ErrFilter(logging.Filter):
    def filter(self, record) -> bool:
        return record.levelno >= logging.WARNING


FMT_DARK_BLACK    : str = "\x1b[30;20m"
FMT_LIGHT_BLACK   : str = "\x1b[90;20m"
FMT_DARK_RED      : str = "\x1b[31;20m"
FMT_LIGHT_RED     : str = "\x1b[91;20m"
FMT_DARK_GREEN    : str = "\x1b[32;20m"
FMT_LIGHT_GREEN   : str = "\x1b[92;20m"
FMT_DARK_YELLOW   : str = "\x1b[33;20m"
FMT_LIGHT_YELLOW  : str = "\x1b[93;20m"
FMT_DARK_BLUE     : str = "\x1b[34;20m"
FMT_LIGHT_BLUE    : str = "\x1b[94;20m"
FMT_DARK_MAGENTA  : str = "\x1b[35;20m"
FMT_LIGHT_MAGENTA : str = "\x1b[95;20m"
FMT_DARK_CYAN     : str = "\x1b[36;20m"
FMT_LIGHT_CYAN    : str = "\x1b[96;20m"
FMT_DARK_WHITE    : str = "\x1b[37;20m"
FMT_LIGHT_WHITE   : str = "\x1b[97;20m"

FMT_RESET     : str = "\x1b[0m"

class ColorFormatter(Formatter):

    formatters : Dict[int, Formatter]

    def __init__(self, format_string: str) -> None:
        self.formatters = {
            logging.DEBUG:    Formatter(FMT_DARK_WHITE    + format_string + FMT_RESET),
            logging.INFO:     Formatter(FMT_LIGHT_WHITE   + format_string + FMT_RESET),
            logging.WARNING:  Formatter(FMT_LIGHT_YELLOW  + format_string + FMT_RESET),
            logging.ERROR:    Formatter(FMT_LIGHT_RED     + format_string + FMT_RESET),
            logging.CRITICAL: Formatter(FMT_DARK_RED      + format_string + FMT_RESET)
        }

    def format(self, record: LogRecord) -> str:
        return self.formatters.get(record.levelno).format(record)
    

class LogFileFormatter(Formatter):

    formatter : Formatter

    def __init__(self, format_string: str) -> None:
        self.formatter = Formatter(format_string)

    def format(self, record: LogRecord) -> str:
        record.msg = record.msg.lstrip('\n')
        return self.formatter.format(record)
    


stdoutLogHandler = logging.StreamHandler(UnbufferedStream(sys.stdout))
stdoutLogHandler.setFormatter(ColorFormatter('%(message)s'))
stdoutLogHandler.setLevel(logging.INFO)
stdoutLogHandler.addFilter(OutFilter())
stdoutLogHandler.terminator = ""

stderrLogHandler = logging.StreamHandler(UnbufferedStream(sys.stderr))
stderrLogHandler.setFormatter(ColorFormatter('%(message)s'))
stderrLogHandler.setLevel(logging.ERROR)
stderrLogHandler.addFilter(ErrFilter())
stderrLogHandler.terminator = ""

fileLogHandler = logging.FileHandler(Config.log_path)
fileLogHandler.setFormatter(LogFileFormatter('%(asctime)s %(levelname)-8s %(funcName)-30s \n%(message)s\n'))
fileLogHandler.setLevel(logging.DEBUG)
fileLogHandler.terminator = ""

logger = logging.getLogger('RekallProfileCreatorLogger')
logger.addHandler(stdoutLogHandler)
logger.addHandler(stderrLogHandler)
if Config.log_to_file:
    logger.addHandler(fileLogHandler)
logger.setLevel(logging.DEBUG)
logger.propagate = False



def setVerbose() -> None:
    stdoutLogHandler.setLevel(logging.DEBUG)
    stderrLogHandler.setLevel(logging.WARNING)
