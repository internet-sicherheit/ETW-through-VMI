#!/usr/bin/env python3

"""
HypErSIS DRAKVUF Rekall Profile Creator

created in the HypErSIS research project

Author:      Alexander Schmitz, Artur Leinweber

Copyright:   Institut für Internet-Sicherheit, Westfälische Hochschule

URL:         https://threatlab.if-is.net/hypersis
"""

from Logging import logger

import pefile
from construct import Bytes, Const, CString, Int16ul, Int32ul, Struct
from pathlib import Path



class PdbInfo:

    pdb_file_name       : str
    pe_guid             : str
    pe_age              : int
    pe_symbolstore_hash : str


    def __init__(self, pdb_file_name: str, pe_guid: str, pe_age: int, pe_symbolstore_hash: str) -> None:
        self.pdb_file_name       = pdb_file_name
        self.pe_guid             = pe_guid
        self.pe_age              = pe_age
        self.pe_symbolstore_hash = pe_symbolstore_hash
        


GUID = "GUID" / Struct(
    "Data1" / Int32ul,
    "Data2" / Int16ul,
    "Data3" / Int16ul,
    "Data4" / Bytes(8),
)

CV_RSDS_HEADER = "CV_RSDS" / Struct(
    "Signature" / Const(b"RSDS", Bytes(4)),
    "GUID"      / GUID,
    "Age"       / Int32ul,
    "Filename"  / CString(encoding = "utf8"),
)



def get_pdb_info_from_pe_file(pe_file_path: Path) -> PdbInfo:

    logger.debug(f"    get_pdb_info_from_pe_file\n"          + \
                 f"        pe_file_path = {pe_file_path}\n")
    
    pe_file = pefile.PE(pe_file_path, fast_load = True)

    pe_file.parse_data_directories()
    try:
        codeview = next(
            filter(
                lambda x: x.struct.Type
                == pefile.DEBUG_TYPE["IMAGE_DEBUG_TYPE_CODEVIEW"],
                pe_file.DIRECTORY_ENTRY_DEBUG,
            )
        )
    except StopIteration:
        raise Exception("Could not find PDB information in PE file because of a missing CodeView struct")

    codeview_offset = codeview.struct.PointerToRawData
    codeview_size   = codeview.struct.SizeOfData
    logger.debug(f"        codeview_offset = {codeview_offset}\n" + \
                 f"        codeview_size   = {codeview_size}\n")

    codeview_data   = pe_file.__data__[codeview_offset : codeview_offset + codeview_size]
    codeview_struct = CV_RSDS_HEADER.parse(codeview_data)
    
    pdb_file_name       : str = codeview_struct.Filename
    pe_guid             : str = guid_to_str(codeview_struct.GUID)
    pe_age              : int = int(codeview_struct.Age)
    pe_symbolstore_hash : str = make_symstore_hash(codeview_struct.GUID, codeview_struct.Age)
    logger.debug(f"        pdb_file_name       = {pdb_file_name}\n" + \
                 f"        pe_guid             = {pe_guid}\n"
                 f"        pe_age              = {pe_age}\n" + \
                 f"        pe_symbolstore_hash = {pe_symbolstore_hash}\n")

    pdb_info  = PdbInfo (
                    pdb_file_name       = pdb_file_name,
                    pe_guid             = pe_guid,
                    pe_age              = pe_age,
                    pe_symbolstore_hash = pe_symbolstore_hash
                ) 

    return pdb_info



def guid_to_str(guid: GUID) -> str:
    guid_str = "%08x%04x%04x%s" % (
        guid.Data1,
        guid.Data2,
        guid.Data3,
        guid.Data4.hex(),
    )
    return guid_str


def make_symstore_hash(guid: GUID, age: Int32ul) -> str:
    guid_str = guid_to_str(guid)
    symstore_hash_str = "%s%x" % (
        guid_str, 
        age
    )
    return symstore_hash_str 