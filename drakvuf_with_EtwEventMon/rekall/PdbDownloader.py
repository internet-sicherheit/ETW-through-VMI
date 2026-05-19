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

import requests
from requests import HTTPError
from tqdm import tqdm
from pathlib import Path



def download_pdb(pdb_file_name: str, pe_name: str, pe_symbolstore_hash: str, dest_dir_path: Path) -> Path:
    
    logger.debug(f"    download_pdb\n"                                    + \
                 f"        pdb_file_name       = {pdb_file_name}\n"       + \
                 f"        pe_name             = {pe_name}\n"             + \
                 f"        pe_symbolstore_hash = {pe_symbolstore_hash}\n" + \
                 f"        dest_dir_path       = {dest_dir_path}\n")
    
    url = Config.symbol_server_url.format(
        pdb_file_name, pe_symbolstore_hash.lower(), pdb_file_name
    )
    logger.debug(f"        url = {url}\n")

    try:
        with requests.get(url, stream = True) as response:
            response.raise_for_status()
            total_size = int(response.headers.get("content-length", 0))
            dest_filename = dest_dir_path / Path(pe_name + ".pdb")

            with tqdm (
                total      = total_size, 
                unit       = "iB", 
                unit_scale = True,
                bar_format = '        {l_bar}{bar}{r_bar}'
            ) as progress_bar:
                with open(str(dest_filename), "wb") as f:
                    for chunk in response.iter_content(chunk_size = 1024 * 8):
                        if chunk:
                            f.write(chunk)
                            progress_bar.update(len(chunk))
    except HTTPError as e:
        raise Exception("Downloading the PDB file from Microsoft symbol server failed\n\n"
                        "Failed to download file \n"
                        "    from: {}\n"
                        "    reason: {}".format(url, str(e)))

    return dest_filename
