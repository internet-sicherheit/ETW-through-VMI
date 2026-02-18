#!/bin/bash





# determine absolute location of the script
script_dir=$(dirname "$0")

python3 ${script_dir}/DrakvufCliRekallOptions.py $@
