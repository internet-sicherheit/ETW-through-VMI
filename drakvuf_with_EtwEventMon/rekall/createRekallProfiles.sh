#!/bin/bash




# determine absolute location of the script
script_dir=$(dirname "$0")

sudo /opt/anaconda3/bin/conda run -n rekall --no-capture-output python3 ${script_dir}/RekallProfileCreator.py $@
