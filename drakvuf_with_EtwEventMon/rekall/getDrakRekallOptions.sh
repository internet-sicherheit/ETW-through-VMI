#!/bin/bash

###########################################################################
#                                                                         #
#                   HypErSIS DRAKVUF Rekall Scripts                       #
#                                                                         #
#               created in the HypErSIS research project                  #
#                                                                         #
#  author:  Alexander Schmitz  (schmitz@internet-sicherheit.de)           #
#  author:  Artur Leinweber    (leinweber@internet-sicherheit.de)         #
#                                                                         #
#  copyright:  Institut für Internet-Sicherheit, Westfälische Hochschule  #
#                                                                         #
#  url:  https://threatlab.if-is.net/hypersis                             #
#                                                                         #
###########################################################################



# determine absolute location of the script
script_dir=$(dirname "$0")

python3 ${script_dir}/DrakvufCliRekallOptions.py $@
