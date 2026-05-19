#!/bin/bash

###########################################################################
#                                                                         #
#                    HypErSIS DRAKVUF Update Scripts                      #
#                                                                         #
#                created in the HypErSIS research project                 #
#                                                                         #
#  author:  Artur Leinweber    (leinweber@internet-sicherheit.de)         #
#  author:  Alexander Schmitz  (schmitz@internet-sicherheit.de)           #
#                                                                         #
#  copyright:  Institut für Internet-Sicherheit, Westfälische Hochschule  #
#                                                                         #
#  url:  https://threatlab.if-is.net/hypersis                             #
#                                                                         #
###########################################################################

# determine absolute location of the script
script_dir=$(dirname "$0")
# change working directory (pwd) to the script directory
cd "${script_dir}"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
echo "  _    _                   ______           _____   _____    _____ "
echo " | |  | |                 |  ____|         / ____| |_   _|  / ____|"
echo " | |__| |  _   _   _ __   | |__     _ __  | (___     | |   | (___  "
echo " |  __  | | | | | | '_ \  |  __|   | '__|  \___ \    | |    \___ \ "
echo " | |  | | | |_| | | |_) | | |____  | |     ____) |  _| |_   ____) |"
echo " |_|  |_|  \__, | | .__/  |______| |_|    |_____/  |_____| |_____/ "
echo "            __/ | | |                                              "
echo "           |___/  |_|                                              "
echo "     ██████╗ ██████╗  █████╗ ██╗  ██╗██╗   ██╗██╗   ██╗███████╗    "
echo "     ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██║   ██║██║   ██║██╔════╝    "
echo "     ██║  ██║██████╔╝███████║█████╔╝ ██║   ██║██║   ██║█████╗      "
echo "     ██║  ██║██╔══██╗██╔══██║██╔═██╗ ╚██╗ ██╔╝██║   ██║██╔══╝      "
echo "     ██████╔╝██║  ██║██║  ██║██║  ██╗ ╚████╔╝ ╚██████╔╝██║         "
echo "     ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝   ╚═════╝ ╚═╝         "
echo " based on DRAKVUF by Tamas K Lengyel (github.com/tklengyel/drakvuf)"
echo "                                                                   "
echo "                    U P D A T E   S C R I P T                      "
echo "                                                                   "
echo "     Recreates XEN and DRAKVUF deb packages and reinstalls them    "
echo "                                                                   "
echo " HypErSIS Project                                                  "
echo " by Institut für Internet-Sicherheit - if(is):                     "
echo " - Artur Leinweber         leinweber@internet-sicherheit.de        "
echo " - Alexander Schmitz         schmitz@internet-sicherheit.de        "
echo " - Anas Karazon              karazon@internet-sicherheit.de        "
echo " - Christian Dietrich       dietrich@internet-sicherheit.de        "
echo "                                                                   "
echo "               https://threatlab.if-is.net/hypersis                "
echo "                                                                   "
echo "═══════════════════════════════════════════════════════════════════"
echo ""
echo ""

echo -e "${GREEN}[1/6]${NC} Root permissions is all i need:"
echo "-------------------------------------------"
sudo -k
if sudo true; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!${NC}"
  exit 1  
fi 
SECONDS=0
echo "                                                          "
echo -e "${GREEN}[2/6]${NC} Deleting build folder:"
echo "-------------------------------------------"
if [[ $(sudo ls ./build/ | wc -l) > 0 ]]; then
  sudo rm -r ./build/* --force -v
else
  echo "build folder is empty."   
fi
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[3/6]${NC} Deleting deployment debian packages:"
echo "-------------------------------------------"
if [[ $(sudo ls ./package/out/ | wc -l) > 0 ]]; then
  sudo rm -r ./package/out/* --force -v
else
  echo "deployment folder is empty."   
fi
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[4/6]${NC} Deinstalling drakvuf-bundle package:"
echo "-------------------------------------------"
if [[ $(sudo dpkg-query -f '${binary:Package}\n' -W | grep "drakvuf-bundle" | wc -l) == 1 ]]; then
  echo "drakvuf-bundle is installed, so it will be removed now:"
  sudo dpkg -P --force-all drakvuf-bundle
else
  echo "drakvuf-bundle is not installed."   
fi
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[5/6]${NC} Building xen-hypervisor and " 
echo "      drakvuf-bundle debian packages:"
echo "-------------------------------------------"
sudo ./package/build.sh "ubuntu:22.04" "20230905-latest" "4.17"
if [[ $(sudo ls ./package/out/ | wc -l) == 2 ]]; then
  echo -e "${GREEN}Done!${NC}"  
else
  echo -e "Something went wrong while building"
  echo -e "xen-hypervisor and drakvuf-bundle debian packages."
  echo -e "${RED}Failed!${NC}"
  exit 1    
fi
echo "                                                          "
echo -e "${GREEN}[6/6]${NC} Installing drakvuf-bundle:"
echo "-------------------------------------------"
sudo dpkg -i ./package/out/drakvuf-bundle-*.deb 
if [[ $(sudo drakvuf 2>&1 | cat | head -n 1) == *"Copyright (C) 2014-202"*" Tamas K Lengyel"* ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "Something went wrong while installing drakvuf-bundle."
  echo -e "${RED}Failed!${NC}"
  exit 1 
fi
echo "                                                          "
echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
exit 0 


                                               
