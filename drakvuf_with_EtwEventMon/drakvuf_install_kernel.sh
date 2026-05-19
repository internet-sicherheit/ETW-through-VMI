#!/bin/bash

###########################################################################
#                                                                         #
#                    HypErSIS DRAKVUF Install Scripts                     #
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
echo "            I N S T A L L   K E R N E L   S C R I P T              "
echo "                                                                   "
echo "         Installs Linux kernel verison 5.19.0-50-generic           "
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

echo -e "${GREEN}[1/4]${NC} Root permissions is all i need:"
echo "-------------------------------------------"
sudo -k
if sudo true; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!${NC}"
  exit 1  
fi 
echo ""
SECONDS=0

echo -e "${GREEN}[2/4]${NC} Install kernel version 5.19.0-50-generic:"
CMD_001=$(sudo apt -o Apt::Get::Assume-Yes=true install linux-buildinfo-5.19.0-50-generic linux-cloud-tools-5.19.0-50-generic linux-headers-5.19.0-50-generic linux-image-5.19.0-50-generic linux-modules-5.19.0-50-generic linux-modules-extra-5.19.0-50-generic linux-modules-ipu6-5.19.0-50-generic linux-modules-ivsc-5.19.0-50-generic linux-modules-iwlwifi-5.19.0-50-generic linux-tools-5.19.0-50-generic 2>&1)

CMD_002=$(apt list --installed linux-buildinfo-5.19.0-50-generic linux-cloud-tools-5.19.0-50-generic linux-headers-5.19.0-50-generic linux-image-5.19.0-50-generic linux-modules-5.19.0-50-generic linux-modules-extra-5.19.0-50-generic linux-modules-ipu6-5.19.0-50-generic linux-modules-ivsc-5.19.0-50-generic linux-modules-iwlwifi-5.19.0-50-generic linux-tools-5.19.0-50-generic)
if [[ $(echo -e "${CMD_002}" 2>&1 | wc -l) == 11 ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!"
  exit 1
fi
echo ""


echo -e "${GREEN}[3/4]${NC} Update grub menu:"
CMD_003=$(sudo update-grub 2>&1)
if [[ $(echo -e "${CMD_003}" 2>&1 | grep -i "done" |wc -l) == 1 ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!"
  exit 1
fi
echo ""

echo -e "${GREEN}[4/4]${NC} Hold kernel version 5.19.0-50-generic:"
CMD_004=$(sudo apt-mark hold 5.19.0-50-generic 2>&1)


CMD_005=$(apt-mark showhold 2>&1 )
if [[ $(echo -e "${CMD_005}" 2>&1 | grep -i "5.19.0-50-generic" | wc -l) > 10 ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!"
  exit 1
fi
echo ""
echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
echo -e $(date '+%Y-%m-%d %H:%M:%S')
exit 0
