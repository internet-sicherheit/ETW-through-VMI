#!/bin/bash



# determine absolute location of the script
script_dir=$(dirname "$0")
# change working directory (pwd) to the script directory
cd "${script_dir}"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'


echo -e "${GREEN}[1/5]${NC} Root permissions is all i need:"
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
echo -e "${GREEN}[2/5]${NC} Deleting build folder:"
echo "-------------------------------------------"
if [[ $(sudo ls ./build/ | wc -l) > 0 ]]; then
  sudo rm -r ./build --force -v
else
  echo "build folder is empty."   
fi
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[3/5]${NC} Exporting variables for clang compiler:"
echo "-------------------------------------------"
echo -e "export CC=clang"
export CC=clang
echo -e "export CXX=clang++"
export CXX=clang++
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[4/5]${NC} Setup meson options:"
echo "-------------------------------------------"
meson setup build --native-file llvm.ini --debug
echo -e "${GREEN}Done!${NC}" 
echo "                                                          "
echo -e "${GREEN}[5/5]${NC} Building drakvuf:"
echo "-------------------------------------------"
ninja -C build
if [[ $(./build/drakvuf 2>&1 | cat | head -n 1) == *"Copyright (C) 2014-202"*" Tamas K Lengyel"*  ]]; then
  echo -e "${GREEN}Done!${NC}"
else
  echo -e "${RED}Failed!${NC}"
  exit 1 
fi
echo "                                                          "
echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
exit 0 


                                               
