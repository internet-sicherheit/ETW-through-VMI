#!/bin/bash

###########################################################################
#                                                                         #
#                     HypErSIS DRAKVUF Test Scripts                       #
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

NC='\033[0m'
RED='\033[0;31m'
GREEN='\033[0;32m'
ORANGE='\033[0;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
LIGHTGRAY='\033[0;37m'
DARKGRAY='\033[1;30m'
LIGHTRED='\033[1;31m'
LIGHTGREEN='\033[1;32m'
YELLOW='\033[1;33m'
LIGHTBLUE='\033[1;34m'
LIGHTPURPLE='\033[1;35m'
LIGHTCYAN='\033[1;36m'
WHITE='\033[1;37m'

cd "$(dirname "$0")"
. ./test_stack/config_file_test_bat.test

SLEEP_FOR_SECONDS=2

NUM_TOTAL_TESTS=12
CURRENT_TEST_INDEX=1
USER_PROCESS_PID=-1
TIME_OUT=30

COLUMNS= expr $(stty size | awk '{print $2}')


repeat(){
	for i in $( seq 1 $COLUMNS); do echo -n "$1"; done
}

test_failed(){
  repeat "-"
  cd /tmp/$TIMESTAMP/ && sudo vnccapture -o "failed_test_${CURRENT_TEST_INDEX}.png"
  sudo xl destroy $XL_LIST_DOMAIN_NAME 2>&1
  echo -e "Restore backup qcow2 file to ${QCOW2_ORIGINAL_FILE}":
  rm -f -v $QCOW2_ORIGINAL_FILE
  mv -v $QCOW2_BACKUP_FILE $QCOW2_ORIGINAL_FILE
  echo -e "Logs can be found at:"
  sudo tree /tmp/$TIMESTAMP/
  echo -e "${RED}${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS} tests have been passed successfully!${NC}"
  echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
  echo -e $(date '+%Y-%m-%d %H:%M:%S')
  open /tmp/$TIMESTAMP/
  exit 1
}

echo -e "\e[1A\e[K"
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
echo "                       T E S T   S C R I P T                       "
echo "                                                                   "
echo "  Performes some integration tests to check DRAKVUFs functionality "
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


QCOW2_ORIGINAL_FILE=$(sudo cat $XL_RESTORE_WIN10_CONFIG_PATH | grep -o -P '(?<=tap:qcow2:).*(?=.qcow2)')".qcow2"
QCOW2_BACKUP_FILE=$(sudo cat $XL_RESTORE_WIN10_CONFIG_PATH | grep -o -P '(?<=tap:qcow2:).*(?=.qcow2)')"-backup.qcow2"


echo -e "Root permissions is all i need:"
repeat "-"
sudo -k
if sudo true; then
  echo -e "${GREEN}Right!${NC}"
else
  echo -e "${RED}Wrong!${NC}"
  exit 1  
fi 
SECONDS=0
echo ""

sudo mkdir /tmp/$TIMESTAMP/ 
LOG_LOCATION=/tmp/$TIMESTAMP/
exec > >(sudo tee -i $LOG_LOCATION/logfile.log)
exec 2>&1

#exec > /tmp/$TIMESTAMP/logfile.txt 2>&1

#Test 1: Running on Xen V4.
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Running on Xen V4:"
repeat "-"

TEST_001=$(sudo xen-detect 2>&1)

echo -e "${TEST_001}"

if [[ $(echo -e "${TEST_001}" 2>&1 | cat | head -n 1) == *"Running in PV context on Xen V4."*  ]]; then
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  exit 1 
fi
echo ""




#Test 2: Checking whether other domains are listed. 
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Checking whether other domains are listed:"
repeat "-"

TEST_002=$(sudo xl list 2>&1)

echo -e "${TEST_002}"

if [[ $(echo -e "${TEST_002}" 2>&1 | wc -l) == 2  ]]; then
  echo -e "Generate backup of vhd ${QCOW2_ORIGINAL_FILE}:"
  cp --verbose $QCOW2_ORIGINAL_FILE $QCOW2_BACKUP_FILE
  
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed! Please save and shutdown all other VMs with sudo xl shutdown -F <domain>${NC}"
  test_failed 
fi
echo ""




#Test 3: Creating domain from config file and checkpoint file
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Creating domain ${XL_LIST_DOMAIN_NAME} from config file and checkpoint file:"
repeat "-"



TEST_003=$(sudo xl restore $XL_RESTORE_WIN10_CONFIG_PATH $XL_RESTORE_WIN10_CHECKPOINT_PATH 2>&1)

echo -e "${TEST_003}"

if [[ $(echo -e "${TEST_003}" 2>&1 | grep "Restore successful" | wc -l) == 1 ]]; then
  bash -lic "sudo vncviewer localhost:5900 -viewonly & 2>&1"
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""




cd /tmp/$TIMESTAMP/ && sudo vnccapture -o "test_0${CURRENT_TEST_INDEX}_restore_vm.png"

TEST_0031=$(sudo xl unpause $XL_LIST_DOMAIN_NAME 2>&1)
echo -e "${TEST_0031}"

sleep $SLEEP_FOR_SECONDS




#Test 4: Checking PDB-GUID of vm.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Checking PDB-GUID:"
repeat "-"

TEST_004=$(sudo vmi-win-guid name $XL_LIST_DOMAIN_NAME)

echo -e "${TEST_004}"

if [[ $(echo -e "${TEST_004}" 2>&1  | grep "PDB GUID:") == *${PDB_GUID}*  ]]; then
  echo -e "PDB-GUID ${PDB_GUID}"
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""





sleep $SLEEP_FOR_SECONDS




#Test 5: Getting PID of process name.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Getting PID of process name ${PROCESS_NAME_FOR_INJECTOR}.exe:"
repeat "-"

TEST_005=$(sudo vmi-process-list $XL_LIST_DOMAIN_NAME)

echo -e "${TEST_005}"

if [[ $(echo -e "${TEST_005}" 2>&1 | grep $PROCESS_NAME_FOR_INJECTOR".e" | wc -l) == 1  ]]; then
  USER_PROCESS_PID=$(sudo vmi-process-list $XL_LIST_DOMAIN_NAME | grep $PROCESS_NAME_FOR_INJECTOR".e" | grep -oP '\[.*?\]' | grep -o '[[:digit:]]*')
  echo -e "Found process ${PROCESS_NAME_FOR_INJECTOR}.exe with PID ${USER_PROCESS_PID=}"
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""





sleep $SLEEP_FOR_SECONDS





#Test 6: Triggering copy file from domain-0 to vm.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Triggering copy file from domain-0 to ${XL_LIST_DOMAIN_NAME}:"
repeat "-"

TEST_006=$(sudo injector -o json -d $XL_LIST_DOMAIN_NAME -r $KERNEL_PROFILE -i $USER_PROCESS_PID -m writefile --timeout $TIME_OUT -B $READ_FILE_PATH_ON_DOM_0 -e $WRITE_TEST_FILE_PATH_TO_VM 2>&1)

echo -e "${TEST_006}"

if [[ $(echo -e "${TEST_006}" 2>&1 | grep "Success" | wc -l) == 1  ]]; then
 echo -e "Copied ${READ_FILE_PATH_ON_DOM_0} from Domain-0 to ${WRITE_TEST_FILE_PATH_TO_VM} on ${XL_LIST_DOMAIN_NAME}"
 echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""





sleep $SLEEP_FOR_SECONDS
cd /tmp/$TIMESTAMP/ && sudo vnccapture -o "test_0${CURRENT_TEST_INDEX}_copy_file.png"




#Test 7: Triggering start of execution file on vm.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Triggering start of ${EXECUTE_FILE_PATH} on ${XL_LIST_DOMAIN_NAME}:"
repeat "-"

TEST_007=$(sudo injector -o json -d $XL_LIST_DOMAIN_NAME -r $KERNEL_PROFILE -i $USER_PROCESS_PID -m createproc --timeout $TIME_OUT -e $EXECUTE_FILE_PATH 2>&1)

echo -e "${TEST_007}"

if [[ $(echo -e "${TEST_007}" 2>&1 | grep "Success" | wc -l) == 1  ]]; then
 echo -e "Started ${EXECUTE_FILE_PATH} on ${XL_LIST_DOMAIN_NAME}"
 echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""     





sleep $SLEEP_FOR_SECONDS
cd /tmp/$TIMESTAMP/ && sudo vnccapture -o "test_0${CURRENT_TEST_INDEX}_start_file.png"



#Test8: Searching for started process name on vm.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Searching for started process name ${PROCESS_NAME_AFTER_START}.exe:"
repeat "-"

TEST_008=$(sudo vmi-process-list $XL_LIST_DOMAIN_NAME)

echo -e "${TEST_008}"

if [[ $(echo -e "${TEST_008}" 2>&1 | grep $PROCESS_NAME_AFTER_START".e" | wc -l) == 1 ]]; then
  echo -e "Found process ${PROCESS_NAME_AFTER_START}.exe"
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""





sleep $SLEEP_FOR_SECONDS





#Test 9: Triggering copy file from vm to Domain-0.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Triggering copy file from ${XL_LIST_DOMAIN_NAME} to Domain-0:"
repeat "-"


TEST_009=$(sudo injector -o json -d $XL_LIST_DOMAIN_NAME -r $KERNEL_PROFILE -i $USER_PROCESS_PID -m readfile --timeout $TIME_OUT -B $WRITE_TEST_FILE_PATH_TO_DOM_0 -e $READ_FILE_PATH_ON_VM 2>&1)

echo -e "${TEST_009}"

if [[ $(echo -e "${TEST_009}" 2>&1 | grep "Success" | wc -l) == 1 ]]; then
 
 echo -e "Copied ${READ_FILE_PATH_ON_VM} from ${XL_LIST_DOMAIN_NAME} to ${WRITE_TEST_FILE_PATH_TO_DOM_0} on Domain-0"
 echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""





sleep $SLEEP_FOR_SECONDS



#Test 10: Checking consistency of copied file.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Checking consistency of copied file ${WRITE_TEST_FILE_PATH_TO_DOM_0}:"
repeat "-"

TEST_010=$(sudo cat $WRITE_TEST_FILE_PATH_TO_DOM_0)

echo -e "${TEST_010}"

if [[  $(echo -e "$TEST_010" 2>&1 | grep $MAGIC_HASH | wc -l) == 1 ]]; then
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""






sleep $SLEEP_FOR_SECONDS




#Test 11: Triggering shutdown of vm-
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Triggering destroy of ${XL_LIST_DOMAIN_NAME}:"
repeat "-"

TEST_011=$(sudo xl destroy $XL_LIST_DOMAIN_NAME 2>&1)

echo -e "${TEST_011}"

#if [[ $(echo -e "${TEST_011}" 2>&1 | grep "Shutting down domain" | wc -l) == 1  ]]; then
if [[ $(echo -e "${TEST_011}" 2>&1 | grep "invalid" | wc -l) == 0  ]]; then
  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""




sleep $(($SLEEP_FOR_SECONDS + 5))




#Test 12: Checking whether other domains are listed.
CURRENT_TEST_INDEX=$(($CURRENT_TEST_INDEX+1))
echo -e "${ORANGE}[${CURRENT_TEST_INDEX}/${NUM_TOTAL_TESTS}]${NC} Checking whether other domains are listed:"
repeat "-"

TEST_012=$(sudo xl list 2>&1)

echo -e "${TEST_012}"

if [[ $(echo -e "${TEST_012}" 2>&1 | wc -l) == 2  ]]; then
  
  echo -e "Restore backup qcow2 file to ${QCOW2_ORIGINAL_FILE}":
  rm -f -v $QCOW2_ORIGINAL_FILE
  mv -v $QCOW2_BACKUP_FILE $QCOW2_ORIGINAL_FILE

  echo -e "${GREEN}Passed!${NC}"
else
  echo -e "${RED}Not passed!${NC}"
  test_failed 
fi
echo ""


repeat "-"
echo -e "Logs can be found at:"
sudo tree /tmp/$TIMESTAMP/
echo -e "${GREEN}All ${NUM_TOTAL_TESTS} tests have been passed successfully!${NC}"
echo -e "Elapsed time: $(($SECONDS / 3600))hrs $((($SECONDS / 60) % 60))min $(($SECONDS % 60))sec"
echo -e $(date '+%Y-%m-%d %H:%M:%S')
open /tmp/$TIMESTAMP/
exit 0 
