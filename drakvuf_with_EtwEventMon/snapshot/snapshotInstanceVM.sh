#!/bin/bash

###########################################################################
#                                                                         #
#                   HypErSIS DRAKVUF Snapshot Scripts                     #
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

# load config file
. ${script_dir}/config.shcfg
. ${script_dir}/fmt.shcfg

# read first argument
class_name_or_dir=$1

#read second argument
instance_name=$2

# read third argument
snapshot_name=$3

# check that arguments for all required params exists
if [[ -z $class_name_or_dir || -z $instance_name || -z $snapshot_name ]]; then
    echo -e "${FMT_FAILURE}snapshotInstanceVM.sh <class_name/class_dir> <instance_name> <snapshot_name>${FMT_RESET}" 
    echo -e "${FMT_FAILURE}arguments required${FMT_RESET}"
    exit 1
fi

# determine class name and class directory from param
if [ -d "${class_name_or_dir}" ]; then
    class_dir="${class_name_or_dir}"
    class_name="${class_name_or_dir##/*/}"
else
    class_dir="${vm_dir}/${class_name_or_dir}"
    class_name="${class_name_or_dir}"
fi

# check that class directory path is an absolute path
if [ "$class_dir" == "${class_dir#/}" ]; then
    echo -e "${FMT_FAILURE}VM class path is not an absolute path.${FMT_RESET}"
    exit 1
fi

# check if class directory does not end with trailing slash
if [[ "$class_dir" == */ ]]; then
    echo -e "${FMT_FAILURE}A trailing slash in VM class path is not allowed.${FMT_RESET}"
    exit 1
fi

# get sudo permissions
sudo -v

# check that XEN is available
if [[ $(sudo xen-detect | grep "Running in PV context" | wc -l) < 1 ]]; then
    echo -e "${FMT_FAILURE}Can not find XEN hypervisor.${FMT_RESET}"
    exit 1
fi

# ckeck that the class exists
if [[ ! -d "${class_dir}" || ! -d "${class_dir}/instances" || ! -d "${class_dir}/snapshots" ]]; then
    echo -e "${FMT_FAILURE}VM class \"${class_name}\" does not exist.${FMT_RESET}"
    exit 1
fi

# ckeck that the instance exists
if [ ! -d "${class_dir}/instances/${instance_name}" ]; then
    echo -e "${FMT_FAILURE}Instance \"${instance_name}\" does not exist.${FMT_RESET}"
    exit 1
fi

# check that the snapshot name does not already exist
if [ -d "${class_dir}/snapshots/${snapshot_name}" ]; then
    echo -e "${FMT_FAILURE}A snapshot with the name \"${snapshot_name}\" already exists.${FMT_RESET}"
    exit 1
fi

# check that the snapshot name is not base
if [ $snapshot_name = "base" ]; then
    echo -e "${FMT_FAILURE}Invalid snapshot name (\"base\" is not allowed).${FMT_RESET}"
    exit 1
fi

# lock VM class exclusive
exec {fd_class}>"${class_dir}/class.lock"
if ! flock -x -n $fd_class; then
    echo -e "A parallel running instance is currently changing the VM class \"${class_name}\"."
    echo -e "We will wait until it is finished..."
    echo -e ""
fi
flock -x $fd_class

# initialize pretty_execute
pretty_execute_init



# ==== pause VM ====

if [[ $(sudo xl list | grep "${class_name}_${instance_name}[ ]" | wc -l) == 1 ]]; then

    printf "${FMT_HEADLINE}pause VM${FMT_RESET}\n\n"

    # trigger pause
    pretty_execute_exit_on_failure "sudo xl -vT pause ${class_name}_${instance_name}"

    # waiting till VM is paused
    printf "${FMT_HEADLINE}give the VM time to pause${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "sleep ${vm_pause_delay}"

    # check, if VM is paused
    if [[ $(sudo xl list 2>&1 | grep "${class_name}_${instance_name}[ ]" | grep "\-\-\p\-\-\-" | wc -l) == 1 ]]; then
        echo -e "${FMT_SUCCESS}VM ${class_name}_${instance_name} has been paused.${FMT_RESET}"
    else
        echo -e "${FMT_FAILURE}Something went wrong while pausing instance VM ${class_name}_${instance_name}.${FMT_RESET}"
        exit 1
    fi

fi



# ==== create snapshot directory ====

printf "${FMT_HEADLINE}create snapshot directory${FMT_RESET}\n\n"

pretty_execute_exit_on_failure "mkdir -v ${class_dir}/snapshots/${snapshot_name}"



# ==== snapshot VHD ====

printf "${FMT_HEADLINE}snapshot QCOW2 VHD${FMT_RESET}\n\n"

# move qcow2 disk base vm to snapshot vm
pretty_execute_exit_on_failure "mv -v ${class_dir}/instances/${instance_name}/${instance_name}.qcow2 ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.qcow2"

# create incremental qcow2 disk from snapshot vm to base vm
pretty_execute_exit_on_failure "qemu-img create -f qcow2 -b ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.qcow2 -F qcow2 ${class_dir}/instances/${instance_name}/${instance_name}.qcow2"

# change access rights for qcow2 snapshot vm, that removes all writing privileges for all users and groups on the qcow2 file
pretty_execute_exit_on_failure "sudo chmod -v a-w ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.qcow2"



# ==== snapshot machine state from CPU registers and RAM ====

if [[ $(sudo xl list | grep "${class_name}_${instance_name}[ ]" | wc -l) == 1 ]]; then

    printf "${FMT_HEADLINE}snapshot machine state from vCPU registers and vRAM${FMT_RESET}\n\n"

    # VM has to be destroyed after saving CPU state automatically because the qcow2 disk file has changed
    pretty_execute_exit_on_failure "sudo xl -vT save ${class_name}_${instance_name} ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.sav"
    pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${snapshot_name}/online_stopped.lock"

    # VM has to be restored because the qcow2 disk file has changed
    pretty_execute_exit_on_failure "sudo xl -vT restore -p ${class_dir}/instances/${instance_name}/${instance_name}.cfg ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.sav"

    #printf "${FMT_HEADLINE}hash machine state file${FMT_RESET}\n\n"

    # hash machine state file
    #pretty_execute_exit_on_failure "sha256sum ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.sav | cut -d ' ' -f1" "hash_value"
    #pretty_execute_exit_on_failure "mv -f -v ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.sav ${class_dir}/snapshots/${snapshot_name}/${hash_value}.sav"

    printf "${FMT_HEADLINE}get UUID for machine state file${FMT_RESET}\n\n"

    # get UUID for machine state file
    pretty_execute_exit_on_failure "cat /proc/sys/kernel/random/uuid" "uuid_value"
    pretty_execute_exit_on_failure "mv -f -v ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.sav ${class_dir}/snapshots/${snapshot_name}/${uuid_value}.sav"

    if $start_vnc_viewer ; then

        # waiting for VM initialization
        printf "${FMT_HEADLINE}give the VM time to initialize${FMT_RESET}\n\n" 
        pretty_execute_exit_on_failure "sleep ${vm_init_delay}"

        # connect vncviewer to VMs vncserver
        printf "${FMT_HEADLINE}connect VNC-Viewer to VMs VNC-Server${FMT_RESET}\n\n" 
        pretty_execute_continue "sudo xl -vT vncviewer ${class_name}_${instance_name}"

    fi

fi



# ==== report snapshot chain ====

printf "${FMT_HEADLINE}report snapshot chain${FMT_RESET}\n\n"

# grep name of based vm
based_on_name=$(ls ${class_dir}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')

pretty_execute_exit_on_failure "mv -v ${class_dir}/instances/${instance_name}/based_on_snapshot_${based_on_name}.lock ${class_dir}/snapshots/${snapshot_name}/based_on_snapshot_${based_on_name}.lock"
pretty_execute_exit_on_failure "mv -v ${class_dir}/snapshots/${based_on_name}/base_for_instance_${instance_name}.lock ${class_dir}/snapshots/${snapshot_name}/base_for_instance_${instance_name}.lock"
pretty_execute_exit_on_failure "touch ${class_dir}/instances/${instance_name}/based_on_snapshot_${snapshot_name}.lock"
pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${based_on_name}/base_for_snapshot_${snapshot_name}.lock"



# ==== resume VM ====

if [[ $(sudo xl list | grep "${class_name}_${instance_name}[ ]" | wc -l) == 1 ]]; then

    printf "${FMT_HEADLINE}resume VM${FMT_RESET}\n\n" 

    pretty_execute_try "sudo xl -vT unpause ${class_name}_${instance_name}"
    pretty_execute_exit_on_failure "sleep ${vm_resume_delay}"
    pretty_execute_try "sudo xl -vT unpause ${class_name}_${instance_name}"
    pretty_execute_exit_on_failure "sleep ${vm_after_resume_delay}"

fi


printf "${FMT_HEADLINE}snapshot files${FMT_RESET}\n" 
tree "${class_dir}/snapshots/${snapshot_name}"
printf "\n"


printf "${FMT_SUCCESS}snapshot of instance VM was successfully taken${FMT_RESET}\n" 

pretty_execute_clean
exit 0
