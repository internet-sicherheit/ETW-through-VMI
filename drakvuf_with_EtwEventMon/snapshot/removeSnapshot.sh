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

# read second argument
snapshot_name=$2

# check that arguments for all required params exists
if [[ -z $class_name_or_dir || -z $snapshot_name ]]; then
    echo -e "${FMT_FAILURE}removeSnapshot.sh <class_name/class_dir> <snapshot_name>${FMT_RESET}"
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

# ckeck that the snapshot exists
if [ ! -d "${class_dir}/snapshots/${snapshot_name}" ]; then
    echo -e "${FMT_FAILURE}Snapshot \"${snapshot_name}\" does not exist.${FMT_RESET}"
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



# ==== check conditions for sanpshot removal ====

# check if there is no running VM of the class
if [[ $(sudo xl list | grep "${class_name}" | wc -l) > 0 ]]; then

    echo -e "${FMT_FAILURE}can not delete snapshots because there are still VMs of the class running${FMT_RESET}"
    exit 1

fi

# check if the snapshot is not the initial one
if compgen -G "${class_dir}/snapshots/${snapshot_name}/init.lock" > /dev/null; then 

    echo -e "${FMT_FAILURE}can not delete this snapshot because is the initial one${FMT_RESET}"
    exit 1

fi



# initialize pretty_execute
pretty_execute_init



# ==== determine base snapshot ====

based_on_name=$(ls ${class_dir}/snapshots/${snapshot_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')



# ==== change base snapshot of affected base VM with a dependency to the snapshot to be deleted ====

if compgen -G "${class_dir}/snapshots/${snapshot_name}/base_for_base.lock" > /dev/null; then

    # change QCOW2 base image
    printf "${FMT_HEADLINE}change QCOW2 VHD base image for affected base VM${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "qemu-img rebase -p -f qcow2 -b ${class_dir}/snapshots/${based_on_name}/${based_on_name}.qcow2 -F qcow2 ${class_dir}/base.qcow2"
    
    # report snapshot chain
    printf "${FMT_HEADLINE}report snapshot chain for affected base VM ${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${snapshot_name}/base_for_base.lock"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/based_on_snapshot_${snapshot_name}.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${based_on_name}/base_for_base.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/based_on_snapshot_${based_on_name}.lock"

fi



# ==== change base snapshot of affected instancs VMs with dependencies to the snapshot to be deleted ====

shopt -s nullglob
for affected_instance in "$class_dir"/snapshots/"$snapshot_name"/base_for_instance_*.lock; do

    # determine name of affected instance
    affected_instance=$(ls ${affected_instance} | grep -o -P '(?<=base_for_instance_).*(?=.lock)')

    # change QCOW2 base images
    printf "${FMT_HEADLINE}change QCOW2 VHD base image for affected instance VM ${affected_instance}${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "qemu-img rebase -p -f qcow2 -b ${class_dir}/snapshots/${based_on_name}/${based_on_name}.qcow2 -F qcow2 ${class_dir}/instances/${affected_instance}/${affected_instance}.qcow2"

    # report snapshot chain
    printf "${FMT_HEADLINE}report snapshot chain for affected instance VM ${affected_instance}${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${snapshot_name}/base_for_instance_${affected_instance}.lock"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/instances/${affected_instance}/based_on_snapshot_${snapshot_name}.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${based_on_name}/base_for_instance_${affected_instance}.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/instances/${affected_instance}/based_on_snapshot_${based_on_name}.lock"

done



# ==== change base snapshot of affected snapshots with dependencies to the snapshot to be deleted ====

shopt -s nullglob
for affected_snapshot in "$class_dir"/snapshots/"$snapshot_name"/base_for_snapshot_*.lock; do

    # determine name of affected snapshot
    affected_snapshot=$(ls ${affected_snapshot} | grep -o -P '(?<=base_for_snapshot_).*(?=.lock)')

    # change QCOW2 base images
    printf "${FMT_HEADLINE}change QCOW2 VHD base image for affected snapshot ${affected_snapshot}${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "sudo chmod -v u+w ${class_dir}/snapshots/${affected_snapshot}/${affected_snapshot}.qcow2"
    pretty_execute_exit_on_failure "qemu-img rebase -p -f qcow2 -b ${class_dir}/snapshots/${based_on_name}/${based_on_name}.qcow2 -F qcow2 ${class_dir}/snapshots/${affected_snapshot}/${affected_snapshot}.qcow2"
    pretty_execute_exit_on_failure "sudo chmod -v u-w ${class_dir}/snapshots/${affected_snapshot}/${affected_snapshot}.qcow2"

    # report snapshot chain
    printf "${FMT_HEADLINE}report snapshot chain for affected snapshot ${affected_snapshot}${FMT_RESET}\n\n"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${snapshot_name}/base_for_snapshot_${affected_snapshot}.lock"
    pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${affected_snapshot}/based_on_snapshot_${snapshot_name}.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${based_on_name}/base_for_snapshot_${affected_snapshot}.lock"
    pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${affected_snapshot}/based_on_snapshot_${based_on_name}.lock"

done



# ==== report snapshot chain ====

printf "${FMT_HEADLINE}report snapshot chain${FMT_RESET}\n\n"
pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${based_on_name}/base_for_snapshot_${snapshot_name}.lock"


# ==== remove all related files of the snapshot ====

printf "${FMT_HEADLINE}remove snapshot files${FMT_RESET}\n\n"
pretty_execute_exit_on_failure "rm -v -rf ${class_dir}/snapshots/${snapshot_name}"


printf "${FMT_SUCCESS}snapshot was successfully removed${FMT_RESET}\n" 

pretty_execute_clean
exit 0
