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
instance_name=$2

# check that arguments for all required params exists
if [[ -z $class_name_or_dir || -z $instance_name ]]; then
    echo -e "${FMT_FAILURE}stopInstanceVM.sh <class_name/class_dir> <instance_name>${FMT_RESET}"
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

# check that instance domain exists
if [[ ! $(sudo xl list 2>&1 | grep "${class_name}_${instance_name}[ ]" | wc -l) == 1 ]]; then
    echo -e "${FMT_FAILURE}Domain ${class_name}_${instance_name} does not exist.${FMT_RESET}"
    exit 1
fi

# lock VM class shared
exec {fd_class}>"${class_dir}/class.lock"
if ! flock -s -n $fd_class; then
    echo -e "A parallel running instance is currently changing the VM class \"${class_name}\"."
    echo -e "We will wait until it is finished..."
    echo -e ""
fi
flock -s $fd_class

# lock instance exclusive
exec {fd_instance}>"${class_dir}/instances/${instance_name}/instance.lock"
if ! flock -x -n $fd_instance; then
    echo -e "A parallel running instance is currently changing the VM instance \"${instance_name}\" of VM class \"${class_name}\"."
    echo -e "We will wait until it is finished..."
    echo -e ""
fi
flock -x $fd_instance

# initialize pretty_execute
pretty_execute_init


# save and destroy VM
printf "${FMT_HEADLINE}save and destroy VM${FMT_RESET}\n\n"
pretty_execute_exit_on_failure "sudo xl -vT pause ${class_name}_${instance_name}"
pretty_execute_exit_on_failure "sudo xl -vT save ${class_name}_${instance_name} ${class_dir}/instances/${instance_name}/${instance_name}_tmp.sav"
pretty_execute_exit_on_failure "touch ${class_dir}/instances/${instance_name}/online_stopped.lock"
pretty_execute_exit_on_failure "mv -f -v ${class_dir}/instances/${instance_name}/${instance_name}_tmp.sav ${class_dir}/instances/${instance_name}/${instance_name}.sav"

printf "${FMT_HEADLINE}delete old machine state files${FMT_RESET}\n\n"

# delete old machine state files
pretty_execute_exit_on_failure "find ${class_dir}/instances/${instance_name}/ -name '*.sav' ! -name '${instance_name}.sav' -delete"

#printf "${FMT_HEADLINE}hash machine state file${FMT_RESET}\n\n"

# hash machine state file
#pretty_execute_exit_on_failure "sha256sum ${class_dir}/instances/${instance_name}/${instance_name}.sav | cut -d ' ' -f1" "hash_value"
#pretty_execute_exit_on_failure "mv -f -v ${class_dir}/instances/${instance_name}/${instance_name}.sav ${class_dir}/instances/${instance_name}/${hash_value}.sav"

printf "${FMT_HEADLINE}get UUID for machine state file${FMT_RESET}\n\n"

# get UUID for machine state file
pretty_execute_exit_on_failure "cat /proc/sys/kernel/random/uuid" "uuid_value"
pretty_execute_exit_on_failure "mv -f -v ${class_dir}/instances/${instance_name}/${instance_name}.sav ${class_dir}/instances/${instance_name}/${uuid_value}.sav"


# check if VM is stopped
if [[ $(sudo xl list 2>&1 | grep "${class_name}_${instance_name}[ ]" | wc -l) == 0 ]]; then
    echo -e "${FMT_SUCCESS}VM ${class_name}_${instance_name} has been stopped.${FMT_RESET}"
else
    echo -e "${FMT_FAILURE}Something went wrong while stopping instance VM ${class_name}_${instance_name}.${FMT_RESET}"
    exit 1
fi


printf "${FMT_SUCCESS}instance VM was successfully stopped${FMT_RESET}\n" 

pretty_execute_clean
exit 0
