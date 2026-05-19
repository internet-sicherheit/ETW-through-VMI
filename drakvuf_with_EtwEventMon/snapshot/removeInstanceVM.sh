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
    echo -e "${FMT_FAILURE}removeInstanceVM.sh <class_name/class_dir> <instance_name>${FMT_RESET}"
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



# ==== destroy instance VM ====

if [[ $(sudo xl list | grep "${class_name}_${instance_name}[ ]" | wc -l) == 1 ]]; then

    printf "${FMT_HEADLINE}destroy instance VM${FMT_RESET}\n\n"

    pretty_execute_exit_on_failure "sudo xl -vT destroy ${class_name}_${instance_name}"

fi



# ==== remove all related files of the instance VM ====

printf "${FMT_HEADLINE}remove files of instance VM${FMT_RESET}\n\n"

based_on_name=$(ls ${class_dir}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')

pretty_execute_exit_on_failure "rm -v ${class_dir}/snapshots/${based_on_name}/base_for_instance_${instance_name}.lock"

if [[ -L "${class_dir}/instances/${instance_name}" ]]; then
    alt_instance_path=$(readlink -f ${class_dir}/instances/${instance_name})
    pretty_execute_exit_on_failure "rm -v -rf ${class_dir}/instances/${instance_name}"
    pretty_execute_exit_on_failure "rm -v -rf ${alt_instance_path}"
else
    pretty_execute_exit_on_failure "rm -v -rf ${class_dir}/instances/${instance_name}"
fi



printf "${FMT_SUCCESS}instance VM was successfully removed${FMT_RESET}\n" 

pretty_execute_clean
exit 0
