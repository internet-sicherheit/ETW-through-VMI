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

# check that arguments for all required params exists
if [[ -z $class_name_or_dir ]]; then
    echo -e "${FMT_FAILURE}initVMClass.sh <class_name/class_dir>${FMT_RESET}"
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

# ckeck that the class exists
if [[ ! -d "${class_dir}" || ! -d "${class_dir}/instances" || ! -d "${class_dir}/snapshots" ]]; then
    echo -e "${FMT_FAILURE}VM class \"${class_name}\" does not exist.${FMT_RESET}"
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



printf "\n${FMT_HEADLINE}update snapshots paths${FMT_RESET}\n\n" 

if [[ -d "${class_dir}/snapshots" ]] && [[ ! -z "$( ls -A "${class_dir}/snapshots/" )" ]]; then
    for snapshot_dir in $class_dir/snapshots/* ; do

        snapshot_name="${snapshot_dir##*/}"
        
        if [[ -f "${snapshot_dir}/${snapshot_name}.sav" ]]; then
            #printf "${FMT_HEADLINE}hash machine state file${FMT_RESET}\n\n"

            # hash machine state file
            #pretty_execute_exit_on_failure "sha256sum ${snapshot_dir}/${snapshot_name}.sav | cut -d ' ' -f1" "hash_value"
            #pretty_execute_exit_on_failure "mv -f -v ${snapshot_dir}/${snapshot_name}.sav ${snapshot_dir}/${hash_value}.sav"

            printf "${FMT_HEADLINE}get UUID for machine state file${FMT_RESET}\n\n"

            # get UUID for machine state file
            pretty_execute_exit_on_failure "cat /proc/sys/kernel/random/uuid" "uuid_value"
            pretty_execute_exit_on_failure "mv -f -v ${snapshot_dir}/${snapshot_name}.sav ${snapshot_dir}/${uuid_value}.sav"
        fi

        if [[ -f "${snapshot_dir}/init.lock" ]]; then
            continue
        fi    
    
        parent_snapshot_name=$(ls "${snapshot_dir}" | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')

        parent_snapshot_dir="${class_dir}/snapshots/${parent_snapshot_name}"

        printf "${FMT_HEADLINE}update backing path in QCOW2 VHD image file             [snapshot: ${snapshot_name}]${FMT_RESET}\n\n" 
        pretty_execute_exit_on_failure "sudo chmod -v u+w ${snapshot_dir}/${snapshot_name}.qcow2"
        pretty_execute_exit_on_failure "qemu-img rebase -p -u -F qcow2 -b ${parent_snapshot_dir}/${parent_snapshot_name}.qcow2 -f qcow2 ${snapshot_dir}/${snapshot_name}.qcow2"
        pretty_execute_exit_on_failure "sudo chmod -v u-w ${snapshot_dir}/${snapshot_name}.qcow2"

    done
else
    printf "${FMT_SUCCESS}nothing to do${FMT_RESET}\n\n" 
fi


printf "\n${FMT_HEADLINE}update instance VMs paths${FMT_RESET}\n\n" 

if [[ -d "${class_dir}/instances" ]] && [[ ! -z "$( ls -A "${class_dir}/instances/" )" ]]; then
    for instance_dir in $class_dir/instances/* ; do
    
        instance_name="${instance_dir##*/}"
    
        parent_snapshot_name=$(ls "${instance_dir}" | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')

        parent_snapshot_dir="${class_dir}/snapshots/${parent_snapshot_name}"

        printf "${FMT_HEADLINE}update backing path in QCOW2 VHD image file             [instance: ${instance_name}]${FMT_RESET}\n\n" 
        pretty_execute_exit_on_failure "qemu-img rebase -p -u -F qcow2 -b ${parent_snapshot_dir}/${parent_snapshot_name}.qcow2 -f qcow2 ${instance_dir}/${instance_name}.qcow2"

        printf "${FMT_HEADLINE}update VHD path in VM config file                       [instance: ${instance_name}]${FMT_RESET}\n\n" 
        pretty_execute_exit_on_failure "sed -i -E \"s,(tap:qcow2:.+\,xvda\,rw),tap:qcow2:${class_dir}/instances/${instance_name}/${instance_name}.qcow2\,xvda\,rw,\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
        pretty_execute_exit_on_failure "sed -i -E \"s,('-drive'\, +'file=.+\,if=none\,id=disk0\,format=qcow2'\,),'-drive'\,  'file=${class_dir}/instances/${instance_name}/${instance_name}.qcow2\,if=none\,id=disk0\,format=qcow2'\,,\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"

        printf "${FMT_HEADLINE}update possible CDROM ISO file path in VM config file   [instance: ${instance_name}]${FMT_RESET}\n\n" 
        pretty_execute_exit_on_failure "sed -i -E \"s,(\,'file:.+/ISO/),\,'file:${class_dir}/ISO/,\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
        pretty_execute_exit_on_failure "sed -i -E \"s,('-drive'\, +'file=.+/ISO/),'-drive'\,  'file=${class_dir}/ISO/,\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"

        if [[ -f "${class_dir}/instances/${instance_name}/${instance_name}.sav" ]]; then
            #printf "${FMT_HEADLINE}hash machine state file${FMT_RESET}\n\n"

            # hash machine state file
            #pretty_execute_exit_on_failure "sha256sum ${class_dir}/instances/${instance_name}/${instance_name}.sav | cut -d ' ' -f1" "hash_value"
            #pretty_execute_exit_on_failure "mv -f -v ${class_dir}/instances/${instance_name}/${instance_name}.sav ${class_dir}/instances/${instance_name}/${hash_value}.sav"

            printf "${FMT_HEADLINE}get UUID for machine state file${FMT_RESET}\n\n"

            # get UUID for machine state file
            pretty_execute_exit_on_failure "cat /proc/sys/kernel/random/uuid" "uuid_value"
            pretty_execute_exit_on_failure "mv -f -v ${class_dir}/instances/${instance_name}/${instance_name}.sav ${class_dir}/instances/${instance_name}/${uuid_value}.sav"
        fi

    done
else
    printf "${FMT_SUCCESS}nothing to do${FMT_RESET}\n\n" 
fi


printf "\n${FMT_HEADLINE}update base VM paths${FMT_RESET}\n\n"

if [[ ! -f "${class_dir}/init.lock" ]]; then

    parent_snapshot_name=$(ls "${class_dir}" | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')

    parent_snapshot_dir="${class_dir}/snapshots/${parent_snapshot_name}"

    printf "${FMT_HEADLINE}update backing path in QCOW2 VHD image file             [base]${FMT_RESET}\n\n" 
    pretty_execute_exit_on_failure "qemu-img rebase -p -u -F qcow2 -b ${parent_snapshot_dir}/${parent_snapshot_name}.qcow2 -f qcow2 ${class_dir}/base.qcow2"

    printf "${FMT_HEADLINE}update VHD path in VM config file                       [base]${FMT_RESET}\n\n" 
    pretty_execute_exit_on_failure "sed -i -E \"s,(tap:qcow2:.+\,xvda\,rw),tap:qcow2:${class_dir}/base.qcow2\,xvda\,rw,\" ${class_dir}/base.cfg"
    pretty_execute_exit_on_failure "sed -i -E \"s,('-drive'\, +'file=.+\,if=none\,id=disk0\,format=qcow2'\,),'-drive'\,  'file=${class_dir}/base.qcow2\,if=none\,id=disk0\,format=qcow2'\,,\" ${class_dir}/base.cfg"

    printf "${FMT_HEADLINE}update possible CDROM ISO file path in VM config file   [base]${FMT_RESET}\n\n" 
    pretty_execute_exit_on_failure "sed -i -E \"s,(\,'file:.+/ISO/),\,'file:${class_dir}/ISO/,\" ${class_dir}/base.cfg"
    pretty_execute_exit_on_failure "sed -i -E \"s,('-drive'\, +'file=.+/ISO/),'-drive'\,  'file=${class_dir}/ISO/,\" ${class_dir}/base.cfg"

    if [[ -f "${class_dir}/base.sav" ]]; then
        #printf "${FMT_HEADLINE}hash machine state file${FMT_RESET}\n\n"

        # hash machine state file
        #pretty_execute_exit_on_failure "sha256sum ${class_dir}/base.sav | cut -d ' ' -f1" "hash_value"
        #pretty_execute_exit_on_failure "mv -f -v ${class_dir}/base.sav ${class_dir}/${hash_value}.sav"

        printf "${FMT_HEADLINE}get UUID for machine state file${FMT_RESET}\n\n"

        # get UUID for machine state file
        pretty_execute_exit_on_failure "cat /proc/sys/kernel/random/uuid" "uuid_value"
        pretty_execute_exit_on_failure "mv -f -v ${class_dir}/base.sav ${class_dir}/${uuid_value}.sav"
    fi

else
    printf "${FMT_SUCCESS}nothing to do${FMT_RESET}\n\n" 
fi  


printf "\n${FMT_SUCCESS}VM class was successfully initialized${FMT_RESET}\n" 

pretty_execute_clean
exit 0

