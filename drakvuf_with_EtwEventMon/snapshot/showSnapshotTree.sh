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
    echo -e "${FMT_FAILURE}showSnapshotTree.sh <class_name/class_dir>${FMT_RESET}"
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

# lock VM class exclusive
exec {fd_class}>"${class_dir}/class.lock"
if ! flock -x -n $fd_class; then
    echo -e "A parallel running instance is currently changing the VM class \"${class_name}\"."
    echo -e "We will wait until it is finished..."
    echo -e ""
fi
flock -x $fd_class



print_snapshot() {

    local snapshot_name=$1

    local indent="$(printf '%*b' $2)"

    if compgen -G "${class_dir}/snapshots/${snapshot_name}/base_for_base.lock" > /dev/null; then

        if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
            local base_state="${FMT_ON}[    on    ]${FMT_RESET}"
        elif compgen -G "${class_dir}/online_stopped.lock" > /dev/null; then
            local base_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
        else
            local base_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
        fi

        local str="${FMT_BASE}${indent} B base${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${base_state}"

    fi

    shopt -s nullglob
    for instance in "$class_dir"/snapshots/"$snapshot_name"/base_for_instance_*.lock; do

        local instance=$(ls ${instance} | grep -o -P '(?<=base_for_instance_).*(?=.lock)')

        if [[ $(sudo xl list | grep "${class_name}_${instance}" | wc -l) == 1 ]]; then
            local instance_state="${FMT_ON}[    on    ]${FMT_RESET}"
        elif compgen -G "${class_dir}/instances/${instance}/online_stopped.lock" > /dev/null; then
            local instance_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
        else
            local instance_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
        fi

        if [[ -L "${class_dir}/instances/${instance}" ]]; then
            local instance_ext_str="(ext)"
        else
            local instance_ext_str=""
        fi

        local str="${FMT_INSTANCE}${indent} I ${instance} ${instance_ext_str}${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${instance_state}"

    done

    shopt -s nullglob
    for snapshot in "$class_dir"/snapshots/"$snapshot_name"/base_for_snapshot_*.lock; do

        local snapshot=$(ls ${snapshot} | grep -o -P '(?<=base_for_snapshot_).*(?=.lock)')

        if compgen -G "${class_dir}/snapshots/${snapshot}/online_stopped.lock" > /dev/null; then
            local snapshot_state="${FMT_UP}[  up  ]${FMT_RESET}"
        else
            local snapshot_state="${FMT_DOWN}[ down ]${FMT_RESET}"
        fi

        local str="${FMT_SNAPSHOT}${indent} S ${snapshot}${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${snapshot_state}"

        print_snapshot "$snapshot" $(($2 + 4))

    done

}



printf "${FMT_HEADLINE}\n ${class_name} SNAPSHOT TREE \n\n${FMT_RESET}"
init_snapshot=$(find ${class_dir}/ -name 'init.lock' | grep -o -P '(?<=snapshots/).*(?=/init.lock)')

if [ -z $init_snapshot ]; then

    if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
        base_state="${FMT_ON}[    on    ]${FMT_RESET}"
    elif compgen -G "${class_dir}/online_stopped.lock" > /dev/null; then
        base_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
    else
        base_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
    fi

    str="${FMT_BASE} B base${FMT_RESET}"
    printf "%-40b %b \n" "${str}" "${base_state}"

else

    if compgen -G "${class_dir}/snapshots/${init_snapshot}/online_stopped.lock" > /dev/null; then
        snapshot_state="${FMT_UP}[  up  ]${FMT_RESET}"
    else
        snapshot_state="${FMT_DOWN}[ down ]${FMT_RESET}"  
    fi

    str="${FMT_SNAPSHOT} S ${init_snapshot}${FMT_RESET}"
    printf "%-40b %b \n" "${str}" "${snapshot_state}"

    print_snapshot "$init_snapshot" 4

fi

printf "\n"

exit 0
