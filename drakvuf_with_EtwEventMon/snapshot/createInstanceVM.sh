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

# read third argument
snapshot_name=$3

# read additional optional arguments
i=4
args_ok=true
while [ $i -le $# ]; do
    if [[ "${!i}" == "--network" ]]; then
        create_network_interface=true
        i=$(( $i + 1 ))
        if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
            network_interface_name="${!i}"
            i=$(( $i + 1 ))
        else
            args_ok=false
            break
        fi
        if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
            network_bridge_name="${!i}"
            i=$(( $i + 1 ))
        else
            args_ok=false
            break
        fi
    elif [[ "${!i}" == "--alt_instance_path" ]]; then
        use_alternative_vm_instance_location=true
        i=$(( $i + 1 ))
        if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
            alternative_vm_instance_dir="${!i}"
            i=$(( $i + 1 ))
        else
            args_ok=false
            break
        fi
    else
        args_ok=false
        break
    fi
done

# check that arguments for all required params exists
if ! $args_ok || [ -z $class_name_or_dir ] || [ -z $instance_name ] || [ -z $snapshot_name ]; then
    echo -e "${FMT_FAILURE}createInstanceVM.sh <class_name/class_dir> <instance_name> <snapshot_name> [--network <interface_name> <bridge_name>] [--alt_instance_path <alt_instance_path>] ${FMT_RESET}"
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

# determine whether an alternative location for instance data should be used
if $use_alternative_vm_instance_location; then
    if [ -z $alternative_vm_instance_dir ]; then
        alt_instance_path="${alternative_vm_instances_dir}/${class_name}/instances/${instance_name}"
    else
        alt_instance_path="${alternative_vm_instance_dir}"
    fi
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

if $use_alternative_vm_instance_location ; then

    # check that alternative VM instance location path is an absolute path
    if [ "$alt_instance_path" == "${alt_instance_path#/}" ]; then
        echo -e "${FMT_FAILURE}Alternative VM instance location path is not an absolute path.${FMT_RESET}"
        exit 1
    fi

    # check if snapshot cache directory does not end with trailing slash
    if [[ "$alt_instance_path" == */ ]]; then
        echo -e "${FMT_FAILURE}A trailing slash in alternative VM instance location path is not allowed.${FMT_RESET}"
        exit 1
    fi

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

# check that the instance name does not already exist
if [ -d "${class_dir}/instances/${instance_name}" ]; then
    echo -e "${FMT_FAILURE}An instance with the name \"${instance_name}\" already exists.${FMT_RESET}"
    exit 1
fi

# check that the instance name is not base
if [ $instance_name = "base" ]; then
    echo -e "${FMT_FAILURE}Invalid instance name (\"base\" is not allowed).${FMT_RESET}"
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

# initialize pretty_execute
pretty_execute_init



# ==== create instance VMs directory ====

printf "${FMT_HEADLINE}create directory for instance VM${FMT_RESET}\n\n"

if $use_alternative_vm_instance_location; then 
    pretty_execute_exit_on_failure "mkdir -v -p ${alt_instance_path}"
    pretty_execute_exit_on_failure "ln -s ${alt_instance_path} ${class_dir}/instances/${instance_name}"
else
    pretty_execute_exit_on_failure "mkdir -v ${class_dir}/instances/${instance_name}"
fi

if compgen -G "${class_dir}/snapshots/${snapshot_name}/online_stopped.lock" > /dev/null; then

    pretty_execute_exit_on_failure "touch ${class_dir}/instances/${instance_name}/online_stopped.lock"

fi



# ==== prepare VHD of instance VM ====

printf "${FMT_HEADLINE}prepare VHD of instance VM${FMT_RESET}\n\n"

pretty_execute_exit_on_failure "qemu-img create -f qcow2 -b ${class_dir}/snapshots/${snapshot_name}/${snapshot_name}.qcow2 -F qcow2 ${class_dir}/instances/${instance_name}/${instance_name}.qcow2"



# ==== prepare instance VM config file ====

printf "${FMT_HEADLINE}prepare instance VM config file${FMT_RESET}\n\n"

pretty_execute_exit_on_failure "cp -v ${class_dir}/base.cfg ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
pretty_execute_exit_on_failure "sed -i \"s,${class_name}_base,${class_name}_${instance_name},\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
pretty_execute_exit_on_failure "sed -i \"s,${class_dir}/base.qcow2,${class_dir}/instances/${instance_name}/${instance_name}.qcow2,\" ${class_dir}/instances/${instance_name}/${instance_name}.cfg"

if $create_network_interface; then
    if [ ! -z "${network_interface_name}" ]; then
        pretty_execute_exit_on_failure "echo \"vif  = [ 'type=ioemu,model=e1000,vifname=${network_interface_name},bridge=${network_bridge_name}' ]\" | tee -a ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
    else
        pretty_execute_exit_on_failure "echo \"vif  = [ 'type=ioemu,model=e1000,bridge=${network_bridge_name}' ]\" | tee -a ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
    fi
fi



# ==== report snapshot chain ====

printf "${FMT_HEADLINE}report snapshot chain${FMT_RESET}\n\n"

pretty_execute_exit_on_failure "touch ${class_dir}/instances/${instance_name}/based_on_snapshot_${snapshot_name}.lock"
pretty_execute_exit_on_failure "touch ${class_dir}/snapshots/${snapshot_name}/base_for_instance_${instance_name}.lock"


printf "${FMT_SUCCESS}instance VM was successfully created${FMT_RESET}\n"

pretty_execute_clean
exit 0
