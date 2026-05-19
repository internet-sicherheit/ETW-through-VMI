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

# read additional optional arguments
i=3
args_ok=true
while [ $i -le $# ]; do
    if [[ "${!i}" == "--snapshot-cache" ]]; then
        use_snapshot_cache=true
        i=$(( $i + 1 ))
        if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
            snapshot_cache_dir="${!i}"
            i=$(( $i + 1 ))
        else
            args_ok=false
            break
        fi
    elif [[ "${!i}" == "--cpu-affinity" ]]; then
        set_cpu_affinity=true
        i=$(( $i + 1 ))
        if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
            cpu_affinity="${!i}"
            i=$(( $i + 1 ))
        else
            args_ok=false
            break
        fi
        if [[ "${!i}" == "--system-cpu-affinity" ]]; then
            set_system_cpu_affinity=true
            i=$(( $i + 1 ))
            if [[ ! -z "${!i}" ]] && [[ "${!i}" != "-"* ]]; then
                system_cpu_affinity="${!i}"
                i=$(( $i + 1 ))
            else
                args_ok=false
                break
            fi
        fi
    else
        args_ok=false
        break
    fi
done

# check that arguments for all required params exists
if ! $args_ok || [ -z $class_name_or_dir ] || [ -z $instance_name ]; then
    echo -e "${FMT_FAILURE}startInstanceVM.sh <class_name/class_dir> <instance_name> [--snapshot-cache <snapshot_cache_dir>] [--cpu-affinity <cpu_affinity> [--system-cpu-affinity <system_cpu_affinity>]]${FMT_RESET}"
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

if $use_snapshot_cache ; then

    # check that snapshot cache directory path is an absolute path
    if [ "$snapshot_cache_dir" == "${snapshot_cache_dir#/}" ]; then
        echo -e "${FMT_FAILURE}Snapshot cahche path is not an absolute path.${FMT_RESET}"
        exit 1
    fi

    # check if snapshot cache directory does not end with trailing slash
    if [[ "$snapshot_cache_dir" == */ ]]; then
        echo -e "${FMT_FAILURE}A trailing slash in snapshot cache path is not allowed.${FMT_RESET}"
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

# ckeck that the instance exists
if [ ! -d "${class_dir}/instances/${instance_name}" ]; then
    echo -e "${FMT_FAILURE}Instance \"${instance_name}\" does not exist.${FMT_RESET}"
    exit 1
fi

# check that instance domain does not exist
if [[ ! $(sudo xl list 2>&1 | grep "${class_name}_${instance_name}[ ]" | wc -l) == 0 ]]; then
    echo -e "${FMT_FAILURE}VM ${class_name}_${instance_name} is already started.${FMT_RESET}"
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


# start instance VM from snapshot
if compgen -G "${class_dir}/instances/${instance_name}/online_stopped.lock" > /dev/null; then

    save_filepathname=$(compgen -G "${class_dir}/instances/${instance_name}/*.sav")
    if [[ -z ${save_filepathname} ]]; then
        # grep name of based snapshot
        based_on_name=$(ls ${class_dir}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)')
        save_filepathname=$(compgen -G "${class_dir}/snapshots/${based_on_name}/*.sav")
    fi

    if $use_snapshot_cache ; then
        save_filename=$(basename ${save_filepathname})
        if [[ ! -f "${snapshot_cache_dir}/${save_filename}" ]]; then
            printf "${FMT_HEADLINE}cache the snapshot${FMT_RESET}\n\n"
            if [[ ! -d "${snapshot_cache_dir}" ]]; then
                pretty_execute_exit_on_failure "mkdir -v -p ${snapshot_cache_dir}"
            fi
            pretty_execute_exit_on_failure "cp ${save_filepathname} ${snapshot_cache_dir}/${save_filename}"
        fi
        cached_save_filepathname="${snapshot_cache_dir}/${save_filename}"
        save_filepathname="${cached_save_filepathname}"
    fi

    printf "${FMT_HEADLINE}start instance VM${FMT_RESET}\n\n" 
    if $set_cpu_affinity ; then
        pretty_execute_exit_on_failure "sudo nice -${xl_process_priority_shift} taskset --cpu-list --all-tasks ${cpu_affinity} xl -vT restore ${class_dir}/instances/${instance_name}/${instance_name}.cfg ${save_filepathname}"
    else
        pretty_execute_exit_on_failure "sudo xl -vT restore ${class_dir}/instances/${instance_name}/${instance_name}.cfg ${save_filepathname}"
    fi

    pretty_execute_exit_on_failure "rm -v ${class_dir}/instances/${instance_name}/online_stopped.lock" 
    printf "${FMT_HEADLINE}resume VM${FMT_RESET}\n\n" 
    pretty_execute_try "sudo xl -vT unpause ${class_name}_${instance_name}"
    pretty_execute_exit_on_failure "sleep ${vm_resume_delay}"
    pretty_execute_try "sudo xl -vT unpause ${class_name}_${instance_name}"
    pretty_execute_exit_on_failure "sleep ${vm_after_resume_delay}"

else

    printf "${FMT_HEADLINE}start instance VM${FMT_RESET}\n\n" 
    if $set_cpu_affinity ; then
        pretty_execute_exit_on_failure "sudo nice -${xl_process_priority_shift} taskset --cpu-list --all-tasks ${cpu_affinity} xl -vT create ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
    else
        pretty_execute_exit_on_failure "sudo xl -vT create ${class_dir}/instances/${instance_name}/${instance_name}.cfg"
    fi

fi


# set CPU affinity and process priority
if $set_cpu_affinity ; then
    printf "${FMT_HEADLINE}set CPU affinity and process priority${FMT_RESET}\n\n" 

    IFS=',' read -r -a cpu_affinity_map <<< "$cpu_affinity"
    for vcpu_id in "${!cpu_affinity_map[@]}"; do
        pretty_execute_try "sudo xl vcpu-pin ${class_name}_${instance_name} ${vcpu_id} ${cpu_affinity_map[vcpu_id]} ${cpu_affinity_map[vcpu_id]}"
    done

    IFS=' ' read -r -a xl_list_output <<< $(sudo xl list | grep "${class_name}_${instance_name}[ ]")
    vm_id="${xl_list_output[1]}"
    # better solution: vm_id=$(sudo xl domid "${class_name}_${instnace_name}")

    qemu_pid=""
    if [[ -z $qemu_pid ]]; then
        qemu_pid=$(pgrep -f "qemu-system-i386 -xen-domid ${vm_id}")
    fi
    if [[ -z $qemu_pid ]]; then
        qemu_pid=$(pgrep -f "qemu-system-x86_64 -xen-domid ${vm_id}")
    fi

    if [[ ! -z $qemu_pid ]]; then 
        pretty_execute_try "sudo taskset --cpu-list --all-tasks --pid ${cpu_affinity} ${qemu_pid}"
        #pretty_execute_try "sudo qemu-affinity -v -p ${cpu_affinity} ${qemu_pid}"

        pretty_execute_try "sudo renice -n ${vmm_process_priority_shift} -g ${qemu_pid}"
    else
        echo -e "${FMT_FAILURE}could not find PID of the QEMU VMM process${FMT_RESET}\n"
    fi

    if $set_system_cpu_affinity ; then
        printf "${FMT_HEADLINE}adjust CPU affinity of the whole environment system${FMT_RESET}\n\n"
        pretty_execute_continue "bash ${script_dir}/${affinity_scripts_dir}/setSystemCpuAffinity.sh ${system_cpu_affinity}" 
    fi
fi


# show VMs display output
if $start_vnc_viewer ; then

    # waiting for VM initialization
    printf "${FMT_HEADLINE}give the VM time to initialize${FMT_RESET}\n\n" 
    pretty_execute_exit_on_failure "sleep ${vm_init_delay}"

    # connect vncviewer to VMs vncserver
    printf "${FMT_HEADLINE}connect VNC-Viewer to VMs VNC-Server${FMT_RESET}\n\n" 
    pretty_execute_continue "sudo xl -vT vncviewer ${class_name}_${instance_name}"

fi


printf "${FMT_SUCCESS}instance VM started successfully${FMT_RESET}\n" 

pretty_execute_clean
exit 0
