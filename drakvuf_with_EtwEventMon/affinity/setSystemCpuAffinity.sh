#!/bin/bash

###########################################################################
#                                                                         #
#                HypErSIS DRAKVUF CPU Affinity Scripts                    #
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



# read first param
desired_cpu_affinity=$1

# read second param
cmd_filter=$2


set_process_cpu_affinity() {
    local pid=$1

    # determine CMD of this process
    local process_cmd=$(ps -p $pid -o command | tail -n1)

    # check if the CPU affinity should not be set 
    if [[ "$process_cmd" == *xl * ]]; then
        return
    fi
    if [[ "$process_cmd" == *libxl* ]]; then
        return
    fi
    if [[ "$process_cmd" == *tcpdump* ]]; then
        return
    fi
    if [[ "$process_cmd" == *vmi-* ]]; then
        return
    fi
    if [[ "$process_cmd" == *injector* ]]; then
        return
    fi
    if [[ "$process_cmd" == *drakvuf* ]]; then
        return
    fi
    if [[ "$process_cmd" == *qemu-system* ]]; then
        if [[ ! "$process_cmd" == *dom0* ]]; then
            return
        fi
    fi

    # check if the CPU affinity should not be set due to the filter
    if [[ ! -z $cmd_filter ]]; then
        if [[ "$process_cmd" == *$cmd_filter* ]]; then
            return
        fi
    fi

    # determine threads of this process
    local threads=($(ls /proc/$pid/task 2>/dev/null))
    local threads_count=${#threads[@]}

    # determine all child processes of this process
    local child_processes=($(pgrep -P $pid))
    local child_processes_count=${#child_processes[@]}

    # loop over the determined threads
    for i in "${!threads[@]}"; do
        local tid=${threads[i]}
        sudo taskset -c -p $desired_cpu_affinity $tid
    done

    # loop over the determined child processes
    for i in "${!child_processes[@]}"; do
        local child_pid=${child_processes[i]}
        set_process_cpu_affinity $child_pid
    done
}


main()
{
    set_process_cpu_affinity 1
}


if [[ $EUID -ne 0 ]];
then
    exec sudo /bin/bash "$0" "$@"
else
    main 
fi

