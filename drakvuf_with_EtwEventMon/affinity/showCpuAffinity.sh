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



print_thread() {
    local pid=$1
    local tid=$2
    local indent_str="$3"

    # determine name of this thread
    local thread_name=$(cat /proc/$pid/task/$tid/comm 2>/dev/null || echo "[ NA ]")

    # determine CPU affinity for this thread
    local cpu_affinity=$(taskset -c -p $tid)

    # print info of this thread with indent
    printf '%-30.30s     %6.6s  %-20.20s   %-s \n' "${indent_str}" "${tid}" "${thread_name}" "${cpu_affinity##* }"
}


print_process_tree() {
    local pid=$1
    local indent_str="$2"
    local next_indent_str="$3"

    # determine name of this process
    local process_name=$(cat /proc/$pid/comm 2>/dev/null || echo "[ NA ]")

    # determine CMD of this process
    local process_cmd=$(ps -p $pid -o command | tail -n1)

    # print info of this process with indent
    printf '%-30.30s %-40.40s %-.100s\n' "${indent_str}${pid}" "${process_name}" "${process_cmd}"

    # determine threads of this process
    local threads=($(ls /proc/$pid/task 2>/dev/null))
    local threads_count=${#threads[@]}

    # determine all child processes of this process
    local child_processes=($(pgrep -P $pid))
    local child_processes_count=${#child_processes[@]}

    # loop over the determined threads
    for i in "${!threads[@]}"; do
        local tid=${threads[i]}

        if ((child_processes_count == 0)); then
            local branch_str="    "
        else
            local branch_str="|   "
        fi

        print_thread $pid $tid "${next_indent_str}${branch_str}"
    done

    # loop over the determined child processes
    for i in "${!child_processes[@]}"; do
        local child_pid=${child_processes[i]}

        if [ "$i" -eq "$((child_processes_count - 1))" ]; then
            #local branch_str="└── "
            local branch_str="\-- "
            local new_indent_str="${next_indent_str}    "
        else
            #local branch_str="├── "
            local branch_str="|-- "
            #local new_indent_str="${next_indent_str}│   "
            local new_indent_str="${next_indent_str}|   "
        fi

        print_process_tree $child_pid "${next_indent_str}${branch_str}" "$new_indent_str"
    done
}


print_kthreads_tree() {
    local ktid=$1
    local indent_str="$2"
    local next_indent_str="$3"

    # determine name of this kernel thread
    local kthread_name=$(cat /proc/$ktid/comm 2>/dev/null || echo "[ NA ]")

    # determine CPU affinity for this thread
    local cpu_affinity=$(taskset -c -p $ktid)

    # print info of this kernel thread with indent
    printf '%-30.30s     %6.6s  %-20.20s   %-s \n' "${indent_str}${ktid}" "${ktid}" "${kthread_name}" "${cpu_affinity##* }"

    # determine all child kernel threads of this kernel thread
    local child_kthreads=($(pgrep -P $ktid))
    local child_kthreads_count=${#child_kthreads[@]}

    # loop over the determined child processes
    for i in "${!child_kthreads[@]}"; do
        local child_ktid=${child_kthreads[i]}

        if [ "$i" -eq "$((child_kthreads_count - 1))" ]; then
            #local branch_str="└── "
            local branch_str="\-- "
            local new_indent_str="${next_indent_str}    "
        else
            #local branch_str="├── "
            local branch_str="|-- "
            #local new_indent_str="${next_indent_str}│   "
            local new_indent_str="${next_indent_str}|   "
        fi

        print_kthreads_tree $child_ktid "${next_indent_str}${branch_str}" "$new_indent_str"
    done
}


main() {
    echo ""
    echo "Process Tree:"
    print_process_tree 1 "" ""

    echo ""
    echo "Kernel Threads:"
    print_kthreads_tree 2 "" ""
}


if [[ $EUID -ne 0 ]];
then
    exec sudo /bin/bash "$0" "$@"
else
    main 
fi


