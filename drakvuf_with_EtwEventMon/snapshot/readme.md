# Snapshot Management

[[_TOC_]]



## Files example

```
[/var/VMs/]  (vm_dir)
 │
 ├──[Win7_VM]  (VM classes)
 ├──[Win8_VM]
 └──[Win10_VM]
     │
     ├── base.cfg
     ├── base.qcow2 (rw)
     ├── based_on_snapshot_snap01.lock
     │
     ├──[instances] (could be on a RAMDisk)
     │   │
     │   ├──[inst01]
     │   │   ├── inst01.cfg
     │   │   ├── inst01.qcow2 (rw)
     │   │   ├── inst01.sav
     │   │   ├── online_stopped.lock
     │   │   └── based_on_snapshot_snap03.lock
     │   │
     │   └──[inst02]
     │       ├── inst02.cfg
     │       ├── inst02.qcow2 (rw)
     │       └── based_on_snapshot_snap02.lock
     │
     └──[snapshots]
         │
         ├──[snap01]
         │   ├── snap01.sav (r-)
         │   ├── snap01.qcow2 (r-)
         │   ├── online_stopped.lock
         │   ├── init.lock
         │   ├── base_for_snapshot_snap02.lock
         │   ├── base_for_snapshot_snap03.lock
         │   └── base_for_base.lock
         │ 
         ├──[snap02]
         │   ├── snap02.sav (r-)
         │   ├── snap02.qcow2 (r-)
         │   ├── online_stopped.lock
         │   ├── based_on_snapshot_snap01.lock
         │   └── base_for_instance_inst02.lock
         │ 
         └──[snap03]
             ├── snap03.qcow2 (r-)
             ├── based_on_snapshot_snap01.lock
             └── base_for_instance_inst01.lock
```



## initial files, directories and names

```
[/var/VMs/]
 │
 └──[Win10_VM]  (class_name)
     │
     ├── base.cfg
     ├── base.qcow2 (rw)
     │
     ├──[instances]
     │
     └──[snapshots]
```

* craete a new folder for a new VM class (e.g. `Win10_VM`) inside global VM directory (`vm_dir`) 
* create your base VM inside the VM class folder
  * config file of base VM has to be named as `base.cfg`
  * VHD file of base VM has to be named as `base.qcow2`
  * XEN dom name has to specified as `<class_name>_base` in `base.cfg` 
* create a folder with the name `instances` for the instance VMs
* create a folder with the name `snapshots` for the snapshots

### VHD creation
```
qemu-img create -f <format> <filename> <size>
```
```
qemu-img create -f qcow2 /<absolute_vm_path>/<class_name>/base.qcow2 500G
```

### example config file
```
# VM Domain Configuration

# general
name = "<class_name>_base"
type = "hvm"            # hardware assisted virtualization (VT-x)
arch = 'x86_64'

# vCPU and vRAM
vcpus    = 4
maxvcpus = 4
memory = 8000           # 8 GB
maxmem = 8000           # 8 GB

# Firmware settings
boot = "cd"             # boot order: first HDD (c), second CD (d)
hap = 1	                # hardware assisted paging for virtualization (EPT)

# Behaviour
on_poweroff = "destroy"
on_reboot   = "destroy"
on_crash    = "destroy"

# VNC
vnc = 1
vncconsole = 1
vncpasswd = ''
vnclisten = "0.0.0.0"

# IO Devices
serial = 'pty'
vga = "stdvga"
usb = 1
usbdevice = "tablet"
audio = 1
soundhw = "hda"
viridian = 1
altp2m = 2
shadow_memory = 32
#vif  = [ 'type=ioemu,model=e1000,bridge=virbr0' ]
disk = [ 'tap:qcow2:/<absolute_vm_path>/<class_name>/base.qcow2,xvda,rw','file:/<absolute_iso_path>/Win10_22H2_German_x64.iso,hdc:cdrom,r' ]
         # XEN runs as root so use absolute path to your home directory
sdl = 0
```


## lock files

| name schema                              | indicates                                                                |
|------------------------------------------|--------------------------------------------------------------------------|
| `based_on_snapshot_<snapshot_name>.lock` | This base VM, instance or snapshot based on the specified snapshot.      |
| `init.lock`                              | This is the initial snapshot (root of all other snapshots, instances).   |
|                                          |                                                                          |
| `base_for_snapshot_<snapshot_name>.lock` | This snapshot forms the base for the specified snapshot.                 |
| `base_for_instance_<instance_name>.lock` | This snapshot forms the base for the specified instance.                 |
| `base_for_base.lock`                     | This snapshot forms the base for the base VM.                            |
|                                          |                                                                          |
| `online_stopped.lock`                    | This base VM, instance or snapshot represents a stopped VM in running state. At the next start the VM has to be restored from machine state (`*.sav`). |



## scripts

* CONFIG
  * `config.shcfg           shell configuration file`
  * `fmt.shcfg              formatting escape sequences` 
* SCRIPTS
  * `startBaseVM.sh         start base VM`
  * `stopBaseVM.sh          stop base VM`
  * `startInstanceVM.sh     start instance VM`
  * `stopInstanceVM.sh      stop instance VM`
  * `createInstanceVM.sh    create instance VM from snapshot`
  * `removeInstanceVM.sh    remove instance VM`
  * `snapshotBaseVM.sh      create a snapshot from running base VM`
  * `snapshotInstanceVM.sh  create a snapshot from running instance VM`
  * `removeSnapshot.sh      remove snapshot`
  * `initVMClass.sh         initialize the VM class`        
  * `showSnapshotTree.sh    show tree with all snapshots and instance VMs`


### Configuration  -  `config.shcfg`

```bash
#!/bin/bash
# config.shcfg

vm_dir="/home/user/VMs"
```


### Formatting escape sequences  -  `fmt.shcfg`

```bash
#!/bin/bash

FMT_RESET="\e[0m"

FMT_BOLD="\e[1m"
FMT_UNBOLD="\e[21m"

FG_DARK_BLACK="\e[30m"
FG_LIGHT_BLACK="\e[90m"
FG_DARK_RED="\e[31m"
FG_LIGHT_RED="\e[91m"
FG_DARK_GREEN="\e[32m"
FG_LIGHT_GREEN="\e[92m"
FG_DARK_YELLOW="\e[33m"
FG_LIGHT_YELLOW="\e[93m"
FG_DARK_BLUE="\e[34m"
FG_LIGHT_BLUE="\e[94m"
FG_DARK_MAGENTA="\e[35m"
FG_LIGHT_MAGENTA="\e[95m"
FG_DARK_CYAN="\e[36m"
FG_LIGHT_CYAN="\e[96m"
FG_DARK_WHITE="\e[37m"
FG_LIGHT_WHITE="\e[97m"

BG_DARK_BLACK="\e[40m"
BG_LIGHT_BLACK="\e[100m"
BG_DARK_RED="\e[41m"
BG_LIGHT_RED="\e[101m"
BG_DARK_GREEN="\e[42m"
BG_LIGHT_GREEN="\e[102m"
BG_DARK_YELLOW="\e[43m"
BG_LIGHT_YELLOW="\e[103m"
BG_DARK_BLUE="\e[44m"
BG_LIGHT_BLUE="\e[104m"
BG_DARK_MAGENTA="\e[45m"
BG_LIGHT_MAGENTA="\e[105m"
BG_DARK_CYAN="\e[46m"
BG_LIGHT_CYAN="\e[106m"
BG_DARK_WHITE="\e[47m"
BG_LIGHT_WHITE="\2[107m"


FMT_HEADLINE="${FMT_BOLD}${FG_LIGHT_WHITE}"

FMT_BASE="${FG_LIGHT_MAGENTA}"
FMT_INSTANCE="${FG_DARK_MAGENTA}"
FMT_SNAPSHOT="${FG_LIGHT_YELLOW}"

FMT_ON="${FG_LIGHT_GREEN}"
FMT_OFF_UP="${FG_LIGHT_RED}"
FMT_OFF_DOWN="${FG_DARK_RED}"

FMT_UP="${FG_LIGHT_CYAN}"
FMT_DOWN="${FG_DARK_CYAN}"
```


### Start base VM  -  `startBaseVM.sh`

`startBaseVM.sh <class_name>`
```bash
#!/bin/bash
# startBaseVM.sh <class_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1

# start base VM
if compgen -G "${vm_dir}/${class_name}/online_stopped.lock" > /dev/null; then
    if compgen -G "${vm_dir}/${class_name}/*.sav" > /dev/null; then 
        sudo xl restore ${vm_dir}/${class_name}/base.cfg ${vm_dir}/${class_name}/base.sav
    else
        based_on_name=ls ${vm_dir}/${class_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'
        sudo xl restore ${vm_dir}/${class_name}/base.cfg ${vm_dir}/${class_name}/snapshots/${based_on_name}/${based_on_name}.sav
    fi
    rm ${vm_dir}/${class_name}/online_stopped.lock
else
    sudo xl create ${vm_dir}/${class_name}/base.cfg
fi

exit 0
```


### Stop base VM  -  `stopBaseVM.sh`

`stopBaseVM.sh <class_name>`
```bash
#!/bin/bash
# stopBaseVM.sh <class_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1

# stop base VM
sudo xl pause ${class_name}_base
sudo xl save -p ${class_name}_base ${vm_dir}/${class_name}/base.sav
touch ${vm_dir}/${class_name}/online_stopped.lock
sudo xl destroy ${class_name}_base

exit 0
```


### Start instance VM  -  `startInstanceVM.sh`

`startInstanceVM.sh <class_name> <instance_name>`
```bash
#!/bin/bash
# startInstanceVM.sh <class_name> <instance_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
instance_name=$2

# start instance VM from snapshot
if compgen -G "${vm_dir}/${class_name}/instances/${instance_name}/online_stopped.lock" > /dev/null; then
    if compgen -G "${vm_dir}/${class_name}/instances/${instance_name}/*.sav" > /dev/null; then 
        sudo xl restore ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.sav
    else
        based_on_name=ls ${vm_dir}/${class_name}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'
        sudo xl restore ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg ${vm_dir}/${class_name}/snapshots/${based_on_name}/${based_on_name}.sav
    fi
    rm ${vm_dir}/${class_name}/instances/${instance_name}/online_stopped.lock
else
    sudo xl create ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg
fi

exit 0
```


### Stop instance VM  -  `stopInstanceVM.sh`

`stopInstanceVM.sh <class_name> <instance_name>`
```bash
#!/bin/bash
# stopInstanceVM.sh <class_name> <instance_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
instance_name=$2

# stop instance VM
sudo xl pause ${class_name}_${instance_name}
sudo xl save -p ${class_name}_${instance_name} ${vm_dir}/${class_name}/instance/${instance_name}/${instance_name}.sav
touch ${vm_dir}/${class_name}/instance/${instance_name}/online_stopped.lock
sudo xl destroy ${class_name}_${instance_name}

exit 0
```


### Create instance VM from snapshot  -  `createInstanceVM.sh`

`createInstanceVM.sh <class_name> <instance_name> <snapshot_name>`
```bash
#!/bin/bash
# createInstanceVM.sh <class_name> <instance_name> <snapshot_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
instance_name=$2
snapshot_name=$3

# create instance directory
mkdir ${vm_dir}/${class_name}/instances/${instance_name}
if compgen -G "${vm_dir}/${class_name}/snapshots/${snapshot_name}/online_stopped.lock" > /dev/null; then
    touch ${vm_dir}/${class_name}/instances/${instance_name}/online_stopped.lock
fi

# report snapshot chain
touch ${vm_dir}/${class_name}/instances/${instance_name}/based_on_snapshot_${snapshot_name}.lock
touch ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_instance_${instance_name}.lock

# prepare instance VHD
qemu-img create -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2 -F qcow2 ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.qcow2

# prepare instance config
cp ${vm_dir}/${class_name}/base.cfg ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg
sed 's,"${class_name}_base","${class_name}_${instance_name}"' ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg
sed 's,${vm_dir}/${class_name}/base.qcow2,${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.qcow2' ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg

exit 0
```


### Remove instance VM  -  `removeInstanceVM.sh`

`removeInstanceVM.sh <class_name> <instance_name>`
```bash
#!/bin/bash
# removeInstanceVM.sh <class_name> <instance_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
instance_name=$2

# destroy instance VM
if [[ $(sudo xl list | grep "${class_name}_${instance_name}" | wc -l) == 1 ]]; then
    sudo xl destroy ${class_name}_${instance_name}
fi

# remove all related files
based_on_name=ls ${vm_dir}/${class_name}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'
rm ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_instance_${instance_name}
rm -rf ${vm_dir}/${class_name}/instances/${instance_name}

exit 0
```


### Create a snapshot from base VM  -  `snapshotBaseVM.sh`

The snapshot can be done while the base VM is running or is powered off. The state (running/powered off) will be stored with the snapshot and considered when a new VM instance will be started (restored) from the snapshot. 

`snapshotBaseVM.sh <class_name> <snapshot_name>`
```bash
#!/bin/bash
# snapshotBaseVM.sh <class_name> <snapshot_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
snapshot_name=$2

# pause VM
if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
    sudo xl pause ${class_name}_base
fi

# create snapshot directory
mkdir ${vm_dir}/${class_name}/snapshots/${snapshot_name}

# snapshot VHD
mv ${vm_dir}/${class_name}/base.qcow2 ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2
qemu-img create -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2 -F qcow2 ${vm_dir}/${class_name}/base.qcow2
chmod a-w ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2

# snapshot machine state (CPU register and RAM)
if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
    sudo xl save ${class_name}_base ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.sav
    touch ${vm_dir}/${class_name}/snapshots/${snapshot_name}/online_stopped.lock
    sudo xl restore ${vm_dir}/${class_name}/base.cfg ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.sav
fi

# report snapshot chain
if compgen -G "${vm_dir}/${class_name}/based_on_snapshot_*.lock" > /dev/null; then
    based_on_name=ls ${vm_dir}/${class_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'
    mv ${vm_dir}/${class_name}/based_on_snapshot_${based_on_name}.lock ${vm_dir}/${class_name}/snapshots/${snapshot_name}/based_on_snapshot_${based_on_name}.lock
    mv ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_base.lock ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_base.lock
    touch ${vm_dir}/${class_name}/based_on_snapshot_${snapshot_name}.lock
else
    touch ${vm_dir}/${class_name}/snapshots/${snapshot_name}/init.lock
    touch ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_base.lock
    touch ${vm_dir}/${class_name}/based_on_snapshot_${snapshot_name}.lock
fi

# resume VM
if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
    sudo xl unpause ${class_name}_base
fi

exit 0
```


### Create a snapshot from instance VM  -  `snapshotInstanceVM.sh`

The snapshot can be done while the instance VM is running or is powered off. The state (running/powered off) will be stored with the snapshot and considered when a new VM instance will be started (restored) from the snapshot. 

`snapshotInstanceVM.sh <class_name> <instance_name> <snapshot_name>`
```bash
#!/bin/bash
# snapshotInstanceVM.sh <class_name> <instance_name> <snapshot_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
instance_name=$2
snapshot_name=$3

# pause VM
if [[ $(sudo xl list | grep "${class_name}_${instance_name}" | wc -l) == 1 ]]; then
    sudo xl pause ${class_name}_${instance_name}
fi

# create snapshot directory
mkdir ${vm_dir}/${class_name}/snapshots/${snapshot_name}

# snapshot VHD
mv ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.qcow2 ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2
qemu-img create -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2 -F qcow2 ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.qcow2
chmod a-w ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.qcow2

# snapshot machine state (CPU register and RAM)
if [[ $(sudo xl list | grep "${class_name}_${instance_name}" | wc -l) == 1 ]]; then
    sudo xl save -p ${class_name}_${instance_name} ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.sav
    touch ${vm_dir}/${class_name}/snapshots/${snapshot_name}/online_stopped.lock
    sudo xl restore ${vm_dir}/${class_name}/instances/${instance_name}/${instance_name}.cfg ${vm_dir}/${class_name}/snapshots/${snapshot_name}/${snapshot_name}.sav
fi

# report snapshot chain
based_on_name=ls ${vm_dir}/${class_name}/instances/${instance_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'
mv ${vm_dir}/${class_name}/instances/${instance_name}/based_on_${based_on_name}.lock ${vm_dir}/${class_name}/snapshots/${snapshot_name}/based_on_${based_on_name}.lock
mv ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_instance_${instance_name}.lock ${vm_dir}/${class_name}/snapshots/${snapshot_name}/based_for_instance_${instance_name}.lock
touch ${vm_dir}/${class_name}/instances/${instance_name}/based_on_snapshot_${snapshot_name}.lock
touch ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_snapshot_${snapshot_name}.lock

# resume VM
if [[ $(sudo xl list | grep "${class_name}_${instance_name}" | wc -l) == 1 ]]; then
    sudo xl unpause ${class_name}_${instance_name}
fi

exit 0
```


### Remove snapshot  -  `removeSnapshot.sh`

**Removing a snapshot is only possible if no VM in the class is active. Stop all VMs of the current class before running the snapshot removal script.**  

`removeSnapshot.sh <class_name> <snapshot_name>`
```bash
#!/bin/bash
# removeSnapshot.sh <class_name> <snapshot_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1
snapshot_name=$2


# check if there is no running VM of the class
if [[ $(sudo xl list | grep "${class_name}" | wc -l) > 0 ]]; then

    echo "can not delete snapshots because there are still VMs of the class running"
    exit 1

fi


# check if the snapshot is not the initial one
if compgen -G "${vm_dir}/${class_name}/snapshots/${snapshot_name}/init.lock" > /dev/null; then 

    echo "can not delete this snapshot because is the initial one"
    exit 1

fi


# determine base snapshot
based_on_name=ls ${vm_dir}/${class_name}/snapshots/${snapshot_name} | grep -o -P '(?<=based_on_snapshot_).*(?=.lock)'


# change base snapshot of affected base VM with a dependency to the snapshot to be deleted
if compgen -G "${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_base.lock" > /dev/null; then

    # change QCOW2 base image
    qemu-img rebase -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${based_on_name}/${based_on_name}.qcow2 ${vm_dir}/${class_name}/base.qcow2
    
    # report snapshot chain
    rm ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_base.lock
    rm ${vm_dir}/${class_name}/based_on_snapshot_${snapshot_name}.lock
    touch ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_base.lock
    touch ${vm_dir}/${class_name}/based_on_snapshot_${based_on_name}.lock

done


# change base snapshot of affected instancs VMs with dependencies to the snapshot to be deleted
for affected_instance in ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_instance_*.lock; do

    # change QCOW2 base images
    qemu-img rebase -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${based_on_name}/${based_on_name}.qcow2 ${vm_dir}/${class_name}/instances/${affected_instance}/${affected_instance}.qcow2

    # report snapshot chain
    rm ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_instance_${affected_instance}.lock
    rm ${vm_dir}/${class_name}/instances/${affected_instance}/based_on_snapshot_${snapshot_name}.lock
    touch ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_instance_${affected_instance}.lock
    touch ${vm_dir}/${class_name}/instances/${affected_instance}/based_on_snapshot_${based_on_name}.lock

done


# change base snapshot of affected snapshots with dependencies to the snapshot to be deleted
for affected_snapshot in ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_snapshot_*.lock; do

    # change QCOW2 base images
    qemu-img rebase -f qcow2 -b ${vm_dir}/${class_name}/snapshots/${based_on_name}/${based_on_name}.qcow2 ${vm_dir}/${class_name}/snapshots/${affected_snapshot}/${affected_snapshot}.qcow2

    # report snapshot chain
    rm ${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_snapshot_${affected_snapshot}.lock
    rm ${vm_dir}/${class_name}/snapshots/${affected_snapshot}/based_on_snapshot_${snapshot_name}.lock
    touch ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_snapshot_${affected_snapshot}.lock
    touch ${vm_dir}/${class_name}/snapshots/${affected_snapshot}/based_on_snapshot_${based_on_name}.lock

done


# report snapshot chain
rm ${vm_dir}/${class_name}/snapshots/${based_on_name}/base_for_${snapshot_name}.lock


# remove all related files
rm -rf ${vm_dir}/${class_name}/snapshots/${snapshot_name}


exit 0
```


### Show tree with all snapshots and instance VMs  -  `showSnapshotTree.sh`

`showSnapshotTree.sh <class_name>`
```bash
#!/bin/bash
# showSnapshotTree.sh <class_name>

. ./config.shcfg
. ./fmt.shcfg
class_name=$1


print_snapshot() {

    local snapshot_name=$1

    local indent="$(printf '%*b' $2)"

    if compgen -G "${vm_dir}/${class_name}/snapshots/${snapshot_name}/base_for_base.lock" > /dev/null; then

        if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
            local base_state="${FMT_ON}[    on    ]${FMT_RESET}"
        elif compgen -G "${vm_dir}/${class_name}/online_stopped.lock" > /dev/null; then
            local base_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
        else
            local base_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
        fi

        local str="${FMT_BASE}${indent} B base${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${base_state}"

    fi

    shopt -s nullglob
    for instance in "$vm_dir"/"$class_name"/snapshots/"$snapshot_name"/base_for_instance_*.lock; do

        local instance=$(ls ${instance} | grep -o -P '(?<=base_for_instance_).*(?=.lock)')

        if [[ $(sudo xl list | grep "${class_name}_${instance}" | wc -l) == 1 ]]; then
            local instance_state="${FMT_ON}[    on    ]${FMT_RESET}"
        elif compgen -G "${vm_dir}/${class_name}/instances/${instance}/online_stopped.lock" > /dev/null; then
            local instance_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
        else
            local instance_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
        fi

        local str="${FMT_INSTANCE}${indent} I ${instance}${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${instance_state}"

    done

    shopt -s nullglob
    for snapshot in "$vm_dir"/"$class_name"/snapshots/"$snapshot_name"/base_for_snapshot_*.lock; do

        local snapshot=$(ls ${snapshot} | grep -o -P '(?<=base_for_snapshot_).*(?=.lock)')

        if compgen -G "${vm_dir}/${class_name}/snapshots/${snapshot}/online_stopped.lock" > /dev/null; then
            local snapshot_state="${FMT_UP}[  up  ]${FMT_RESET}"
        else
            local snapshot_state="${FMT_DOWN}[ down ]${FMT_RESET}"
        fi

        local str="${FMT_SNAPSHOT}${indent} S ${snapshot}${FMT_RESET}"
        printf "%-40b %b \n" "${str}" "${snapshot_state}"

        print_snapshot "$snapshot" $(($2 + 4))

    done

}


printf "${FMT_HEADLINE}\n SNAPSHOT TREE \n\n${FMT_RESET}"
init_snapshot=$(find ${vm_dir}/${class_name}/ -name 'init.lock' | grep -o -P '(?<=snapshots/).*(?=/init.lock)')

if [ -z $init_snapshot ]; then

    if [[ $(sudo xl list | grep "${class_name}_base" | wc -l) == 1 ]]; then
        base_state="${FMT_ON}[    on    ]${FMT_RESET}"
    elif compgen -G "${vm_dir}/${class_name}/online_stopped.lock" > /dev/null; then
        base_state="${FMT_OFF_UP}[  off up  ]${FMT_RESET}"
    else
        base_state="${FMT_OFF_DOWN}[ off down ]${FMT_RESET}"
    fi

    str="${FMT_BASE} B base${FMT_RESET}"
    printf "%-40b %b \n" "${str}" "${base_state}"

else

    if compgen -G "${vm_dir}/${class_name}/snapshots/${init_snapshot}/online_stopped.lock" > /dev/null; then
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
```


### working with flags

```bash
while getopts d:c:i:s: flag
do
    case "${flag}" in
        d) vm_dir=${OPTARG};;
        c) class_name=${OPTARG};;
        i) instance_name=${OPTARG};;
        s) snapshot_name=${OPTARG};;
    esac
done
```


# References

- https://qemu-project.gitlab.io/qemu/tools/qemu-img.html 
- https://blog.programster.org/qemu-img-cheatsheet
- https://kashyapc.fedorapeople.org/virt/lc-2012/snapshots-handout.html
