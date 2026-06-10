# HypErSIS DRAKVUF

GitHub: [internet-sicherheit/hypersis-drakvuf](https://github.com/internet-sicherheit/hypersis-drakvuf)

HypErSIS DRAKVUF is a fork from the official [DRAKVUF](https://github.com/tklengyel/drakvuf) software by Tamas K Lengyel ([@tklengyel](https://github.com/tklengyel)).
This fork repository contains a number of modifications, improvements, and plugin extensions that we have made to DRAKVUF as part of the [HypErSIS research project](https://threatlab.if-is.net/hypersis/).

This includes the following:
* new [YaraScanner](src/plugins/yarascanner) plugin (VAD-tree aware in memory scanner for virtual process address spaces)
* new [EtwEventMon](src/plugins/etweventmon) plugin (live monitoring of Event Tracing for Windows (ETW) events)
* new [LibHypersis](src/libhypersis) with a new TrapManager, InterPluginCall, SymbolManager, Logger
* some breaking changes (improvements) to Syscalls and ApiMon plugins and some DRAKVUF libs
* [scripts for extracting a lot of interesting PDBs from target guest Windows and converting them into volatilitiy symbol profiles (JSON)](rekall)
* [scripts for XEN/QEMU snapshot management](snapshot)
* scripts for [build](drakvuf_dev_build.sh), [package](drakvuf_update.sh), [installation](drakvuf_install.sh), [uninstallation](drakvuf_deinstall.sh) of DRAKVUF, LibVMI, XEN/QUEMU and their dependencies
* support for Ubuntu 24.04

The 3-year joint project [HypErSIS](https://threatlab.if-is.net/hypersis/) is a cooperation of the [ThreatLab working group](https://threatlab.if-is.net/) 
of the [Institute for Internet Security](https://internet-sicherheit.de/) at the [Westphalian University of Applied Sciences](https://www.w-hs.de/) 
and [Cyberus Technology GmbH](https://www.cyberus-technology.de/). 
It is funded by the [German Federal Ministry Research, Technology and Space (BMFTR)](https://www.forschung-it-sicherheit-kommunikationssysteme.de/) under the funding code `16KIS1746`.


## Script-Based Installation:

1. get HypErSIS DRAKVUF from GitHub
```shell
git clone git@github.com:internet-sicherheit/hypersis-drakvuf.git

cd hypersis-drakvuf
```

2. checkout the branch which is preperated for setup on Ubuntu 24.04
```shell
git checkout ubuntu-24-04
```

3. initialize the submodules (XEN, LibVMI, Volatility, Dwarf2Json)
```shell
git submodule update --init
```

4. install Drakvuf Dependencies 
```shell
./drakvuf_install_dependencies.sh
```

5. Build and install XEN and Drakvuf
```shell
./drakvuf_install.sh
```

6. reboot with XEN

7. Build HypErSIS Drakvuf
```shell
./drakvuf_dev_build.sh
```

8. (Optional) [add custom aliases](aliases.md)



## Origin DRAKVUF Readme

GitHub: [tklengyel/drakvuf](https://github.com/tklengyel/drakvuf)

### Introduction

DRAKVUF is a virtualization based agentless black-box binary analysis system. DRAKVUF
allows for in-depth execution tracing of arbitrary binaries (including operating
systems), all without having to install any special software within the virtual machine
used for analysis.

### Hardware requirements

DRAKVUF uses hardware virtualization extensions found in Intel CPUs. You will need an
Intel CPU with virtualization support (VT-x) and with Extended Page Tables (EPT). DRAKVUF
 is not going to work on any other CPUs (such as AMD) or on Intel CPUs without the
required virtualization extensions.

### Supported guests

DRAKVUF currently supports:
 - Windows 7 - 8, both 32 and 64-bit
 - Windows 10 64-bit
 - Linux 2.6.x - 6.x, both 32-bit and 64-bit

### Pre-built Debian packages

You can find pre-built Debian packages of the latest DRAKVUF builds at
https://github.com/tklengyel/drakvuf-builds/releases
 
### Malware analysis

DRAKVUF provides a perfect platform for stealthy malware analysis as its footprint is
nearly undectebable from the malware's perspective. While DRAKVUF has been mainly
developed with malware analysis in mind, it is certainly not limited to that task as it
can be used to monitor the execution of anything that executes within a VM, including
firmware, OS kernels and user-space processes.

### Graphical frontend

If you would like a full-featured DRAKVUF GUI to setup as automated analysis sandbox, check out the
[DRAKVUF Sandbox project](https://github.com/CERT-Polska/drakvuf-sandbox).

### Installation steps

Installation steps can be found on the project website: [https://drakvuf.com](https://drakvuf.com)


