## some useful aliases for hypersis-drakvuf

put into `~/.bash_aliases`
```bash

HYPERSIS_PATH=~/hypersis-drakvuf

alias drakvufDev="sudo $HYPERSIS_PATH/build/drakvuf"
alias drakvuf-dev="sudo $HYPERSIS_PATH/build/drakvuf"
alias drakvufInjectorDev="sudo $HYPERSIS_PATH/build/injector"
alias drakvuf-injector-dev="sudo $HYPERSIS_PATH/build/injector"
alias drakvufProcessStatisticsDev="sudo $HYPERSIS_PATH/build/proc_stat"
alias drakvuf-process-statistics-dev="sudo $HYPERSIS_PATH/build/proc_stat"


alias drakvufInstallKernel="$HYPERSIS_PATH/drakvuf_install_kernel.sh"
alias drakvufInstallDependencies="$HYPERSIS_PATH/drakvuf_install_dependencies.sh"
alias drakvufInstall="$HYPERSIS_PATH/drakvuf_install.sh"
alias drakvufUpdate="$HYPERSIS_PATH/drakvuf_update.sh"
alias drakvufTest="$HYPERSIS_PATH/drakvuf_test.sh"
alias drakvufDevBuild="$HYPERSIS_PATH/drakvuf_dev_build.sh"
alias drakvufDevTest="$HYPERSIS_PATH/drakvuf_dev_test.sh"

alias drakvuf-install-kernel="$HYPERSIS_PATH/drakvuf_install_kernel.sh"
alias drakvuf-install-dependencies="$HYPERSIS_PATH/drakvuf_install_dependencies.sh"
alias drakvuf-install="$HYPERSIS_PATH/drakvuf_install.sh"
alias drakvuf-update="$HYPERSIS_PATH/drakvuf_update.sh"
alias drakvuf-test="$HYPERSIS_PATH/drakvuf_test.sh"
alias drakvuf-dev-build="$HYPERSIS_PATH/drakvuf_dev_build.sh"
alias drakvuf-dev-test="$HYPERSIS_PATH/drakvuf_dev_test.sh"

alias initVMClass="$HYPERSIS_PATH/snapshot/initVMClass.sh"
alias startBaseVM="$HYPERSIS_PATH/snapshot/startBaseVM.sh"
alias stopBaseVM="$HYPERSIS_PATH/snapshot/stopBaseVM.sh"
alias startInstanceVM="$HYPERSIS_PATH/snapshot/startInstanceVM.sh"
alias stopInstanceVM="$HYPERSIS_PATH/snapshot/stopInstanceVM.sh"
alias createInstanceVM="$HYPERSIS_PATH/snapshot/createInstanceVM.sh"
alias removeInstanceVM="$HYPERSIS_PATH/snapshot/removeInstanceVM.sh"
alias snapshotBaseVM="$HYPERSIS_PATH/snapshot/snapshotBaseVM.sh"
alias snapshotInstanceVM="$HYPERSIS_PATH/snapshot/snapshotInstanceVM.sh"
alias removeSnapshot="$HYPERSIS_PATH/snapshot/removeSnapshot.sh"
alias showSnapshotTree="$HYPERSIS_PATH/snapshot/showSnapshotTree.sh"

alias init-vm-class="$HYPERSIS_PATH/snapshot/initVMClass.sh"
alias start-base-vm="$HYPERSIS_PATH/snapshot/startBaseVM.sh"
alias stop-base-vm="$HYPERSIS_PATH/snapshot/stopBaseVM.sh"
alias start-instance-vm="$HYPERSIS_PATH/snapshot/startInstanceVM.sh"
alias stop-instance-vm="$HYPERSIS_PATH/snapshot/stopInstanceVM.sh"
alias create-instance-vm="$HYPERSIS_PATH/snapshot/createInstanceVM.sh"
alias remove-instance-vm="$HYPERSIS_PATH/snapshot/removeInstanceVM.sh"
alias snapshot-base-vm="$HYPERSIS_PATH/snapshot/snapshotBaseVM.sh"
alias snapshot-instance-vm="$HYPERSIS_PATH/snapshot/snapshotInstanceVM.sh"
alias remove-snapshot="$HYPERSIS_PATH/snapshot/removeSnapshot.sh"
alias show-snapshot-tree="$HYPERSIS_PATH/snapshot/showSnapshotTree.sh"

alias setSystemCpuAffinity="$HYPERSIS_PATH/affinity/setSystemCpuAffinity.sh"
alias showCpuAffinity="$HYPERSIS_PATH/affinity/showCpuAffinity.sh"

alias set-system-cpu-affinity="$HYPERSIS_PATH/affinity/setSystemCpuAffinity.sh"
alias show-cpu-affinity="$HYPERSIS_PATH/affinity/showCpuAffinity.sh"

alias rekallCreateProfiles="$HYPERSIS_PATH/rekall/createRekallProfiles.sh"
alias rekall-create-profiles="$HYPERSIS_PATH/rekall/createRekallProfiles.sh"

function removeESC()
{
    sed 's/\x1B\[[0-9;]\{1,\}[A-Za-z]//g'
}

function rekallArgs()
{
    $HYPERSIS_PATH/rekall/getDrakRekallOptions.sh $@
}


XED2JSON_PATH=~/xed2json

alias xed2jsonDev="$XED2JSON_PATH/target/debug/xed2json"
alias xed2json-dev="$XED2JSON_PATH/target/debug/xed2json"

alias xed2jsonDevBuild="cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build"
alias xed2json-dev-build="cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build"


ETL2JSON_PATH=~/etl-to-json

alias etl2jsonDev="$ETL2JSON_PATH/target/debug/etl-to-json"
alias etl2json-dev="$ETL2JSON_PATH/target/debug/etl-to-json"

alias etl2jsonDevBuild="cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build"
alias etl2json-dev-build="cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build"



HYPERSIS_SANDBOX_PATH=~/hypersis-sandbox

alias createMalwareCollection="$HYPERSIS_SANDBOX_PATH/scripts/createMalwareCollection.sh"
alias createSandboxConfig="$HYPERSIS_SANDBOX_PATH/scripts/createSandboxConfig.sh"
alias createExperiment="$HYPERSIS_SANDBOX_PATH/scripts/createExperiment.sh"

alias createTestMalwareCollection="$HYPERSIS_SANDBOX_PATH/scripts/createTestMalwareCollection.sh"
alias createTestSandboxConfig="$HYPERSIS_SANDBOX_PATH/scripts/createTestSandboxConfig.sh"
alias createTestExperiment="$HYPERSIS_SANDBOX_PATH/scripts/createTestExperiment.sh"

alias create-malware-collection="$HYPERSIS_SANDBOX_PATH/scripts/createMalwareCollection.sh"
alias create-sandbox-config="$HYPERSIS_SANDBOX_PATH/scripts/createSandboxConfig.sh"
alias create-experiment="$HYPERSIS_SANDBOX_PATH/scripts/createExperiment.sh"

alias create-test-malware-collection="$HYPERSIS_SANDBOX_PATH/scripts/createTestMalwareCollection.sh"
alias create-test-sandbox-config="$HYPERSIS_SANDBOX_PATH/scripts/createTestSandboxConfig.sh"
alias create-test-experiment="$HYPERSIS_SANDBOX_PATH/scripts/createTestExperiment.sh"

alias startSandbox="sudo $HYPERSIS_SANDBOX_PATH/scripts/startSandbox.sh"
alias stopSandbox="sudo $HYPERSIS_SANDBOX_PATH/scripts/stopSandbox.sh"

alias startSandboxWebApp="sudo $HYPERSIS_SANDBOX_PATH/scripts/startSandboxWebApp.sh"
alias stopSandboxWebApp="sudo $HYPERSIS_SANDBOX_PATH/scripts/stopSandboxWebApp.sh"

alias start-sandbox="sudo $HYPERSIS_SANDBOX_PATH/scripts/startSandbox.sh"
alias stop-sandbox="sudo $HYPERSIS_SANDBOX_PATH/scripts/stopSandbox.sh"

alias start-sandbox-web-app="sudo $HYPERSIS_SANDBOX_PATH/scripts/startSandboxWebApp.sh"
alias stop-sandbox-web-app="sudo $HYPERSIS_SANDBOX_PATH/scripts/stopSandboxWebApp.sh"
