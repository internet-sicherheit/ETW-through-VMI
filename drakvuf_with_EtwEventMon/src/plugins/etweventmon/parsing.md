# Parsing ETW events

Binary representations are used to quickly record and efficiently store large quantities of ETW events. 
- Windows stores ETW events using the ETL format (Event Trace Log), which closely corresponds to the binary representation in the ETW session buffers.  
- The VMI-based solution to capture ETW events of a Windows VM from host developed in the HypErSIS project stores ETW events using the XED format (Extracted Event Data).
  - There are different version of XED
    - Version 1: XED, output of the [PyKD script `etw-event-extractor`](https://gitlab.internet-sicherheit.de/ma-aschmitz/etw-event-extractor) developed and used as part of Alexander's master's thesis
    - Version 2: XED2, output of the [DRAKVUF plugin `EtwEventMon`](https://gitlab.internet-sicherheit.de/hypersis/hypersis-drakvuf/-/tree/ubuntu-22-04/src/plugins/etweventmon?ref_type=heads) developed and used as part of the HypErSIS project 
    - Version 3: XED3, planned version, that reduces redundant data, especially redundant strings (not finished yet)

There are two RUST tools for parsing ETW event data in XED2 or ETL format developed by Marvin Gudel as part of the HypErSIS project. 
The applications convert the binary event data streams from pipes or files into a human-readable JSON representations.
- [etl-to-json](https://gitlab.internet-sicherheit.de/wissvert-mgudel/etl-to-json)
- [xed2json](https://gitlab.internet-sicherheit.de/wissvert-mgudel/xed2json)
 

## Parsing of VMI-based captured ETW events (XED2 files)

### Live Parsing

first: terminal 1
```
sudo mkfifo /tmp/etw_event.pipe

sudo cat /tmp/etw_events.pipe | xed2json-dev --pretty
```

second: terminal 2
```
drakvuf-dev -d Win10_Pro_64_test2 $(rekallArgs ~/VMs/Win10_Pro_64/PDB) -a etweventmon --etw-configfile ~/hypersis-drakvuf/src/plugins/etweventmon/etweventmon.cfg --etw-binfile /tmp/etw_events.pipe --etw-no-buffer --etw-out-suppress-results --fast-singlestep
```

### Post Parsing 

first: record events 
```
drakvuf-dev -d Win10_Pro_64_test2 $(rekallArgs ~/VMs/Win10_Pro_64/PDB) -a etweventmon --etw-configfile ~/hypersis-drakvuf/src/plugins/etweventmon/etweventmon.cfg --etw-binfile /tmp/etw_events.xed2 --etw-no-buffer --etw-out-suppress-results --fast-singlestep
```

second: parse recorded events
```
xed2json-dev /tmp/etw_events.xed2 /tmp/etw_events_xed2.json
```

## Parsing of in-VM captured ETW events (ETL files)

```
etl2json-dev /tmp/etw_events.etl /tmp/etw_events_etl.json
```

## Backtrace

If you need a backtrace for debug purpose 
```
export RUST_BACKTRACE=1
```

---


# Build `xed2json`

1. clone taeget repo from our GitLab
```
git clone git@gitlab.internet-sicherheit.de:wissvert-mgudel/xed2json.git
```

2. enter the directory
```
cd xed2json
```

3. build the application (repos of dependencies will be cloned from the remote ones)
```
cargo build
```

## Error

An error may occur during the build process because Cargo cannot pull repos of the dependencies from our GitLab because it can not use the SSH key to login.

Workaround:
```
cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo clean
```

```
cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build
```


# Build `etl-to-json`

1. clone taeget repo from our GitLab
```
git clone git@gitlab.internet-sicherheit.de:wissvert-mgudel/etl-to-json.git
```

2. enter the directory
```
cd etl-to-json
```

3. build the application (repos of dependencies will be cloned from the remote ones)
```
cargo build
```

## Error

An error may occur during the build process because Cargo cannot pull repos of the dependencies from our GitLab because it can not use the SSH key to login.

Workaround:
```
cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo clean
```

```
cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build
```

---

# Update `xed2json`

1. goto target directory
```
cd xed2json
```

2. pull latest changes from our GitLab
```
git pull
```

3. update dependencies (pull from it's remote repo)
```
cargo update <dependency>
```

```
cargo upadte win-etw-event
```

4. build the application
```
cargo build
```

## Workaround
```
cd xed2json

git pull

cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo upadte win-etw-event

cd $XED2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build
```

# Update `etl-to-json`

1. goto target directory
```
cd etl-to-json
```

2. pull latest changes from our GitLab
```
git pull
```

3. update dependencies (pull from it's remote repo)
```
cargo update <dependency>
```

```
cargo update win-etl
cargo upadte win-etw-event
```

4. build the application
```
cargo build
```

## Workaround
```
cd etl-to-json

git pull

cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo update win-etl

cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo upadte win-etw-event

cd $ETL2JSON_PATH; eval `ssh-agent -s`; ssh-add; cargo build
```

---

# Shell aliases

add to `~/.bash_aliases`
```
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
```

---

# Add more provider classes

1. extract ETW Provider Class Manifests on the target Windows system
  - e.g. by using [EtwExplorer by Pavel Yosifovich](https://github.com/zodiacon/EtwExplorer)
2. remove corrupted entries from the manifest files
  - All known tools that can extract manifests from PE files use the function `GetManifestForRegisteredProvider` from the Microsoft perfview library for this purpose. 
  - This C# library is open source: [Microsoft perfview RegisteredTraceEventParser.cs](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/RegisteredTraceEventParser.cs)
  - The function has some bugs and produces a malformed XML manifest
  - It is quite easy to recognize and fix when you look at the contents of the file as a human being.
3. add the manifest file to the [win-etw-event-rs/manifest/enabled](https://gitlab.internet-sicherheit.de/wissvert-mgudel/win-etw-event-rs/-/tree/main/manifest/enabled?ref_type=heads) folder of the [win-etw-event-rs repo](https://gitlab.internet-sicherheit.de/wissvert-mgudel/win-etw-event-rs)
4. update the `win-etw-event` crate of `xed2json` or `etl-to-json`
  - `cargo update win-etw-event`
  - `cd $XED2JSON_PATH; eval \`ssh-agent -s\`; ssh-add; cargo upadte win-etw-event`
  - `cd $ETL2JSON_PATH; eval \`ssh-agent -s\`; ssh-add; cargo upadte win-etw-event`
5. build `xed2json` and `etl-to-json`
  - `cargo build`
