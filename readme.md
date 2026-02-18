# ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry

This repository contains anonymized versions of the open source software components we have developed and artifacts from our evaluation experiments as part of our research related to the paper “ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry”.

## EtwEventMon

EtwEventMon is our VMI-based ETW monitor (DRAKVUF plugin), which is deployed on the host side to intercept ETW event signalings from inside a Windows VM and extract related event information live.

We not only provide our DRAKVUF plugin EtwEventMon, but also our entire fork of the DRAKVUF project, including our libXXX (anonymized) and a lot of tooling for better usage.
This should simplify reproducibility.

For code and documentation of EtwEventMon see `src/plugins/etweventmon`.

How to use: `src/plugins/etweventmon/readme.md`



## EtwEventParser

To parse the ETW event data extracted via VMI and convert it to JSON, we developed a parser software.

We provide the two ETW event data parser and converter applications `xed2json` and `etl-to-json` with the 3 libraries `` `` `` we developed as 5 separate Rust crates.



## EtwStim




## Evaluation

We provide the artifacts for each of the three experiments mentioned in the paper.
Due to the file sizes, the artifacts for each experiment are provided in a separate ZIP archive.

Contents:
- configuration for host-side EtwEventMon
- start/stop/tamper scripts with ETW session configuration for guest-side ETW capturing
- ETW events captured via EtwEventMon (VMI)
- ETW events captured via classic in-VM ETW session
- expected ETW events reported by EtwStim

```
evaluation
│
├──[completeness.zip]
│   ├── config_invm
│   │   ├── startEtwCapture.bat
│   │   └── stopEtwCapture.bat
│   ├── config_vmi
│   │   └── etweventmon.cfg
│   ├── measurement_invm
│   │   ├── measurement_invm_compact.json
│   │   └── measurement_invm.etl
│   ├── measurement_vmi
│   │   ├── measurement_vmi_compact.json
│   │   └── measurement_vmi.xed2
│   └── workload_invm
│       ├── EtwStimEvents.json
│       └── EtwStim.log
│
├──[tampering.zip]
│   ├── config_invm
│   │   ├── startEtwCapture.bat
│   │   ├── stopEtwCapture.bat
│   │   └── tamperEtwSession.bat
│   ├── config_vmi
│   │   └── etweventmon.cfg
│   ├── measurement_invm
│   │   ├── measurement_invm_compact.json
│   │   └── measurement_invm.etl
│   ├── measurement_vmi
│   │   ├── measurement_vmi_compact.json
│   │   └── measurement_vmi.xed2
│   └── workload_invm
│       ├── EtwStimEvents.json
│       └── EtwStim.log
│
└──[tampering_edr.zip]
    ├── config_invm
    │   ├── startEtwCaptureKDU.bat
    │   ├── stopEtwCaptureKDU.bat
    │   └── tamperEtwSessionKDU.bat
    ├── config_vmi
    │   └── etweventmon.cfg
    ├── measurement_invm
    │   ├── measurement_invm_compact.json
    │   └── measurement_invm.etl
    └── measurement_vmi
        ├── measurement_vmi_compact.json
        └── measurement_vmi.xed2
```
