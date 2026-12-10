# ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry

This repository contains the open source software components we have developed and artifacts from our evaluation experiments as part of our research related to the paper [ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry](https://threatlab.if-is.net/hypersis/) published at the [23rd Conference on Detection of Intrusions and Malware & Vulnerability Assessment (DIMVA '26)](https://www.dimva.org/dimva2026/).



## [HypErSIS DRAKVUF](drakvuf_with_EtwEventMon/) with [EtwEventMon](drakvuf_with_EtwEventMon/src/plugins/etweventmon/)

EtwEventMon is our VMI-based ETW monitor (DRAKVUF plugin), which is deployed on the host side to intercept ETW event signalings from inside a Windows VM and extract related event information live.

We not only provide our DRAKVUF plugin EtwEventMon, but also HypErSIS-DRAKVUF our entire fork of the DRAKVUF project, including our LibHypersis and a lot of tooling for better usage.
This should simplify reproducibility.

For code and documentation of EtwEventMon see [`src/plugins/etweventmon`](drakvuf_with_EtwEventMon/src/plugins/etweventmon/).

For code and documentation of LibHypersis see [`src/libhypersis`](drakvuf_with_EtwEventMon/src/libhypersis/).

How to use EtwEventMon: [`src/plugins/etweventmon/readme.md`](drakvuf_with_EtwEventMon/src/plugins/etweventmon/Readme.md)

You can also find EtwEventMon and HypErSIS-DRAKVUF separately on GitHub: 
* GitHub: [DRAKVUF-EtwEventMon](https://github.com/internet-sicherheit/drakvuf-etweventmon)
* GitHub: [HypErSIS-DRAKVUF](https://github.com/internet-sicherheit/hypersis-drakvuf)

However, this repository contains the exact versions of EtwEventMon and HypErSIS-DRAKVUF that were used to conduct the research experiments of “ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry” and were submitted to the reviewers.  



## [EtwEventParser](EtwEventParser/)

To parse the ETW event data extracted via VMI (XED2) and convert it to JSON, we developed a parser software.

We provide the two ETW event data parser and converter applications [`xed2json`](EtwEventParser/xed2json/) and [`etl2json`](EtwEventParser/etl2json/) with the 3 libraries [`win-etl`](EtwEventParser/win-etl-rs/), [`win-etw-event`](EtwEventParser/win-etw-event-rs/), and  [`win-etw-manifest`](EtwEventParser/win-etw-manifest-rs/).

You can also find all 5 packages separately on GitHub:
* GitHub: [`xed2json`](https://github.com/internet-sicherheit/xed2json)
* GitHub: [`etl2json`](https://github.com/internet-sicherheit/etl2json)
* GitHub: [`win-etl`](https://github.com/internet-sicherheit/win-etl-rs)
* GitHub: [`win-etw-event`](https://github.com/internet-sicherheit/win-etw-event-rs)
* GitHub: [`win-etw-manifest`](https://github.com/internet-sicherheit/win-etw-manifest-rs)

However, this repository contains the exact versions of `xed2json`, `etl2json`, `win-etl`, `win-etw-event` and `win-etw-manifest` that were used to conduct the research experiments of “ETW through VMI: Hypervisor‑Level Collection of Windows ETW Telemetry” and were submitted to the reviewers.  



## [EtwStim](EtwStim/)

EtwStim is a software that performs various deterministic workloads and logs them neatly.
The workloads can be used as clean ground truth for the occurrence of deterministic sequences of ETW events.



## [Evaluation](evaluation/)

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
├── completeness
│   ├── config_invm
│   │   ├── startEtwCapture.bat
│   │   └── stopEtwCapture.bat
│   ├── config_vmi
│   │   └── etweventmon.cfg
│   ├── measurement_invm
│   │   └── measurement_invm.zip
│   ├── measurement_vmi
│   │   └── measurement_vmi.zip
│   └── workload_invm
│       └── EtwStim.zip
├── completeness.ipynb
├── edr_evasion.ipynb
├── evaluate_experiment.py
├── gt_evasion.ipynb
├── requirements.txt
├── tampering
│   ├── config_invm
│   │   ├── startEtwCapture.bat
│   │   ├── stopEtwCapture.bat
│   │   └── tamperEtwSession.bat
│   ├── config_vmi
│   │   └── etweventmon.cfg
│   ├── gt_vmi_match.csv
│   ├── measurement_invm
│   │   └── measurement_invm.zip
│   ├── measurement_vmi
│   │   └── measurement_vmi.zip
│   └── workload_invm
│       └── EtwStim.zip
└── tampering_edr
    ├── config_invm
    │   ├── startEtwCaptureKDU.bat
    │   ├── stopEtwCaptureKDU.bat
    │   └── tamperEtwSessionKDU.bat
    ├── config_vmi
    │   └── etweventmon.cfg
    ├── measurement_invm
    │   └── measurement_invm.zip
    └── measurement_vmi
        └── measurement_vmi.zip
```
