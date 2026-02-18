# xed2json

Convert XED2 events to JSON, either from file, or stdin and print to stdout.

## Usage

```bash
xed2json --pretty events.xed2
```

Which currently outputs something like:
```json
[{
  "event_symbol": "ProcessStart_V3",
  "header": {
    "activity_id": "00000000-0000-0000-0000-000000000000",
    "event_descriptor": {
      "channel": 16,
      "id": 1,
      "keywords": 9223372036854775824,
      "level": 4,
      "opcode": 1,
      "task": 1,
      "version": 3
    },
    "event_flags": "",
    "event_properties": 0,
    "flags": 0,
    "header_type": "ModernEvent64",
    "process_id": 824,
    "provider_id": "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716",
    "size": 402,
    "thread_id": 6272,
    "time_union": 1722947214210145,
    "timestamp": {
      "EtwTime": 0
    }
  },
  "keywords": [
    "WINEVENT_KEYWORD_PROCESS"
  ],
  "payload": {
    "CreateTime": "2024-08-06T10:26:52.329749200Z",
    "Flags": 0,
    "ImageChecksum": 2421448,
    "ImageName": "\\Device\\HarddiskVolume2\\Windows\\System32\\smartscreen.exe",
    "MandatoryLabel": "s-1-16-8192",
    "PackageFullName": "",
    "PackageRelativeAppId": "",
    "ParentProcessID": 824,
    "ParentProcessSequenceNumber": 13,
    "ProcessID": 4404,
    "ProcessSequenceNumber": 857,
    "ProcessTokenElevationType": 3,
    "ProcessTokenIsElevated": 0,
    "SessionID": 2,
    "TimeDateStamp": 3610125058
  },
  "provider": "Microsoft-Windows-Kernel-Process",
  "xed2_info": {
    "captured_event_count": 410,
    "cpu_id": 0,
    "exe_path": "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe",
    "irql": 0,
    "parent_process_id": 680,
    "process_id": 824,
    "process_name": "svchost.exe",
    "thread_id": 6272,
    "timestamp": 1722947214210145,
    "written_event_count": 1
  }
}]
```

Output can be formatted as either (pretty) JSON list, as shown above, or as JSON Lines (JSONL).

__Note:__ Normal JSON formatting creates a list of objects, which when working with streams of events, is only closed when xed2json terminates.

For more options, type `xed2json -h` to display a help.

## Building

### Requirements

- [Rust](https://www.rust-lang.org/tools/install)
- Access to dependencies hosted on XXX GitLab
  - win-etw-event
  - etw-manifest


### Compiling

Compile the project by running
```bash
cargo build
```

or
```bash
cargo build --release
```
to build in release mode (for better performance).

__Note:__ If cargo has problems cloning the GitLab dependencies,
you may need to set up your git authentication or configure _cargo_ to fetch the repos with git-cli if you still experience issues.

This can be configured in a config.toml located at `~/.cargo/config.toml` or `.cargo/config.toml` (the directory from which cargo is invoked) or alternatively set via ENV variable.

config.toml
```toml
[net]
git-fetch-with-cli = true
```

Environment variable: `CARGO_NET_GIT_FETCH_WITH_CLI`
e.g.:
```bash
export CARGO_NET_GIT_FETCH_WITH_CLI=true
```

See [here](https://doc.rust-lang.org/cargo/reference/config.html#netgit-fetch-with-cli) for more information.

### Updating dependency

If you want to use a newer version of any dependency, you must update them using `cargo update <dependency>`.

1. `cargo update <dependency>`
2. `cargo build`

### Running

You can run xed2json with cargo:
```bash
cargo run -- -p myevents.xed2
```

or use the compiled binaries directly. They can be found in the `target` folder
(typically `target/debug/xed2json` or `target/release/xed2json` depending on the build profile).

__Note:__ Passing arguments to _xed2json_ can be tricky when running via `cargo`.
(`-v` for example gets expanded to `--verbose`)

### Installing xed2json using cargo

_xed2json_ can be locally installed with `cargo install`:

```bash
cargo install --path .
```

typically this will install _xed2json_ for the current user (see `cargo help install` for mor information).

### How to build xed2json with a custom set of etw provider classes

1. Clone win-etw-event to a new folder
2. Place manifests you want to enable into `win-etw-event-rs/manifests/enabled/`
3. Edit `Cargo.toml` of _xed2json_ to use the customized _win-etw-event_
  - Locate the line for _win-etw-event_
  - Change the dependency location to the local path: `win-etw-event = { path = "../win-etw-event-rs" }`
4. Build like normal: `cargo build`
