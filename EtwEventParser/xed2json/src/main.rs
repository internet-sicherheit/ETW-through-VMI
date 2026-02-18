use log::Level;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    error::Error,
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    process::ExitCode,
};

use chrono::DateTime;

use win_etw_event::modern_event::{types::WinInTypeItem, xed2::XED2Event, ModernEvent};

use clap::{ArgAction, Parser};

#[derive(Parser, Debug)]
#[command()]
struct Args {
    /// Print verbose logging information to stderr
    #[arg(short, action = ArgAction::Count)]
    verbose: u8,
    /// Format JSON pretty
    #[arg(short, long)]
    pretty: bool,
    /// Include data type information for payload entries
    #[arg(long)]
    verbose_payload: bool,
    /// Format as JSONL
    #[arg(long)]
    jsonl: bool,
    /// Interpret timestamps as UNIX timestamp and format as ISO8601/RFC3339
    #[arg(short, long)]
    unix_timestamps: bool,
    /// The xed2 to convert
    #[arg()]
    xed2: Option<String>,
    /// compact json output
    #[arg(short, long)]
    compact: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    match args.verbose {
        0 => simple_logger::init_with_level(Level::Error).unwrap(),
        1 => simple_logger::init_with_level(Level::Warn).unwrap(),
        2 => simple_logger::init_with_level(Level::Info).unwrap(),
        3 => simple_logger::init_with_level(Level::Trace).unwrap(),
        _ => simple_logger::init_with_level(Level::Trace).unwrap(),
    }

    if args.pretty && args.jsonl {
        log::error!("Pretty formatting and JSONL can't be combined");
        return ExitCode::FAILURE;
    }

    let mut xed2: Box<dyn Read> = if let Some(file) = args.xed2 {
        match File::open(file) {
            Ok(f) => Box::new(BufReader::new(f)),
            Err(e) => {
                log::error!("Failed to open XED2 file: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let stdin = std::io::stdin().lock();
        Box::new(stdin)
    };

    let stdout = std::io::stdout().lock();
    let mut stdout = BufWriter::new(stdout);

    if !args.jsonl {
        stdout.write_all("[".as_bytes()).unwrap();
    }

    let mut first_event = true;
    loop {
        let event = XED2Event::parse(&mut xed2);
        let event = match event {
            Ok(evt) => evt,
            Err(e) => match e.kind() {
                win_etw_event::modern_event::ErrorType::Io => {
                    if let Some(io_err) =
                        e.source().and_then(|e| e.downcast_ref::<std::io::Error>())
                    {
                        if io_err.kind() == std::io::ErrorKind::UnexpectedEof {
                            log::info!("EOF received");
                        } else {
                            log::warn!("Error reading event: {io_err}");
                        }
                    }
                    break;
                }
                _ => {
                    log::error!("Failed to parse XED2 event: {e}");
                    log::trace!("Trying to parse next event...");
                    continue;
                }
            },
        };

        let timestamp = if args.unix_timestamps {
            DateTime::from_timestamp_micros(event.header.timestamp as i64)
                .unwrap()
                .to_rfc3339()
        } else {
            event.header.timestamp.to_string()
        };

        let xed2_json = json!({
            "irql": event.header.irql,
            "cpu_id": event.header.cpu_id,
            "process_name": event.process_name,
            "exe_path": event.exe_path_name,
            "process_id": event.header.process_id,
            "parent_process_id": event.header.parent_process_id,
            "thread_id": event.header.thread_id,
            "timestamp": timestamp,
            "written_event_count": event.header.written_event_count,
            "captured_event_count": event.header.captured_event_count,
        });

        let modern_event: Result<ModernEvent, _> = event.try_into();
        let mut json;
        match modern_event {
            Ok(evt) => {
                let mut evt = evt.into_contained_event().unwrap();
                let header = evt.header.clone();
                let provider_name = evt.get_provider_name().to_owned();
                let provider_id = header.provider_id;
                let event_descriptor = &header.event_descriptor;
                let thread_id = header.thread_id;
                let process_id = header.process_id;
                let e_symbol = evt.get_event_symbol().unwrap().to_owned();
                let keywords = evt.get_keywords();

                if args.compact {
                    json = serde_json::json!({
                        "header": {
                        "etw_type": header.header_type,
                        "provider_class_id": provider_id,
                        "provider_class_name": provider_name,
                        "event_type_id": event_descriptor.id,
                        "event_type_version": event_descriptor.version,
                        "event_type_name": e_symbol,
                        "channel": event_descriptor.channel,
                        "level": event_descriptor.level,
                        "opcode": event_descriptor.opcode,
                        "task": event_descriptor.task,
                        "keywords": event_descriptor.keywords,
                        "timestamp": header.time_union
                    },
                    "context": {
                        "thread_id": thread_id,
                        "process_id": process_id
                    },
                    "xed2_info": xed2_json
                    });
                } else {
                    json = json!({
                        "xed2_info": xed2_json,
                        "header": header,
                        "provider": provider_name,
                        "event_symbol": e_symbol,
                        "keywords": keywords,
                    });
                }

                if !first_event {
                    if !args.jsonl {
                        stdout.write_all(",\n".as_bytes()).unwrap();
                    } else {
                        stdout.write_all("\n".as_bytes()).unwrap();
                    }
                } else {
                    first_event = false;
                }
                if let Some(payload) = evt.get_payload_items() {
                    if args.verbose_payload {
                        json.as_object_mut()
                            .unwrap()
                            .insert("payload".to_owned(), json!(payload));
                    } else {
                        json.as_object_mut()
                            .unwrap()
                            .insert("payload".to_owned(), payload_as_json_short(payload));
                    }
                    if args.pretty {
                        serde_json::to_writer_pretty(&mut stdout, &json).unwrap();
                    } else {
                        serde_json::to_writer(&mut stdout, &json).unwrap();
                    }
                } else if args.pretty {
                    serde_json::to_writer_pretty(&mut stdout, &evt.header).unwrap();
                } else {
                    serde_json::to_writer(&mut stdout, &evt.header).unwrap();
                }
                stdout.flush().unwrap();
            }
            Err(e) => {
                log::warn!("Failed to convert XED2 event into modern event: {e}");
                continue;
            }
        }
    }

    if !args.jsonl {
        stdout.write_all("]".as_bytes()).unwrap();
    }

    log::trace!("Exiting gracefully...");
    ExitCode::SUCCESS
}

fn payload_as_json_short(payload: &HashMap<&str, WinInTypeItem>) -> Value {
    let mut map = serde_json::Map::with_capacity(payload.len());
    for (name, data) in payload {
        match data {
            WinInTypeItem::Int8(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::UInt8(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Int16(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::UInt16(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Int32(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::UInt32(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Int64(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::UInt64(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Float(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Double(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Boolean(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::AnsiString(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::UnicodeString(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Binary(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Pointer(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::SizeT(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Guid(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Sid(x) => {
                map.insert(name.to_string(), json!(x));
            }
            WinInTypeItem::Filetime(x) => {
                map.insert(name.to_string(), json!(x.to_datetime()));
            }
            WinInTypeItem::Systemtime(x) => {
                map.insert(name.to_string(), json!(x));
            }
        }
    }
    json!(map)
}
