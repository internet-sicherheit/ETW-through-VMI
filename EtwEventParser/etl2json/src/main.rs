use log::Level;
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, Write},
    process::ExitCode,
};

use win_etl::*;
use win_etw_event::modern_event::ModernEvent;
use win_etw_event::EtwEvent;

use clap::Parser;

#[derive(Parser, Debug)]
#[command()]
struct Args {
    /// Print verbose logging information
    #[arg(short)]
    verbose: bool,
    /// Format JSON pretty
    #[arg(short, long)]
    pretty: bool,
    /// The ETL to convert
    #[arg()]
    etl: String,
    /// The filename to write to (write to stdout if none)
    #[arg()]
    json: Option<String>,
    /// compact json output
    #[arg(short, long)]
    compact: bool,
    /// Order by timestamp (stores all elements in memory for ordering)
    #[arg(short, long)]
    ordered: bool,
    /// retrieve TraceLogfileHeader information only
    #[arg(short, long)]
    trace_logfile_header_only: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    if args.json.is_some() || args.trace_logfile_header_only {
        if args.verbose || args.trace_logfile_header_only {
            simple_logger::init_with_level(Level::Info).unwrap();
        } else {
            simple_logger::init_with_level(Level::Warn).unwrap();
        }
    }

    let mut etl = match File::open(&args.etl) {
        Ok(f) => Etl::from_buf(BufReader::new(f)).unwrap(),
        Err(e) => {
            eprintln!("Failed to open ETL: {e}");
            return ExitCode::FAILURE;
        }
    };

    log::info!("TraceLogfileHeader: {:#?}", &etl.header);

    if args.trace_logfile_header_only {
        return ExitCode::SUCCESS;
    }

    // let mut json_file = BufWriter::new(File::create(args.json).unwrap());

    let mut json_file: Box<dyn Write> = if let Some(name) = &args.json {
        let f = match File::create(name) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("Failed to create json file: {e}");
                return ExitCode::FAILURE;
            }
        };
        Box::new(BufWriter::new(f))
    } else {
        let stdout = std::io::stdout().lock();
        Box::new(BufWriter::new(stdout))
    };
    if args.ordered {
        order_then_serialize(&mut etl, &mut json_file, &args);
    } else {
        serialize_in_place(&mut etl, &mut json_file, &args);
    }
    ExitCode::SUCCESS
}

fn serialize_in_place<F: Read + Seek>(etl: &mut Etl<F>, json_file: &mut dyn Write, args: &Args) {
    let start_time = std::time::Instant::now();
    json_file.write_all("[".as_bytes()).unwrap();

    let mut event_counter = 0;
    let chunk_descriptors = etl.chunks().unwrap();
    log::info!("Found {} chunks", chunk_descriptors.len());
    let mut first = true;
    for chunk in chunk_descriptors {
        for event in etl.load_events(&chunk).unwrap().into_iter() {
            event_counter += 1;
            if let EtwEvent::ModernEvent(e) = event {
                serialize_event(
                    e,
                    json_file,
                    args,
                    etl.timestamp_scale,
                    etl.timestamp_base,
                    first,
                );
                first = false;
            } else {
                log::warn!("Encountered non modern event");
            }
        }
        json_file.flush().unwrap();
    }
    json_file.write_all("]".as_bytes()).unwrap();

    log::info!("Processed {event_counter} events!");
    log::info!("Took {}ms", start_time.elapsed().as_millis());
}

fn order_then_serialize<F: Read + Seek>(etl: &mut Etl<F>, json_file: &mut dyn Write, args: &Args) {
    let start_time = std::time::Instant::now();

    let chunk_descriptors = etl.chunks().unwrap();
    log::info!("Found {} chunks", chunk_descriptors.len());
    let mut events = Vec::new();
    for chunk in chunk_descriptors {
        for event in etl.load_events(&chunk).unwrap().into_iter() {
            if let EtwEvent::ModernEvent(e) = event {
                events.push(e);
            } else {
                log::warn!("Encountered non modern event");
            }
        }
        json_file.flush().unwrap();
    }

    let sort_start_time = std::time::Instant::now();
    events.sort_by_cached_key(|e| {
        e.header
            .timestamp
            .clone()
            .to_filetime(etl.timestamp_scale, etl.timestamp_base)
            .to_datetime()
    });
    log::info!("sorting took {}ms", sort_start_time.elapsed().as_millis());

    json_file.write_all("[".as_bytes()).unwrap();

    let mut event_counter = 0;
    let mut first = true;
    for e in events {
        event_counter += 1;
        serialize_event(
            e,
            json_file,
            args,
            etl.timestamp_scale,
            etl.timestamp_base,
            first,
        );
        first = false;
    }
    json_file.write_all("]".as_bytes()).unwrap();
    json_file.flush().unwrap();

    log::info!("Processed {event_counter} events!");
    log::info!("Took {}ms", start_time.elapsed().as_millis());
}

fn serialize_event(
    e: ModernEvent,
    json_file: &mut dyn Write,
    args: &Args,
    timestamp_scale: f64,
    timestamp_base: u64,
    first: bool,
) {
    let mut e = if let Some(e) = e.into_contained_event() {
        e
    } else {
        log::warn!("Event with unknown provider class found, skipping it!");
        return;
    };
    e.header
        .timestamp
        .to_filetime(timestamp_scale, timestamp_base);

    let header = e.header.clone();
    let keywords = e.get_keywords();
    let provider_name = e.get_provider_name().to_owned();
    let provider_id = header.provider_id;
    let event_descriptor = &header.event_descriptor;
    let thread_id = header.thread_id;
    let process_id = header.process_id;
    let e_symbol = e.get_event_symbol().unwrap_or("").to_owned();
    if e.get_event_symbol().is_none() {
        log::warn!(
            "Event Symbol for id {} from {} could not be resolved.",
            e.header.event_descriptor.id,
            &provider_name
        );
    }
    let mut json = serde_json::json!(null);
    if let Some(payload) = e.get_payload_items() {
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
                "timestamp": header.timestamp
            },
            "context": {
                "thread_id": thread_id,
                "process_id": process_id,
                "id":  header.activity_id,
            },
            "payload": payload
            });
        } else {
            if let Some(payload) = e.get_payload_items() {
                json = serde_json::json!({
                "header": header,
                "provider": provider_name,
                "event_symbol": e_symbol,
                "payload": payload,
                "keywords": keywords,
                });
            }
        }

        if !first {
            json_file.write_all(",\n".as_bytes()).unwrap(); // Add comma only after the first entry
        }

        if args.pretty {
            serde_json::to_writer_pretty(json_file, &json).unwrap();
        } else {
            serde_json::to_writer(json_file, &json).unwrap();
        }
    } else {
        if !first {
            json_file.write_all(",\n".as_bytes()).unwrap();
        }

        if args.pretty {
            serde_json::to_writer_pretty(json_file, &e.header).unwrap();
        } else {
            serde_json::to_writer(json_file, &e.header).unwrap();
        }
    }
}
