//! Reads Windows event logs (.evtx) in the browser, on top of the `evtx` crate.
//! A module of its own, so that only a reader who opens such a file downloads it.

use evtx::{EvtxParser, ParserSettings};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct EventLog {
    ndjson: String,
    /// Records in the file
    pub records: u32,
    /// Records left out because they are damaged
    pub unreadable: u32,
}

#[wasm_bindgen]
impl EventLog {
    /// One event per line, in the shape of its XML: `{"Event": {"System": {…}, "EventData": {…}}}`
    #[wasm_bindgen(getter)]
    pub fn ndjson(&self) -> String {
        self.ndjson.clone()
    }
}

pub fn read(bytes: Vec<u8>) -> Result<EventLog, String> {
    let mut parser = EvtxParser::from_buffer(bytes)
        .map_err(|e| e.to_string())?
        .with_configuration(ParserSettings::default().indent(false));
    let mut log = EventLog { ndjson: String::new(), records: 0, unreadable: 0 };
    for record in parser.records_json_value() {
        log.records += 1;
        match record {
            Ok(record) => {
                log.ndjson.push_str(&record.data.to_string());
                log.ndjson.push('\n');
            }
            Err(_) => log.unreadable += 1,
        }
    }
    Ok(log)
}

#[wasm_bindgen]
pub fn parse(bytes: Vec<u8>) -> Result<EventLog, JsError> {
    read(bytes).map_err(|e| JsError::new(&e))
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn refuses_other_files() {
        assert!(read(b"[{\"EventID\": 1}]".to_vec()).is_err());
        assert!(read(Vec::new()).is_err());
    }

    #[test]
    fn refuses_a_cut_header() {
        assert!(read(b"ElfFile\0\x01\x02".to_vec()).is_err());
    }
}
