// See ../more.py. Prints [[writer, value name, text], ...].
use serde_json::{json, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let values: serde_json::Map<String, Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut outputs: Vec<[String; 3]> = Vec::new();
    for (name, value) in &values {
        let document = json!({"a": 1, "k": {"in": [{"p": value, "q": 2}]}, "z": 3});
        let text = document.to_string();
        for (writer, text) in [
            ("serde_json, pretty", serde_json::to_string_pretty(&document).unwrap()),
            ("serde_json twice", Value::String(text.clone()).to_string()),
            ("serde_json", text),
            ("serde_yaml", serde_yaml::to_string(&document).unwrap()),
            ("rust {:?}", format!("{document:?}")),
            ("rust {:#?}", format!("{document:#?}")),
        ] {
            outputs.push([writer.to_string(), name.clone(), text]);
        }
    }
    print!("{}", serde_json::to_string(&outputs).unwrap());
}
