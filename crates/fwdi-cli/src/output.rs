use clap::ValueEnum;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Json,
    Jsonl,
    Table,
    Text,
    Yaml,
}

/// Filter top-level keys of an object (or objects inside primary collection arrays) when `--fields` is supplied.
pub fn project_fields(value: &Value, fields: Option<&str>) -> Value {
    let Some(raw) = fields.map(str::trim).filter(|s| !s.is_empty()) else {
        return value.clone();
    };
    let wanted: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if wanted.is_empty() {
        return value.clone();
    }
    let filter_obj = |map: &serde_json::Map<String, Value>| -> Value {
        let mut out = serde_json::Map::new();
        for key in &wanted {
            if let Some(v) = map.get(*key) {
                out.insert((*key).to_string(), v.clone());
            }
        }
        Value::Object(out)
    };
    match value {
        Value::Object(map) => {
            if wanted.iter().any(|k| map.contains_key(*k)) {
                return filter_obj(map);
            }
            for key in PREFERRED_ARRAY_KEYS {
                if let Some(Value::Array(items)) = map.get(*key)
                    && items.iter().all(Value::is_object)
                {
                    let projected: Vec<Value> = items
                        .iter()
                        .filter_map(Value::as_object)
                        .map(filter_obj)
                        .collect();
                    let mut wrapper = serde_json::Map::new();
                    wrapper.insert((*key).to_string(), Value::Array(projected));
                    return Value::Object(wrapper);
                }
            }
            filter_obj(map)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::Object(map) => filter_obj(map),
                    other => other.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Format a JSON value according to the selected CLI `--output` format.
pub fn format_value(value: &Value, format: OutputFormat) -> String {
    match format {
        OutputFormat::Json => serde_json::to_string_pretty(value).unwrap_or_default(),
        OutputFormat::Jsonl => format_jsonl(value),
        OutputFormat::Table => format_table(value),
        OutputFormat::Text => format_text(value),
        OutputFormat::Yaml => format_yaml(value),
    }
}

fn format_jsonl(value: &Value) -> String {
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| serde_json::to_string(item).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => {
            for key in PREFERRED_ARRAY_KEYS {
                if let Some(Value::Array(items)) = map.get(*key) {
                    return items
                        .iter()
                        .map(|item| serde_json::to_string(item).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("\n");
                }
            }
            serde_json::to_string(value).unwrap_or_default()
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn format_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{k}: {}", stringify_cell(v)))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Array(items) => items
            .iter()
            .map(stringify_cell)
            .collect::<Vec<_>>()
            .join("\n"),
        other => stringify_cell(other),
    }
}

const PREFERRED_ARRAY_KEYS: &[&str] = &[
    "deployments",
    "data",
    "items",
    "runs",
    "clusters",
    "sandboxes",
    "jobs",
    "datasets",
    "volumes",
    "allocations",
    "skus",
    "templates",
    "apps",
    "approvals",
    "keys",
    "service_accounts",
    "serviceAccounts",
    "credentials",
    "rules",
    "federation_rules",
    "federationRules",
    "probes",
    "profiles",
    "events",
    "checkpoints",
    "batches",
    "files",
    "alerts",
    "entries",
    "leaderboard",
    "results",
    "checks",
    "baselines",
    "addons",
    "sinks",
    "faults",
    "incidents",
    "mounts",
    "links",
    "delegations",
    "reservations",
    "windows",
    "images",
    "bases",
    "builds",
];

fn format_table(value: &Value) -> String {
    match value {
        Value::Array(items) => format_rows_table(items),
        Value::Object(map) => {
            for key in PREFERRED_ARRAY_KEYS {
                if let Some(Value::Array(items)) = map.get(*key) {
                    if items.is_empty() {
                        return format!("(no {key})");
                    }
                    if items.iter().all(Value::is_object) {
                        return format_rows_table(items);
                    }
                }
            }
            format_kv_table(map)
        }
        other => stringify_cell(other),
    }
}

fn format_kv_table(map: &serde_json::Map<String, Value>) -> String {
    if map.is_empty() {
        return "(empty)".to_string();
    }
    let mut rows: Vec<(String, String)> = Vec::with_capacity(map.len());
    for (k, v) in map {
        rows.push((k.clone(), stringify_cell(v)));
    }
    let key_width = rows
        .iter()
        .map(|(k, _)| k.len())
        .max()
        .unwrap_or(3)
        .max("KEY".len());
    let val_width = rows
        .iter()
        .map(|(_, v)| v.len())
        .max()
        .unwrap_or(5)
        .max("VALUE".len());

    let mut lines = Vec::with_capacity(rows.len() + 2);
    lines.push(format!("{:<key_width$}  {:<val_width$}", "KEY", "VALUE"));
    lines.push(format!(
        "{}  {}",
        "-".repeat(key_width),
        "-".repeat(val_width)
    ));
    for (k, v) in rows {
        lines.push(format!("{k:<key_width$}  {v}"));
    }
    lines.join("\n")
}

fn format_rows_table(items: &[Value]) -> String {
    if items.is_empty() {
        return "(empty)".to_string();
    }
    if !items.iter().all(Value::is_object) {
        return items
            .iter()
            .map(stringify_cell)
            .collect::<Vec<_>>()
            .join("\n");
    }

    let mut columns: Vec<String> = Vec::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            for key in obj.keys() {
                if !columns.contains(key) {
                    columns.push(key.clone());
                }
            }
        }
    }
    if columns.is_empty() {
        return "(empty)".to_string();
    }

    let headers: Vec<String> = columns.iter().map(|c| c.to_ascii_uppercase()).collect();
    let mut widths: Vec<usize> = headers.iter().map(String::len).collect();
    let mut matrix: Vec<Vec<String>> = Vec::with_capacity(items.len());

    for item in items {
        let obj = item.as_object();
        let mut row = Vec::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let cell = obj
                .and_then(|m| m.get(col))
                .map(stringify_cell)
                .unwrap_or_else(|| "-".to_string());
            if cell.len() > widths[idx] {
                widths[idx] = cell.len();
            }
            row.push(cell);
        }
        matrix.push(row);
    }

    let mut out = Vec::with_capacity(matrix.len() + 2);
    out.push(join_padded_row(&headers, &widths));
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push(sep.join("  "));
    for row in matrix {
        out.push(join_padded_row(&row, &widths));
    }
    out.join("\n")
}

fn join_padded_row(cells: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    for (idx, (cell, width)) in cells.iter().zip(widths.iter()).enumerate() {
        if idx > 0 {
            line.push_str("  ");
        }
        if idx + 1 == cells.len() {
            line.push_str(cell);
        } else {
            line.push_str(&format!("{cell:<width$}"));
        }
    }
    line
}

fn stringify_cell(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => truncate_cell(s.replace(['\r', '\n'], " "), 72),
        Value::Array(arr) => {
            if arr.is_empty() {
                "[]".to_string()
            } else if arr.iter().all(|x| !x.is_object() && !x.is_array()) {
                let joined = arr
                    .iter()
                    .map(stringify_cell)
                    .collect::<Vec<_>>()
                    .join(", ");
                truncate_cell(joined, 72)
            } else {
                format!("[{} items]", arr.len())
            }
        }
        Value::Object(obj) => {
            if obj.is_empty() {
                "{}".to_string()
            } else {
                let compact = serde_json::to_string(v).unwrap_or_else(|_| "{...}".to_string());
                truncate_cell(compact, 72)
            }
        }
    }
}

fn truncate_cell(s: String, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s;
    }
    let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{prefix}...")
}

fn format_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    out.trim_end_matches('\n').to_string()
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match value {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        Value::String(s) => {
            write_yaml_string(s, indent, out);
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in arr {
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        let mut first = true;
                        for (k, v) in map {
                            if first {
                                out.push_str(&format!("{pad}- {}:", format_yaml_key(k)));
                                first = false;
                            } else {
                                out.push_str(&format!("{pad}  {}:", format_yaml_key(k)));
                            }
                            write_yaml_field_value(v, indent + 2, out);
                        }
                    }
                    Value::Array(nested) if !nested.is_empty() => {
                        out.push_str(&format!("{pad}-\n"));
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str(&format!("{pad}- "));
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (k, v) in map {
                out.push_str(&format!("{pad}{}:", format_yaml_key(k)));
                write_yaml_field_value(v, indent, out);
            }
        }
    }
}

fn write_yaml_field_value(value: &Value, parent_indent: usize, out: &mut String) {
    match value {
        Value::Object(m) if !m.is_empty() => {
            out.push('\n');
            write_yaml_value(value, parent_indent + 2, out);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push('\n');
            write_yaml_value(value, parent_indent + 2, out);
        }
        _ => {
            out.push(' ');
            write_yaml_value(value, parent_indent + 2, out);
        }
    }
}

fn format_yaml_key(key: &str) -> String {
    if needs_yaml_quotes(key) {
        serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""))
    } else {
        key.to_string()
    }
}

fn write_yaml_string(s: &str, indent: usize, out: &mut String) {
    if s.contains('\n') {
        out.push_str("|\n");
        let pad = " ".repeat(indent);
        for line in s.split('\n') {
            out.push_str(&pad);
            out.push_str(line);
            out.push('\n');
        }
    } else if needs_yaml_quotes(s) {
        out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")));
        out.push('\n');
    } else {
        out.push_str(s);
        out.push('\n');
    }
}

fn needs_yaml_quotes(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.trim() != s {
        return true;
    }
    let lc = s.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
    ) {
        return true;
    }
    if s.parse::<f64>().is_ok() {
        return true;
    }
    let first = s.chars().next().unwrap_or(' ');
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) {
        return true;
    }
    s.contains(": ") || s.contains(" #") || s.ends_with(':') || s.chars().any(char::is_control)
}
