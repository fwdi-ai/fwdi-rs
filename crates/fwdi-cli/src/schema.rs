use crate::commands::Cli;
use clap::{Arg, Command, CommandFactory};
use serde_json::{Value, json};

fn serialize_arg(arg: &Arg) -> Value {
    let default_values: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    let possible_values: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_string())
        .collect();
    let value_names: Vec<String> = arg
        .get_value_names()
        .unwrap_or_default()
        .iter()
        .map(|v| v.to_string())
        .collect();

    json!({
        "id": arg.get_id().as_str(),
        "long": arg.get_long(),
        "short": arg.get_short().map(|c| c.to_string()),
        "positional": arg.is_positional(),
        "required": arg.is_required_set(),
        "global": arg.is_global_set(),
        "env": arg.get_env().map(|e| e.to_string_lossy().into_owned()),
        "defaultValues": default_values,
        "possibleValues": possible_values,
        "valueNames": value_names,
        "help": arg.get_help().map(|h| h.to_string()),
    })
}

fn serialize_command(cmd: &Command, path: &[String]) -> Value {
    let args: Vec<Value> = cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
        .filter(|a| path.is_empty() || !a.is_global_set())
        .map(serialize_arg)
        .collect();

    let mut subcommands: Vec<Value> = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let mut child_path = path.to_vec();
        child_path.push(sub.get_name().to_string());
        subcommands.push(serialize_command(sub, &child_path));
    }

    let aliases: Vec<String> = cmd.get_all_aliases().map(ToString::to_string).collect();

    json!({
        "name": cmd.get_name(),
        "path": path,
        "aliases": aliases,
        "about": cmd.get_about().map(|a| a.to_string()),
        "args": args,
        "subcommands": subcommands,
    })
}

/// Export the complete public `clap` command tree as deterministic JSON for docs generation.
pub fn export_cli_schema() -> Value {
    let root = Cli::command();
    let serialized = serialize_command(&root, &[]);
    json!({
        "schemaVersion": 1,
        "runtime": "rust",
        "version": env!("CARGO_PKG_VERSION"),
        "binary": root.get_name(),
        "about": root.get_about().map(|a| a.to_string()),
        "globalArgs": serialized.get("args").cloned().unwrap_or_else(|| json!([])),
        "commands": serialized.get("subcommands").cloned().unwrap_or_else(|| json!([])),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_schema_exports_public_commands_and_hides_internal_exporter() {
        let doc = export_cli_schema();
        assert_eq!(doc["runtime"], "rust");
        let commands = doc["commands"].as_array().expect("commands array");
        let names: Vec<&str> = commands.iter().filter_map(|c| c["name"].as_str()).collect();
        assert!(names.contains(&"auth"));
        assert!(names.contains(&"clusters"));
        assert!(names.contains(&"compute"));
        assert!(names.contains(&"scheduler"));
        assert!(names.contains(&"inference"));
        assert!(names.contains(&"image"));
        assert!(names.contains(&"service-accounts"));
        assert!(!names.contains(&"_cli-schema"));
    }
}
