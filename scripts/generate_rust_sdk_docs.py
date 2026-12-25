#!/usr/bin/env python3
"""Generate Mintlify MDX reference pages for the Forward Intelligence Rust SDK (`fwdi` / `fwdi-client`)."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)
_SECTION_RE = re.compile(r"^\s*//\s*----\s*(.+?)\s*----\s*$")
_PUB_FN_RE = re.compile(r"^\s*pub\s+(async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
_PUB_TYPE_RE = re.compile(r"^\s*pub\s+(struct|enum|const|type)\s+([A-Za-z_][A-Za-z0-9_]*)")


def _escape_mdx(text: str) -> str:
    """Escape bare angle brackets and braces outside inline code spans for MDX safety."""
    parts = re.split(r"(`[^`]*`)", text)
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
        else:
            escaped = (
                part.replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("{", "&#123;")
                .replace("}", "&#125;")
            )
            out.append(escaped)
    return "".join(out)


def _extract_version(repo_root: Path) -> str:
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    match = _VERSION_RE.search(cargo_toml)
    return match.group(1) if match else "0.0.0"


def _collect_signature(lines: list[str], start: int) -> tuple[str, int]:
    """Collect a Rust function/type header up to its opening `{` or `;`."""
    buf: list[str] = []
    idx = start
    while idx < len(lines):
        raw = lines[idx].strip()
        if "{" in raw:
            before = raw.split("{", 1)[0].strip()
            if before:
                buf.append(before)
            break
        if raw.endswith(";"):
            buf.append(raw[:-1].strip())
            break
        buf.append(raw)
        idx += 1
    sig = re.sub(r"\s+", " ", " ".join(buf)).strip()
    sig = sig.replace("( ", "(").replace(" )", ")")
    return sig, idx


def _parse_impl_methods(path: Path, default_section: str) -> list[tuple[str, list[dict[str, str]]]]:
    """Extract `pub [async] fn` methods grouped by section comments from a Rust file."""
    lines = path.read_text(encoding="utf-8").splitlines()
    sections: list[tuple[str, list[dict[str, str]]]] = []
    current_section = default_section
    current_methods: list[dict[str, str]] = []
    doc_buf: list[str] = []
    in_impl = False
    brace_depth = 0

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()

        sec_match = _SECTION_RE.match(stripped)
        if sec_match and in_impl:
            if current_methods:
                sections.append((current_section, current_methods))
                current_methods = []
            current_section = sec_match.group(1).strip()
            doc_buf = []
            idx += 1
            continue

        if stripped.startswith("impl ForwardClient"):
            in_impl = True
            brace_depth = line.count("{") - line.count("}")
            doc_buf = []
            idx += 1
            continue

        if in_impl:
            if stripped.startswith("///"):
                doc_buf.append(stripped[3:].strip())
                idx += 1
                continue
            if stripped.startswith("#["):
                idx += 1
                continue
            if brace_depth == 1:
                fn_match = _PUB_FN_RE.match(line)
                if fn_match:
                    sig, end_idx = _collect_signature(lines, idx)
                    current_methods.append(
                        {
                            "name": fn_match.group(2),
                            "signature": sig,
                            "doc": " ".join(doc_buf).strip(),
                        }
                    )
                    doc_buf = []
                    for scan in range(idx, end_idx + 1):
                        brace_depth += lines[scan].count("{") - lines[scan].count("}")
                    idx = end_idx + 1
                    continue
            if stripped and not stripped.startswith("//"):
                doc_buf = []
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                in_impl = False
        idx += 1

    if current_methods:
        sections.append((current_section, current_methods))
    return sections


def _parse_top_level_items(path: Path) -> list[dict[str, str]]:
    """Extract public top-level structs, enums, consts, functions, and type aliases."""
    lines = path.read_text(encoding="utf-8").splitlines()
    items: list[dict[str, str]] = []
    doc_buf: list[str] = []
    brace_depth = 0
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if brace_depth == 0:
            if stripped.startswith("///"):
                doc_buf.append(stripped[3:].strip())
                idx += 1
                continue
            if stripped.startswith("#["):
                idx += 1
                continue
            type_match = _PUB_TYPE_RE.match(line)
            fn_match = _PUB_FN_RE.match(line)
            if type_match or fn_match:
                kind = type_match.group(1) if type_match else "fn"
                name = type_match.group(2) if type_match else fn_match.group(2)  # type: ignore[union-attr]
                sig, end_idx = _collect_signature(lines, idx)
                items.append(
                    {
                        "kind": kind,
                        "name": name,
                        "signature": sig,
                        "doc": " ".join(doc_buf).strip(),
                    }
                )
                doc_buf = []
                for scan in range(idx, end_idx + 1):
                    brace_depth += lines[scan].count("{") - lines[scan].count("}")
                idx = end_idx + 1
                continue
            if stripped and not stripped.startswith("//"):
                doc_buf = []
        brace_depth += line.count("{") - line.count("}")
        if brace_depth < 0:
            brace_depth = 0
        idx += 1
    return items


def generate_rust_sdk_docs(repo_root: Path, out_dir: Path) -> list[Path]:
    """Generate Mintlify MDX files for the Rust SDK into `out_dir`."""
    version = _extract_version(repo_root)
    client_src = repo_root / "crates" / "fwdi-client" / "src"
    fwdi_src = repo_root / "crates" / "fwdi" / "src"

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    # 1. Collect all ForwardClient methods across lib.rs + resources/*.rs
    method_files = [
        (client_src / "lib.rs", "Core, Inference & Deployments"),
        (client_src / "resources" / "identity.rs", "Identity, Keys, Usage & Audit"),
        (client_src / "resources" / "ai.rs", "Files, Batches, Agent Factory, Training & Evals"),
        (client_src / "resources" / "infra.rs", "Clusters, Sandboxes, Volumes, Compute & Apps"),
    ]
    all_sections: list[tuple[str, list[dict[str, str]]]] = []
    for path, default_sec in method_files:
        if path.is_file():
            all_sections.extend(_parse_impl_methods(path, default_sec))

    total_methods = sum(len(ms) for _, ms in all_sections)

    # 2. Overview page
    overview_lines = [
        "---",
        'title: "Rust SDK Overview"',
        f'description: "Async Rust client libraries (fwdi and fwdi-client v{version}) built on reqwest and rustls."',
        "---",
        "",
        f"`fwdi` and `fwdi-client` (`v{version}`) provide an async Rust SDK with zero C/OpenSSL dependencies (`reqwest` + `rustls-tls`), audience-separated authentication, canonical `ForwardApiError` parsing, automatic `Retry-After` backoff, `Idempotency-Key` preservation, and native SSE streaming.",
        "",
        "## Install",
        "",
        "```bash",
        "cargo add fwdi fwdi-client tokio --features tokio/rt-multi-thread,tokio/macros",
        "```",
        "",
        "## Quickstart",
        "",
        "```rust",
        "use fwdi::{AuthMode, ForwardClient, ForwardClientConfig, list_models};",
        "",
        "#[tokio::main]",
        "async fn main() -> Result<(), Box<dyn std::error::Error>> {",
        "    let client = ForwardClient::new(ForwardClientConfig {",
        '        auth: AuthMode::ApiKey(std::env::var("FWDI_API_KEY")?),',
        "        ..Default::default()",
        "    })?;",
        "",
        "    let models = list_models(&client).await?;",
        '    println!("Visible models: {}", models.len());',
        "    Ok(())",
        "}",
        "```",
        "",
        "## Crates & Coverage",
        "",
        "| Crate | Role | Key Exports |",
        "| :--- | :--- | :--- |",
        "| `fwdi` | Top-level ergonomic facade | Re-exports `fwdi-client` plus typed `Model` and `list_models(&client)` |",
        f"| `fwdi-client` | Core async HTTP client | `ForwardClient` ({total_methods} public methods), `AuthMode`, `ForwardApiError`, `ChatCompletionStream` |",
        "| `fwdi-cli` | Single-binary native CLI | `fwdi` binary (`brew install fwdi-ai/tap/fwdi`) |",
        "",
        "## Reference Pages",
        "",
        '<CardGroup cols={2}>',
        '  <Card title="ForwardClient Reference" icon="code" href="/sdk/rust/client">',
        f"    All {total_methods} public methods across inference, deployments, clusters, sandboxes, training, evals, and identity.",
        "  </Card>",
        '  <Card title="Auth, Streaming & Errors" icon="shield-halved" href="/sdk/rust/auth-and-errors">',
        "    AuthMode variants, OAuth 2.1 PKCE, keyless OIDC, SSE streaming types, and ForwardApiError.",
        "  </Card>",
        "</CardGroup>",
        "",
    ]
    overview_path = out_dir / "overview.mdx"
    overview_path.write_text("\n".join(overview_lines), encoding="utf-8")
    written.append(overview_path)

    # 3. Client methods page
    client_lines = [
        "---",
        'title: "ForwardClient (Rust)"',
        f'description: "Auto-generated method reference for fwdi_client::ForwardClient (v{version})."',
        "---",
        "",
        f"Generated directly from `crates/fwdi-client/src` (`v{version}`). Every method honors canonical host separation (`api.fwdi.ai` vs `bff.fwdi.ai` vs `auth.fwdi.ai`), `X-Request-Id` correlation, and bounded `Retry-After` retries.",
        "",
    ]
    for sec_title, methods in all_sections:
        client_lines.append(f"## {_escape_mdx(sec_title)}")
        client_lines.append("")
        for m in methods:
            client_lines.append(f"### `{m['name']}`")
            client_lines.append("")
            client_lines.append("```rust")
            client_lines.append(m["signature"])
            client_lines.append("```")
            if m["doc"]:
                client_lines.append("")
                client_lines.append(_escape_mdx(m["doc"]))
            client_lines.append("")
    client_path = out_dir / "client.mdx"
    client_path.write_text("\n".join(client_lines), encoding="utf-8")
    written.append(client_path)

    # 4. Auth, Errors, Streaming & Top-Level Types page
    auth_lines = [
        "---",
        'title: "Auth, Streaming & Errors (Rust)"',
        f'description: "Authentication modes, SSE streaming primitives, request structs, and error contracts in fwdi-client v{version}."',
        "---",
        "",
        f"Generated directly from `crates/fwdi-client/src` and `crates/fwdi/src` (`v{version}`).",
        "",
    ]
    module_specs = [
        ("Top-Level Facade (`fwdi`)", fwdi_src / "lib.rs"),
        ("Configuration & Core Types (`fwdi_client`)", client_src / "lib.rs"),
        ("Authentication & OAuth 2.1 PKCE (`fwdi_client::auth`)", client_src / "auth.rs"),
        ("Errors & Exit Codes (`fwdi_client::error`)", client_src / "error.rs"),
        ("SSE Streaming (`fwdi_client::streaming`)", client_src / "streaming.rs"),
        ("Typed Request Structs (`fwdi_client::resources::types`)", client_src / "resources" / "types.rs"),
    ]
    for heading, path in module_specs:
        if not path.is_file():
            continue
        items = _parse_top_level_items(path)
        if not items:
            continue
        auth_lines.append(f"## {heading}")
        auth_lines.append("")
        auth_lines.append("| Kind | Symbol | Signature |")
        auth_lines.append("| :--- | :--- | :--- |")
        for item in items:
            sig_clean = item["signature"].replace("|", "\\|")
            auth_lines.append(f"| `{item['kind']}` | `{item['name']}` | `{sig_clean}` |")
        auth_lines.append("")

    auth_path = out_dir / "auth-and-errors.mdx"
    auth_path.write_text("\n".join(auth_lines), encoding="utf-8")
    written.append(auth_path)
    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Mintlify MDX docs for the Rust SDK.")
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for generated Rust SDK .mdx files (e.g. ../fwdi-docs/sdk/rust).",
    )
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    written = generate_rust_sdk_docs(repo_root, args.out)
    for path in written:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
