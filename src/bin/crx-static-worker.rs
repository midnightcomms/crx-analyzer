use crx_local_host::{source_view, static_analysis, worker_sandbox};
use serde_json::json;
use std::io::{self, Read, Write};

const MAX_INPUT: u64 = 100 * 1024 * 1024;

fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verify_mode=args.as_slice()==["--verify-crx"];
    let self_test = args.as_slice() == ["--self-test-no-network"];
    let source_mode = args.len() >= 4 && args[0] == "--source";
    let bounded = args.len() == 2 && args[0] == "--bounded-static" && valid_extension_id(&args[1]);
    if !verify_mode && !self_test && !source_mode && !bounded && (args.len() != 1 || !valid_extension_id(&args[0]))
    {
        eprintln!("Expected a Chrome extension ID");
        std::process::exit(2);
    }
    if source_mode
        && (args.len() != 4
            || !valid_extension_id(&args[1])
            || !matches!(args[2].as_str(), "list" | "chunk" | "binary" | "hash"))
    {
        eprintln!("Invalid source viewer arguments");
        std::process::exit(2);
    }
    let containment = if verify_mode || self_test || source_mode || bounded {
        worker_sandbox::lock_down()
    } else {
        worker_sandbox::lock_down_for_analysis()
    };
    if let Err(error) = containment {
        eprintln!("Static worker containment unavailable: {error}");
        std::process::exit(3);
    }
    if self_test {
        let tcp_blocked = std::net::TcpStream::connect("127.0.0.1:9")
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        let udp_blocked = std::net::UdpSocket::bind("127.0.0.1:0")
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        let file_read_blocked = std::fs::read("/etc/passwd")
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        let file_create_blocked = tempfile::tempfile()
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        let child_process_blocked = std::process::Command::new("/bin/true")
            .status()
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        #[cfg(unix)]
        let local_socket_blocked = std::os::unix::net::UnixStream::pair()
            .err()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
        #[cfg(not(unix))]
        let local_socket_blocked = false;
        println!(
            "{}",
            json!({
                "worker_version": env!("CARGO_PKG_VERSION"),
                "tcp_blocked": tcp_blocked,
                "udp_blocked": udp_blocked,
                "local_socket_blocked": local_socket_blocked,
                "file_read_blocked": file_read_blocked,
                "file_create_blocked": file_create_blocked,
                "child_process_blocked": child_process_blocked
            })
        );
        if !tcp_blocked
            || !udp_blocked
            || !local_socket_blocked
            || !file_read_blocked
            || !file_create_blocked
            || !child_process_blocked
        {
            std::process::exit(4);
        }
        return;
    }
    let mut crx = Vec::new();
    if let Err(error) = io::stdin().take(MAX_INPUT + 1).read_to_end(&mut crx) {
        eprintln!("Cannot read CRX input: {error}");
        std::process::exit(5);
    }
    let result = if crx.len() as u64 > MAX_INPUT {
        json!({"ok": false, "error": "CRX exceeds worker input limit"})
    } else if verify_mode {
        use sha2::{Digest,Sha256};
        match crx3::verify(&crx,&crx3::Policy::new().any_of(&[crx3::WEBSTORE_PUBLISHER_KEY_HASH])) {
            Ok(v) if !v.diff=>json!({"ok":true,"source":{"extension_id":v.id,"sha256":format!("{:x}",Sha256::digest(&crx)),"signature_verified":true,"webstore_proof_verified":true}}),
            _=>json!({"ok":false,"error":"Saved CRX signature or Chrome Web Store proof is invalid"})
        }
    } else if source_mode {
        let result = if args[2] == "list" {
            args[3]
                .parse::<usize>()
                .map_err(|_| "Invalid source page offset".to_string())
                .and_then(|offset| source_view::list(&crx, &args[1], offset))
        } else {
            let query: serde_json::Value = match serde_json::from_str(&args[3]) {
                Ok(value) => value,
                Err(_) => json!(null),
            };
            let path = query["path"].as_str().unwrap_or("");
            if args[2] == "hash" {
                source_view::file_hash(&crx, &args[1], path)
            } else {
                match query["offset"].as_u64() {
                    Some(offset) if args[2] == "binary" => source_view::binary_chunk(
                        &crx,
                        &args[1],
                        path,
                        offset,
                        query["image"].as_bool().unwrap_or(false),
                    ),
                    Some(offset) => source_view::chunk(&crx, &args[1], path, offset),
                    None => Err("Invalid source offset".into()),
                }
            }
        };
        match result {
            Ok(source) => json!({"ok":true,"source":source}),
            Err(error) => json!({"ok":false,"error":error}),
        }
    } else {
        let inspected = if bounded {
            static_analysis::analyze_bounded(&crx, &args[1])
        } else {
            static_analysis::analyze(&crx, &args[0])
        };
        match inspected.and_then(|mut report| {
            static_analysis::fit_report_size(&mut report, 850_000)?;
            Ok(report)
        }) {
            Ok(report) => json!({"ok": true, "report": report}),
            Err(error) => json!({"ok": false, "error": error}),
        }
    };
    let serialized = serde_json::to_vec(&result).unwrap_or_default();
    if serialized.len() > 900_000 {
        eprintln!("Static report exceeds native messaging limit");
        std::process::exit(6);
    }
    let _ = io::stdout().write_all(&serialized);
}
