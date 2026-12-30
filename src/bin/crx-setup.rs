//! Small typed entry point; installation logic stays in the host so native
//! diagnostics and command-line diagnostics use the same implementation.
use std::process::{Command, ExitCode};
fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let mapped: Vec<&str> = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["install"] => vec!["--install"],
        ["install", "--extension-id", id]
            if id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)) =>
        {
            vec!["--install", id]
        }
        ["inspect"] => vec!["--inspect-install"],
        ["verify-package"] => vec!["--verify-package"],
        ["package-status"] => vec!["--inspect-package-install"],
        ["chrome-status"] => vec!["--inspect-chrome-status"],
        ["remove-package"] => vec!["--remove-package"],
        ["doctor", "--packaged", "--json"] => vec!["--doctor-packaged"],
        ["doctor", "--packaged", "--deep", "--json"] => vec!["--doctor-packaged", "--deep"],
        ["doctor"] => vec!["--doctor"],
        ["doctor", "--json"] => vec!["--doctor", "--json"],
        ["doctor", "--deep"] => vec!["--doctor", "--deep"],
        ["doctor", "--deep", "--json"] => vec!["--doctor", "--deep", "--json"],
        ["repair", "--dry-run"] => vec!["--repair-registration", "--dry-run"],
        ["repair", "--action", "native-registration"] => vec!["--repair-registration"],
        ["rollback"] => vec!["--rollback"],
        ["uninstall", "--keep-reports"] => vec!["--uninstall-keep-reports"],
        ["setup-page"] => vec!["--setup-page"],
        ["launch"] => vec!["--launch-setup"],
        _ => {
            eprintln!("Usage: crx-setup package-status | remove-package | install [--extension-id ID] | inspect | verify-package | doctor [--packaged] [--deep] [--json] | repair --dry-run | repair --action native-registration | rollback | uninstall --keep-reports | setup-page | launch");
            return ExitCode::from(2);
        }
    };
    let host = match std::env::current_exe().ok().map(|path| {
        path.with_file_name(if cfg!(windows) {
            "crx-local-host.exe"
        } else {
            "crx-local-host"
        })
    }) {
        Some(path) => path,
        None => return ExitCode::FAILURE,
    };
    match Command::new(host).args(mapped).status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(error) => {
            eprintln!("Cannot start setup engine: {error}");
            ExitCode::FAILURE
        }
    }
}
