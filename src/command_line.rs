use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct CliOptions {
    pub paths: Vec<PathBuf>,
    pub register_context_menu: bool,
    pub unregister_context_menu: bool,
    pub enable_startup: bool,
    pub disable_startup: bool,
    pub headless_scan: bool,
    pub show_help: bool,
}

impl CliOptions {
    pub fn parse_from_env() -> Self {
        Self::parse_args(std::env::args().skip(1))
    }

    pub fn parse_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut opts = Self::default();
        for arg in args {
            let s = arg.as_ref();
            match s {
                "--register-context-menu" => opts.register_context_menu = true,
                "--unregister-context-menu" => opts.unregister_context_menu = true,
                "--enable-startup" => opts.enable_startup = true,
                "--disable-startup" => opts.disable_startup = true,
                "--scan" => opts.headless_scan = true,
                "--help" | "-h" | "/?" => opts.show_help = true,
                _ => {
                    let trimmed = s.trim_matches('"');
                    if !trimmed.is_empty() && !trimmed.starts_with("--") {
                        opts.paths.push(PathBuf::from(trimmed));
                    }
                }
            }
        }
        opts
    }

    pub fn help_text() -> &'static str {
        "LockSmith - Native Windows File Unlocking Utility

USAGE:
    locksmith.exe [OPTIONS] [PATH...]

OPTIONS:
    --scan                      Scan provided paths and print lock status to stdout
    --register-context-menu     Register 'Unlock with LockSmith' in Explorer context menu (HKCU)
    --unregister-context-menu   Remove 'Unlock with LockSmith' from Explorer context menu
    --enable-startup            Enable launch at Windows sign-in (HKCU Run)
    --disable-startup           Remove launch at Windows sign-in
    -h, --help                  Show this help message"
    }
}
