//! Binary entrypoint for the `intuitor` MCP stdio server.

use std::process::ExitCode;

use clap::Parser;
use intuitor::configuration::{Cli, Configuration, initialize_logging};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cfg = match Configuration::load_from_cli(cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("intuitor startup error: {err}");
            return ExitCode::FAILURE;
        },
    };
    if let Err(err) =
        initialize_logging(cfg.log_level, cfg.log_file.as_deref())
    {
        eprintln!("intuitor logging initialization error: {err}");
        return ExitCode::FAILURE;
    }

    #[cfg(feature = "runtime")]
    {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("intuitor runtime initialization error: {err}");
                return ExitCode::FAILURE;
            },
        };
        if let Err(err) = rt.block_on(intuitor::mcp::serve_stdio(cfg)) {
            eprintln!("intuitor server error: {err}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }

    #[cfg(not(feature = "runtime"))]
    {
        let _ = cfg;
        eprintln!(
            "intuitor binary was built with --no-default-features (runtime \
             feature disabled); rebuild with default features to run the PTY \
             MCP server"
        );
        ExitCode::FAILURE
    }
}
