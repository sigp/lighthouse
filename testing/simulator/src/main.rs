//! This crate provides various simulations that create both beacon nodes and validator clients,
//! each with `v` validators.
//!
//! When a simulation runs, there are checks made to ensure that all components are operating
//! as expected. If any of these checks fail, the simulation will exit immediately.
//!
//! ## Running a simulation
//!
//! Build the simulator for the minimal preset, as CI does:
//!
//! ```text
//! cargo run --release --features spec-minimal --bin simulator basic-sim
//! ```
//!
//! Without `spec-minimal` it runs on the mainnet preset, where each epoch takes 8 times as long.
//!
//! ## Future works
//!
//! Presently all the beacon nodes and validator clients all log to stdout. Additionally, the
//! simulation uses `println` to communicate some info. It might be nice if the nodes logged to
//! easy-to-find files and stdout only contained info from the simulation.
//!
mod basic_sim;
mod checks;
mod cli;
mod fallback_sim;
mod local_network;
mod retry;

use cli::cli_app;
use local_network::LocalNetwork;
use types::Spec;

pub type E = Spec;

fn main() {
    let matches = cli_app().get_matches();
    match matches.subcommand_name() {
        Some("basic-sim") => match basic_sim::run_basic_sim(&matches) {
            Ok(()) => println!("Simulation exited successfully"),
            Err(e) => {
                eprintln!("Simulation exited with error: {}", e);
                std::process::exit(1)
            }
        },
        Some("fallback-sim") => match fallback_sim::run_fallback_sim(&matches) {
            Ok(()) => println!("Simulation exited successfully"),
            Err(e) => {
                eprintln!("Simulation exited with error: {}", e);
                std::process::exit(1)
            }
        },
        _ => {
            eprintln!("Invalid subcommand. Use --help to see available options");
            std::process::exit(1)
        }
    }
}
