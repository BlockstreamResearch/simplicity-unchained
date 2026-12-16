//! Command-line client of Simplicity Unchained, a thin layer over the SDK. Every command
//! works on Bitcoin and Liquid and prints JSON.

mod commands;
mod wallet;

use clap::Parser;

fn main() -> std::process::ExitCode {
    match commands::run(commands::Cli::parse()) {
        Ok(output) => {
            match output.as_str() {
                // A program, meant for a file.
                Some(text) => print!("{text}"),
                None => println!("{output:#}"),
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Error: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
