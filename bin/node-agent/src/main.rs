use clap::Parser;

fn main() {
    let cli = node_agent::Cli::parse();
    if let Err(err) = node_agent::run(cli) {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
