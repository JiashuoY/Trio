//! Checks the declared settings and the seal file, and stamps the program with them,
//! Trio's revision, and the Cargo features.

#[path = "src/configuration.rs"]
mod configuration;

fn main() {
    trio_settings::build::stamp(&configuration::CONFIGURATION, "src/configuration.rs");
}
