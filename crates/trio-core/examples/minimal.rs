//! A minimal application: one module plugged into Trio, served on loopback.
//!
//! Run with `cargo run --example minimal`, then open
//! <http://127.0.0.1:8080/api/v1/modules> or <http://127.0.0.1:8080/api/v1/greetings>.

use axum::{Router, routing::get};
use trio_core::{App, Module, Status};

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let router = App::new()
        .module(
            GREETINGS,
            Router::new().route("/", get(|| async { "hello" })),
        )
        .build()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}
