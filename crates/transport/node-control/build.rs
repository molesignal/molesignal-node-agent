// Compiles the vendored NodeControl proto with protox (pure Rust: no
// protoc needed on build hosts or in the release container).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../proto");
    let file = root.join("molesignal/node/control/v1/node_control.proto");
    println!("cargo:rerun-if-changed={}", file.display());
    let fds = protox::compile([&file], [&root])?;
    tonic_build::configure()
        // The server half backs the in-process test control plane.
        .build_server(true)
        .build_client(true)
        .compile_fds(fds)?;
    Ok(())
}
