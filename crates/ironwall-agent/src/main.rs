fn main() {
    println!(
        "ironwall-agent {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        ironwall_shared::PROTOCOL_VERSION
    );
}
