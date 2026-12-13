fn main() {
    println!(
        "ironwall-server {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        ironwall_shared::PROTOCOL_VERSION
    );
}
