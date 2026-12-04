fn main() {
    // Embed the app icon and version info in the Windows executable.
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/icon.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "QuantumGate");
        res.set(
            "FileDescription",
            "QuantumGate - post-quantum secure camera sharing",
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not embed Windows icon: {e}");
        }
    }
}
