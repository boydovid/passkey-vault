// Build script: embed the application icon (and version info) into the Windows
// executable so Explorer, the taskbar, and Alt+Tab show the Passkey Vault icon.
//
// winres drives the Windows SDK resource compiler (rc.exe), auto-discovered via
// the registry, and emits the `cargo:rustc-link-*` directives that link the
// compiled .res into the final binary. Version info (FileVersion, ProductName,
// FileDescription) is populated automatically from Cargo.toml.
fn main() {
    // Only Windows executables carry a Win32 resource section.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/app-icon.ico");
    res.compile().expect("failed to compile Windows resources (is the Windows SDK installed?)");
}
