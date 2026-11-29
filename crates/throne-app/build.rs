fn main() {
    // The texts are English: 1.4.5's translations are deferred, so `@tr` shows its source text.
    slint_build::compile("ui/main.slint").expect("compile Slint UI");
    // Throne.exe's icon and version resource (1.4.5's Throne.rc), built for Windows targets only.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("icons/Throne.ico")
            .set("ProductName", "Throne")
            .set("FileDescription", "Throne")
            .set("OriginalFilename", "Throne.exe")
            .set("InternalName", "Throne");
        if let Err(e) = res.compile() {
            // Without the resource compiler the program still builds, only without its icon.
            println!("cargo:warning=no Windows resource: {e}");
        }
    }
}
