fn main() {
    // 1.4.5's zh_CN and ru_RU translations (scripts/translations/gen.py), matched by the English text.
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("translations")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/main.slint", config).expect("compile Slint UI");
    println!("cargo:rerun-if-changed=translations");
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
