fn main() {
    println!("cargo:rerun-if-env-changed=PROFILE");
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        static_vcruntime::metabuild();
    }

    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=../../src-tauri/icons/icon.ico");
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../../src-tauri/icons/icon.ico")
            .set("ProductName", "Antlane")
            .set("FileDescription", "Antlane CLI Runner")
            .set("CompanyName", "lprensoft")
            .set("LegalCopyright", "Copyright (c) 2026 lprensoft")
            .set("OriginalFilename", "antlane.com")
            .set("InternalName", "antlane-cli");
        if let Err(err) = res.compile() {
            panic!("failed to compile Windows resource for antlane-cli: {err}");
        }
    }
}
