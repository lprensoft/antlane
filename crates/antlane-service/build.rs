fn main() {
    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=../../src-tauri/icons/icon.ico");
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../../src-tauri/icons/icon.ico")
            .set("ProductName", "Antlane")
            .set(
                "FileDescription",
                "Antlane Background Proxy & Kill Switch Service",
            )
            .set("CompanyName", "lprensoft")
            .set("LegalCopyright", "Copyright (c) 2026 lprensoft")
            .set("OriginalFilename", "antlane-service.exe")
            .set("InternalName", "antlane-service");
        if let Err(err) = res.compile() {
            panic!("failed to compile Windows resource for antlane-service: {err}");
        }
    }
}
