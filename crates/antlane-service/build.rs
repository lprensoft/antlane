fn main() {
    // Statically link the MSVC VC runtime (libvcruntime/libcmt) for release binaries
    // while keeping the OS-provided Universal CRT dynamically linked so shipped
    // antlane-service.exe runs on clean Windows 10/11 machines without VC++ Redistributable.
    // Restrict to the release profile (as recommended by static_vcruntime) so debug/test
    // harnesses use the standard MSVC CRT without debug-profile CRT/antivirus interference.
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
