#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let cli_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if antlane_cli::should_dispatch_gui_args_to_cli(&cli_args) {
        let code = antlane_cli::run_from_gui_exe();
        std::process::exit(code);
    }
    antlane::run();
}
