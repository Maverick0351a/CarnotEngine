//! `play-foxhound.exe`: `scripts\play-foxhound.ps1` as a program Steam will take.
//!
//! Steam's "Add a Non-Steam Game" browser lists `.exe` files only, so the script launcher
//! cannot be picked there, and a game started outside Steam gets neither Steam's overlay nor
//! Steam Input. Steam Input is what a Stadia controller needs: over Bluetooth it is a generic
//! HID pad, not XInput, and Steam Input is what turns it into the virtual Xbox pad the title
//! reads (`XInputGetState`, crates\victory-hle\src\modules\gameinput.rs).
//!
//! So this program is the script with a program's name: it starts Windows PowerShell with the
//! `play-foxhound.ps1` beside it and hands on every argument it was given, which makes Steam's
//! launch options the script's own options:
//!
//!     -Exe "D:\Games\MyDump\game_scarlett_master.exe"
//!
//! A first argument that is not a switch is taken as the title's path and gets `-Exe` put in
//! front of it, so the launch options can be just that path. Started with no argument at all
//! (a double click), the arguments are read from `play-args.txt` beside this program, one
//! argument a line (`#` comments and blank lines skipped).
//!
//! It waits for the script and for the game the script starts, and returns the script's exit
//! code: Steam counts the game as running, and keeps Steam Input on it, for as long as this
//! program lives.
//!
//! Built by `scripts\build-steam-launcher.cmd` (rustc, no crates, no cargo).

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The launcher this program stands in for, looked for beside the program.
const SCRIPT: &str = "play-foxhound.ps1";

/// Where the arguments are read from when none are given on the command line.
const ARGS_FILE: &str = "play-args.txt";

fn main() -> ExitCode {
    let Some(here) = std::env::current_exe()
        .ok()
        .and_then(|program| program.parent().map(Path::to_path_buf))
    else {
        return fail("Cannot tell which folder this program is in.");
    };
    let script = here.join(SCRIPT);
    if !script.is_file() {
        return fail(&format!(
            "No {SCRIPT} beside this program ({}).",
            here.display()
        ));
    }
    let args = match given_args() {
        Ok(args) => args,
        Err(message) => return fail(&message),
    };
    let args = script_args(args);
    if args.is_empty() {
        return fail(&usage(&here));
    }

    let powershell = powershell();
    println!("Starting {SCRIPT} with {}", powershell.display());
    println!("  arguments: {}", args.join(" "));
    let status = Command::new(&powershell)
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .args(&args)
        // The script finds the repository from its own folder; this makes a relative path in
        // the arguments mean the same thing whoever starts the program.
        .current_dir(&here)
        .status();
    match status {
        // The script's own code: a failed start stays a failed start for Steam.
        Ok(status) => ExitCode::from(u8::try_from(status.code().unwrap_or(1)).unwrap_or(1)),
        Err(e) => fail(&format!("Windows PowerShell could not be started: {e}")),
    }
}

/// The arguments from the command line, else from `play-args.txt` beside this program.
fn given_args() -> Result<Vec<String>, String> {
    let given: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if !given.is_empty() {
        return Ok(given);
    }
    let file = std::env::current_exe()
        .ok()
        .and_then(|program| program.parent().map(|here| here.join(ARGS_FILE)))
        .ok_or("Cannot tell which folder this program is in.")?;
    read_args_file(&file).map_err(|e| format!("{}: {e}", file.display()))
}

/// The lines of `path`, one argument each: blank lines and lines starting with `#` are left
/// out. A file that is not there is no arguments at all.
fn read_args_file(path: &Path) -> std::io::Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    Ok(std::fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

/// The script's arguments: a first one that is not a switch is the title's path and gets
/// `-Exe` in front of it (`play-foxhound.exe "D:\Games\MyDump\game_scarlett_master.exe"`), so
/// Steam's launch options can be just the path.
fn script_args(given: Vec<String>) -> Vec<String> {
    let mut args = given;
    if args.first().is_some_and(|first| !first.starts_with('-')) {
        args.insert(0, "-Exe".to_owned());
    }
    args
}

/// Where Windows PowerShell is: its own folder, which no `powershell.exe` of another program
/// beside this one can stand in for; else whatever `powershell.exe` the PATH finds.
fn powershell() -> PathBuf {
    let system = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let windows_powershell = system
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if windows_powershell.is_file() {
        windows_powershell
    } else {
        PathBuf::from("powershell.exe")
    }
}

/// What to put into Steam's launch options for this game, or into `play-args.txt`.
fn usage(here: &Path) -> String {
    [
        "No arguments: the script needs the title's executable.".to_owned(),
        String::new(),
        "Put this line into Steam's launch options for this game (right-click the game,".to_owned(),
        "Properties, Launch Options):".to_owned(),
        String::new(),
        r#"    "D:\Games\MyDump\game_scarlett_master.exe""#.to_owned(),
        String::new(),
        format!(
            "or write it into {} beside this program.",
            here.join(ARGS_FILE).display()
        ),
        "The script's own options work too (-FrameGen, -SeriesS, -Dlss balanced, -Fps 60, ...);"
            .to_owned(),
        format!(
            "what each is for is at the top of {}.",
            here.join(SCRIPT).display()
        ),
    ]
    .join("\n")
}

/// A message for a start that cannot go on, and, when a window was started by hand rather
/// than by Steam, that window kept open to read it.
fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    hold_window();
    ExitCode::from(2)
}

/// After a failure in a window of its own (a double click): the text stays until a key is
/// pressed. Steam starts the game without a terminal, so nothing waits there.
fn hold_window() {
    if std::io::stdin().is_terminal() {
        print!("Press Enter to close this window.");
        let _ = std::io::stdout().flush();
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path alone is the title; a switch is already the script's own.
    #[test]
    fn a_first_path_is_the_title() {
        let title = r"D:\Games\MyDump\game_scarlett_master.exe".to_owned();
        assert_eq!(
            script_args(vec![title.clone()]),
            vec!["-Exe".to_owned(), title.clone()]
        );
        assert_eq!(
            script_args(vec![title.clone(), "-FrameGen".to_owned()]),
            vec!["-Exe".to_owned(), title.clone(), "-FrameGen".to_owned()]
        );
        let given = vec![
            "-Exe".to_owned(),
            title,
            "-Dlss".to_owned(),
            "balanced".to_owned(),
        ];
        assert_eq!(script_args(given.clone()), given);
        assert_eq!(script_args(Vec::new()), Vec::<String>::new());
    }

    /// One argument a line; `#` and blank lines are not arguments, and no file is no arguments.
    #[test]
    fn the_arguments_file_is_one_argument_a_line() {
        let path = std::env::temp_dir().join(format!("play-args-test-{}.txt", std::process::id()));
        std::fs::write(&path, "# the title via Steam\r\n\r\n  -Exe  \r\nD:\\Games\\MyDump\\game_scarlett_master.exe\r\n-FrameGen\r\n")
            .unwrap();
        let args = read_args_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            args,
            vec![
                "-Exe",
                r"D:\Games\MyDump\game_scarlett_master.exe",
                "-FrameGen"
            ]
        );
        assert!(read_args_file(&path).unwrap().is_empty());
    }

    /// The script is the one beside the program.
    #[test]
    fn the_script_is_beside_the_program() {
        let here = std::env::current_dir().unwrap();
        assert_eq!(here.join(SCRIPT).file_name().unwrap(), "play-foxhound.ps1");
        assert!(powershell().is_absolute());
    }
}
