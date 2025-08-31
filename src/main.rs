use std::{
    fs,
    path::{Path, PathBuf},
    io::{self, Write, Seek, Read},
};
use walkdir::WalkDir;
use zip::write::FileOptions;
use sha2::{Sha256, Digest};
use serde::{Serialize, Deserialize};
use std::env;

#[derive(Serialize, Deserialize, Debug)]
struct FileEntry {
    src: String,
    dest: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct LinkEntry {
    src: String,
    dest: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct Manifest {
    id: String,
    name: String,
    version: String,
    files: Vec<FileEntry>,
    links: Option<Vec<LinkEntry>>,
    rollback_on_failure: bool,
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    io::copy(&mut f, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn pack_kpak(manifest_path: &str, payload_dir: &str, output: &str) -> anyhow::Result<()> {
    let manifest_data = fs::read_to_string(manifest_path)?;
    let mut manifest: Manifest = serde_json::from_str(&manifest_data)?;

    // compute file hashes
    let mut hashes = serde_json::Map::new();
    for entry in WalkDir::new(payload_dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let path = entry.path();
            let hash = sha256_file(path)?;
            let rel_path = path.strip_prefix(payload_dir)?.to_str().unwrap().replace("\\","/");
            hashes.insert(rel_path, serde_json::Value::String(hash));
        }
    }

    let mut manifest_json = serde_json::to_value(&manifest)?;
    manifest_json["hashes"] = serde_json::Value::Object(hashes);

    // create zip
    let file = fs::File::create(output)?;
    let mut zip = zip::ZipWriter::new(file);

    zip.start_file("manifest.json", FileOptions::default())?;
    zip.write_all(serde_json::to_string_pretty(&manifest_json)?.as_bytes())?;

    for entry in WalkDir::new(payload_dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let path = entry.path();
            let rel_path = format!("payload/{}", path.strip_prefix(payload_dir)?.to_str().unwrap().replace("\\","/"));
            zip.start_file(&rel_path, FileOptions::default())?;
            let mut f = fs::File::open(path)?;
            io::copy(&mut f, &mut zip)?;
        }
    }

    zip.finish()?;
    println!("Created {}", output);
    Ok(())
}

// Atomic copy with .new extension
fn atomic_copy(src: &Path, dest: &Path) -> io::Result<()> {
    let temp = dest.with_extension("new");
    fs::copy(src, &temp)?;
    fs::rename(&temp, dest)?; // atomic swap
    Ok(())
}

// Install files atomically with rollback
fn install_files_atomic(files: &Vec<(PathBuf, PathBuf)>, rollback: bool) -> io::Result<()> {
    let mut backups = vec![];

    for (src, dest) in files {
        if dest.exists() {
            let backup = dest.with_extension("bak");
            fs::rename(dest, &backup)?;
            backups.push((backup, dest.clone()));
        }

        if let Err(e) = atomic_copy(src, dest) {
            if rollback {
                for (b, d) in &backups {
                    let _ = fs::rename(b, d);
                }
            }
            return Err(e);
        }
    }

    // cleanup backups
    for (b, _) in backups {
        let _ = fs::remove_file(b);
    }

    Ok(())
}

// Create a Windows softlink or symlink
#[cfg(windows)]
fn create_softlink(src: &Path, dest: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(src, dest)
}

// Create Windows shortcut (.lnk)
#[cfg(windows)]
fn create_shortcut(name: &str, target: &str) -> io::Result<()> {
    use std::process::Command;
    let desktop = dirs::desktop_dir().unwrap().join(format!("{}.lnk", name));
    Command::new("powershell")
        .args([
            "-Command",
            &format!("$s=(New-Object -COM WScript.Shell).CreateShortcut('{}');$s.TargetPath='{}';$s.Save()", 
                     desktop.to_str().unwrap(), target)
        ])
        .output()?;
    Ok(())
}

fn install_kpak(kpak_path: &str) -> anyhow::Result<()> {
    // Check last byte for unsafe marker
    let metadata = fs::metadata(kpak_path)?;
    if metadata.len() == 0 {
        anyhow::bail!("Empty file");
    }

    let mut f = fs::File::open(kpak_path)?;
    f.seek(std::io::SeekFrom::End(-1))?;
    let mut last_byte = [0u8; 1];
    f.read_exact(&mut last_byte)?;
    if last_byte[0] == 0xA5 {
        println!("Unsafe File Not Saving as .exe");
        return Ok(());
    }

    let staging = env::temp_dir().join("kpak_staging");
    fs::create_dir_all(&staging)?;

    let file = fs::File::open(kpak_path)?;
    let mut archive = zip::ZipArchive::new(file)?;

    for i in 0..archive.len() {
        let mut f = archive.by_index(i)?;
        let out_path = staging.join(f.name());
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut outfile = fs::File::create(&out_path)?;
        io::copy(&mut f, &mut outfile)?;
    }

    // read manifest
    let manifest_path = staging.join("manifest.json");
    let manifest_data = fs::read_to_string(&manifest_path)?;
    let manifest: Manifest = serde_json::from_str(&manifest_data)?;

    // prepare file copy list
    let files: Vec<(PathBuf, PathBuf)> = manifest.files.iter()
        .map(|f| (staging.join(&f.src), PathBuf::from(&f.dest)))
        .collect();

    install_files_atomic(&files, manifest.rollback_on_failure)?;

    // create softlinks / shortcuts
    if let Some(links) = manifest.links {
        for link in links {
            let src = PathBuf::from(&link.src);
            let dest = PathBuf::from(&link.dest);
            let _ = create_softlink(&src, &dest);
            let _ = create_shortcut(&dest.file_stem().unwrap().to_str().unwrap(), src.to_str().unwrap());
        }
    }

    println!("Installed {} v{}", manifest.name, manifest.version);
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        println!("Usage:");
        println!("  {} pack <manifest.json> <payload_dir> <output.kpak>", args[0]);
        println!("  {} install <package.kpak>", args[0]);
        return Ok(());
    }

    match args[1].as_str() {
        "pack" => {
            if args.len() != 5 {
                println!("Usage: {} pack <manifest.json> <payload_dir> <output.kpak>", args[0]);
                return Ok(());
            }
            pack_kpak(&args[2], &args[3], &args[4])?;
        }
        "install" => {
            if args.len() != 3 {
                println!("Usage: {} install <package.kpak>", args[0]);
                return Ok(());
            }
            install_kpak(&args[2])?;
        }
        _ => println!("Unknown command: {}", args[1]),
    }

    Ok(())
}
