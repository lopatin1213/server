use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let helper = manifest_dir.join("src").join("fcm_helper.py");

    println!("cargo:rerun-if-changed={}", helper.display());

    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let target_dir = env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("target"));

    // fcm.rs ищет fcm_helper.py в каталоге исполняемого файла.
    let out_dir = target_dir.join(&profile);
    if helper.exists() {
        let dest = out_dir.join("fcm_helper.py");
        if fs::copy(&helper, &dest).is_ok() {
            println!("cargo:warning=fcm_helper.py скопирован в {}", out_dir.display());
        }
    }

    // Для кросс-сборки каталог может отличаться (target/<triple>/<profile>).
    if let Ok(target) = env::var("TARGET") {
        let triple_dir = target_dir.join(target).join(&profile);
        if triple_dir.exists() && helper.exists() {
            let _ = fs::copy(&helper, triple_dir.join("fcm_helper.py"));
        }
    }
}
