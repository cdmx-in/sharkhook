//! Packs the third-party notices, which `sharkhook licenses` prints.
use std::{env, fs, io::Write, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=THIRD-PARTY-NOTICES.txt");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("notices.gz");
    let mut gz = flate2::write::GzEncoder::new(fs::File::create(out).unwrap(), flate2::Compression::best());
    gz.write_all(&fs::read("THIRD-PARTY-NOTICES.txt").unwrap()).unwrap();
    gz.finish().unwrap();
}
