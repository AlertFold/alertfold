//! The binary has the pages in it, from `web/dist`. They are built apart, with
//! `bun run build`: without them the rest works, and the pages say what to do.

fn main() {
    // Cargo sees that a folder changes, but not that it appears.
    let dist = "../../web/dist";
    let _ = std::fs::create_dir_all(dist);
    println!("cargo:rerun-if-changed={dist}");
}
