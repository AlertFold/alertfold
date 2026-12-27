//! The binary has the pages in it, from `pages`. They are built apart, with
//! `bun run build` in `web`: without them the rest works, and the pages say what to do.

fn main() {
    // Cargo sees that a folder changes, but not that it appears.
    let dist = "pages";
    let _ = std::fs::create_dir_all(dist);
    println!("cargo:rerun-if-changed={dist}");
}
