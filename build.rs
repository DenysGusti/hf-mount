fn main() {
    #[cfg(all(windows, feature = "winfsp"))]
    winfsp::build::winfsp_link_delayload();
}
