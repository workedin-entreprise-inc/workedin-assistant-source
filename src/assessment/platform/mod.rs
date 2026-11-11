// Platform layer for the assessment engine. Centralizes the brittle OS calls so
// collectors stay declarative and testable. V1 implements Windows; other targets
// compile (collectors return Unsupported) but do nothing.

#[cfg(windows)]
pub mod win;

/// Is the current process elevated (admin)? Collectors needing elevation degrade
/// to Partial/Unsupported when false.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        crate::platform::is_elevated(None).unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}
