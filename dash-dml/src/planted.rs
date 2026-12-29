//! Planted bugs (feature `planted-bugs`, test builds only; O2b §7). A test arms one on the
//! [`PlantedBuild`] it passes to the build. There is no process-wide flag, and without the
//! feature this module does not exist.

/// The plants armed for one build. The caller that drives the build holds it; the build only
/// reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlantedBuild {
    /// P4a: apply this block's new registrations in txid order instead of block order.
    p4a: bool,
}

impl PlantedBuild {
    /// No plant armed.
    pub const fn unarmed() -> Self {
        Self {
            p4a: false,
        }
    }

    /// Arm P4a for every build that reads this value.
    pub fn arm_p4a(&mut self) {
        self.p4a = true;
    }

    /// Whether P4a is armed.
    pub const fn p4a(self) -> bool {
        self.p4a
    }
}
