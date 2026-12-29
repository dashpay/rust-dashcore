use super::RequestKey;
use std::{collections::HashMap, time::Duration};

#[derive(Default)]
pub(crate) struct RequestBackoff(HashMap<RequestKey, u64>);

impl RequestBackoff {
    pub(crate) fn failed(&mut self, key: RequestKey) -> Duration {
        let seconds = self.0.entry(key).or_default();
        *seconds = (*seconds * 2).clamp(1, 30);
        Duration::from_secs(*seconds)
    }

    pub(crate) fn answered(&mut self, key: &RequestKey) {
        self.0.remove(key);
    }
}
