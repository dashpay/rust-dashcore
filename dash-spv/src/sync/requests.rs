use std::collections::HashMap;
use std::sync::Arc;

use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::GetCFilters;
use tokio::time::Instant;

use crate::client::config::DEFAULT_MAX_PEERS;
use crate::error::{SyncError, SyncResult};
use crate::network::backoff::RequestBackoff;
use crate::network::ledger::{PeerId, RequestRoute};
use crate::network::{
    MessageType, NetworkManager, Priority, RequestError, RequestFailed, RequestId, RequestKey,
    Requester, SubCap, Subscription, Tag, INITIAL_CAP_BYTES,
};

/// How many requests with replies of `resp_bytes` the default number of new peers carry. A peer
/// below its byte cap is sent one more, so the last request may cross the cap.
pub(super) fn initial_requests(resp_bytes: u64) -> usize {
    INITIAL_CAP_BYTES.div_ceil(resp_bytes) as usize * DEFAULT_MAX_PEERS as usize
}

#[derive(Default)]
pub(super) struct ManagerRequests {
    requester: Option<Requester>,
    live: HashMap<RequestKey, RequestId>,
    retry: HashMap<RequestKey, (Option<PeerId>, Instant)>,
    backoff: RequestBackoff,
}

impl ManagerRequests {
    pub(super) async fn subscribe(
        &mut self,
        network: &Arc<dyn NetworkManager>,
        kinds: &[MessageType],
        cap: SubCap,
    ) -> Subscription {
        #[cfg(feature = "test-utils")]
        let cap = crate::test_utils::SUBSCRIPTION_CAP.try_with(|c| *c).unwrap_or(cap);
        let sub = network.subscribe(kinds, cap).await;
        self.requester = Some(sub.requester());
        sub
    }

    pub(super) fn len(&self) -> usize {
        self.live.len()
    }

    pub(super) fn id(&self, key: &RequestKey) -> Option<RequestId> {
        self.live.get(key).copied()
    }

    pub(super) fn delayed(&self, key: &RequestKey, route: RequestRoute) -> bool {
        self.retry.get(key).is_some_and(|(conn, at)| {
            *at > Instant::now() && (route.peer().is_none() || *conn == route.peer())
        })
    }

    pub(super) fn send(
        &mut self,
        key: RequestKey,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
        route: RequestRoute,
    ) -> SyncResult<Option<RequestId>> {
        self.admit(key, route, |requester, route| match route {
            RequestRoute::Any => requester.request(height, msg, class),
            _ => requester.request_routed(route, height, msg, class),
        })
    }

    pub(super) fn request_filters(
        &mut self,
        request: GetCFilters,
        count: u32,
    ) -> SyncResult<Option<RequestId>> {
        self.admit(RequestKey::CFilters(request.start_height), RequestRoute::Any, |r, route| {
            r.request_filters_routed(route, request, count)
        })
    }

    fn admit(
        &mut self,
        key: RequestKey,
        route: RequestRoute,
        send: impl FnOnce(&Requester, RequestRoute) -> Result<RequestId, RequestError>,
    ) -> SyncResult<Option<RequestId>> {
        if let Some(id) = self.id(&key) {
            return Ok(Some(id));
        }
        if self.delayed(&key, route) {
            return Ok(None);
        }
        let requester = self
            .requester
            .as_ref()
            .ok_or_else(|| SyncError::InvalidState("manager has no subscription".into()))?;
        let route = match (&key, route, self.retry.get(&key)) {
            (
                RequestKey::CfHeaders(_) | RequestKey::CFilters(_) | RequestKey::Block(_),
                RequestRoute::Any,
                Some((Some(peer), _)),
            )
            | (RequestKey::Headers(_), RequestRoute::TipLocator, Some((Some(peer), _))) => {
                RequestRoute::PreferOther(*peer)
            }
            _ => route,
        };
        let result = send(requester, route);
        match result {
            Ok(id) => {
                self.live.insert(key, id);
                Ok(Some(id))
            }
            Err(RequestError::NoCredit) => Ok(None),
            Err(e) => Err(SyncError::Network(e.to_string())),
        }
    }

    pub(super) fn received(&mut self, tag: &Tag, network: &dyn NetworkManager) -> bool {
        network.request_answered(tag.id);
        if self.id(&tag.member) != Some(tag.id) {
            return false;
        }
        self.live.remove(&tag.member);
        true
    }

    pub(super) fn answered(&mut self, tag: &Tag, network: &dyn NetworkManager) {
        if self.received(tag, network) {
            self.retry.remove(&tag.member);
            self.backoff.answered(&tag.member);
        }
    }

    pub(super) fn failed(&mut self, failure: RequestFailed, conn: Option<PeerId>) {
        for (key, _) in failure.failed {
            if self.id(&key) == Some(failure.id) {
                self.live.remove(&key);
                self.retry_after_failure(key, conn);
            }
        }
    }

    pub(super) fn retry_after_failure(&mut self, key: RequestKey, conn: Option<PeerId>) {
        let delay = self.backoff.failed(key.clone());
        self.retry.insert(key, (conn, Instant::now() + delay));
    }

    /// Ends the wait of every failed request, so the next pass asks each again.
    pub(super) fn retry_at_once(&mut self) {
        let now = Instant::now();
        for (_, at) in self.retry.values_mut() {
            *at = now.min(*at);
        }
    }

    /// Drops `key`'s live request, to be asked again at once from a connection other than
    /// `conn` when another can take it.
    pub(super) fn prefer_other(&mut self, key: RequestKey, conn: PeerId) {
        self.cancel_live(&key);
        self.retry.insert(key, (Some(conn), Instant::now()));
    }

    pub(super) fn cancel_live(&mut self, key: &RequestKey) {
        if let (Some(id), Some(requester)) = (self.live.remove(key), &self.requester) {
            requester.cancel(id);
        }
    }

    pub(super) fn cancel(&mut self, key: &RequestKey) {
        self.cancel_live(key);
        self.retry.remove(key);
        self.backoff.answered(key);
    }

    pub(super) fn retain_retries(&mut self, wanted: impl Fn(&RequestKey) -> bool) {
        self.retry.retain(|key, _| {
            let keep = wanted(key);
            if !keep {
                self.backoff.answered(key);
            }
            keep
        });
    }

    pub(super) fn reset(&mut self) {
        if let Some(requester) = &self.requester {
            for (_, id) in self.live.drain() {
                requester.cancel(id);
            }
        }
        self.retry.clear();
        self.backoff = RequestBackoff::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{CFHEADERS_RESP_BYTES, CFILTERS_RESP_BYTES};

    impl ManagerRequests {
        /// Whether `key` has a retry entry, due or not.
        pub(in crate::sync) fn has_retry(&self, key: &RequestKey) -> bool {
            self.retry.contains_key(key)
        }
    }

    #[test]
    fn default_filter_credits_cover_what_new_peers_carry() {
        for (kind, resp_bytes, carried) in [
            (MessageType::CfHeaders, CFHEADERS_RESP_BYTES, 33),
            (MessageType::CFilter, CFILTERS_RESP_BYTES, 9),
        ] {
            assert_eq!(initial_requests(resp_bytes), carried, "{kind:?}");
            assert!(SubCap::for_kind(kind).requests.get() >= carried, "{kind:?}");
        }
    }
}
