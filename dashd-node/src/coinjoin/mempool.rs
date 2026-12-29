//! The server's mempool (D17): MP1a's pool for admission and prioritisation, Core's
//! `CCoinsViewMemPool` over the pool and V's tip coins, and LK1b's InstantSend locks.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use dash_coinjoin::collateral::{MAX_RAW_TX_FEE, MempoolAccept};
use dash_coinjoin::inouts::{CoinView, ViewCoin};
use dash_consensus::Tx;
use dash_consensus::coins::Coin;
use dash_consensus::script::{DirectVerifier, SigVerifier};
use dash_primitives::{OutPoint, Transaction, TxHash, TxOut};
use dashd_chainstate::chain::{ActorReply, ChainHandle, WaitError};
use dashd_chainstate::sigcache::ScriptCaches;
use dashd_coinjoin::env::{Answer, AsyncMempool, Mempool, Pending, Unavailable, Wanted};
use dashd_locks::chainlock::reads::Abort;
use dashd_locks::is::manager::IsManager;
use dashd_mempool::accept::view::{MEMPOOL_HEIGHT, pool_coin};
use dashd_mempool::api::{MempoolHandle, TurnStart};
use dashd_mempool::types::{MempoolAcceptResult, MempoolAcceptResultType};
use dashd_store::KvEngine;
use dashd_store::flatfile::FlatFs;

use crate::instantsend::read_thrown;
use crate::locks::signers::uncaught_abort;
use crate::rpc::CoinsRead;
use crate::steps::ChainSteps;

/// The node's pool, V (for the tip's coins), the script caches the pool's admissions use and the
/// InstantSend manager.
struct Parts {
    pool: Arc<dyn MempoolHandle>,
    v: ChainHandle,
    coins: CoinsRead,
    caches: Option<Arc<ScriptCaches>>,
    is: Option<Arc<IsManager>>,
    abandoned: Abandoned,
    /// The scheduler's uncaught throw: it ends the node.
    uncaught: Option<Abort>,
}

/// The most test-accepts nobody waits for any more when another one is asked for.
const MAX_ABANDONED: usize = 8;

/// Test-accepts the pool still owes an answer whose caller is gone (its peer disconnected).
type Abandoned = Arc<Mutex<VecDeque<ActorReply<Option<MempoolAcceptResult>>>>>;

/// A test-accept in the pool's queue. Dropped unanswered, it goes to [`Abandoned`].
struct Asked {
    answer: Option<ActorReply<Option<MempoolAcceptResult>>>,
    abandoned: Abandoned,
}

impl Future for Asked {
    type Output = Result<Option<MempoolAcceptResult>, WaitError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let answer = self.answer.as_mut().expect("polled after its answer");
        let result = ready!(Pin::new(answer).poll(cx));
        self.answer = None;
        Poll::Ready(result)
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(answer) = self.answer.take() {
            lock(&self.abandoned).push_back(answer);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One of [`MAX_ABANDONED`] or more unanswered test-accepts nobody waits for.
fn overdue(abandoned: &Abandoned) -> Option<Asked> {
    let mut list = lock(abandoned);
    list.retain(|answer| answer.try_recv().is_none());
    let answer = (list.len() >= MAX_ABANDONED).then(|| list.pop_front()).flatten();
    answer.map(|answer| Asked {
        answer: Some(answer),
        abandoned: Arc::clone(abandoned),
    })
}

/// The server's [`Mempool`] over the node's pool. Its [`AsyncMempool`] is what the server's
/// message continuation awaits; the blocking calls are for threads that may wait on V. Without a
/// pool (the default) every admission and test-accept is refused and no coin is found.
#[derive(Clone, Default)]
pub struct NodeMempool(Option<Arc<Parts>>);

impl NodeMempool {
    pub fn new(
        pool: Arc<dyn MempoolHandle>,
        v: ChainHandle,
        coins: CoinsRead,
        caches: Option<Arc<ScriptCaches>>,
        is: Option<Arc<IsManager>>,
        uncaught: Option<Abort>,
    ) -> Self {
        Self(Some(Arc::new(Parts {
            pool,
            v,
            coins,
            caches,
            is,
            abandoned: Arc::default(),
            uncaught,
        })))
    }

    /// Over `steps`' pool, tip coins and InstantSend manager and `v`, once step 7 loaded them.
    pub(crate) fn of<E: KvEngine + 'static, F: FlatFs>(
        steps: &ChainSteps<E, F>,
        v: &ChainHandle,
    ) -> Option<Self> {
        let (pool, coins) = (steps.mempool()?, steps.coins_cell()?);
        Some(Self::new(
            pool.caller_catches(),
            v.clone(),
            crate::rpc::coins_read(Arc::clone(coins)),
            steps.script_caches().cloned(),
            steps.instantsend().map(|is| Arc::clone(&is.manager)),
            Some(uncaught_abort(steps.latch()?, Arc::clone(steps.abort()) as _)),
        ))
    }
}

/// The base fee of a valid test-accept or admission, `None` for a refusal, or the pool's
/// [`Unavailable`] answer with its text, thrown for a failed InstantSend read.
fn base_fee(result: Result<MempoolAcceptResult, WaitError>) -> Answer<Option<i64>> {
    let Ok(result) = result else {
        return Ok(None);
    };
    match result.result_type {
        MempoolAcceptResultType::Valid => Ok(result.base_fee),
        MempoolAcceptResultType::Unavailable => Err(Unavailable::new(result.reason, false)),
        MempoolAcceptResultType::DbError => Err(Unavailable::new(result.reason, true)),
        _ => Ok(None),
    }
}

fn view_coin(coin: Coin) -> ViewCoin {
    ViewCoin {
        out: TxOut::from_duffs(coin.value(), coin.script_pubkey().to_vec().into()),
        in_mempool: coin.height() == MEMPOOL_HEIGHT,
    }
}

/// `reply` mapped by `f`, `None` when V or the pool dropped it.
fn mapped<T: Send + 'static, U>(
    reply: ActorReply<T>,
    f: impl FnOnce(T) -> U + Send + 'static,
) -> Pending<U> {
    Box::pin(async move { reply.await.ok().map(f) })
}

impl NodeMempool {
    /// `CTxMemPool::isSpent`.
    pub(super) fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.0.as_ref().is_some_and(|parts| parts.pool.read(|r| r.spender_of(outpoint).is_some()))
    }
}

/// `CCoinsViewMemPool::GetCoin` of each outpoint on V: the pool's answer, then the tip's coin. A
/// spent or unreadable coin is missing.
// Core: txmempool.cpp:1954-1975; coinjoin/coinjoin.cpp:478-483
fn coins_on_v(
    pool: &dyn MempoolHandle,
    coins: &CoinsRead,
    outpoints: &[OutPoint],
) -> Vec<Option<ViewCoin>> {
    let pooled: Vec<Option<Option<Coin>>> =
        pool.read(|r| outpoints.iter().map(|o| pool_coin(r, o)).collect());
    outpoints
        .iter()
        .zip(pooled)
        .map(|(o, pooled)| {
            pooled
                .unwrap_or_else(|| coins(o).ok().and_then(|(coin, _)| coin))
                .filter(|coin| !coin.is_spent())
                .map(view_coin)
        })
        .collect()
}

/// A test-accept of `tx` once `first` ran in its turn. Past [`MAX_ABANDONED`] the caller waits for
/// one of them before it asks, so peers that disconnect while V is busy cannot fill the pool's
/// queue. The caller must be a thread that may wait on V. `None` when the node stopped,
/// `Some(None)` when `first` ended the turn.
// Core: coinjoin/coinjoin.cpp:477, :498
async fn test_accept_after(
    pool: Arc<dyn MempoolHandle>,
    abandoned: Abandoned,
    tx: Transaction,
    first: TurnStart,
) -> Option<Option<Answer<Option<i64>>>> {
    while let Some(one) = overdue(&abandoned) {
        let _ = one.await;
    }
    let answer = Some(pool.test_accept_after(Arc::new(Tx::new(tx)), first));
    let asked = Asked {
        answer,
        abandoned,
    };
    asked.await.ok().map(|result| result.map(|result| base_fee(Ok(result))))
}

impl Parts {
    fn coins(&self, outpoints: Vec<OutPoint>) -> ActorReply<Vec<Option<ViewCoin>>> {
        let (pool, coins) = (Arc::clone(&self.pool), Arc::clone(&self.coins));
        self.v.query(move |_| coins_on_v(&*pool, &coins, &outpoints))
    }
}

impl MempoolAccept for NodeMempool {
    /// An [`Unavailable`] answer is a refusal here; the server reads
    /// [`Mempool::checked_test_accept`].
    // Core: coinjoin/coinjoin.cpp:444
    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        self.checked_test_accept(tx).unwrap_or(None)
    }
}

impl CoinView for NodeMempool {
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        self.0.as_ref()?.coins(vec![*outpoint]).recv().ok()?.pop().flatten()
    }

    /// An [`Unavailable`] answer is "not locked" here; the server reads
    /// [`Mempool::checked_instantsend_locked`].
    fn is_instantsend_locked(&self, txid: &TxHash) -> bool {
        self.checked_instantsend_locked(txid).unwrap_or(false)
    }
}

impl Mempool for NodeMempool {
    /// An [`Unavailable`] answer is a refusal here; the server reads
    /// [`Mempool::checked_submit`].
    // Core: coinjoin/coinjoin.cpp:455
    fn submit(&mut self, tx: &Transaction) -> bool {
        self.checked_submit(tx).unwrap_or(false)
    }

    fn checked_test_accept(&self, tx: &Transaction) -> Answer<Option<i64>> {
        let Some(parts) = &self.0 else {
            return Ok(None);
        };
        base_fee(parts.pool.test_accept(Arc::new(Tx::new(tx.clone())), false))
    }

    fn checked_submit(&mut self, tx: &Transaction) -> Answer<bool> {
        let Some(parts) = &self.0 else {
            return Ok(false);
        };
        Ok(base_fee(parts.pool.accept(Arc::new(Tx::new(tx.clone())), false))?.is_some())
    }

    // Core: coinjoin/server.cpp:481; net_processing.cpp:3716
    fn prioritise(&mut self, txid: &TxHash, fee_delta: i64) {
        if let Some(parts) = &self.0 {
            parts.pool.prioritise(txid, fee_delta);
        }
    }

    /// `IsLocked`, false without the manager; a failed read is its `dbwrapper_error`, thrown.
    // Core: coinjoin/coinjoin.cpp:483; v24.0.6 src/instantsend/instantsend.cpp:400-407
    fn checked_instantsend_locked(&self, txid: &TxHash) -> Answer<bool> {
        let Some(is) = self.0.as_ref().and_then(|parts| parts.is.as_ref()) else {
            return Ok(false);
        };
        is.is_locked(txid).map_err(|e| Unavailable::new(read_thrown(&e).what, true))
    }

    fn sig_verifier(&self) -> &dyn SigVerifier {
        match self.0.as_ref().and_then(|parts| parts.caches.as_ref()) {
            Some(caches) => &caches.sig,
            None => &DirectVerifier,
        }
    }

    // Core: v24.0.6 src/coinjoin/server.cpp:1366-1368; src/util/thread.cpp:16-25
    fn uncaught(&self, what: &Unavailable) {
        if let Some(uncaught) = self.0.as_ref().and_then(|parts| parts.uncaught.as_ref()) {
            uncaught(&what.what);
        }
    }

    fn awaitable(&self) -> Option<Arc<dyn AsyncMempool>> {
        Some(Arc::new(self.clone()))
    }
}

impl AsyncMempool for NodeMempool {
    fn coins(&self, outpoints: Vec<OutPoint>) -> Pending<Vec<Option<ViewCoin>>> {
        match &self.0 {
            Some(parts) => mapped(parts.coins(outpoints), |coins| coins),
            None => Box::pin(std::future::ready(Some(vec![None; outpoints.len()]))),
        }
    }

    /// Read when asked, outside the server's lock: a store read, not a V command.
    fn instantsend_locked(&self, txids: Vec<TxHash>) -> Pending<Answer<Vec<bool>>> {
        let locked = txids.iter().map(|txid| self.checked_instantsend_locked(txid)).collect();
        Box::pin(std::future::ready(Some(locked)))
    }

    fn test_accept(&self, tx: Transaction) -> Pending<Answer<Option<i64>>> {
        let Some(parts) = &self.0 else {
            return Box::pin(std::future::ready(Some(Ok(None))));
        };
        let (pool, abandoned) = (Arc::clone(&parts.pool), Arc::clone(&parts.abandoned));
        Box::pin(async move { test_accept_after(pool, abandoned, tx, Box::new(|| true)).await? })
    }

    fn coins_then_test_accept(
        &self,
        outpoints: Vec<OutPoint>,
        tx: Transaction,
        wanted: Wanted,
    ) -> Pending<(Vec<Option<ViewCoin>>, Option<Answer<Option<i64>>>)> {
        let Some(parts) = &self.0 else {
            let coins = vec![None; outpoints.len()];
            let fee = wanted(&coins).then_some(Ok(None));
            return Box::pin(std::future::ready(Some((coins, fee))));
        };
        let (pool, abandoned) = (Arc::clone(&parts.pool), Arc::clone(&parts.abandoned));
        let seen = Arc::new(Mutex::new(None));
        let first: TurnStart = {
            let (pool, coins, seen) =
                (Arc::clone(&pool), Arc::clone(&parts.coins), Arc::clone(&seen));
            Box::new(move || {
                let coins = coins_on_v(&*pool, &coins, &outpoints);
                let wanted = wanted(&coins);
                *lock(&seen) = Some(coins);
                wanted
            })
        };
        Box::pin(async move {
            let fee = test_accept_after(pool, abandoned, tx, first).await?;
            let coins = lock(&seen).take()?;
            Some((coins, fee))
        })
    }

    fn submit_if_sane_fee(&self, tx: Transaction) -> Pending<Answer<bool>> {
        match &self.0 {
            Some(parts) => {
                let taken = parts.pool.accept_capped_async(Arc::new(Tx::new(tx)), MAX_RAW_TX_FEE);
                mapped(taken, |r| Ok(base_fee(Ok(r))?.is_some_and(|fee| fee <= MAX_RAW_TX_FEE)))
            }
            None => Box::pin(std::future::ready(Some(Ok(false)))),
        }
    }

    /// Posted: it applies ahead of every admission asked for after it.
    fn prioritise(&self, txid: TxHash, fee_delta: i64) -> Pending<()> {
        if let Some(parts) = &self.0 {
            parts.pool.post_prioritise(&txid, fee_delta);
        }
        Box::pin(std::future::ready(Some(())))
    }
}
