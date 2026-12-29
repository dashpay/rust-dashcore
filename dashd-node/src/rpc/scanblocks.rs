// SPDX-License-Identifier: MIT

//! `scanblocks`' chain and filter index reads.

use dash_chain::{BlockId, ChainReader};
use dash_primitives::BlockHash;
use dashd_indexes::{
    Ancestry, BlockRef as IndexBlock, FilterIndexReader as _, FilterQuery, FilterType,
};
use dashd_rpc::blockchain::{FilterScan, ScanBlock, ScanBounds};

use super::{ChainSlot, index_read_rpc};

impl FilterScan for ChainSlot {
    fn scan_bounds(&self, start: Option<i32>, stop: Option<i32>) -> Option<ScanBounds> {
        let chain = self.slot().as_ref()?.chain.clone();
        let bounds = chain.query(move |q| {
            let reader = q.chain.reader();
            let at = |height: i32| {
                let id = q.chain.ancestor_private(u32::try_from(height).ok()?)?;
                reader.entry(id).map(|e| ScanBlock {
                    height: e.height,
                    hash: e.hash,
                })
            };
            let (tip, _) = q.chain.private_tip()?;
            Some((at(start.unwrap_or(0)), at(stop.unwrap_or(i32::try_from(tip.height).ok()?))))
        });
        bounds.recv().ok().flatten()
    }

    fn scan_walk(
        &self,
        from: ScanBlock,
        limit: u32,
        stop: ScanBlock,
    ) -> (ScanBlock, Option<ScanBlock>) {
        let ended = (from, None);
        let Some(chain) = self.slot().as_ref().map(|w| w.chain.clone()) else {
            return ended;
        };
        let walk = chain.query(move |q| {
            let reader = q.chain.reader();
            let at = |height| {
                let e = reader.entry(q.chain.ancestor_private(height)?)?;
                Some(ScanBlock {
                    height,
                    hash: e.hash,
                })
            };
            if from == stop || at(from.height) != Some(from) {
                return None;
            }
            let (tip, _) = q.chain.private_tip()?;
            // Core stops at the stop block itself: once it left the active chain, at the tip.
            let last = if at(stop.height) == Some(stop) {
                stop.height
            } else {
                tip.height
            };
            let end = limit.min(last);
            Some((at(end)?, (end < last).then(|| at(end + 1)).flatten()))
        });
        walk.recv().ok().flatten().unwrap_or(ended)
    }

    fn scan_filters(
        &self,
        start: u32,
        end: ScanBlock,
        needles: &[Vec<u8>],
    ) -> Result<Vec<BlockHash>, String> {
        let Ok(index) = self.filter_index(FilterType::Basic.name()) else {
            return Ok(Vec::new());
        };
        let Some(reader) = self.slot().as_ref().map(|w| w.chain.reader().clone()) else {
            return Ok(Vec::new());
        };
        let tree = Tree(reader);
        let Some(end) = tree.block(&end.hash) else {
            return Ok(Vec::new());
        };
        let Some(filters) = index_read_rpc(index.filter_range(start, &end, &tree))? else {
            return Ok(Vec::new());
        };
        let mut query = FilterQuery::new();
        for needle in needles {
            query.push(needle);
        }
        let mut found = Vec::new();
        for (height, filter) in (start..).zip(filters) {
            if filter.match_any(&query).map_err(|e| e.to_string())? {
                found.extend(tree.ancestor(&end, height).map(|block| block.hash));
            }
        }
        Ok(found)
    }
}

/// The block index's `GetAncestor`.
struct Tree(ChainReader);

impl Tree {
    fn block(&self, hash: &BlockHash) -> Option<IndexBlock> {
        self.entry(self.0.lookup(hash)?)
    }

    fn entry(&self, id: BlockId) -> Option<IndexBlock> {
        self.0.entry(id).map(|e| IndexBlock {
            id,
            hash: e.hash,
            height: e.height,
        })
    }
}

impl Ancestry for Tree {
    fn ancestor(&self, block: &IndexBlock, height: u32) -> Option<IndexBlock> {
        self.entry(self.0.ancestor(block.id, height)?)
    }
}

#[cfg(test)]
mod tests;
