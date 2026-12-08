// Copyright 2021 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::any::Any;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Display;
use std::hash::Hash;
use std::io::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::cache::state::{BlobRangeMap, ChunkIndexGetter, ChunkMap, IndexedChunkMap, RangeMap};
use crate::cache::SINGLE_INFLIGHT_WAIT_TIMEOUT;
use crate::device::BlobChunkInfo;
use crate::{StorageError, StorageResult};

#[derive(PartialEq, Copy, Clone)]
enum Status {
    Inflight,
    Complete,
}

thread_local! {
    static PREFETCHING: Cell<bool> = const { Cell::new(false) };
}

/// While alive, the chunks the current thread marks pending are owned by a prefetch.
pub(crate) struct PrefetchOwner {
    prev: bool,
}

impl PrefetchOwner {
    /// Marks the chunks this thread marks pending as owned by a prefetch, if `prefetch`.
    pub(crate) fn enter(prefetch: bool) -> Self {
        PrefetchOwner {
            prev: PREFETCHING.with(|p| p.replace(prefetch || p.get())),
        }
    }
}

impl Drop for PrefetchOwner {
    fn drop(&mut self) {
        PREFETCHING.with(|p| p.set(self.prev));
    }
}

/// Numbers the pending marks, so each slot has an id no later slot reuses.
static NEXT_SLOT_ID: AtomicU64 = AtomicU64::new(0);

struct Slot {
    id: u64,
    state: Mutex<Status>,
    condvar: Condvar,
    /// Whether a prefetch owns the in-flight chunk.
    prefetch: bool,
}

impl Slot {
    fn new() -> Self {
        Slot {
            id: NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed),
            state: Mutex::new(Status::Inflight),
            condvar: Condvar::new(),
            prefetch: PREFETCHING.with(|p| p.get()),
        }
    }

    fn notify(&self) {
        self.condvar.notify_all();
    }

    fn done(&self) {
        // Not expect poisoned lock here
        *self.state.lock().unwrap() = Status::Complete;
        self.notify();
    }

    /// Waits for the owner of the in-flight chunk to finish, and returns `StorageError::Timeout`
    /// if it doesn't in time, after which the caller fetches the chunk itself.
    ///
    /// A prefetch owner gets `SINGLE_INFLIGHT_WAIT_TIMEOUT`. Any other owner is a read that may be
    /// waiting out a backoff or a host's hold after a 429, so the wait goes on, in steps of
    /// `SINGLE_INFLIGHT_WAIT_TIMEOUT`, while the chunk is in flight, until `deadline`: the
    /// caller's, which holds across the owners it waits for. Fetching the chunk instead would only
    /// send another request to a host that is rate limiting. Once the daemon stops its reads, the
    /// wait ends within a step.
    fn wait_for_inflight(&self, deadline: Instant) -> StorageResult<Status> {
        let step = Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT);
        let start = Instant::now();
        let deadline = if self.prefetch {
            deadline.min(start + step)
        } else {
            deadline
        };
        let mut state = self.state.lock().unwrap();

        while *state == Status::Inflight {
            let now = Instant::now();
            // A stopping daemon ends the wait. The owner's own waits end too, so it fails soon and
            // wakes this one; the check covers an owner still in a request.
            if now >= deadline || crate::backend::stop::reads_stopped() {
                return Err(StorageError::Timeout);
            }
            // Do not expect poisoned lock, so unwrap here.
            let (guard, result) = self
                .condvar
                .wait_timeout(state, (deadline - now).min(step))
                .unwrap();
            state = guard;
            if result.timed_out() && *state == Status::Inflight && Instant::now() < deadline {
                debug!(
                    "still waiting for an in-flight chunk after {:?}",
                    start.elapsed()
                );
            }
        }

        Ok(*state)
    }
}

/// Adapter structure to enable concurrent chunk readiness manipulating based on a base [ChunkMap]
/// object.
///
/// A base [ChunkMap], such as [IndexedChunkMap](../chunk_indexed/struct.IndexedChunkMap.html), only
/// tracks chunk readiness state, but doesn't support concurrent manipulating of the chunk readiness
/// state. The `BlobStateMap` structure acts as an adapter to enable concurrent chunk readiness
/// state manipulation.
pub struct BlobStateMap<C, I> {
    c: C,
    inflight_tracer: Mutex<HashMap<I, Arc<Slot>>>,
    /// Longest wait for a chunk that a read, not a prefetch, has in flight.
    max_inflight_wait: Duration,
}

impl<C, I> BlobStateMap<C, I> {
    /// The deadline of a caller that starts waiting for in-flight chunks now: it holds for all
    /// the owners the caller waits for.
    fn inflight_deadline(&self) -> Instant {
        Instant::now()
            + self
                .max_inflight_wait
                .max(Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT))
    }

    /// Sets the longest wait for a chunk that a read, not a prefetch, has in flight: the longest
    /// the backend's read can take. It is `SINGLE_INFLIGHT_WAIT_TIMEOUT` by default.
    pub fn with_max_inflight_wait(mut self, max_wait: Duration) -> Self {
        self.max_inflight_wait = max_wait;
        self
    }
}

impl<C, I> From<C> for BlobStateMap<C, I>
where
    C: ChunkMap + ChunkIndexGetter<Index = I>,
    I: Eq + Hash + Display,
{
    fn from(c: C) -> Self {
        Self {
            c,
            inflight_tracer: Mutex::new(HashMap::new()),
            max_inflight_wait: Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT),
        }
    }
}

impl<C, I> ChunkMap for BlobStateMap<C, I>
where
    C: ChunkMap + ChunkIndexGetter<Index = I>,
    I: Eq + Hash + Display + Send + 'static,
{
    fn is_ready(&self, chunk: &dyn BlobChunkInfo) -> Result<bool> {
        self.c.is_ready(chunk)
    }

    fn is_pending(&self, chunk: &dyn BlobChunkInfo) -> Result<bool> {
        let index = C::get_index(chunk);
        Ok(self.inflight_tracer.lock().unwrap().get(&index).is_some())
    }

    fn check_ready_and_mark_pending(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        self.check_ready_and_mark_pending_id(chunk)
            .map(|id| id.is_none())
    }

    fn check_ready_and_mark_pending_id(
        &self,
        chunk: &dyn BlobChunkInfo,
    ) -> StorageResult<Option<u64>> {
        let index = C::get_index(chunk);
        // One deadline for this caller, however many owners it waits for: an owner that fails
        // releases the chunk, and another waiter may mark it before this one.
        let deadline = self.inflight_deadline();
        loop {
            if self.c.is_ready(chunk).map_err(StorageError::CacheIndex)? {
                return Ok(None);
            }

            let mut guard = self.inflight_tracer.lock().unwrap();
            if let Some(i) = guard.get(&index).cloned() {
                drop(guard);
                if let Err(StorageError::Timeout) = i.wait_for_inflight(deadline) {
                    warn!(
                        "Waiting for backend IO expires. chunk index {}, compressed offset {}",
                        index,
                        chunk.compressed_offset()
                    );
                    return Err(StorageError::Timeout);
                }
                // The owner finished: check again whether the chunk is ready.
                continue;
            }

            // Double check to close the window where prior slot was just removed after backend IO
            // returned.
            if self.c.is_ready(chunk).map_err(StorageError::CacheIndex)? {
                return Ok(None);
            }
            let slot = Arc::new(Slot::new());
            let id = slot.id;
            guard.insert(index, slot);
            return Ok(Some(id));
        }
    }

    fn set_ready_and_clear_pending(&self, chunk: &dyn BlobChunkInfo) -> Result<()> {
        let res = self.c.set_ready_and_clear_pending(chunk);
        self.clear_pending(chunk);
        res
    }

    fn clear_pending(&self, chunk: &dyn BlobChunkInfo) {
        let index = C::get_index(chunk);
        let mut guard = self.inflight_tracer.lock().unwrap();
        if let Some(i) = guard.remove(&index) {
            i.done();
        }
    }

    fn pending_id(&self, chunk: &dyn BlobChunkInfo) -> Option<u64> {
        let index = C::get_index(chunk);
        self.inflight_tracer
            .lock()
            .unwrap()
            .get(&index)
            .map(|s| s.id)
    }

    fn clear_pending_id(&self, chunk: &dyn BlobChunkInfo, id: u64) {
        let index = C::get_index(chunk);
        let mut guard = self.inflight_tracer.lock().unwrap();
        if guard.get(&index).is_some_and(|s| s.id == id) {
            if let Some(i) = guard.remove(&index) {
                i.done();
            }
        }
    }

    fn is_persist(&self) -> bool {
        self.c.is_persist()
    }

    fn as_range_map(&self) -> Option<&dyn RangeMap<I = u32>> {
        let any = self as &dyn Any;

        any.downcast_ref::<BlobStateMap<IndexedChunkMap, u32>>()
            .map(|v| v as &dyn RangeMap<I = u32>)
    }
}

impl RangeMap for BlobStateMap<IndexedChunkMap, u32> {
    type I = u32;

    fn is_range_all_ready(&self) -> bool {
        self.c.is_range_all_ready()
    }

    fn is_range_ready(&self, start: Self::I, count: Self::I) -> Result<bool> {
        self.c.is_range_ready(start, count)
    }

    fn check_range_ready_and_mark_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> Result<Option<Vec<Self::I>>> {
        let pending = match self.c.check_range_ready_and_mark_pending(start, count) {
            Err(e) => return Err(e),
            Ok(None) => return Ok(None),
            Ok(Some(v)) => {
                if v.is_empty() {
                    return Ok(None);
                }
                v
            }
        };

        let mut res = Vec::with_capacity(pending.len());
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in pending.iter() {
            if guard.get(index).is_none() {
                // Double check to close the window where prior slot was just removed after backend
                // IO returned.
                if !self.c.is_range_ready(*index, 1)? {
                    guard.insert(*index, Arc::new(Slot::new()));
                    res.push(*index);
                }
            }
        }

        Ok(Some(res))
    }

    fn set_range_ready_and_clear_pending(&self, start: Self::I, count: Self::I) -> Result<()> {
        let res = self.c.set_range_ready_and_clear_pending(start, count);
        self.clear_range_pending(start, count);
        res
    }

    fn clear_range_pending(&self, start: Self::I, count: Self::I) {
        let count = std::cmp::min(count, u32::MAX - start);
        let end = start + count;
        let mut guard = self.inflight_tracer.lock().unwrap();

        for index in start..end {
            if let Some(i) = guard.remove(&index) {
                i.done();
            }
        }
    }

    fn wait_for_range_ready(&self, start: Self::I, count: Self::I) -> Result<bool> {
        let count = std::cmp::min(count, u32::MAX - start);
        let end = start + count;
        if self.is_range_ready(start, count)? {
            return Ok(true);
        }

        let deadline = self.inflight_deadline();
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in start..end {
            if let Some(i) = guard.get(&index).cloned() {
                drop(guard);
                let result = i.wait_for_inflight(deadline);
                if let Err(StorageError::Timeout) = result {
                    warn!(
                        "Waiting for range backend IO expires. chunk index {}. range[{}, {}]",
                        index, start, count
                    );
                    break;
                };
                if !self.c.is_range_ready(index, 1)? {
                    return Ok(false);
                }
                guard = self.inflight_tracer.lock().unwrap();
            }
        }

        self.is_range_ready(start, count)
    }
}

impl RangeMap for BlobStateMap<BlobRangeMap, u64> {
    type I = u64;

    fn is_range_all_ready(&self) -> bool {
        self.c.is_range_all_ready()
    }

    fn is_range_ready(&self, start: Self::I, count: Self::I) -> Result<bool> {
        self.c.is_range_ready(start, count)
    }

    fn check_range_ready_and_mark_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> Result<Option<Vec<Self::I>>> {
        let pending = match self.c.check_range_ready_and_mark_pending(start, count) {
            Err(e) => return Err(e),
            Ok(None) => return Ok(None),
            Ok(Some(v)) => {
                if v.is_empty() {
                    return Ok(None);
                }
                v
            }
        };

        let mut res = Vec::with_capacity(pending.len());
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in pending.iter() {
            if guard.get(index).is_none() {
                // Double check to close the window where prior slot was just removed after backend
                // IO returned.
                if !self.c.is_range_ready(*index, 1)? {
                    guard.insert(*index, Arc::new(Slot::new()));
                    res.push(*index);
                }
            }
        }

        Ok(Some(res))
    }

    fn set_range_ready_and_clear_pending(&self, start: Self::I, count: Self::I) -> Result<()> {
        let res = self.c.set_range_ready_and_clear_pending(start, count);
        self.clear_range_pending(start, count);
        res
    }

    fn clear_range_pending(&self, start: Self::I, count: Self::I) {
        let (start_index, end_index) = match self.c.get_range(start, count) {
            Ok(v) => v,
            Err(_) => {
                debug_assert!(false);
                return;
            }
        };

        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in start_index..end_index {
            let idx = (index as u64) << self.c.shift;
            if let Some(i) = guard.remove(&idx) {
                i.done();
            }
        }
    }

    fn wait_for_range_ready(&self, start: Self::I, count: Self::I) -> Result<bool> {
        if self.c.is_range_ready(start, count)? {
            return Ok(true);
        }

        let (start_index, end_index) = self.c.get_range(start, count)?;
        let deadline = self.inflight_deadline();
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in start_index..end_index {
            let idx = (index as u64) << self.c.shift;
            if let Some(i) = guard.get(&idx).cloned() {
                drop(guard);
                let result = i.wait_for_inflight(deadline);
                if let Err(StorageError::Timeout) = result {
                    warn!(
                        "Waiting for range backend IO expires. chunk index {}. range[{}, {}]",
                        index, start, count
                    );
                    break;
                };
                if !self.c.is_range_ready(idx, 1)? {
                    return Ok(false);
                }
                guard = self.inflight_tracer.lock().unwrap();
            }
        }

        self.c.is_range_ready(start, count)
    }
}

impl BlobStateMap<BlobRangeMap, u64> {
    /// Create a new instance of `BlobStateMap` from a `BlobRangeMap` object.
    pub fn from_range_map(map: BlobRangeMap) -> Self {
        Self {
            c: map,
            inflight_tracer: Mutex::new(HashMap::new()),
            max_inflight_wait: Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    use nydus_utils::digest::Algorithm::Blake3;
    use nydus_utils::digest::{Algorithm, RafsDigest};
    use vmm_sys_util::tempdir::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::cache::state::DigestedChunkMap;
    use crate::device::BlobChunkInfo;
    use crate::test::MockChunkInfo;

    struct Chunk {
        index: u32,
        digest: RafsDigest,
    }

    impl Chunk {
        fn new(index: u32) -> Arc<Self> {
            Arc::new(Self {
                index,
                digest: RafsDigest::from_buf(
                    unsafe { std::slice::from_raw_parts(&index as *const u32 as *const u8, 4) },
                    Algorithm::Blake3,
                ),
            })
        }
    }

    impl BlobChunkInfo for Chunk {
        fn chunk_id(&self) -> &RafsDigest {
            &self.digest
        }

        fn id(&self) -> u32 {
            self.index
        }

        fn blob_index(&self) -> u32 {
            0
        }

        fn compressed_offset(&self) -> u64 {
            unimplemented!();
        }

        fn compressed_size(&self) -> u32 {
            unimplemented!();
        }

        fn uncompressed_offset(&self) -> u64 {
            unimplemented!();
        }

        fn uncompressed_size(&self) -> u32 {
            unimplemented!();
        }

        fn is_batch(&self) -> bool {
            unimplemented!();
        }

        fn is_compressed(&self) -> bool {
            unimplemented!();
        }

        fn is_encrypted(&self) -> bool {
            false
        }

        fn has_crc32(&self) -> bool {
            unimplemented!();
        }

        fn crc32(&self) -> u32 {
            unimplemented!();
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[test]
    fn test_chunk_map() {
        let dir = TempDir::new().unwrap();
        let blob_path = dir.as_path().join("blob-1");
        let blob_path = blob_path.as_os_str().to_str().unwrap().to_string();
        let chunk_count = 1000000;
        let skip_index = 77;

        let indexed_chunk_map1 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));
        let indexed_chunk_map2 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));
        let indexed_chunk_map3 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));

        let now = Instant::now();

        let h1 = thread::spawn(move || {
            for idx in 0..chunk_count {
                let chunk = Chunk::new(idx);
                if idx % skip_index != 0 {
                    indexed_chunk_map1
                        .set_ready_and_clear_pending(chunk.as_ref())
                        .unwrap();
                }
            }
        });

        let h2 = thread::spawn(move || {
            for idx in 0..chunk_count {
                let chunk = Chunk::new(idx);
                if idx % skip_index != 0 {
                    indexed_chunk_map2
                        .set_ready_and_clear_pending(chunk.as_ref())
                        .unwrap();
                }
            }
        });

        h1.join()
            .map_err(|e| {
                error!("Join error {:?}", e);
                e
            })
            .unwrap();
        h2.join()
            .map_err(|e| {
                error!("Join error {:?}", e);
                e
            })
            .unwrap();

        println!(
            "IndexedChunkMap Concurrency: {}ms",
            now.elapsed().as_millis()
        );

        for idx in 0..chunk_count {
            let chunk = Chunk::new(idx);

            let has_ready = indexed_chunk_map3
                .check_ready_and_mark_pending(chunk.as_ref())
                .unwrap();
            if idx % skip_index == 0 {
                if has_ready {
                    panic!("indexed chunk map: index {idx} shouldn't be ready");
                }
            } else if !has_ready {
                panic!("indexed chunk map: index {idx} should be ready");
            }
        }
    }

    fn iterate(chunks: &[Arc<Chunk>], chunk_map: &dyn ChunkMap, chunk_count: u32) {
        for idx in 0..chunk_count {
            chunk_map
                .set_ready_and_clear_pending(chunks[idx as usize].as_ref())
                .unwrap();
        }
        for idx in 0..chunk_count {
            assert!(chunk_map
                .check_ready_and_mark_pending(chunks[idx as usize].as_ref())
                .unwrap(),);
        }
    }

    #[test]
    fn test_chunk_map_perf() {
        let dir = TempDir::new().unwrap();
        let blob_path = dir.as_path().join("blob-1");
        let blob_path = blob_path.as_os_str().to_str().unwrap().to_string();
        let chunk_count = 1000000;

        let mut chunks = Vec::new();
        for idx in 0..chunk_count {
            chunks.push(Chunk::new(idx))
        }

        let indexed_chunk_map =
            BlobStateMap::from(IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap());
        let now = Instant::now();
        iterate(&chunks, &indexed_chunk_map as &dyn ChunkMap, chunk_count);
        let elapsed1 = now.elapsed().as_millis();

        let digested_chunk_map = BlobStateMap::from(DigestedChunkMap::new());
        let now = Instant::now();
        iterate(&chunks, &digested_chunk_map as &dyn ChunkMap, chunk_count);
        let elapsed2 = now.elapsed().as_millis();

        println!("IndexedChunkMap vs DigestedChunkMap: {elapsed1}ms vs {elapsed2}ms",);
    }

    #[test]
    fn test_inflight_tracer() {
        let chunk_1: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 1;
            c.block_id = RafsDigest::from_buf("hello world".as_bytes(), Blake3);
            c
        });
        let chunk_2: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 2;
            c.block_id = RafsDigest::from_buf("hello world 2".as_bytes(), Blake3);
            c
        });
        // indexed ChunkMap
        let tmp_file = TempFile::new().unwrap();
        let index_map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));
        index_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);
        index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 2);
        index_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap_err();
        index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap_err();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 2);

        index_map
            .set_ready_and_clear_pending(chunk_1.as_ref())
            .unwrap();
        assert!(index_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap(),);
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);

        index_map.clear_pending(chunk_2.as_ref());
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);
        assert!(!index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap(),);
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);
        index_map.clear_pending(chunk_2.as_ref());
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);
        index_map
            .set_ready_and_clear_pending(chunk_2.as_ref())
            .unwrap();
        assert!(index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap(),);
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);

        // digested ChunkMap
        let digest_map = Arc::new(BlobStateMap::from(DigestedChunkMap::new()));
        digest_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap();
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 1);
        digest_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap();
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 2);
        digest_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap_err();
        digest_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap_err();
        digest_map
            .set_ready_and_clear_pending(chunk_1.as_ref())
            .unwrap();
        assert!(digest_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap(),);
        digest_map.clear_pending(chunk_2.as_ref());
        assert!(!digest_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap(),);
        digest_map.clear_pending(chunk_2.as_ref());
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 0);
    }

    #[test]
    fn test_inflight_tracer_race() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));

        let chunk_4: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 4;
            c
        });

        assert!(!map
            .as_ref()
            .check_ready_and_mark_pending(chunk_4.as_ref())
            .unwrap(),);
        let map_cloned = map.clone();
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        let chunk_4_cloned = chunk_4.clone();
        let t1 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..4 {
                    let ready = map_cloned
                        .check_ready_and_mark_pending(chunk_4_cloned.as_ref())
                        .unwrap();
                    assert!(ready);
                }
            })
            .unwrap();

        let map_cloned_2 = map.clone();
        let chunk_4_cloned_2 = chunk_4.clone();
        let t2 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..2 {
                    let ready = map_cloned_2
                        .check_ready_and_mark_pending(chunk_4_cloned_2.as_ref())
                        .unwrap();
                    assert!(ready);
                }
            })
            .unwrap();

        thread::sleep(Duration::from_secs(1));

        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();

        // Fuzz
        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();
        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 0);

        t1.join().unwrap();
        t2.join().unwrap();
    }

    #[test]
    /// Case description:
    ///     Never invoke `set_ready` method, thus to let each caller of `has_ready` reach
    ///     a point of timeout.
    /// Expect:
    ///     The chunk of index 4 is never marked as ready/downloaded.
    ///     Each caller of `has_ready` can escape from where it is blocked.
    ///     After timeout, no slot is left in inflight tracer.
    fn test_inflight_tracer_timeout() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));

        let chunk_4: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 4;
            c
        });

        map.as_ref()
            .check_ready_and_mark_pending(chunk_4.as_ref())
            .unwrap();
        let map_cloned = map.clone();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        let chunk_4_cloned = chunk_4.clone();
        let t1 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..4 {
                    map_cloned
                        .check_ready_and_mark_pending(chunk_4_cloned.as_ref())
                        .unwrap_err();
                }
            })
            .unwrap();

        t1.join().unwrap();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        map.as_ref()
            .check_ready_and_mark_pending(chunk_4.as_ref())
            .unwrap_err();
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        map.clear_pending(chunk_4.as_ref());
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 0);
    }

    #[test]
    fn test_inflight_tracer_race_range() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));

        assert!(!map.is_range_all_ready());
        assert!(!map.is_range_ready(0, 1).unwrap());
        assert!(!map.is_range_ready(9, 1).unwrap());
        assert!(map.is_range_ready(10, 1).is_err());
        assert_eq!(
            map.check_range_ready_and_mark_pending(0, 2).unwrap(),
            Some(vec![0, 1])
        );
        map.set_range_ready_and_clear_pending(0, 2).unwrap();
        assert_eq!(map.check_range_ready_and_mark_pending(0, 2).unwrap(), None);
        map.wait_for_range_ready(0, 2).unwrap();
        assert_eq!(
            map.check_range_ready_and_mark_pending(1, 2).unwrap(),
            Some(vec![2])
        );
        map.set_range_ready_and_clear_pending(2, 1).unwrap();
        map.set_range_ready_and_clear_pending(3, 7).unwrap();
        assert!(map.is_range_ready(0, 1).unwrap());
        assert!(map.is_range_ready(9, 1).unwrap());
        assert!(map.is_range_all_ready());
    }

    fn chunk(index: u32) -> Arc<dyn BlobChunkInfo> {
        let mut c = MockChunkInfo::new();
        c.index = index;
        Arc::new(c)
    }

    /// Marks chunk 0 pending on another thread, as a prefetch if `prefetch`, and makes it ready
    /// after `owner_time`. Returns how long `check_ready_and_mark_pending()` waits for it, and
    /// what it returns.
    fn wait_for_owner(
        max_wait: Duration,
        prefetch: bool,
        owner_time: Duration,
    ) -> (Duration, StorageResult<bool>) {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(
            BlobStateMap::from(
                IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
            )
            .with_max_inflight_wait(max_wait),
        );
        let (marked, wait_marked) = std::sync::mpsc::channel();
        let owner_map = map.clone();
        let owner = thread::spawn(move || {
            let _owner = PrefetchOwner::enter(prefetch);
            assert!(!owner_map
                .check_ready_and_mark_pending(chunk(0).as_ref())
                .unwrap());
            marked.send(()).unwrap();
            thread::sleep(owner_time);
            owner_map
                .set_ready_and_clear_pending(chunk(0).as_ref())
                .unwrap();
        });
        wait_marked.recv().unwrap();

        let start = Instant::now();
        let result = map.check_ready_and_mark_pending(chunk(0).as_ref());
        let waited = start.elapsed();
        owner.join().unwrap();
        (waited, result)
    }

    #[test]
    fn test_waiter_keeps_one_deadline_across_owners() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(
            BlobStateMap::from(
                IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
            )
            .with_max_inflight_wait(Duration::from_secs(3)),
        );
        let (marked, wait_marked) = std::sync::mpsc::channel();
        let owner_map = map.clone();
        let owners = thread::spawn(move || {
            assert!(!owner_map
                .check_ready_and_mark_pending(chunk(0).as_ref())
                .unwrap());
            marked.send(()).unwrap();
            thread::sleep(Duration::from_millis(1500));
            // The first owner fails, and another read marks the chunk before the waiter does.
            {
                let mut guard = owner_map.inflight_tracer.lock().unwrap();
                let first = guard.remove(&0).unwrap();
                guard.insert(0, Arc::new(Slot::new()));
                first.done();
            }
            thread::sleep(Duration::from_secs(3));
            owner_map.clear_pending(chunk(0).as_ref());
        });
        wait_marked.recv().unwrap();

        let start = Instant::now();
        let result = map.check_ready_and_mark_pending(chunk(0).as_ref());
        let waited = start.elapsed();
        owners.join().unwrap();
        // The waiter gives up 3 s after it started, not 3 s after the second owner did.
        assert!(matches!(result, Err(StorageError::Timeout)), "{result:?}");
        assert!(
            waited >= Duration::from_millis(2900) && waited < Duration::from_millis(3800),
            "{waited:?}"
        );
    }

    #[test]
    fn test_wait_for_read_owner_past_single_timeout() {
        let (waited, result) =
            wait_for_owner(Duration::from_secs(10), false, Duration::from_millis(3000));
        assert!(result.unwrap());
        assert!(waited >= Duration::from_millis(2900), "{waited:?}");
    }

    #[test]
    fn test_wait_for_prefetch_owner_times_out_as_before() {
        let (waited, result) =
            wait_for_owner(Duration::from_secs(10), true, Duration::from_millis(3000));
        assert!(matches!(result, Err(StorageError::Timeout)));
        assert!(
            waited >= Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT)
                && waited < Duration::from_millis(2900),
            "{waited:?}"
        );
    }

    #[test]
    fn test_wait_for_read_owner_gives_up_after_max_wait() {
        let (waited, result) = wait_for_owner(
            Duration::from_millis(2500),
            false,
            Duration::from_millis(4000),
        );
        assert!(matches!(result, Err(StorageError::Timeout)));
        assert!(
            waited >= Duration::from_millis(2500) && waited < Duration::from_millis(3500),
            "{waited:?}"
        );
    }

    #[test]
    fn test_daemon_stop_ends_a_wait_for_an_inflight_chunk() {
        let tmp_file = TempFile::new().unwrap();
        let map = BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 1, true).unwrap(),
        )
        .with_max_inflight_wait(Duration::from_secs(60));
        let chunk = MockChunkInfo::new();
        // A read that never finishes has the chunk in flight.
        assert!(!map.check_ready_and_mark_pending(&chunk).unwrap());

        let (stop_tx, stop_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                stop_tx.send(crate::backend::stop::daemon_stop()).unwrap();
                map.check_ready_and_mark_pending(&chunk)
            });
            let stop = stop_rx.recv().unwrap();
            thread::sleep(Duration::from_millis(100));
            stop.stop();
            assert!(matches!(waiter.join().unwrap(), Err(StorageError::Timeout)));
        });
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT + 1000),
            "{took:?}"
        );
    }

    #[test]
    fn test_clear_pending_id_leaves_a_later_mark() {
        let tmp_file = TempFile::new().unwrap();
        let map = BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 1, true).unwrap(),
        );
        let chunk = MockChunkInfo::new();

        let first = map
            .check_ready_and_mark_pending_id(&chunk)
            .unwrap()
            .unwrap();
        assert_eq!(map.pending_id(&chunk), Some(first));
        // The first read's mark is released, and a second read marks the chunk pending.
        map.clear_pending(&chunk);
        let second = map
            .check_ready_and_mark_pending_id(&chunk)
            .unwrap()
            .unwrap();
        assert_ne!(first, second);

        // Releasing the first mark again leaves the second read's mark.
        map.clear_pending_id(&chunk, first);
        assert!(map.is_pending(&chunk).unwrap());
        map.clear_pending_id(&chunk, second);
        assert!(!map.is_pending(&chunk).unwrap());
        assert_eq!(map.pending_id(&chunk), None);

        // A ready chunk isn't marked.
        map.set_ready_and_clear_pending(&chunk).unwrap();
        assert_eq!(map.check_ready_and_mark_pending_id(&chunk).unwrap(), None);
    }

    #[test]
    fn test_prefetch_owner_scope() {
        let tmp_file = TempFile::new().unwrap();
        let map = BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        );
        {
            let _outer = PrefetchOwner::enter(true);
            {
                // A nested on-demand scope inside a prefetch is still the prefetch.
                let _inner = PrefetchOwner::enter(false);
                map.check_ready_and_mark_pending(chunk(1).as_ref()).unwrap();
            }
            map.check_ready_and_mark_pending(chunk(2).as_ref()).unwrap();
        }
        map.check_ready_and_mark_pending(chunk(3).as_ref()).unwrap();
        let slots = map.inflight_tracer.lock().unwrap();
        assert!(slots[&1].prefetch && slots[&2].prefetch);
        assert!(!slots[&3].prefetch);
    }
}
