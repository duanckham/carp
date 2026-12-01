use bytes::{Bytes, BytesMut};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const MAX_RETAINED_CAPACITY: usize = 256 * 1024;
const MAX_SHARDS: usize = 8;
const MAX_LOCAL_BUFFERS: usize = 8;

static NEXT_POOL_ID: AtomicUsize = AtomicUsize::new(1);

std::thread_local! {
    static LOCAL_POOLS: RefCell<HashMap<usize, Vec<BytesMut>>> = RefCell::new(HashMap::new());
}

pub(crate) struct BufferPool {
    id: usize,
    shards: Vec<Mutex<Vec<BytesMut>>>,
    max_buffers_per_shard: usize,
    initial_capacity: usize,
    next: AtomicUsize,
}

impl BufferPool {
    pub(crate) fn new(max_buffers: usize, initial_capacity: usize) -> Arc<Self> {
        let shard_count = max_buffers.clamp(1, MAX_SHARDS);
        let max_buffers_per_shard = max_buffers.div_ceil(shard_count).max(1);
        let shards = (0..shard_count)
            .map(|_| Mutex::new(Vec::with_capacity(max_buffers_per_shard)))
            .collect();
        Arc::new(Self {
            id: NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed),
            shards,
            max_buffers_per_shard,
            initial_capacity,
            next: AtomicUsize::new(0),
        })
    }

    pub(crate) fn acquire(self: &Arc<Self>) -> PooledBuffer {
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.shards.len();
        if let Some(mut data) = self.take_local() {
            Self::prepare(&mut data, self.initial_capacity);
            return PooledBuffer {
                data,
                pool: self.clone(),
                shard: start,
            };
        }
        for offset in 0..self.shards.len() {
            let shard = (start + offset) % self.shards.len();
            let mut free = self.shards[shard]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(mut data) = free.pop() {
                drop(free);
                Self::prepare(&mut data, self.initial_capacity);
                return PooledBuffer {
                    data,
                    pool: self.clone(),
                    shard,
                };
            }
        }

        PooledBuffer {
            data: BytesMut::with_capacity(self.initial_capacity),
            pool: self.clone(),
            shard: start,
        }
    }

    fn release(&self, shard: usize, mut data: BytesMut) {
        if data.capacity() == 0 || data.capacity() > MAX_RETAINED_CAPACITY {
            return;
        }
        data.clear();
        let data = LOCAL_POOLS.with(|pools| {
            let mut pools = pools.borrow_mut();
            let free = pools.entry(self.id).or_default();
            if free.len() < self.local_limit() {
                free.push(data);
                None
            } else {
                Some(data)
            }
        });
        let Some(data) = data else {
            return;
        };
        let mut free = self.shards[shard]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if free.len() < self.max_buffers_per_shard {
            free.push(data);
        }
    }

    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        self.local_available() + self.global_available()
    }

    #[cfg(test)]
    fn local_available(&self) -> usize {
        LOCAL_POOLS.with(|pools| pools.borrow().get(&self.id).map_or(0, Vec::len))
    }

    #[cfg(test)]
    fn global_available(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len()
            })
            .sum()
    }

    fn take_local(&self) -> Option<BytesMut> {
        LOCAL_POOLS.with(|pools| pools.borrow_mut().get_mut(&self.id).and_then(Vec::pop))
    }

    fn local_limit(&self) -> usize {
        self.max_buffers_per_shard.min(MAX_LOCAL_BUFFERS)
    }

    fn prepare(data: &mut BytesMut, initial_capacity: usize) {
        data.clear();
        if data.capacity() < initial_capacity {
            data.reserve(initial_capacity);
        }
    }
}

pub(crate) struct PooledBuffer {
    data: BytesMut,
    pool: Arc<BufferPool>,
    shard: usize,
}

impl PooledBuffer {
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..]
    }

    pub(crate) fn as_mut_buf(&mut self) -> &mut BytesMut {
        &mut self.data
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    pub(crate) fn resize(&mut self, len: usize) {
        self.data.resize(len, 0);
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.data.truncate(len);
    }

    pub(crate) fn into_bytes(mut self) -> Bytes {
        let data = std::mem::take(&mut self.data);
        let pool = self.pool.clone();
        let shard = self.shard;
        std::mem::forget(self);
        Bytes::from_owner(OwnedBuffer { data, pool, shard })
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        self.pool
            .release(self.shard, std::mem::take(&mut self.data));
    }
}

struct OwnedBuffer {
    data: BytesMut,
    pool: Arc<BufferPool>,
    shard: usize,
}

impl AsRef<[u8]> for OwnedBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for OwnedBuffer {
    fn drop(&mut self) {
        self.pool
            .release(self.shard, std::mem::take(&mut self.data));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pooled_bytes_return_the_buffer_after_the_last_clone_drops() {
        let pool = BufferPool::new(4, 128);
        let mut buffer = pool.acquire();
        buffer.resize(32);
        buffer.as_mut_slice().fill(7);
        let bytes = buffer.into_bytes();
        let clone = bytes.clone();
        assert_eq!(&bytes[..4], &[7; 4]);
        drop(bytes);
        assert_eq!(pool.available(), 0);
        drop(clone);
        assert_eq!(pool.available(), 1);

        let mut reused = pool.acquire();
        reused.resize(8);
        assert_eq!(reused.as_mut_slice(), &[0; 8]);
    }

    #[test]
    fn release_prefers_the_thread_local_cache() {
        let pool = BufferPool::new(4, 128);
        let buffer = pool.acquire();
        drop(buffer);
        assert_eq!(pool.local_available(), 1);
        assert_eq!(pool.global_available(), 0);
        let _reused = pool.acquire();
        assert_eq!(pool.local_available(), 0);
    }
}
