//! One CPU budget per stage. When workers are unavailable the caller still drains the queue.
use std::sync::{
    OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;

pub fn limit() -> usize {
    thread::available_parallelism()
        .map_or(1, usize::from)
        .min(4)
}

// Each input gets exactly one result, in input order. Scoped threads borrow
// immutable rule data. Only the coordinator writes logs and aggregates counts.
pub fn map<T: Sync, R: Send + Sync>(
    items: &[T],
    budget: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let count = budget.clamp(1, 4).min(items.len());
    if count <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let output: Vec<_> = (0..items.len()).map(|_| OnceLock::new()).collect();
    let worker = || loop {
        let i = next.fetch_add(1, Ordering::Relaxed);
        let Some(item) = items.get(i) else { break };
        let _ = output[i].set(f(item));
    };
    thread::scope(|s| {
        for _ in 1..count {
            if thread::Builder::new().spawn_scoped(s, worker).is_err() {
                break;
            }
        }
        worker();
    });
    output
        .into_iter()
        .map(|slot| slot.into_inner().expect("scoped worker completed"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_ordered() {
        let items: Vec<_> = (0..101).collect();
        assert!((1..=4).contains(&limit()));
        for threads in [1, 2, 4, 99] {
            let active = AtomicUsize::new(0);
            let peak = AtomicUsize::new(0);
            let out = map(&items, threads, |v| {
                let n = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(n, Ordering::SeqCst);
                thread::sleep(std::time::Duration::from_micros(80));
                active.fetch_sub(1, Ordering::SeqCst);
                v * 2
            });
            assert_eq!(out, items.iter().map(|n| n * 2).collect::<Vec<_>>());
            assert!(peak.load(Ordering::SeqCst) <= threads.min(4));
            if threads > 1 {
                assert!(peak.load(Ordering::SeqCst) > 1);
            }
        }
    }
}
