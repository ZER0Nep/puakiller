//! One CPU budget per stage. When workers are unavailable the caller still drains the queue.
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
    mpsc,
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

// Unlike map, a discovery stage produces owned jobs incrementally. The caller
// admits one bounded batch, joins in the work, then consumes results in order.
// Helpers sleep between batches and exit when the stage drops their senders.
pub fn ordered<T: Send, R: Send, U>(
    budget: usize,
    batch_size: usize,
    process: impl Fn(T) -> R + Sync,
    mut consume: impl FnMut(R),
    produce: impl FnOnce(&mut dyn FnMut(T)) -> U,
) -> U {
    struct Batch<T, R> {
        jobs: Mutex<std::iter::Enumerate<std::vec::IntoIter<T>>>,
        results: mpsc::Sender<(usize, R)>,
    }

    let drain = |batch: Arc<Batch<T, R>>| loop {
        // Release the queue lock before doing I/O.
        let next = batch.jobs.lock().unwrap().next();
        let Some((i, job)) = next else { break };
        if batch.results.send((i, process(job))).is_err() {
            break;
        }
    };

    thread::scope(|scope| {
        let mut helpers = Vec::new();
        let mut limit = budget.clamp(1, 4) - 1;
        let mut flush = |pending: &mut Vec<T>| {
            let count = pending.len();
            while helpers.len() < limit.min(count.saturating_sub(1)) {
                let (tx, rx) = mpsc::channel();
                let drain = &drain;
                let worker = move || {
                    for batch in rx {
                        drain(batch);
                    }
                };
                if thread::Builder::new().spawn_scoped(scope, worker).is_err() {
                    limit = helpers.len();
                    break;
                }
                helpers.push(tx);
            }
            if count <= 1 || helpers.is_empty() {
                for item in pending.drain(..) {
                    consume(process(item));
                }
                return;
            }
            let (results, rx) = mpsc::channel();
            let jobs = std::mem::take(pending).into_iter().enumerate();
            let batch = Arc::new(Batch {
                jobs: Mutex::new(jobs),
                results,
            });
            for helper in &helpers {
                // If a helper exited, the caller still drains all remaining jobs.
                let _ = helper.send(Arc::clone(&batch));
            }
            drain(batch);
            // The final owner drops the batch sender. At most batch_size
            // results exist and no open input handle survives this barrier.
            let mut out: Vec<_> = (0..count).map(|_| None).collect();
            for (i, result) in rx {
                out[i] = Some(result);
            }
            for slot in out {
                consume(slot.expect("scoped worker completed"));
            }
        };
        let mut pending = Vec::new();
        let result = produce(&mut |job| {
            pending.push(job);
            if pending.len() >= batch_size {
                flush(&mut pending);
            }
        });
        flush(&mut pending);
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stages_reuse_threads_and_keep_order_across_batches() {
        for budget in [1, 2, 4, 99] {
            let mut ids = std::collections::HashSet::new();
            let mut values = Vec::new();
            let produced = ordered(
                budget,
                16,
                |i| {
                    if i % 4 == 0 {
                        thread::sleep(std::time::Duration::from_micros(200));
                    }
                    (i, thread::current().id())
                },
                |(i, id)| {
                    ids.insert(id);
                    values.push(i);
                },
                |submit| {
                    for i in 0..133 {
                        submit(i);
                    }
                    133
                },
            );
            assert_eq!(values, (0..produced).collect::<Vec<_>>());
            assert!((1..=budget.min(4)).contains(&ids.len()));
        }
    }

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
