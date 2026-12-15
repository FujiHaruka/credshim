use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use secrecy::SecretString;

const KEPT_GENERATIONS: usize = 2;

pub(crate) type ScrubPairs = Vec<(SecretString, String)>;

#[derive(Default)]
pub(crate) struct ScrubLedger {
    generation: AtomicU64,
    kept: Mutex<BTreeMap<String, VecDeque<ScrubPairs>>>,
}

impl ScrubLedger {
    pub(crate) fn record(&self, key: String, pairs: ScrubPairs) {
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let generations = kept.entry(key).or_default();
        generations.push_back(pairs);
        while generations.len() > KEPT_GENERATIONS {
            generations.pop_front();
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn pairs(&self) -> ScrubPairs {
        self.kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .flatten()
            .flatten()
            .cloned()
            .collect()
    }
}
