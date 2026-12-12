use plica_pow::{Prices, quantize_q32_ceil};
use std::collections::VecDeque;
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct BasePrices {
    pub operation_cost: f64,
    pub ingress_cost: f64,
    pub egress_cost: f64,
    pub storage_cost: f64,
    pub wait_cost: f64,
}

impl Default for BasePrices {
    fn default() -> Self {
        // Default light charity baseline calibrated so uploading 1 MiB for 1 day takes
        // ~150k HashWX attempts (~1s single-core PC / ~0.25s multi-core):
        // ~100 op, 0.10/B ingress, 0.05/B egress, 5.0e-7/(B*s) storage, 0.5/s wait
        Self {
            operation_cost: 100.0,
            ingress_cost: 0.10,
            egress_cost: 0.05,
            storage_cost: 5.0e-7,
            wait_cost: 0.5,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LoadControlConfig {
    pub base_prices: BasePrices,
    pub ema_tau_secs: f64,
    pub grace_window_secs: u64,
    pub rho_threshold: f64,
    pub exp_k: f64,
}

impl Default for LoadControlConfig {
    fn default() -> Self {
        Self {
            base_prices: BasePrices::default(),
            ema_tau_secs: 30.0,
            grace_window_secs: 60,
            rho_threshold: 0.5,
            exp_k: 8.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PriceSnapshot {
    pub quoted: Prices,
    pub accept: Prices,
}

struct LoadState {
    ema_rho: f64,
    last_tick: Instant,
    history: VecDeque<(Instant, f64)>,
    snapshot: PriceSnapshot,
}

/// EMA load controller + 60s minimum grace window per RELAY.md Sections 5.6–5.7.
pub struct LoadController {
    cfg: LoadControlConfig,
    state: RwLock<LoadState>,
}

impl LoadController {
    pub fn new(cfg: LoadControlConfig) -> Self {
        let initial_prices = Self::compute_prices(&cfg.base_prices, 1.0);
        let now = Instant::now();
        let mut history = VecDeque::new();
        history.push_back((now, 1.0));
        Self {
            cfg,
            state: RwLock::new(LoadState {
                ema_rho: 0.0,
                last_tick: now,
                history,
                snapshot: PriceSnapshot {
                    quoted: initial_prices,
                    accept: initial_prices,
                },
            }),
        }
    }

    fn compute_prices(base: &BasePrices, multiplier: f64) -> Prices {
        let op = quantize_q32_ceil(base.operation_cost * multiplier).max(1);
        Prices {
            operation_cost: op,
            ingress_cost: quantize_q32_ceil(base.ingress_cost * multiplier),
            egress_cost: quantize_q32_ceil(base.egress_cost * multiplier),
            storage_cost: quantize_q32_ceil(base.storage_cost * multiplier),
            wait_cost: quantize_q32_ceil(base.wait_cost * multiplier),
        }
    }

    /// Update EMA with current normalized peak load `rho` (clamped to `[0.0, 2.0]`).
    pub fn tick(&self, raw_rho: f64) {
        let rho = if raw_rho.is_finite() {
            raw_rho.clamp(0.0, 2.0)
        } else {
            1.0
        };
        let now = Instant::now();
        let mut st = self.state.write().unwrap();
        let dt = now.duration_since(st.last_tick).as_secs_f64().max(0.001);
        st.last_tick = now;

        let alpha = 1.0 - (-dt / self.cfg.ema_tau_secs).exp();
        st.ema_rho = alpha * rho + (1.0 - alpha) * st.ema_rho;

        let excess = (st.ema_rho - self.cfg.rho_threshold).max(0.0);
        let d_now = (self.cfg.exp_k * excess).exp();

        let window = Duration::from_secs(self.cfg.grace_window_secs);
        st.history.push_back((now, d_now));
        // Keep the latest sample at or before (now - window) so quotes obtained up to `window` seconds ago remain honored.
        while st.history.len() > 2 {
            let second_ts = st.history[1].0;
            if now.duration_since(second_ts) >= window {
                st.history.pop_front();
            } else {
                break;
            }
        }

        let d_accept = st.history.iter().map(|&(_, d)| d).fold(d_now, f64::min);

        st.snapshot = PriceSnapshot {
            quoted: Self::compute_prices(&self.cfg.base_prices, d_now),
            accept: Self::compute_prices(&self.cfg.base_prices, d_accept),
        };
    }

    pub fn snapshot(&self) -> PriceSnapshot {
        self.state.read().unwrap().snapshot
    }
}
