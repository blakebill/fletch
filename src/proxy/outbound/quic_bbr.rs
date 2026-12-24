use quinn_proto::{
    congestion::{Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics},
    RttEstimator,
};
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};
const BBR_BW_ROUNDS: usize = 8;
const BBR_MAX_BDP_FLOOR: u64 = 32 << 20;
pub(crate) struct QuicBbrFactory(pub(crate) Arc<BbrConfig>);
#[derive(Clone)]
struct QuicBbrController {
    b: Bbr,
    mtu: u16,
    min: u64,
    min_rtt: Duration,
    srtt: Duration,
    max_sent_pn: u64,
    round_end_pn: u64,
    round_start: Option<Instant>,
    round_acked: u64,
    round_lost: u64,
    round_idx: usize,
    bw_samples: [f64; BBR_BW_ROUNDS],
    bw_max_bps: f64,
    plateau_loss_rounds: u8,
    bdp_floor: u64,
    bloat_cap: u64,
    persistent_cong: bool,
    bloated: bool,
}
impl QuicBbrController {
    #[inline]
    fn update_min_window(&mut self) {
        let m = self.mtu as u64;
        self.min = if self.srtt.is_zero() {
            32 * m
        } else if self.srtt < Duration::from_millis(2) {
            128 * m
        } else if self.srtt < Duration::from_millis(10) {
            24 * m
        } else if self.bloated || self.persistent_cong {
            8 * m
        } else if self.srtt >= Duration::from_millis(150) {
            48 * m
        } else {
            24 * m
        };
    }
    #[inline]
    fn effective_window(&self) -> u64 {
        self.b
            .window()
            .min(self.bloat_cap)
            .max(self.bdp_floor)
            .max(self.min)
    }
}
impl Controller for QuicBbrController {
    fn on_sent(&mut self, n: Instant, b: u64, l: u64) {
        self.b.on_sent(n, b, l);
        if l > self.max_sent_pn {
            self.max_sent_pn = l;
        }
        if self.round_start.is_none() {
            self.round_start = Some(n);
        }
    }
    fn on_ack(&mut self, n: Instant, s: Instant, b: u64, al: bool, r: &RttEstimator) {
        self.b.on_ack(n, s, b, al, r);
        self.round_acked = self.round_acked.saturating_add(b);
        let srtt = r.get();
        let rmin = r.min();
        self.srtt = srtt;
        if !rmin.is_zero() {
            self.min_rtt = rmin;
        }
        self.bloated = !self.min_rtt.is_zero()
            && self.min_rtt >= Duration::from_millis(5)
            && srtt >= self.min_rtt + Duration::from_millis(20)
            && srtt.as_nanos() * 10 > self.min_rtt.as_nanos() * 16;
        self.update_min_window();
        if self.bloated {
            self.bdp_floor = 0;
            if self.bw_max_bps > 0.0 {
                let cap = (self.bw_max_bps * self.min_rtt.as_secs_f64() * 1.35)
                    .clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
                self.bloat_cap = cap.max(self.min).max(16 * self.mtu as u64);
            } else {
                self.bloat_cap = u64::MAX;
            }
        } else {
            self.bloat_cap = u64::MAX;
        }
    }
    fn on_end_acks(&mut self, n: Instant, f: u64, al: bool, lg: Option<u64>) {
        self.b.on_end_acks(n, f, al, lg);
        if self.round_acked == 0 || !lg.is_some_and(|p| p > self.round_end_pn) {
            return;
        }
        let dt = self
            .round_start
            .map(|t| n.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        let min_r = if self.min_rtt.is_zero() {
            self.srtt
        } else {
            self.min_rtt
        };
        let min_sample_dt = (min_r / 2).max(Duration::from_millis(1));
        let prev_max = self.bw_max_bps;
        let mut sampled_bw: Option<f64> = None;
        if dt >= min_sample_dt {
            let eff_dt = dt.max(min_r).max(Duration::from_millis(1));
            let bw = self.round_acked as f64 / eff_dt.as_secs_f64();
            sampled_bw = Some(bw);
            if !al || bw >= self.bw_max_bps {
                self.bw_samples[self.round_idx] = bw;
                self.round_idx = (self.round_idx + 1) % BBR_BW_ROUNDS;
                let mut mx = 0.0f64;
                for &v in &self.bw_samples {
                    if v > mx {
                        mx = v;
                    }
                }
                self.bw_max_bps = mx;
            }
        }
        let total = self.round_acked.saturating_add(self.round_lost);
        let loss_ratio = if total > 0 {
            self.round_lost as f64 / total as f64
        } else {
            0.0
        };
        if let Some(bw) = sampled_bw {
            if loss_ratio >= 0.08 && prev_max > 0.0 && bw <= prev_max * 1.05 {
                self.plateau_loss_rounds = self.plateau_loss_rounds.saturating_add(1).min(8);
            } else if loss_ratio < 0.04 || (prev_max > 0.0 && bw > prev_max * 1.08) {
                self.plateau_loss_rounds = 0;
            }
        }
        if self.persistent_cong && !self.bloated {
            self.persistent_cong = false;
            self.update_min_window();
        }
        if self.bloated || self.persistent_cong || min_r.is_zero() {
            self.bdp_floor = 0;
            if self.bloated && self.bw_max_bps > 0.0 && !min_r.is_zero() {
                let cap = (self.bw_max_bps * min_r.as_secs_f64() * 1.35)
                    .clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
                self.bloat_cap = cap.max(self.min).max(16 * self.mtu as u64);
            } else {
                self.bloat_cap = u64::MAX;
            }
        } else {
            self.bloat_cap = u64::MAX;
            let gain = if self.plateau_loss_rounds >= 3 {
                1.08
            } else if self.plateau_loss_rounds >= 2 {
                1.15
            } else if self.srtt >= Duration::from_millis(150) {
                if loss_ratio <= 0.01 {
                    1.95
                } else if loss_ratio <= 0.15 {
                    2.35
                } else if loss_ratio <= 0.30 {
                    1.85
                } else {
                    1.30
                }
            } else if loss_ratio <= 0.01 {
                1.65
            } else if loss_ratio <= 0.15 {
                2.0
            } else if loss_ratio <= 0.30 {
                1.75
            } else {
                1.25
            };
            let target = self.bw_max_bps * min_r.as_secs_f64() * gain;
            self.bdp_floor = target.clamp(0.0, BBR_MAX_BDP_FLOOR as f64) as u64;
        }
        self.round_end_pn = self.max_sent_pn;
        self.round_start = Some(n);
        self.round_acked = 0;
        self.round_lost = 0;
    }
    fn on_congestion_event(&mut self, n: Instant, s: Instant, p: bool, l: u64) {
        self.b.on_congestion_event(n, s, p, l);
        self.round_lost = self.round_lost.saturating_add(l);
        if p {
            self.persistent_cong = true;
            self.bdp_floor = 0;
            self.bloat_cap = u64::MAX;
            self.bw_samples = [0.0; BBR_BW_ROUNDS];
            self.bw_max_bps = 0.0;
            self.plateau_loss_rounds = 0;
            self.update_min_window();
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        let m = mtu.max(1200);
        self.mtu = m;
        self.update_min_window();
        self.b.on_mtu_update(m);
    }
    fn window(&self) -> u64 {
        self.effective_window()
    }
    fn initial_window(&self) -> u64 {
        self.b.initial_window().max(self.min)
    }
    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.b.metrics();
        m.congestion_window = self.effective_window();
        m
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
impl ControllerFactory for QuicBbrFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let m = mtu.max(1200);
        Box::new(QuicBbrController {
            b: Bbr::new(self.0.clone(), m),
            mtu: m,
            min: 32 * m as u64,
            min_rtt: Duration::ZERO,
            srtt: Duration::ZERO,
            max_sent_pn: 0,
            round_end_pn: 0,
            round_start: Some(now),
            round_acked: 0,
            round_lost: 0,
            round_idx: 0,
            bw_samples: [0.0; BBR_BW_ROUNDS],
            bw_max_bps: 0.0,
            plateau_loss_rounds: 0,
            bdp_floor: 0,
            bloat_cap: u64::MAX,
            persistent_cong: false,
            bloated: false,
        })
    }
}
