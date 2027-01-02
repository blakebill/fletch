use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadReport {
    pub generation: u64,
    pub skipped_proxies: usize,
}

#[async_trait]
pub trait InboundRebinder: Send + Sync {
    async fn rebind(
        &self,
        allow_lan: bool,
        bind_address: String,
        ipv6: bool,
        ports: Vec<u16>,
    ) -> Result<()>;
    async fn rebind_transparent(
        &self,
        _allow_lan: bool,
        _bind_address: String,
        _ipv6: bool,
        _redir_port: u16,
        _tproxy_port: u16,
    ) -> Result<()> {
        Ok(())
    }
    async fn sync_runtime_services(&self, _cfg: &RawConfig) -> Result<()> {
        Ok(())
    }
    fn manages_tun(&self) -> bool {
        false
    }
    fn sync_tun_mtu(&self, _mtu: u32) {}
}

impl Tunnel {
    pub async fn apply_runtime_services_sync(&self) -> Result<()> {
        let rb = self.rebinder.read().clone();
        let cfg = self.config.read().clone();
        if let Some(rb) = rb {
            rb.sync_runtime_services(&cfg).await?;
        }
        if !self.tun_active.load(Acquire) {
            *self.tun_stack.write() = normalize_stack_name(&cfg.tun.stack);
        }
        Ok(())
    }
    pub async fn set_tun_mtu(&self, raw: u32) -> u32 {
        let mtu = normalize_tun_mtu(raw);
        let prev = {
            self.config.write().tun.mtu = mtu;
            self.tun_mtu.swap(mtu, AcqRel)
        };
        let rb = self.rebinder.read().clone();
        if let Some(rb) = rb {
            rb.sync_tun_mtu(mtu);
        }
        #[cfg(feature = "client")]
        if let Some((luid, v6)) = *self.tun_iface.read() {
            crate::inbound::tun::win_route::update_interface_mtu(luid, mtu, v6);
        }
        #[cfg(all(feature = "client", target_os = "linux"))]
        if prev != mtu {
            let dev = self.linux_tun_dev.read().clone();
            if let Some(dev) = dev {
                let _ = tokio::process::Command::new("ip")
                    .args(["link", "set", "dev", &dev, "mtu", &mtu.to_string()])
                    .status()
                    .await;
            }
        }
        if prev != mtu {
            for w in self.wakers.read().iter() {
                let _ = w.send(());
            }
            crate::klog_info!("[TUN] Updated TUN MTU: {prev} -> {mtu}");
        }
        mtu
    }
    pub async fn apply_inbound_rebind(&self) -> Result<()> {
        let Some(rb) = self.rebinder.read().clone() else {
            return Ok(());
        };
        let (lan, addr, v6, ps, redir, tproxy) = {
            let c = self.config.read();
            (
                c.allow_lan,
                c.bind_address.clone(),
                c.ipv6,
                Self::listen_ports_from_config(&c),
                c.redir_port,
                c.tproxy_port,
            )
        };
        rb.rebind(lan, addr.clone(), v6, ps).await?;
        rb.rebind_transparent(lan, addr, v6, redir, tproxy).await
    }
    pub async fn reload_config(&self, cfg: RawConfig) -> Result<()> {
        self.reload_config_with_providers(cfg, None).await
    }
    pub async fn reload_config_with_providers(
        &self,
        cfg: RawConfig,
        staged_providers: Option<(Arc<dyn DynamicProviderLookup>, Arc<dyn RuleSetLookup>)>,
    ) -> Result<()> {
        self.reload_config_with_providers_report(cfg, staged_providers)
            .await
            .map(|_| ())
    }
    pub async fn reload_config_with_providers_report(
        &self,
        mut cfg: RawConfig,
        staged_providers: Option<(Arc<dyn DynamicProviderLookup>, Arc<dyn RuleSetLookup>)>,
    ) -> Result<ReloadReport> {
        let _commit = self.commit_lock.lock().await;
        if !cfg.tun.mtu_explicit.0 && cfg.tun.mtu == crate::config::DEFAULT_TUN_MTU {
            cfg.tun.mtu = self.get_tun_mtu();
        } else {
            cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
        }
        let prev_snap = self.routing_snapshot();
        let next_gen = prev_snap.generation + 1;
        let view_gen = self.dns.allocate_view_gen();
        let (has_staged_providers, staged_dp, staged_rp) = match staged_providers {
            Some((pp, rp)) => (true, Some(pp), Some(rp)),
            None => (
                false,
                prev_snap.dynamic_providers.clone(),
                prev_snap.rule_providers.clone(),
            ),
        };
        let dns = self.dns.clone();
        let geo = self.geo.clone();
        let local_ports = self.local_ports.clone();
        let staged_rp_build = staged_rp.clone();
        let (mut cfg, dns_view, next_snap) = crate::provider::run_provider_blocking(move || {
            let dns_view = dns.build_config_view(&cfg.dns, &cfg.hosts, view_gen);
            let next_snap = Arc::new(RoutingSnapshot::from_config_with_dns_view(
                next_gen,
                &cfg,
                geo.clone(),
                dns,
                dns_view.clone(),
                local_ports,
                staged_dp,
                staged_rp_build,
            ));
            geo.prewarm_bound_dat();
            (cfg, dns_view, next_snap)
        })
        .await?;
        cfg.rules.clear();
        let (log, np, pp) = (
            LogLevel::parse(&cfg.log_level),
            collect_local_ports(&cfg),
            self.local_ports.read().clone(),
        );
        let prev_egress = (
            self.egress.routing_mark(),
            self.egress.current_iface().unwrap_or_default(),
        );
        let rb = self.rebinder.read().clone();
        if let Some(rb) = rb {
            self.local_ports.write().extend(np.iter().copied());
            if let Err(err) = rb.sync_runtime_services(&cfg).await {
                *self.local_ports.write() = pp;
                self.egress.set_linux_options(prev_egress.0, &prev_egress.1);
                return Err(err);
            }
        }
        self.egress
            .set_linux_options(cfg.routing_mark, &cfg.interface_name);
        *self.local_ports.write() = np;
        let store_fake = cfg.profile.store_fake_ip && (cfg.dns.enable || cfg.tun.enable);
        if has_staged_providers {
            self.dns.set_rule_sets(staged_rp);
        }
        let dns_commit = self.dns.clone();
        let dns_cfg = cfg.dns.clone();
        crate::provider::run_provider_blocking(move || {
            dns_commit.commit_config_view(&dns_cfg, dns_view, store_fake);
        })
        .await?;
        LogHub::global().set_level(log);
        let (mtu, stack, groups) = (
            cfg.tun.mtu,
            normalize_stack_name(&cfg.tun.stack),
            cfg.proxy_groups.clone(),
        );
        self.egress
            .set_tcp_keepalive(cfg.keep_alive_idle, cfg.keep_alive_interval);
        if self.tun_active.load(Acquire) {
            cfg.tun.stack = self.tun_stack.read().clone();
        } else {
            *self.tun_stack.write() = stack;
        }
        *self.config.write() = cfg;
        let state_pairs: Vec<(Handler, Handler)> = {
            let latest_prev = self.routing_snapshot();
            let prev_map = latest_prev.proxies.read();
            let next_map = next_snap.proxies.read();
            next_map
                .iter()
                .filter_map(|(name, new_h)| {
                    prev_map
                        .get(name)
                        .map(|old_h| (new_h.clone(), old_h.clone()))
                })
                .collect()
        };
        for (new_h, old_h) in state_pairs {
            new_h.inherit_runtime_state(old_h.as_ref());
        }
        let prev_dp_ptr = prev_snap
            .dynamic_providers
            .as_ref()
            .map(|p| Arc::as_ptr(p) as *const () as usize);
        let prev_rp_ptr = prev_snap
            .rule_providers
            .as_ref()
            .map(|p| Arc::as_ptr(p) as *const () as usize);
        let skipped_proxies = next_snap.skipped_proxies;
        self.routing.rcu(|cur| {
            if has_staged_providers {
                return next_snap.clone();
            }
            let cur_dp_ptr = cur
                .dynamic_providers
                .as_ref()
                .map(|p| Arc::as_ptr(p) as *const () as usize);
            let cur_rp_ptr = cur
                .rule_providers
                .as_ref()
                .map(|p| Arc::as_ptr(p) as *const () as usize);
            if cur_dp_ptr == prev_dp_ptr && cur_rp_ptr == prev_rp_ptr {
                return next_snap.clone();
            }
            let merged_dp = if cur_dp_ptr != prev_dp_ptr {
                cur.dynamic_providers.clone()
            } else {
                next_snap.dynamic_providers.clone()
            };
            let merged_rp = if cur_rp_ptr != prev_rp_ptr {
                cur.rule_providers.clone()
            } else {
                next_snap.rule_providers.clone()
            };
            Arc::new(next_snap.fork_with_providers(merged_dp, merged_rp))
        });
        self.proxies.set(&self.routing_snapshot().proxies);
        self.bump_proxy_state_version();
        self.set_tun_mtu(mtu).await;
        self.probe_recent_ms.lock().clear();
        self.restart_health_checks(&groups);
        if let Some(warn) = next_snap.geo_deps.audit(&self.geo).format_warning() {
            crate::flog_event!(LogLevel::Warning, "geodata", "missing_dependency", "{warn}");
        }
        crate::klog_info!("[config] applied snapshot gen={next_gen}");
        Ok(ReloadReport {
            generation: next_gen,
            skipped_proxies,
        })
    }
    pub fn set_providers(&self, pp: Arc<dyn DynamicProviderLookup>, rp: Arc<dyn RuleSetLookup>) {
        self.routing
            .rcu(|cur| cur.with_providers(pp.clone(), rp.clone()));
        self.proxies.set(&self.routing_snapshot().proxies);
        self.dns.set_rule_sets(Some(rp));
        self.sync_all_groups();
        self.bump_proxy_state_version();
    }
    pub fn sync_all_groups(&self) {
        self.routing_snapshot().sync_all_groups();
        self.bump_proxy_state_version();
    }
}
