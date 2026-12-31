// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use guest_api::{Container, GpuInfoResponse, SystemInfo};
use rinja::Template;

mod filters {
    use anyhow::Result;

    pub fn cname<'a>(s: &'a Option<&'a String>) -> Result<&'a str, rinja::Error> {
        let name = s.map(|s| s.as_str()).unwrap_or_default();
        Ok(name.strip_prefix("/").unwrap_or(name))
    }

    pub fn hsize(s: &u64) -> Result<String, rinja::Error> {
        // convert bytes to human readable size
        let mut size = *s as f64;
        let units = ["B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"];
        let mut unit_index = 0;
        while size >= 1024.0 && unit_index < units.len() - 1 {
            size /= 1024.0;
            unit_index += 1;
        }
        Ok(format!(
            "{:.2} {}",
            size,
            units.get(unit_index).unwrap_or(&"?")
        ))
    }

    pub fn hex(s: &[u8]) -> Result<String, rinja::Error> {
        Ok(hex::encode(s))
    }

    /// Renders a second count as `1d 2h 3m 4s`. `SystemInfo.uptime` is a
    /// `uint64` of seconds and the page printed it raw, so a guest one minute
    /// into its life displayed `68` with no unit at all.
    ///
    /// Display only: `dstack_guest_uptime_seconds` keeps the raw count, which
    /// is what a Prometheus gauge of that name has to carry.
    pub fn hduration(s: &u64) -> Result<String, rinja::Error> {
        let (days, hours) = (s / 86_400, (s % 86_400) / 3_600);
        let (minutes, seconds) = ((s % 3_600) / 60, s % 60);
        let mut out = String::new();
        if days > 0 {
            out.push_str(&format!("{days}d "));
        }
        if days > 0 || hours > 0 {
            out.push_str(&format!("{hours}h "));
        }
        if days > 0 || hours > 0 || minutes > 0 {
            out.push_str(&format!("{minutes}m "));
        }
        out.push_str(&format!("{seconds}s"));
        Ok(out)
    }

    /// Recovers a load average from the fixed-point `u32` the wire carries.
    ///
    /// `SystemInfo.loadavg_*` is the load times 100, so every consumer has to
    /// divide it back. The dashboard did divide, then appended a `%`; a load
    /// average is a count of runnable tasks, not a percentage, and `1.00` on a
    /// single-core guest means saturated rather than one percent. `/metrics`
    /// did not divide at all, so a load of 0.40 was published as `40`.
    pub fn load(s: &u32) -> Result<String, rinja::Error> {
        Ok(format!("{:.2}", f64::from(*s) / 100.0))
    }

    /// Drops a zero PCI domain. NVML reports `00000000:01:00.0` where lspci and
    /// the kernel print `0000:01:00.0` or just `01:00.0`.
    ///
    /// Only a zero domain is dropped, and only from the three-field form: a
    /// non-zero domain distinguishes two cards that would otherwise display the
    /// same address, and `00:00.0` is a bus, not a domain.
    ///
    /// Display only. `/metrics` keeps the full string, because that is what
    /// host-side tooling joins on.
    pub fn short_bdf(s: &str) -> Result<&str, rinja::Error> {
        let Some((domain, rest)) = s.split_once(':') else {
            return Ok(s);
        };
        if rest.contains(':') && !domain.is_empty() && domain.bytes().all(|b| b == b'0') {
            return Ok(rest);
        }
        Ok(s)
    }

    /// The label set every `dstack_gpu_*` series carries, matching
    /// dcgm-exporter so host-side tooling that speaks BDF can correlate.
    /// Written once here rather than repeated in the template for each metric.
    pub fn gpu_labels(gpu: &guest_api::GpuDevice) -> Result<String, rinja::Error> {
        Ok(format!(
            "{{index=\"{}\", uuid=\"{}\", pci_bus_id=\"{}\"}}",
            gpu.index,
            prometheus_label(&gpu.uuid)?,
            prometheus_label(&gpu.pci_bus_id)?,
        ))
    }

    /// [`gpu_labels`] plus the PCIe DSN. Kept off every other series so adding
    /// it did not change their label sets; join on this one.
    pub fn gpu_info_labels(gpu: &guest_api::GpuDevice) -> Result<String, rinja::Error> {
        Ok(format!(
            "{{index=\"{}\", uuid=\"{}\", pci_bus_id=\"{}\", pci_dsn=\"{}\"}}",
            gpu.index,
            prometheus_label(&gpu.uuid)?,
            prometheus_label(&gpu.pci_bus_id)?,
            prometheus_label(&gpu.pci_dsn)?,
        ))
    }

    pub fn prometheus_label(s: &str) -> Result<String, rinja::Error> {
        Ok(s.replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('"', "\\\""))
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct Dashboard {
    pub app_name: String,
    pub app_id: Vec<u8>,
    pub instance_id: Vec<u8>,
    pub device_id: Vec<u8>,
    pub key_provider_info: String,
    pub tcb_info: String,
    pub containers: Vec<Container>,
    pub system_info: SystemInfo,
    /// The host's sysinfo and GPU collection may be shown: published by the
    /// app (`public_sysinfo`) *and* granted to this caller.
    pub show_sysinfo: bool,
    /// The TCB document may be shown: published by the app
    /// (`public_tcbinfo`) *and* granted to this caller.
    pub show_tcb: bool,
    pub cloud_vendor: String,
    pub cloud_product: String,
    pub gpu_info: GpuInfoResponse,
    /// Whether the caller may see the identity block at all. The page itself
    /// already needs `guest:dashboard`; this narrows what it shows, block by
    /// block, so a token for one kind of data does not carry the rest.
    pub show_identity: bool,
    /// Whether the container table is shown. Also decides whether the
    /// container list is collected: a scope that hides a block should not pay
    /// for producing it.
    pub show_containers: bool,
    /// Whether the logs column is shown. Requires `public_logs` as well -- a
    /// scope cannot unlock logs the app did not publish.
    pub show_logs: bool,
}

#[derive(Template)]
#[template(path = "metrics.tpl", escape = "none")]
pub struct Metrics {
    pub system_info: SystemInfo,
    pub gpu_info: GpuInfoResponse,
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest_api::GpuDevice;
    use rinja::Template;

    fn render(gpu_info: GpuInfoResponse) -> String {
        Metrics {
            system_info: Default::default(),
            gpu_info,
        }
        .render()
        .expect("render")
    }

    fn gpu(index: u32) -> GpuDevice {
        GpuDevice {
            index,
            uuid: format!("GPU-{index}"),
            pci_bus_id: format!("00000000:0{index}:00.0"),
            ..Default::default()
        }
    }

    /// The regression this whole design exists for: a sample older than the
    /// collection TTL is still exposed. Emitting nothing meant every scrape at
    /// Prometheus' default interval saw zero GPU series on a healthy card.
    #[test]
    fn a_stale_sample_still_produces_series() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                utilization_gpu: Some(37),
                ..gpu(0)
            }],
            sample_age_ms: Some(60_000),
            ..Default::default()
        });
        assert!(body.contains(
            r#"dstack_gpu_utilization_percent{index="0", uuid="GPU-0", pci_bus_id="00000000:00:00.0"} 37"#
        ));
        assert!(body.contains("dstack_gpu_nvml_up 1"));
        assert!(body.contains("dstack_gpu_sample_age_seconds 60"));
    }

    /// A field NVML could not answer must be absent, not zero: a scraped 0 is
    /// indistinguishable from an idle GPU.
    #[test]
    fn a_field_that_failed_to_sample_emits_no_series() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                utilization_gpu: None,
                temperature_c: Some(0),
                ..gpu(0)
            }],
            ..Default::default()
        });
        assert!(!body.contains("dstack_gpu_utilization_percent{"));
        assert!(body.contains(r#"dstack_gpu_temperature_celsius{index="0""#));
    }

    /// Failed queries are counted from a list. When they were a `"; "`-joined
    /// string, a message containing that separator inflated the count.
    #[test]
    fn query_errors_counts_entries_not_separators() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                errors: vec![
                    "power: not supported".into(),
                    "memory: unknown error; retry advised".into(),
                ],
                ..gpu(0)
            }],
            ..Default::default()
        });
        assert!(body.contains(
            r#"dstack_gpu_query_errors{index="0", uuid="GPU-0", pci_bus_id="00000000:00:00.0"} 2"#
        ));
    }

    /// A guest with no GPU reports `nvml_up 1` with no devices: the collector
    /// ran and found nothing. `nvml_up 0` is reserved for "could not tell".
    #[test]
    fn a_guest_without_gpus_is_not_reported_as_a_collection_failure() {
        let body = render(GpuInfoResponse::default());
        assert!(body.contains("dstack_gpu_nvml_up 1"));
        assert!(!body.contains("dstack_gpu_utilization_percent{"));
        assert!(!body.contains("dstack_gpu_cc_ready"));

        let failed = render(GpuInfoResponse {
            error: "NVIDIA driver is not loaded".into(),
            ..Default::default()
        });
        assert!(failed.contains("dstack_gpu_nvml_up 0"));
    }

    /// The DSN rides on `dstack_gpu_info` only. The other series keep the
    /// label set they had, so upgrading does not split their history.
    #[test]
    fn the_dsn_is_only_on_the_info_series() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                pci_dsn: "01-23-45-67-89-ab-cd-ef".into(),
                utilization_gpu: Some(5),
                ..gpu(1)
            }],
            ..Default::default()
        });
        assert!(body.contains(
            r#"dstack_gpu_info{index="1", uuid="GPU-1", pci_bus_id="00000000:01:00.0", pci_dsn="01-23-45-67-89-ab-cd-ef"} 1"#
        ), "{body}");
        assert!(body.contains(
            r#"dstack_gpu_utilization_percent{index="1", uuid="GPU-1", pci_bus_id="00000000:01:00.0"} 5"#
        ));
    }

    /// Label values are escaped, so a hostile UUID cannot inject a series.
    #[test]
    fn label_values_are_escaped() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                uuid: r#"GPU-"injected" \ end"#.into(),
                utilization_gpu: Some(1),
                ..gpu(0)
            }],
            ..Default::default()
        });
        assert!(body.contains(r#"uuid="GPU-\"injected\" \\ end""#), "{body}");
    }

    /// Watts are rendered from milliwatts. Raw f32 Display would print
    /// 70.123001 for a card drawing 70.123 W.
    #[test]
    fn dashboard_power_is_formatted_to_one_decimal() {
        let dashboard = Dashboard {
            app_name: String::new(),
            app_id: vec![],
            instance_id: vec![],
            device_id: vec![],
            key_provider_info: String::new(),
            tcb_info: String::new(),
            containers: vec![],
            system_info: Default::default(),
            show_sysinfo: true,
            show_tcb: false,
            cloud_vendor: String::new(),
            cloud_product: String::new(),
            show_identity: true,
            show_containers: true,
            show_logs: true,
            gpu_info: GpuInfoResponse {
                gpus: vec![GpuDevice {
                    power_usage_mw: Some(70_123),
                    ..gpu(0)
                }],
                cc_enabled: Some(true),
                sample_age_ms: Some(2_500),
                ..Default::default()
            },
        };
        let html = dashboard.render().expect("render");
        assert!(html.contains("70.1 W"), "{html}");
    }

    /// The CC fields are labelled rows, so the value carries no prose of its
    /// own. What must not come back is the old run-on line, and the age has to
    /// round like every other number on the page.
    #[test]
    fn dashboard_renders_the_gpu_header_as_labelled_rows() {
        let html = dashboard_with(GpuInfoResponse {
            gpus: vec![gpu(0)],
            cc_enabled: Some(true),
            cc_ready: Some(false),
            sample_age_ms: Some(1_049),
            ..Default::default()
        });
        assert!(html.contains(">Confidential Computing<"), "{html}");
        assert!(html.contains(">true<"), "{html}");
        assert!(html.contains(">GPU Ready State<"), "{html}");
        assert!(html.contains(">false<"), "{html}");
        assert!(html.contains("1.0 s"), "{html}");
        assert!(!html.contains("enabled = true"), "{html}");
    }

    /// An unset field is a third state, not a false. Reporting a GPU whose CC
    /// status could not be read as `false` would invert the claim.
    #[test]
    fn dashboard_distinguishes_unknown_cc_state_from_false() {
        let html = dashboard_with(GpuInfoResponse {
            gpus: vec![gpu(0)],
            cc_enabled: None,
            cc_ready: None,
            ..Default::default()
        });
        assert!(html.contains(">unknown<"), "{html}");
        assert!(!html.contains(">false<"), "{html}");
    }

    /// Every other block on the page is a card. A bare paragraph on the page
    /// background is what this section used to render into.
    #[test]
    fn dashboard_keeps_the_gpu_section_inside_a_card() {
        let html = dashboard_with(GpuInfoResponse::default());
        assert!(
            html.contains(r#"<div class="info-section">No NVIDIA GPUs</div>"#),
            "{html}"
        );
    }

    /// The zero domain is display noise, but only the noise may go. A non-zero
    /// domain is what tells two cards on a multi-domain host apart, and
    /// `00:00.0` is bus zero, not a domain that can be dropped.
    #[test]
    fn the_pci_domain_is_dropped_only_where_it_carries_nothing() {
        use super::filters::short_bdf;

        assert_eq!(short_bdf("00000000:01:00.0").unwrap(), "01:00.0");
        assert_eq!(short_bdf("0000:01:00.0").unwrap(), "01:00.0");
        assert_eq!(short_bdf("00010000:01:00.0").unwrap(), "00010000:01:00.0");
        assert_eq!(short_bdf("00:00.0").unwrap(), "00:00.0");
        assert_eq!(short_bdf("01:00.0").unwrap(), "01:00.0");
    }

    /// The dashboard drops the UUID column and shortens the address. Neither
    /// may reach `/metrics`: those labels are what a host-side exporter joins
    /// on, so they carry the identifiers verbatim.
    #[test]
    fn metrics_labels_keep_the_full_identifiers() {
        let body = render(GpuInfoResponse {
            gpus: vec![GpuDevice {
                uuid: "GPU-b2880e21-86ab".into(),
                pci_bus_id: "00000000:01:00.0".into(),
                ..gpu(0)
            }],
            ..Default::default()
        });
        assert!(body.contains(r#"uuid="GPU-b2880e21-86ab""#), "{body}");
        assert!(body.contains(r#"pci_bus_id="00000000:01:00.0""#), "{body}");
    }

    /// A bare `68` on the page said neither seconds nor minutes. The unit has
    /// to survive every magnitude, including the boundary where a field first
    /// becomes non-zero.
    #[test]
    fn uptime_is_rendered_with_units() {
        use super::filters::hduration;

        assert_eq!(hduration(&0).unwrap(), "0s");
        assert_eq!(hduration(&68).unwrap(), "1m 8s");
        assert_eq!(hduration(&3_600).unwrap(), "1h 0m 0s");
        assert_eq!(hduration(&90_061).unwrap(), "1d 1h 1m 1s");
    }

    /// The wire carries the load times 100. Both consumers got it wrong in
    /// opposite directions: the page divided and then called the result a
    /// percentage, `/metrics` published the undivided integer.
    #[test]
    fn load_average_is_neither_scaled_nor_a_percentage() {
        use super::filters::load;

        assert_eq!(load(&40).unwrap(), "0.40");
        assert_eq!(load(&100).unwrap(), "1.00");
        assert_eq!(load(&1_234).unwrap(), "12.34");
    }

    /// A gauge named `load1` reporting 40 for a load of 0.40 is off by two
    /// orders of magnitude, which is worse than the cosmetic `%` on the page.
    #[test]
    fn metrics_publish_load_averages_unscaled() {
        let body = Metrics {
            system_info: SystemInfo {
                loadavg_one: 40,
                loadavg_five: 100,
                loadavg_fifteen: 1_234,
                ..Default::default()
            },
            gpu_info: Default::default(),
        }
        .render()
        .expect("render");
        assert!(body.contains("dstack_guest_load1 0.40"), "{body}");
        assert!(body.contains("dstack_guest_load5 1.00"), "{body}");
        assert!(body.contains("dstack_guest_load15 12.34"), "{body}");
        assert!(body.contains("system_load_average_1m 0.40"), "{body}");
    }

    /// A caller granted only `guest:dashboard` gets the page and nothing on
    /// it. Each block is guarded independently, so a missing guard shows up as
    /// data in an otherwise empty document rather than as a stray heading.
    #[test]
    fn a_dashboard_granted_no_block_renders_none_of_them() {
        let (app_id, instance_id, device_id) = ([0xd3u8; 32], [0xe5u8; 32], [0xf7u8; 32]);
        let html = Dashboard {
            app_name: "secret-app".into(),
            app_id: app_id.to_vec(),
            instance_id: instance_id.to_vec(),
            device_id: device_id.to_vec(),
            key_provider_info: "secret-kms".into(),
            tcb_info: "secret-tcb".into(),
            containers: vec![Container {
                names: vec!["secret-container".into()],
                status: "running".into(),
                ..Default::default()
            }],
            system_info: SystemInfo {
                os_name: "secret-os".into(),
                cpu_model: "secret-cpu".into(),
                ..Default::default()
            },
            show_identity: false,
            show_sysinfo: false,
            show_containers: false,
            show_logs: false,
            show_tcb: false,
            cloud_vendor: "secret-vendor".into(),
            cloud_product: "secret-product".into(),
            gpu_info: Default::default(),
        }
        .render()
        .expect("render");
        for hidden in [
            "secret-app".to_owned(),
            hex::encode(app_id),
            hex::encode(instance_id),
            hex::encode(device_id),
            "secret-kms".into(),
            "secret-tcb".into(),
            "secret-container".into(),
            "secret-os".into(),
            "secret-cpu".into(),
            "secret-vendor".into(),
            "Deployed Containers".into(),
            "TCB Info".into(),
            "Node Information".into(),
        ] {
            assert!(!html.contains(&hidden), "{hidden} leaked into {html}");
        }
    }

    fn dashboard_with(gpu_info: GpuInfoResponse) -> String {
        Dashboard {
            app_name: String::new(),
            app_id: vec![],
            instance_id: vec![],
            device_id: vec![],
            key_provider_info: String::new(),
            tcb_info: String::new(),
            containers: vec![],
            system_info: Default::default(),
            show_sysinfo: true,
            show_tcb: false,
            cloud_vendor: String::new(),
            cloud_product: String::new(),
            show_identity: true,
            show_containers: true,
            show_logs: true,
            gpu_info,
        }
        .render()
        .expect("render")
    }
}
