# SHAP Audit Report — IT (run-20260720T055156-335b1d)

**Total alerts processed:** 165
**Features tracked:** 57
**High-rate threshold:** 50% (feature in top-3 >= this fraction of alerts)

---

## Feature Appearance Rates (top-3 frequency)

| Rank | Feature | Count | Rate | Status |
|------|---------|-------|------|--------|
| 1 | `entity_auth_failure_count` | 164 | 99.4% | DOMINANT — review if signal or artifact |
| 2 | `result_is_failure` | 85 | 51.5% | DOMINANT — review if signal or artifact |
| 3 | `auth_unexpected_failure` | 85 | 51.5% | DOMINANT — review if signal or artifact |
| 4 | `day_of_week` | 79 | 47.9% | active |
| 5 | `event_type_frequency_rank` | 79 | 47.9% | active |
| 6 | `hour_baseline_frequency` | 1 | 0.6% | active |
| 7 | `hour_relative_frequency` | 1 | 0.6% | active |
| 8 | `day_baseline_frequency` | 1 | 0.6% | active |
| 9 | `hour_of_day` | 0 | 0.0% | NEVER in top-3 — consider review |
| 10 | `is_business_hours` | 0 | 0.0% | NEVER in top-3 — consider review |
| 11 | `is_peak_hour` | 0 | 0.0% | NEVER in top-3 — consider review |
| 12 | `time_since_last_seen_hours` | 0 | 0.0% | NEVER in top-3 — consider review |
| 13 | `event_type_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 14 | `action_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 15 | `result_failure_rate_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 16 | `source_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 17 | `entity_observation_count` | 0 | 0.0% | NEVER in top-3 — consider review |
| 18 | `baseline_window_days` | 0 | 0.0% | NEVER in top-3 — consider review |
| 19 | `dst_ip_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 20 | `src_ip_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 21 | `port_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 22 | `protocol_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 23 | `port_baseline_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 24 | `protocol_baseline_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 25 | `bytes_out_z_score` | 0 | 0.0% | NEVER in top-3 — consider review |
| 26 | `bytes_out_percentile_rank` | 0 | 0.0% | NEVER in top-3 — consider review |
| 27 | `unique_dst_ips_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 28 | `connection_count_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 29 | `process_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 30 | `parent_process_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 31 | `parent_child_pair_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 32 | `process_frequency_rank` | 0 | 0.0% | NEVER in top-3 — consider review |
| 33 | `unique_processes_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 34 | `process_event_count_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 35 | `pid_z_score` | 0 | 0.0% | NEVER in top-3 — consider review |
| 36 | `has_command_line` | 0 | 0.0% | NEVER in top-3 — consider review |
| 37 | `logon_type_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 38 | `auth_package_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 39 | `logon_type_baseline_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 40 | `auth_package_baseline_frequency` | 0 | 0.0% | NEVER in top-3 — consider review |
| 41 | `auth_failure_rate_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 42 | `auth_event_count_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 43 | `windows_event_id_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 44 | `modbus_register_z_score` | 0 | 0.0% | NEVER in top-3 — consider review |
| 45 | `modbus_value_z_score` | 0 | 0.0% | NEVER in top-3 — consider review |
| 46 | `modbus_register_is_in_range` | 0 | 0.0% | NEVER in top-3 — consider review |
| 47 | `modbus_value_is_in_range` | 0 | 0.0% | NEVER in top-3 — consider review |
| 48 | `modbus_function_code_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 49 | `supervisory_host_is_novel` | 0 | 0.0% | NEVER in top-3 — consider review |
| 50 | `modbus_event_count_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 51 | `has_user_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 52 | `has_host_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 53 | `has_source_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 54 | `has_user_host_baseline` | 0 | 0.0% | NEVER in top-3 — consider review |
| 55 | `entity_unique_dst_ips` | 0 | 0.0% | NEVER in top-3 — consider review |
| 56 | `entity_unique_processes` | 0 | 0.0% | NEVER in top-3 — consider review |
| 57 | `entity_modbus_event_count` | 0 | 0.0% | NEVER in top-3 — consider review |

---

## Summary

### Consistently dominant (rate >= 50%) — 3 features
These features appear in the top-3 of >= 50% of alerts.
Verify they represent genuine signal, not a data artefact.

- `result_is_failure` (rate: 51.5%)
- `auth_unexpected_failure` (rate: 51.5%)
- `entity_auth_failure_count` (rate: 99.4%)

### Never in top-3 — 49 features
These features contributed zero top-3 appearances across all 165 alerts.
Flag for human review. Do NOT auto-remove — may contribute in ensemble or edge cases.

- `hour_of_day`
- `is_business_hours`
- `is_peak_hour`
- `time_since_last_seen_hours`
- `event_type_frequency`
- `action_frequency`
- `result_failure_rate_baseline`
- `source_frequency`
- `entity_observation_count`
- `baseline_window_days`
- `dst_ip_is_novel`
- `src_ip_is_novel`
- `port_is_novel`
- `protocol_is_novel`
- `port_baseline_frequency`
- `protocol_baseline_frequency`
- `bytes_out_z_score`
- `bytes_out_percentile_rank`
- `unique_dst_ips_baseline`
- `connection_count_baseline`
- `process_is_novel`
- `parent_process_is_novel`
- `parent_child_pair_is_novel`
- `process_frequency_rank`
- `unique_processes_baseline`
- `process_event_count_baseline`
- `pid_z_score`
- `has_command_line`
- `logon_type_is_novel`
- `auth_package_is_novel`
- `logon_type_baseline_frequency`
- `auth_package_baseline_frequency`
- `auth_failure_rate_baseline`
- `auth_event_count_baseline`
- `windows_event_id_is_novel`
- `modbus_register_z_score`
- `modbus_value_z_score`
- `modbus_register_is_in_range`
- `modbus_value_is_in_range`
- `modbus_function_code_is_novel`
- `supervisory_host_is_novel`
- `modbus_event_count_baseline`
- `has_user_baseline`
- `has_host_baseline`
- `has_source_baseline`
- `has_user_host_baseline`
- `entity_unique_dst_ips`
- `entity_unique_processes`
- `entity_modbus_event_count`

> **Note:** No features are automatically removed or deprecated based on SHAP tally.
> This report is for human review only. Registry changes require explicit human decision.
