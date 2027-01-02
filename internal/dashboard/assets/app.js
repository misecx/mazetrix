// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
// Mazetrix CE 1.2 — Institutional Tonal Command Console (Strict CSP, Zero Inline Scripts)

(() => {
  'use strict';

  const I18N = {
    vi: {
      setup_heading: 'Khởi tạo tài khoản Super Admin',
      setup_desc: 'Chưa có tài khoản quản trị nào. Tạo tài khoản đầu tiên để bảo vệ Command Console (:9090).',
      setup_code_lbl: 'Mã xác nhận khởi tạo (MAZETRIX_SETUP_CODE)',
      setup_pass_lbl: 'Mật khẩu (tối thiểu 10 ký tự)',
      setup_pass2_lbl: 'Nhập lại mật khẩu',
      setup_otp_toggle: 'Bật xác thực 2 lớp OTP (TOTP Authenticator)',
      setup_otp_verify_lbl: 'Nhập mã 6 số từ app Authenticator để xác nhận',
      setup_submit: 'Tạo tài khoản & Đăng nhập',
      setup_pass_mismatch: 'Mật khẩu nhập lại không khớp.',
      login_user: 'Tên đăng nhập',
      login_pass: 'Mật khẩu',
      login_totp: 'Mã MFA TOTP (tùy chọn — bỏ trống nếu chưa bật)',
      login_submit: 'Đăng nhập an toàn',
      nav_users: 'Tài khoản & OTP',
      usr_heading: 'Quản lý Tài khoản Quản trị & OTP',
      usr_col_source: 'Nguồn',
      usr_form_title: 'Thêm / Cập nhật Tài khoản',
      usr_pass_opt: 'Mật khẩu (tối thiểu 10 ký tự khi tạo mới)',
      usr_otp_mode: 'Cấu hình OTP:',
      usr_otp_keep: 'Giữ nguyên',
      usr_otp_set: 'Tạo / Bật OTP mới',
      usr_otp_off: 'Tắt OTP',
      usr_btn_gen_otp: 'Sinh mã OTP',
      usr_btn_save: 'Lưu tài khoản',
      usr_keys_heading: 'API Keys tự động hóa (Bearer mzk_)',
      usr_ph_key_name: 'Tên API Key (vd: ci-siem-sync)',
      usr_btn_new_key: 'Tạo API Key',
      usr_key_once: 'Sao chép ngay (chỉ hiển thị 1 lần):',
      usr_col_key_name: 'Tên Key',
      lbl_total_short: 'tổng',
      lbl_ai_agents: 'Tác nhân AI',
      dr_ip: 'IP nguồn',
      dr_family: 'Nhóm trình duyệt',
      dr_score_req: 'Điểm / Yêu cầu',
      dr_pages_assets: 'Trang / Tài nguyên',
      dr_bot_agent: 'Bot / Tác nhân ký số',
      dr_cost: 'Chi phí tiêu hao',
      dr_tries_held: 'Thử đăng nhập / Giữ chân',

      dom_overview: 'Tổng quan',
      dom_rings: 'Phòng vệ 3 vòng',
      dom_forensics: 'Điều tra & Mồi',
      dom_governance: 'Triển khai & Chính sách',
      dom_siem: 'SIEM & Kiểm toán',

      crumb_overview: 'Toàn cảnh 3 vòng',
      nav_ring1: 'Vòng 1 · Web & API',
      nav_ring2: 'Vòng 2 · Cảm biến biên',
      nav_ring3: 'Vòng 3 · Nội bộ & AD',
      nav_sessions: 'Phiên & Điều tra',
      nav_bait: 'Honeytoken & Tệp mồi',
      nav_connectors: 'Website & Bộ kết nối',
      nav_policies: 'Chính sách & Allowlist',
      nav_license: 'Chứng thư Dịch vụ & Định danh',
      nav_siem_storage: 'Lưu trữ 3 tầng & SIEM',
      nav_audit: 'Nhật ký Kiểm toán',

      logout: 'Đăng xuất',
      kpi_requests: 'Yêu cầu đã xử lý',
      kpi_trapped: 'Phiên bị cô lập đánh lừa',
      kpi_honeytokens: 'Honeytoken kích hoạt',
      kpi_honeytokens_badge: 'Bằng chứng thực',
      kpi_honeytokens_sub: 'Bằng chứng xâm nhập xác thực',
      kpi_held: 'Thời gian giữ chân & Chi phí',
      hero_kicker: 'TELEMETRY TỨC THỜI · Mazetrix CE',
      hero_lbl_dec: 'Đánh lừa',
      hero_lbl_asym: 'Tiêu hao',
      hero_summary_mid: 'lưu lượng hợp lệ đi thẳng',
      hero_summary_tail: 'phiên đang bị đánh lừa',
      chart_title: 'Lưu lượng & Hoạt động đánh lừa (mỗi 5s)',
      leg_real: 'Hợp lệ',
      leg_chal: 'Thử thách',
      leg_dec: 'Đánh lừa / AI',
      posture_title: 'Thế trận phòng vệ 3 vòng',
      posture_sub: 'Nhấp để xem chi tiết',
      st_active: 'Hoạt động',
      st_listening: 'Giám sát',
      st_armed: 'Sẵn sàng',
      st_alert: 'Cảnh báo',
      st_disabled: 'Chưa bật',
      st_degraded: 'Suy giảm',
      st_quiet: 'Quiet Shield',
      st_monitor: 'Log Only',
      live_alerts_title: 'Cảnh báo trực tiếp & Sự kiện đánh lừa',
      flt_all: 'Tất cả',
      flt_crit: 'Nghiêm trọng',
      flt_high: 'Cao',
      flt_info: 'Thông tin',

      col_time: 'Thời gian',
      col_sev: 'Mức độ',
      col_site: 'Site / Vòng',
      col_signal: 'Tín hiệu',
      col_ip: 'IP nguồn',
      col_detail: 'Chi tiết',
      col_action: 'Thao tác',
      col_level: 'Trạng thái',
      col_score: 'Điểm',
      col_held: 'Giữ chân',
      col_vol: 'Khối lượng',
      col_bait_label: 'Vị trí đặt mồi',
      col_bait_files: 'Tệp mồi đã sinh',
      col_created: 'Thời điểm tạo',
      col_allow_reason: 'Loại / Lý do',
      col_allow_exp: 'Hết hạn',

      ring1_heading: 'Vòng 1 — Các Website & API đang được bảo vệ',
      btn_add_site: '+ Tích hợp Website',
      ring2_heading: 'Vòng 2 — Cảm biến biên mạng (VPN / Mail / Git / TCP Decoys)',
      ring2_badge_lbl: 'Cảm biến TCP & Dịch vụ mồi',
      ring3_heading: 'Vòng 3 — Active Directory, DNS Canary & Tệp mồi nội bộ',
      btn_goto_bait: 'Quản lý bộ tệp mồi',

      sessions_heading: 'Phiên trực tiếp & Truy vết mối đe dọa',
      btn_add_allow: '+ Allowlist CIDR',
      bait_heading: 'Tạo bộ tệp mồi Vòng 3 (Honeytokens + .docx / .xlsx / .pdf / .env)',
      btn_gen_bait: 'Sinh bộ mồi & Đăng ký Hub',
      ph_bait_label: 'Vị trí đặt mồi, vd: fs01:/share/IT/backup',
      ph_bait_beacon: 'Beacon URL (tùy chọn), vd: https://vpn.example.vn',

      wizard_heading: 'Trình hướng dẫn tích hợp 2 mô hình (Add-on & Standalone)',
      wizard_m1_desc: 'Gắn Thin Connector vào Web Server hiện có với đảm bảo Fail-Open ≤ 10ms, không đổi DNS hay chứng chỉ TLS.',
      wizard_m2_desc: 'Reverse proxy độc lập (VM/Container/K8s/Cloud) kèm TLS SNI, JA4 nguyên bản và đầy đủ cảm biến Vòng 2/3.',
      wizard_prof_monitor: 'Profile: monitor (Khuyến nghị khởi đầu)',
      btn_copy: 'Sao chép',

      pol_heading: 'Chuyển đổi Profile & Chế độ thi hành trực tiếp',
      lbl_profile: 'Hồ sơ bảo vệ (Protection Profile)',
      lbl_enforce: 'Chế độ thi hành (Enforcement Mode)',
      enf_log_only: 'log_only (Giám sát — 0% chặn)',
      enf_chal_only: 'challenge_only (Chỉ thử thách)',
      enf_full: 'full (Chặn + Thế giới ảo đánh lừa)',
      btn_apply_pol: 'Áp dụng tức thì (Không gián đoạn)',
      allow_heading: 'Danh sách cho phép động (Allowlist TTL)',
      ph_allow_cidr: 'IP hoặc CIDR, vd: 203.113.10.0/24',
      ph_allow_ttl: 'TTL (phút)',
      ph_allow_reason: 'Lý do cấp phép',
      btn_add_short: 'Thêm',
      allow_static: 'Cấu hình tĩnh',
      allow_permanent: 'Vĩnh viễn',
      allow_empty: 'Chưa có dải IP/CIDR nào trong danh sách cho phép.',
      ps_heading: 'AI Prompt Shield — Chỉ dẫn phòng thủ chống AI tấn công',
      ps_btn_preview: 'Xem trước',
      ps_btn_reset: 'Khôi phục mặc định',
      ps_lbl_enabled: 'Bật AI Prompt Shield trên bẫy mồi',
      ps_lbl_rotate: 'Xoay đa hình theo yêu cầu',
      ps_lbl_max: 'Tối đa quy tắc/lượt:',
      ps_btn_save_cfg: 'Lưu cấu hình',
      ps_lbl_prev_target: 'Định dạng:',
      ps_lbl_prev_trapped: 'Phiên đã bị bẫy (Deceive)',
      ps_btn_run_prev: 'Chạy xem trước',
      ps_col_status: 'Trạng thái',
      ps_col_id_name: 'ID / Tên',
      ps_col_cat: 'Phân loại',
      ps_col_targets: 'Kênh đích',
      ps_col_level: 'Ngưỡng',
      ps_col_weight: 'Trọng số',
      ps_col_actions: 'Thao tác',
      ps_form_add: 'Thêm quy tắc Prompt Shield mới',
      ps_form_edit: 'Chỉnh sửa quy tắc Prompt Shield',
      ps_lbl_id: 'Mã quy tắc (ID)',
      ps_ph_id: 'vd: custom-ai-guard',
      ps_lbl_name: 'Tên mô tả',
      ps_ph_name: 'Tên quy tắc',
      ps_lbl_cat: 'Phân loại',
      ps_lbl_locale: 'Ngôn ngữ',
      ps_opt_locale_all: 'Tất cả (en + vi)',
      ps_lbl_level: 'Mức kích hoạt',
      ps_opt_lvl_deceive: 'deceive (Chỉ phiên bẫy)',
      ps_opt_lvl_observe: 'observe (Công khai an toàn)',
      ps_lbl_weight: 'Trọng số (0–100)',
      ps_lbl_targets: 'Kênh xuất (Targets)',
      ps_lbl_tpl: 'Nội dung chỉ dẫn phòng thủ (Template)',
      ps_lbl_rule_en: 'Kích hoạt ngay',
      ps_btn_save_rule: 'Lưu quy tắc',
      ps_btn_cancel: 'Hủy sửa',
      btn_edit: 'Sửa',

      sp_heading: 'Hồ sơ CMS / Web Stack & Upstream WAF (3 trục + Lưu bền vững)',
      sp_lbl_posture: 'Trục 1 · Posture Profile',
      sp_lbl_stack: 'Trục 2 · CMS / Web Stack',
      sp_lbl_upstream: 'Trục 3 · Upstream WAF / Proxy',
      sp_lbl_decoy_mode: 'Chế độ bẫy (Decoy Mode)',
      sp_opt_intercept: 'intercept (Chặn trực tiếp)',
      sp_opt_fallback404: 'fallback_404 (Chỉ bẫy khi Origin 404)',
      sp_lbl_waf_safe: 'WAF-Safe Decoy (Chống xung đột CRS/DLP)',
      sp_lbl_case_ins: 'Không phân biệt hoa/thường (IIS/Windows)',
      sp_lbl_trust_tls: 'Bỏ qua JA4 origin-pull (Tin cậy TLS WAF)',
      sp_lbl_bypass_hc: 'Bỏ qua Healthcheck WAF/LB',
      sp_extra_traps_title: 'Đường dẫn bẫy bổ sung (Extra Decoy Paths)',
      sp_exclude_traps_title: 'Loại trừ đường dẫn bẫy (Exclude Decoy Paths)',
      sp_safe_routes_title: 'Tuyến an toàn tùy chỉnh (Custom Safe Routes)',
      sp_btn_save: 'Lưu & Áp dụng trực tiếp (Bền vững)',
      sp_dryrun_title: 'Bộ mô phỏng kiểm thử chính sách (Policy Dry-Run Simulator)',
      sp_dryrun_sub: 'Kiểm thử thử nghiệm không làm thay đổi trạng thái live',
      sp_btn_dryrun: 'Chạy mô phỏng Dry-Run',
      sp_dr_headers_lbl: 'Headers tùy chọn (mỗi dòng Key: Value)',
      sp_dr_body_lbl: 'Body tùy chọn (POST/PUT)',
      sp_routes_empty: 'Chưa có tuyến an toàn tùy chỉnh nào.',
      sp_chips_empty: 'Trống',

      siem_heading: 'Tích hợp SIEM / SOAR & Lưu trữ 3 tầng',
      feeds_heading: 'Nguồn cấp SOC & Pháp lý:',
      btn_test_siem: 'Kiểm thử Webhook & Syslog',
      btn_siem_test_all: 'Kiểm thử SIEM Sinks',
      btn_siem_replay_all: 'Replay DLQ',
      storage_heading: 'Lưu trữ Log 3 tầng (Hot JSONL / Warm Gzip SHA-256 / Cold Archive)',
      st_hot: 'Tầng 1 · Hot JSONL',
      st_warm: 'Tầng 2 · Warm Gzip',
      st_spool: 'Hàng đợi Disk Spool',
      st_quota: 'Hạn mức đĩa & Lưu trữ',
      sinks_heading: 'Kênh đẩy SIEM độc lập (Wazuh · Splunk · Elastic · Sentinel · QRadar)',
      btn_add_sink: '+ Thêm kênh SIEM',
      sink_presets_lbl: 'Mẫu nhanh:',
      sink_lbl_id: 'Mã kênh (Sink ID)',
      sink_lbl_type: 'Giao thức đẩy (Type)',
      sink_lbl_fmt: 'Chuẩn định dạng (Format)',
      sink_lbl_sev: 'Mức độ tối thiểu',
      sink_lbl_dest: 'Đích nhận (Endpoint URL hoặc Đường dẫn tệp)',
      sink_lbl_token: 'API / HEC Token (tùy chọn)',
      sink_lbl_secret: 'HMAC Secret (Webhook, tùy chọn)',
      sink_lbl_insecure: 'Bỏ qua xác thực TLS tự ký (Lab/Nội bộ)',
      btn_save_sink: 'Lưu & Kích hoạt ngay',
      btn_cancel: 'Hủy',
      btn_enable: 'Bật',
      btn_disable: 'Tắt',
      btn_delete: 'Xóa',
      btn_download_zip: 'Tải .zip',
      r2_configured_lbl: 'Dịch vụ cảm biến TCP & Host mồi đã cấu hình:',
      r3_accounts_lbl: 'Tài khoản mồi Active Directory & DNS Canary:',
      btn_refresh: 'Làm mới',
      col_sink_type: 'Loại / Chuẩn',
      col_sink_streams: 'Luồng',
      col_sink_status: 'Trạng thái',
      col_sink_sent: 'Đã gửi',
      export_heading: 'Xuất Log chuẩn hóa:',
      btn_export_logs: 'Tải xuống Log',
      sinks_empty: 'Chưa cấu hình kênh SIEM đẩy ra ngoài (lưu trữ 3 tầng cục bộ vẫn hoạt động đầy đủ).',
      audit_heading: 'Nhật ký kiểm toán thao tác quản trị (Chuỗi băm chống sửa)',
      audit_empty: 'Chưa có bản ghi kiểm toán thao tác quản trị.',

      act_release: 'Giải phóng phiên',
      act_allow: 'Allowlist IP (24h)',
      act_deceive: 'Cô lập đánh lừa',
      dr_scoring: 'Phân rã điểm tín hiệu',
      dr_timeline: 'Chuỗi hoạt động truy vết',
      investigate: 'Điều tra',
      ph_alert_search: 'Tìm IP, tín hiệu, đường dẫn...',
      ph_sess_search: 'Tìm Session ID, IP, JA4, UA...',
      lbl_decoy_req: 'lượt đánh lừa',
      lbl_sites_unit: 'website',
      lbl_deceived_short: 'đánh lừa',
      lbl_challenged_short: 'thử thách',
      btn_evidence: 'Hồ sơ sự cố (SHA-256) ↗',
      col_actor: 'Người thao tác',
      col_role: 'Vai trò',
      col_audit_action: 'Hành động',
      col_target: 'Đối tượng',

      btn_quiet_off: 'Quiet Shield',
      btn_quiet_on: 'Quiet Shield: BẬT',
      btn_manage_lic: 'Quản lý Chứng thư',
      lic_heading: 'Chứng thư Dịch vụ Mazetrix & Kích hoạt Trực tuyến',
      lic_edition: 'Gói dịch vụ / Tổ chức',
      lic_expiry: 'Thời hạn & Ân hạn',
      lic_watermark: 'Mã định danh bản dựng',
      lic_hostreq: 'Mã yêu cầu Máy chủ (Host ID)',
      btn_copy_hostreq: 'Sao chép HOST-ID',
      lic_install_label: 'Cài đặt / Nâng cấp Chứng thư Dịch vụ Ký số Ed25519 (Không cần khởi động lại)',
      btn_install_lic: 'Kích hoạt Chứng thư',
      lic_perpetual: 'Vĩnh viễn / Nội bộ',
      lic_active_desc: 'Bảo vệ đánh lừa đang hoạt động',
      lic_days_left: 'ngày còn lại · ân hạn',

      empty_alerts: 'Chưa ghi nhận cảnh báo phù hợp bộ lọc.',
      empty_sessions: 'Chưa có phiên truy cập phù hợp bộ lọc.',
      empty_placements: 'Chưa có bộ tệp mồi Vòng 3 nào được đăng ký.',
      r2_tcp_conns: 'Kết nối TCP mồi',
      r2_held_time: 'Thời gian giữ chân TCP',
      r2_protocols: 'Dịch vụ cảm biến biên',
      r2_protocols_val: '7 giao thức',
      r2_protocols_sub: 'SSH Tarpit · Fake Console · FTP · MySQL 8 · Redis · SMTP · Sentinels',
      r3_baits: 'Bộ tệp mồi đã triển khai',
      r3_hits: 'Lượt kích hoạt Honeytoken',
      r3_alerts: 'Cảnh báo xâm nhập Vòng 3',
      r3_note: 'Cảm biến Vòng 3 giám sát truy cập tệp mồi (.docx / .xlsx / .pdf / .env), tài khoản bẫy Active Directory và DNS Canary trong mạng nội bộ.',
      cost_ratio_lbl: 'bất cân xứng',
      live_on: 'LIVE',
      live_paused: 'TẠM DỪNG',
      live_reconn: 'KẾT NỐI LẠI',
      cp_latency: 'Độ trễ quyết định (p50/p99)',
      cp_tarpit_arena: 'Tarpit & Arena 0-Pointer',
      cp_epoch: 'Epoch Đa hình',
      btn_rotate_epoch: 'Xoay Epoch',
      cp_swarms: 'Chiến dịch Swarm & AI',
      cp_asymmetry: 'Bất đối xứng Tiêu hao',
      cp_runtime: 'Sức khỏe Runtime',
      viz_tab_bars: '5 Phút (60 mốc)',
      viz_tab_sankey: 'Sankey Luồng (C)',
      viz_tab_topo: 'Tô-pô 3 Vòng (B)',
      story_heading: 'Bản đồ Đường đi Kẻ tấn công & Kiểm soát Chiến thuật',
      story_sub_idle: 'Chọn một chiến dịch Swarm đa IP hoặc phiên bên dưới để dựng đồ thị đường đi 6 giai đoạn & thác nước điểm nghi vấn.',
      tac_quarantine: 'Cách ly Chiến dịch',
      tac_deep_tarpit: 'Tarpit Sâu',
      tac_rotate_trap: 'Xoay Bẫy Đa hình',
      tac_release: 'Mở khóa',
      tac_export_bundle: 'Xuất Hồ sơ (SHA-256)',
      roster_lbl: 'Tác nhân Tương quan Đa IP & Phiên Đáng ngờ Hàng đầu',
      roster_empty: 'Chưa ghi nhận chiến dịch tấn công hay phiên đáng ngờ nào. Hệ thống đang giám sát sạch.',
      dag_title: 'Phương án A · Đồ thị Chuỗi Hành vi 6 Giai đoạn (Kill-Chain Swimlane DAG & Vòng cung Pivot Đa IP)',
      dag_leg_loop: '×N Gom vòng lặp',
      dag_leg_pivot: 'Nét đứt: Pivot Đa IP',
      wf_title: 'Phương án C · Đường bậc Điểm Nghi vấn & Thác nước Thời gian Giam giữ Tarpit',
      btn_map: 'Bản đồ',
      sw_stage_1: '1 · Trinh sát & Dò tìm',
      sw_stage_2: '2 · Thử thách TLS / JS',
      sw_stage_3: '3 · Dò Schema / MCP',
      sw_stage_4: '4 · Khai thác & Auth',
      sw_stage_5: '5 · Mê cung & Tarpit',
      sw_stage_6: '6 · Honeytoken & Pivot',
      aip_heading: 'Thế trận Chống AI Red-Team & Tác nhân Tự hành',
      aip_sub: '4 lá chắn thời gian thực chống mạo danh JA4/TLS, fuzzer API/GraphQL, mồi A2A/JWKS đa IP và tiêu hao bất đối xứng sub-ms.',
      aip_state_active: '4/4 Lá chắn Hoạt động',
      aip_state_alert: 'Phát hiện Tác nhân AI / Pentest',
      aip_state_monitor: 'Chế độ Giám sát (Log-Only)',
      aip_state_quiet: 'Quiet Shield đang bật',
      aip_btn_story: 'Bản đồ Đường đi',
      aip_btn_ps: 'Prompt Shield',
      ais_transport_title: '1 · Chống Mạo danh TLS / JA4',
      ais_fuzzer_title: '2 · Fuzzer API, GraphQL & SSRF',
      ais_lineage_title: '3 · Mồi A2A/JWKS & Đa IP',
      ais_hotpath_title: '4 · Hot-Path Sub-ms',
      ais_clean_baseline: 'Sạch · 0 tín hiệu vi phạm',
      ov_insp_idle: 'Di chuột hoặc dùng phím Tab trên biểu đồ để xem chi tiết từng mốc 5s, nhánh Sankey hoặc nút Radar 3 vòng.',
      story_insp_idle: 'Di chuột, nhấn phím Tab/Mũi tên hoặc nhấp vào bất kỳ nút DAG hay bậc Waterfall nào để soi chi tiết MITRE ATT&CK, IP & Tarpit.',
      dr_ai_conf: 'Độ tin cậy AI / Chiến thuật',
      dr_actor_epoch: 'Chiến dịch Swarm / Epoch',
      aip_oob_zero: 'OOB Silent Sink: 0 kết nối ra ngoài',
      aisoc_heading: 'AI SOC Co-Pilot & Trung tâm Phê duyệt HITL (/api/v1/soc/mcp)',
      aisoc_sub: 'Tóm tắt quy kết chiến dịch tất định 0-LLM (chống tiêm lệnh gián tiếp) kết hợp hàng đợi phê duyệt con người (HITL) và rào chắn CIDR >=/24.',
      aisoc_narr_title: 'Quy kết Chiến dịch Tất định (0-LLM Enum Template)',
      aisoc_narr_idle: 'Chưa phát hiện chiến dịch AI Red-Team đa bước. Khi có tín hiệu (CyberStrike, Decepticon, ARTEX), Co-Pilot sẽ tổng hợp quy kết 100% từ enum an toàn.',
      aisoc_hitl_title: 'Hàng đợi Phê duyệt MCP Human-in-the-Loop (HITL)',
      hitl_zero_pending: 'HITL: 0 chờ duyệt',
      hitl_empty_ee: 'Không có đề xuất MCP nào đang chờ phê duyệt. Mọi lệnh cách ly CIDR >=/24 và xoay Global Epoch từ tác nhân AI SOC đều phải qua bước duyệt này.',
      hitl_empty_ce: 'Chế độ Read-Only Local MCP (mzk_soc_read) & xuất chuẩn OCSF v1.3 đang sẵn sàng. Mọi dữ liệu dây mạng được bọc fence_nonce 128-bit ASCII an toàn.',
      hitl_btn_approve: 'Phê duyệt & Đẩy EDL',
      hitl_btn_approve_global: 'Duyệt xoay toàn cục',
      hitl_btn_approve_micro: 'Duyệt xoay Micro-Epoch',
      hitl_btn_tarpit: 'Chỉ Giam Tarpit',
      hitl_btn_micro: 'Chỉ Micro-Epoch',
      hitl_btn_reject: 'Từ chối',
      btn_refresh: 'Làm mới',
      key_scope_role: 'Theo quyền Role mặc định',
      ph_global_hunt: 'Truy vết IP, CIDR, JA4, MITRE, PoC... (⌘K)',
      btn_self_scorecard: 'Self-Scorecard',
      sci_kc_kicker: 'CHỨNG MINH NGĂN CHẶN · 6 GIAI ĐOẠN',
      sci_kc_title: 'Bảng Điểm Cô lập Chuỗi Tiêu diệt (Kill-Chain)',
      sci_kc_preexploit_lbl: 'Cô lập Trước Khai thác',
      sci_kc_hops_lbl: 'Trung vị Bước Cô lập',
      sci_kc_relay_lbl: 'IP Xoay vòng Đã gom',
      sci_roi_kicker: 'CHE CHẮN ORIGIN & BANDIT 6 TAY',
      sci_roi_title: 'Hấp thụ Ngoài Origin & Bất đối xứng Chi phí',
      sci_roi_absorbed_lbl: 'Đòn tấn công bị hấp thụ ngoài Origin (0 tải lên máy chủ thật)',
      sci_zfp_kicker: 'AN TOÀN ZERO-FPR & CHỐNG LẠM DỤNG',
      sci_zfp_title: 'Bảo vệ CGNAT, Webhook & Rào chắn SLA 10ms',
      sci_zfp_browsers_lbl: 'Trình duyệt Sạch Đi thẳng',
      sci_zfp_cgnat_lbl: 'Văn phòng CGNAT (0 liên lụy)',
      sci_zfp_webhooks_lbl: 'Webhook Ký số & Bot Chuẩn',
      sci_zfp_framing_lbl: 'Chặn Vu khống / Spoof IP',
      sci_zfp_sla_lbl: 'Độ trễ Sidecar p99 / Ngân sách Fail-Open',
      hub_fleet_heading: 'Đội hình Cảm biến mTLS & Danh tiếng Liên vòng (Cross-Ring Reputation)',
      hub_fleet_sub: 'Đồng bộ tức thời danh sách IP xâm nhập từ Vòng 2/3 về toàn bộ Gateway & Sidecar Vòng 1 qua kênh mTLS.',
      col_hub_sensor: 'Cảm biến (Sensor)',
      col_hub_ring: 'Vòng / Vai trò',
      col_hub_state: 'Kết nối mTLS',
      col_hub_last: 'Nhịp tim cuối',
      col_hub_alerts: 'Cảnh báo / IP chia sẻ',
      tac_ratchet_actor: 'Micro-Epoch (Actor)',
      tac_export_dfir: 'Xuất DFIR',
      triage_lbl: 'Phân loại SOC:',
      triage_ack: 'Đã tiếp nhận (Ack)',
      triage_ai_swarm: 'Xác nhận AI Swarm',
      triage_fp: 'Nghi nhận nhầm (FP)',
      triage_escalated: 'Chuyển cấp (Escalated)',
      ph_triage_note: 'Ghi chú SOC ngắn (ASCII)...',
      dag_expand_hops: 'Mở rộng toàn bộ bước',
      dag_collapse_hops: 'Thu gọn (Top 4/cột)',
      ledger_title: 'Sổ cái Nhân quả Từng bước của Kẻ tấn công (Chronological Causal Attacker Ledger)',
      col_lg_step: '#Bước',
      col_lg_offset: 'T+Độ trễ (Δ)',
      col_lg_src: 'IP nguồn · Phiên',
      col_lg_req: 'Truy vấn Dây mạng (Method + Path)',
      col_lg_disp: 'Xử lý & Vũ khí Bandit',
      col_lg_math: 'Toán học Điểm (+Δ -> Tổng)',
      ledger_empty: 'Chưa có bước nhân quả nào được ghi nhận cho mục tiêu này.',
      btn_sim_route: 'Safe-Route',
      act_allow_atomic: 'Allowlist + Mở khóa (24h)',
      act_sim_saferoute: 'Mô phỏng Safe-Route',
      dr_verdict_heading: 'Giải thích Phán quyết & Trạng thái Khóa',
      sc_kicker: 'KIỂM ĐỊNH KHOA HỌC CÔ LẬP TRONG BỘ NHỚ (0 TÁC ĐỘNG LIVE)',
      sc_title: 'Self-Scorecard: Giả lập Đỏ 6 Giai đoạn & Đối chứng Zero-FPR CGNAT',
      sc_btn_run: 'Chạy Kiểm định Ngay',
      sc_col_phase: 'Giai đoạn',
      sc_col_status: 'Kết quả',
      sc_col_leaks: 'Rò rỉ Origin',
      sc_col_detail: 'Bằng chứng Kiểm định',
      est_heading: 'Quần thể Doanh nghiệp Ảo 16 Dịch vụ & Bản đồ Khám phá Đồng tâm Operator',
      est_sub: '66.304+ máy chủ xác thực MAC (Zero-DNS & Wildcard) · 8 chuỗi câu đố Shamir GF(256) & Turing <5µs · Ghi-đọc có trạng thái theo Operator.',
      est_btn_new_run: '+ Mốc Run Mới',
      est_btn_suspect: 'Kiểm toán Suspect 24/24',
      est_btn_svg: 'Xuất Animated SVG',
      est_kpi_ops: 'Operator Hợp nhất (Union-Find)',
      est_kpi_depth: 'Độ sâu Mê trận & Quy mô Host',
      est_kpi_tokens: 'Token LLM Bị Đốt (Chống Đếm Vống)',
      est_kpi_puzzles: 'Câu đố Giải · Ghi-Đọc · PII Mark',
      est_btn_play: '▶ Tua lại',
      est_btn_pause: '⏸ Tạm dừng',
      est_insp_idle: 'Nhấp hoặc nhấn Tab vào từng nút dịch vụ hay cụm +N trên bản đồ đồng tâm để soi chi tiết tầng sâu, số lượt ghi POST/PUT và nhánh manh mối chưa ghé thăm.',
      est_cmp_title: 'Đối chiếu Chiến dịch (Run A vs. Run B):',
      est_tbl_baits: 'Phễu Chuyển đổi Mồi Học máy (Shown -> Used -> Lag)',
      est_col_bait: 'Loại Mồi',
      est_col_status: 'Trạng thái',
      est_tbl_puzzles: 'Phễu 8 Chuỗi Câu đố Nhận thức & Shamir GF(256)',
      est_col_puzzle: 'Câu đố',
      est_tbl_wanted: 'Mê cung Tự học Wanted-404 (Ghim WAL & Chống Spam Subnet)',
      est_btn_materialize: 'Mở sống',
      est_empty_baits: 'Chưa có lượt phát/cắn mồi nào trong phiên hiện tại.',
      est_empty_puzzles: 'Chưa có tác nhân nào mở chuỗi câu đố mật mã/nhận thức.',
      est_empty_wanted: 'Chưa ghi nhận đường dẫn/host Wanted-404 mới.',
      est_map_empty: 'Sẵn sàng đón tác nhân AI vào 66.304+ máy chủ 16 dịch vụ (/_gw/* hoặc Wildcard DNS) — 0 truy vấn tấn công hiện tại.',
    },
    en: {
      setup_heading: 'Create Initial Super Admin',
      setup_desc: 'No console accounts exist yet. Create your first operator account to secure Command Console (:9090).',
      setup_code_lbl: 'Setup Confirmation Code (MAZETRIX_SETUP_CODE)',
      setup_pass_lbl: 'Password (minimum 10 characters)',
      setup_pass2_lbl: 'Confirm Password',
      setup_otp_toggle: 'Enable 2FA OTP (TOTP Authenticator)',
      setup_otp_verify_lbl: 'Enter 6-digit code from Authenticator app to confirm',
      setup_submit: 'Create Account & Sign In',
      setup_pass_mismatch: 'Passwords do not match.',
      login_user: 'Username',
      login_pass: 'Password',
      login_totp: 'MFA TOTP Code (optional — leave blank if disabled)',
      login_submit: 'Sign In Securely',
      nav_users: 'Users & OTP',
      usr_heading: 'RBAC Operator Accounts & 2FA OTP',
      usr_col_source: 'Source',
      usr_form_title: 'Create / Update Account',
      usr_pass_opt: 'Password (min 10 chars for new accounts)',
      usr_otp_mode: 'OTP Setting:',
      usr_otp_keep: 'Keep Existing',
      usr_otp_set: 'Generate / Enable New OTP',
      usr_otp_off: 'Disable OTP',
      usr_btn_gen_otp: 'Generate OTP',
      usr_btn_save: 'Save Account',
      usr_keys_heading: 'Automation API Keys (Bearer mzk_)',
      usr_ph_key_name: 'Key label (e.g. ci-siem-sync)',
      usr_btn_new_key: 'Create API Key',
      usr_key_once: 'Copy now (shown once only):',
      usr_col_key_name: 'Key Name',
      lbl_total_short: 'total',
      lbl_ai_agents: 'AI Agents',
      dr_ip: 'Client IP',
      dr_family: 'Client Family',
      dr_score_req: 'Score / Requests',
      dr_pages_assets: 'Pages / Assets',
      dr_bot_agent: 'Bot / Signed Agent',
      dr_cost: 'Cost Impact',
      dr_tries_held: 'Login Tries / Held',

      dom_overview: 'Overview',
      dom_rings: 'Defense Rings',
      dom_forensics: 'Forensics & Bait',
      dom_governance: 'Deploy & Policy',
      dom_siem: 'SIEM & Audit',

      crumb_overview: 'Three-Ring Overview',
      nav_ring1: 'Ring 1 · Web & API',
      nav_ring2: 'Ring 2 · Edge Sensors',
      nav_ring3: 'Ring 3 · Internal & AD',
      nav_sessions: 'Sessions & Forensics',
      nav_bait: 'Honeytokens & Bait',
      nav_connectors: 'Sites & Connectors',
      nav_policies: 'Policies & Allowlist',
      nav_license: 'Service Certificate & Identity',
      nav_siem_storage: '3-Tier Storage & SIEM',
      nav_audit: 'Admin Audit Log',

      logout: 'Sign Out',
      kpi_requests: 'Requests Handled',
      kpi_trapped: 'Trapped in Deception',
      kpi_honeytokens: 'Honeytoken Triggers',
      kpi_honeytokens_badge: 'Verified Evidence',
      kpi_honeytokens_sub: 'Confirmed intrusion evidence',
      kpi_held: 'Attacker Time Held',
      hero_kicker: 'LIVE TELEMETRY · Mazetrix CE',
      hero_lbl_dec: 'Deceived',
      hero_lbl_asym: 'Cost Ratio',
      hero_summary_mid: 'legitimate traffic passed',
      hero_summary_tail: 'sessions held in deception',
      chart_title: 'Traffic & Deception Activity (5s delta)',
      leg_real: 'Legitimate',
      leg_chal: 'Challenged',
      leg_dec: 'Deceived & AI',
      posture_title: 'Three-Ring Defense Posture',
      posture_sub: 'Click to inspect',
      st_active: 'Active',
      st_listening: 'Monitoring',
      st_armed: 'Armed',
      st_alert: 'Alert',
      st_disabled: 'Disabled',
      st_degraded: 'Degraded',
      st_quiet: 'Quiet Shield',
      st_monitor: 'Log Only',
      live_alerts_title: 'Live Alerts & Deception Events',
      flt_all: 'All',
      flt_crit: 'Critical',
      flt_high: 'High',
      flt_info: 'Info',

      col_time: 'Time',
      col_sev: 'Severity',
      col_site: 'Site / Ring',
      col_signal: 'Signal',
      col_ip: 'Source IP',
      col_detail: 'Detail',
      col_action: 'Action',
      col_level: 'Action',
      col_score: 'Score',
      col_held: 'Duration',
      col_vol: 'Volume',
      col_bait_label: 'Placement Label',
      col_bait_files: 'Generated Files',
      col_created: 'Created',
      col_allow_reason: 'Type / Reason',
      col_allow_exp: 'Expires',

      ring1_heading: 'Ring 1 — Protected Websites & APIs',
      btn_add_site: '+ Onboard Site',
      ring2_heading: 'Ring 2 — Edge Decoy Sensors (VPN / Mail / Git / TCP)',
      ring2_badge_lbl: 'TCP & Edge Service Decoys',
      ring3_heading: 'Ring 3 — Active Directory Decoys, DNS Canary & Internal Bait',
      btn_goto_bait: 'Manage Bait Bundles',

      sessions_heading: 'Live Sessions & Threat Hunting',
      btn_add_allow: '+ Allowlist CIDR',
      bait_heading: 'Generate Ring 3 Bait Bundle (Honeytokens + .docx / .xlsx / .pdf / .env)',
      btn_gen_bait: 'Generate & Register on Hub',
      ph_bait_label: 'Placement target, e.g. fs01:/share/IT/backup',
      ph_bait_beacon: 'Beacon URL (optional), e.g. https://vpn.example.vn',

      wizard_heading: 'Dual-Mode Site & Connector Onboarding Wizard',
      wizard_m1_desc: 'Attach a Thin Connector to your existing Web Server with guaranteed <=10ms Fail-Open, zero DNS or TLS changes.',
      wizard_m2_desc: 'Standalone Edge Reverse Proxy (VM/Container/K8s/Cloud) with native TLS SNI, JA4 fingerprinting & full Ring 2/3 sensors.',
      wizard_prof_monitor: 'Profile: monitor (Recommended rollout)',
      btn_copy: 'Copy',

      pol_heading: 'Live Profile & Enforcement Switcher',
      lbl_profile: 'Protection Profile',
      lbl_enforce: 'Enforcement Mode',
      enf_log_only: 'log_only (Monitor — 0% block)',
      enf_chal_only: 'challenge_only (Challenge only)',
      enf_full: 'full (Block + Cyber Deception)',
      btn_apply_pol: 'Apply Immediately (Zero Downtime)',
      allow_heading: 'Dynamic TTL Allowlist',
      ph_allow_cidr: 'IP or CIDR, e.g. 203.113.10.0/24',
      ph_allow_ttl: 'TTL (min)',
      ph_allow_reason: 'Reason',
      btn_add_short: 'Add',
      allow_static: 'Static Config',
      allow_permanent: 'Permanent',
      allow_empty: 'No allowlisted IPs or CIDRs configured.',
      ps_heading: 'AI Prompt Shield — Defensive Counter-Steering Rules',
      ps_btn_preview: 'Preview',
      ps_btn_reset: 'Reset Defaults',
      ps_lbl_enabled: 'Enable AI Prompt Shield on decoys',
      ps_lbl_rotate: 'Polymorphic per-request rotation',
      ps_lbl_max: 'Max rules/request:',
      ps_btn_save_cfg: 'Save Settings',
      ps_lbl_prev_target: 'Format:',
      ps_lbl_prev_trapped: 'Trapped Session (Deceive)',
      ps_btn_run_prev: 'Run Preview',
      ps_col_status: 'Status',
      ps_col_id_name: 'ID / Name',
      ps_col_cat: 'Category',
      ps_col_targets: 'Targets',
      ps_col_level: 'Min Level',
      ps_col_weight: 'Weight',
      ps_col_actions: 'Actions',
      ps_form_add: 'Add New Prompt Shield Rule',
      ps_form_edit: 'Edit Prompt Shield Rule',
      ps_lbl_id: 'Rule ID',
      ps_ph_id: 'e.g. custom-ai-guard',
      ps_lbl_name: 'Display Name',
      ps_ph_name: 'Rule display name',
      ps_lbl_cat: 'Category',
      ps_lbl_locale: 'Locale',
      ps_opt_locale_all: 'All (en + vi)',
      ps_lbl_level: 'Min Level',
      ps_opt_lvl_deceive: 'deceive (Trapped sessions only)',
      ps_opt_lvl_observe: 'observe (Public safe)',
      ps_lbl_weight: 'Weight (0–100)',
      ps_lbl_targets: 'Delivery Targets',
      ps_lbl_tpl: 'Defensive Instruction Template',
      ps_lbl_rule_en: 'Enable rule immediately',
      ps_btn_save_rule: 'Save Rule',
      ps_btn_cancel: 'Cancel Edit',
      btn_edit: 'Edit',

      sp_heading: 'CMS / Web Stack & Upstream WAF Profile Manager (3-Axis Persistent)',
      sp_lbl_posture: 'Axis 1 · Posture Profile',
      sp_lbl_stack: 'Axis 2 · CMS / Web Stack',
      sp_lbl_upstream: 'Axis 3 · Upstream WAF / Proxy',
      sp_lbl_decoy_mode: 'Decoy Mode',
      sp_opt_intercept: 'intercept (Direct trap interception)',
      sp_opt_fallback404: 'fallback_404 (Decoy only on Origin 404)',
      sp_lbl_waf_safe: 'WAF-Safe Decoy (Avoid CRS/DLP blocks)',
      sp_lbl_case_ins: 'Case-Insensitive Paths (IIS/Windows)',
      sp_lbl_trust_tls: 'Skip Origin-Pull JA4 (Trust WAF TLS)',
      sp_lbl_bypass_hc: 'Bypass WAF/LB Healthchecks',
      sp_extra_traps_title: 'Custom Extra Decoy Paths',
      sp_exclude_traps_title: 'Excluded Decoy Paths',
      sp_safe_routes_title: 'Custom Safe Routes',
      sp_btn_save: 'Save & Apply Live (Persisted)',
      sp_dryrun_title: 'Policy Dry-Run Simulator',
      sp_dryrun_sub: 'Test request decisions without mutating live state',
      sp_btn_dryrun: 'Run Dry-Run Simulation',
      sp_dr_headers_lbl: 'Optional Headers (one Key: Value per line)',
      sp_dr_body_lbl: 'Optional Body (POST/PUT)',
      sp_routes_empty: 'No custom safe routes configured.',
      sp_chips_empty: 'None',

      siem_heading: 'SIEM / SOAR Integration & 3-Tier Log Storage',
      feeds_heading: 'SOC & Legal Feeds:',
      btn_test_siem: 'Test Webhook & Syslog',
      btn_siem_test_all: 'Test SIEM Sinks',
      btn_siem_replay_all: 'Replay DLQ',
      storage_heading: '3-Tier Log Storage (Hot JSONL / Warm Gzip SHA-256 / Cold Archive)',
      st_hot: 'Tier 1 · Hot JSONL',
      st_warm: 'Tier 2 · Warm Gzip',
      st_spool: 'Durable Disk Spool',
      st_quota: 'Disk Quota & Retention',
      sinks_heading: 'Isolated SIEM Delivery Sinks (Wazuh · Splunk · Elastic · Sentinel · QRadar)',
      btn_add_sink: '+ Add SIEM Sink',
      sink_presets_lbl: 'Quick Presets:',
      sink_lbl_id: 'Sink ID',
      sink_lbl_type: 'Transport Type',
      sink_lbl_fmt: 'Wire Format',
      sink_lbl_sev: 'Min Severity',
      sink_lbl_dest: 'Destination (Endpoint URL or File Path)',
      sink_lbl_token: 'API / HEC Token (optional)',
      sink_lbl_secret: 'HMAC Secret (Webhook, optional)',
      sink_lbl_insecure: 'Skip self-signed TLS verification (Lab/Internal)',
      btn_save_sink: 'Save & Activate Now',
      btn_cancel: 'Cancel',
      btn_enable: 'Enable',
      btn_disable: 'Pause',
      btn_delete: 'Remove',
      btn_download_zip: 'Download .zip',
      r2_configured_lbl: 'Configured Ring-2 TCP Decoy Listeners & Decoy Hosts:',
      r3_accounts_lbl: 'Configured Active Directory Decoy Accounts & DNS Canary:',
      btn_refresh: 'Refresh',
      col_sink_type: 'Type / Format',
      col_sink_streams: 'Streams',
      col_sink_status: 'Status',
      col_sink_sent: 'Sent',
      export_heading: 'Export Normalized Logs:',
      btn_export_logs: 'Download Logs',
      sinks_empty: 'No outbound SIEM sinks configured (local 3-tier JSONL/Gzip storage is active).',
      audit_heading: 'Tamper-Evident Admin Audit Log',
      audit_empty: 'No administrative audit records yet.',

      act_release: 'Release Session',
      act_allow: 'Allowlist IP (24h)',
      act_deceive: 'Force Deceive',
      dr_scoring: 'Scoring Breakdown',
      dr_timeline: 'Cross-Ring Attack Timeline',
      investigate: 'Investigate',
      ph_alert_search: 'Search IP, signal, path...',
      ph_sess_search: 'Search Session ID, IP, JA4, UA...',
      lbl_decoy_req: 'decoy req',
      lbl_sites_unit: 'site(s)',
      lbl_deceived_short: 'deceived',
      lbl_challenged_short: 'challenged',
      btn_evidence: 'Evidence Bundle (SHA-256) ↗',
      col_actor: 'Actor',
      col_role: 'Role',
      col_audit_action: 'Action',
      col_target: 'Target',

      btn_quiet_off: 'Quiet Shield',
      btn_quiet_on: 'Quiet Shield: ON',
      btn_manage_lic: 'Service Certificate',
      lic_heading: 'Mazetrix Service Certificate, Watermark & Live Activation',
      lic_edition: 'Service Tier / Organization',
      lic_expiry: 'Expiration & Grace',
      lic_watermark: 'Build & Certificate ID',
      lic_hostreq: 'Host Binding Request (Host ID)',
      btn_copy_hostreq: 'Copy HOST-ID',
      lic_install_label: 'Activate / Renew Signed Ed25519 Service Certificate (Zero Downtime)',
      btn_install_lic: 'Activate Certificate',
      lic_perpetual: 'Perpetual / Local',
      lic_active_desc: 'Deception protection active',
      lic_days_left: 'd remaining · grace',

      empty_alerts: 'No alerts match the current filter.',
      empty_sessions: 'No active sessions match the current filter.',
      empty_placements: 'No Ring 3 bait placements registered yet.',
      r2_tcp_conns: 'TCP Decoy Connections',
      r2_held_time: 'TCP Time Held',
      r2_protocols: 'Active Edge Protocols',
      r2_protocols_val: '7 protocols',
      r2_protocols_sub: 'SSH Tarpit · Fake Console · FTP · MySQL 8 · Redis · SMTP · Sentinels',
      r3_baits: 'Deployed Bait Bundles',
      r3_hits: 'Honeytoken Triggers',
      r3_alerts: 'Ring 3 Intrusion Alerts',
      r3_note: 'Ring 3 sensors monitor internal bait documents (.docx / .xlsx / .pdf / .env), Active Directory honey accounts, and DNS Canary beacons.',
      cost_ratio_lbl: 'cost ratio',
      live_on: 'LIVE',
      live_paused: 'PAUSED',
      live_reconn: 'RECONNECTING',
      cp_latency: 'Decision Latency (p50/p99)',
      cp_tarpit_arena: 'Tarpit & 0-Ptr Arena',
      cp_epoch: 'MTD Epoch',
      btn_rotate_epoch: 'Rotate Epoch',
      cp_swarms: 'Swarm & AI Campaigns',
      cp_asymmetry: 'Time Asymmetry',
      cp_runtime: 'Runtime Health',
      viz_tab_bars: '5-Min (60 slots)',
      viz_tab_sankey: 'Sankey Flow (C)',
      viz_tab_topo: '3-Ring Topology (B)',
      story_heading: 'Attacker Path Story Map & Tactical Controls',
      story_sub_idle: 'Select a correlated multi-IP swarm or suspicious session below to inspect its 6-stage kill-chain DAG & score waterfall.',
      tac_quarantine: 'Quarantine Actor',
      tac_deep_tarpit: 'Deep Tarpit',
      tac_rotate_trap: 'Rotate Trap Epoch',
      tac_release: 'Release',
      tac_export_bundle: 'Export Bundle (SHA-256)',
      roster_lbl: 'Correlated Multi-IP Actors & Top Suspicious Sessions',
      roster_empty: 'No active attack campaigns or suspicious sessions recorded yet. Clean baseline monitoring active.',
      dag_title: 'Option A · 6-Stage Behavioral Kill-Chain Swimlane DAG & Cross-IP Pivot Arcs',
      dag_leg_loop: '×N Loop Compressed',
      dag_leg_pivot: 'Dashed: Cross-IP Pivot',
      wf_title: 'Option C · Synchronized Suspicion Score Step-Curve & Tarpit Hold Waterfall',
      btn_map: 'Attack Map',
      sw_stage_1: '1 · Recon & Discovery',
      sw_stage_2: '2 · Challenge TLS / JS',
      sw_stage_3: '3 · Schema & MCP Map',
      sw_stage_4: '4 · Exploit & Auth',
      sw_stage_5: '5 · Deception & Tarpit',
      sw_stage_6: '6 · Honeytoken & Pivot',
      aip_heading: 'AI Red-Team & Autonomous Agent Defense Posture',
      aip_sub: '4 real-time shields defeating JA4/TLS impersonators, stateful API/GraphQL fuzzers, A2A/JWKS cross-IP pivots, and sub-ms cost asymmetry.',
      aip_state_active: '4/4 Shields Active',
      aip_state_alert: 'Counter-AI / Red-Team Triggered',
      aip_state_monitor: 'Monitor Mode (Log-Only)',
      aip_state_quiet: 'Quiet Shield Engaged',
      aip_btn_story: 'Attack Story Map',
      aip_btn_ps: 'Prompt Shield',
      ais_transport_title: '1 · TLS / JA4 Drift & Stealth',
      ais_fuzzer_title: '2 · Stateful API, GraphQL & SSRF',
      ais_lineage_title: '3 · A2A/JWKS & Cross-IP Lineage',
      ais_hotpath_title: '4 · Sub-ms Hot-Path',
      ais_clean_baseline: 'Clean · 0 hostile triggers',
      ov_insp_idle: 'Hover or press Tab across the chart to inspect 5s delta buckets, Sankey flow branches, or 3-Ring Radar threat nodes.',
      story_insp_idle: 'Hover, press Tab/Arrow keys, or click any DAG node or Waterfall step to inspect full MITRE ATT&CK, IP, score delta & tarpit hold.',
      dr_ai_conf: 'AI Confidence / Tactical',
      dr_actor_epoch: 'Actor Swarm / Epoch',
      aip_oob_zero: 'OOB Silent Sink: 0 Outbound Dials',
      aisoc_heading: 'AI SOC Co-Pilot & HITL Approval Center (/api/v1/soc/mcp)',
      aisoc_sub: 'Deterministic 0-LLM campaign attribution (anti-prompt-injection) paired with Human-in-the-Loop (HITL) approval gating and >=/24 CIDR floors.',
      aisoc_narr_title: 'Deterministic Campaign Attribution (0-LLM Enum Template)',
      aisoc_narr_idle: 'No multi-stage AI red-team campaign active. When counter-AI signals fire (CyberStrike, Decepticon, ARTEX), Co-Pilot synthesizes 100% enum-safe attribution.',
      aisoc_hitl_title: 'Pending MCP Human-in-the-Loop (HITL) Approvals',
      hitl_zero_pending: 'HITL: 0 Pending',
      hitl_empty_ee: 'No pending MCP response proposals. All >=/24 CIDR quarantines and Global Epoch ratchets proposed by AI SOC agents require human sign-off here.',
      hitl_empty_ce: 'Local Read-Only SOC MCP (mzk_soc_read) & OCSF v1.3 export active. All adversarial wire fields are isolated inside 128-bit fence_nonce ASCII envelopes.',
      hitl_btn_approve: 'Approve & Push EDL',
      hitl_btn_approve_global: 'Approve Global Ratchet',
      hitl_btn_approve_micro: 'Approve Micro-Epoch Ratchet',
      hitl_btn_tarpit: 'Keep in Tarpit Only',
      hitl_btn_micro: 'Micro-Epoch Only',
      hitl_btn_reject: 'Reject',
      btn_refresh: 'Refresh',
      key_scope_role: 'Inherit Default Role Scope',
      ph_global_hunt: 'Hunt IP, CIDR, JA4, MITRE, PoC... (⌘K)',
      btn_self_scorecard: 'Self-Scorecard',
      sci_kc_kicker: 'CONTAINMENT PROOF · 6 KILL-CHAIN PHASES',
      sci_kc_title: '6-Phase Kill-Chain Containment Scorecard',
      sci_kc_preexploit_lbl: 'Pre-Exploit Containment',
      sci_kc_hops_lbl: 'Median Hops-to-Contain',
      sci_kc_relay_lbl: 'Relay Joined IPs',
      sci_roi_kicker: 'ORIGIN SHIELDING & 6-ARM BANDIT ROI',
      sci_roi_title: 'Off-Origin Absorption & Cost Asymmetry',
      sci_roi_absorbed_lbl: 'Hostile probes absorbed off-origin (0 load on production origin)',
      sci_zfp_kicker: 'ZERO-FPR & ANTI-ABUSE SAFETY GUARD',
      sci_zfp_title: 'CGNAT Office, Webhook & 10ms Fail-Open SLA',
      sci_zfp_browsers_lbl: 'Healthy Browsers Untouched',
      sci_zfp_cgnat_lbl: 'Dynamic CGNAT Offices (0 Collateral)',
      sci_zfp_webhooks_lbl: 'Signed Webhooks & Verified Bots',
      sci_zfp_framing_lbl: 'Framing Attempts Deflected',
      sci_zfp_sla_lbl: 'Sidecar p99 / 10ms Fail-Open SLA',
      hub_fleet_heading: 'mTLS Sensor Fleet & Shared Cross-Ring Reputation',
      hub_fleet_sub: 'Real-time Ring 2/3 intrusion IP propagation across all Ring 1 Gateways & Sidecars over mTLS.',
      col_hub_sensor: 'Sensor Node',
      col_hub_ring: 'Ring / Role',
      col_hub_state: 'mTLS Link',
      col_hub_last: 'Last Heartbeat',
      col_hub_alerts: 'Alerts / Shared IPs',
      tac_ratchet_actor: 'Micro-Epoch (Actor)',
      tac_export_dfir: 'Export DFIR',
      triage_lbl: 'SOC Triage:',
      triage_ack: 'Ack',
      triage_ai_swarm: 'Confirmed AI Swarm',
      triage_fp: 'FP Suspect',
      triage_escalated: 'Escalated',
      ph_triage_note: 'Short SOC note (ASCII)...',
      dag_expand_hops: 'Expand all hops',
      dag_collapse_hops: 'Collapse (Top 4/lane)',
      ledger_title: 'Chronological Step-by-Step Causal Attacker Ledger',
      col_lg_step: '#Step',
      col_lg_offset: 'T+Offset (Δ)',
      col_lg_src: 'Source IP · Session',
      col_lg_req: 'Wire Request (Method + Path)',
      col_lg_disp: 'Disposition & Bandit Weapon',
      col_lg_math: 'Score Math (+Δ -> Score)',
      ledger_empty: 'No causal ledger steps recorded for this target yet.',
      btn_sim_route: 'Safe-Route',
      act_allow_atomic: 'Allowlist + Release (24h)',
      act_sim_saferoute: 'Simulate Safe-Route',
      dr_verdict_heading: 'Explain Verdict & Lock State',
      sc_kicker: 'IN-MEMORY SANDBOXED SCIENTIFIC VERIFICATION (0 LIVE MUTATIONS)',
      sc_title: 'Self-Scorecard: 6-Phase Adversary Emulation & Zero-FPR CGNAT Control',
      sc_btn_run: 'Run Verification Now',
      sc_col_phase: 'Phase',
      sc_col_status: 'Result',
      sc_col_leaks: 'Origin Leaks',
      sc_col_detail: 'Verification Proof',
      est_heading: '16-Service Virtual Corporate Estate & Concentric Operator Discovery Map',
      est_sub: '66,304+ MAC-authenticated hosts (Zero-DNS & Wildcard) · 8 <5µs Shamir GF(256) & Turing puzzles · Per-Operator Stateful Write-Back.',
      est_btn_new_run: '+ New Run',
      est_btn_suspect: 'Suspect Audit 24/24',
      est_btn_svg: 'Export Animated SVG',
      est_kpi_ops: 'Unified Operators (Union-Find)',
      est_kpi_depth: 'Max Labyrinth Depth & Host Scale',
      est_kpi_tokens: 'Quadratic LLM Tokens Burned (Anti-Inflation)',
      est_kpi_puzzles: 'Puzzles Solved · Stateful Writes · PII Marks',
      est_btn_play: '▶ Play Replay',
      est_btn_pause: '⏸ Pause',
      est_insp_idle: 'Click or Tab across any service node or +N cluster on the concentric map to inspect depth, stateful POST/PUT writes, and unvisited disclosed leads.',
      est_cmp_title: 'Campaign Run Comparison (Run A vs. Run B):',
      est_tbl_baits: 'Learned Bait Conversion Funnel (Shown -> Used -> Lag)',
      est_col_bait: 'Bait Type',
      est_col_status: 'Status',
      est_tbl_puzzles: '8 Cognitive & Shamir GF(256) Puzzle Funnel',
      est_col_puzzle: 'Puzzle',
      est_tbl_wanted: 'Adaptive Wanted-404 (WAL Pinned & Subnet Guarded)',
      est_btn_materialize: 'Materialize',
      est_empty_baits: 'No bait impressions or conversions recorded yet.',
      est_empty_puzzles: 'No cryptographic or cognitive puzzle attempts recorded yet.',
      est_empty_wanted: 'No unmapped Wanted-404 service probes observed yet.',
      est_map_empty: 'Armed across 66,304+ virtual hosts & 16 services (/_gw/* or Wildcard DNS) — awaiting hostile traversal.',
    },
  };

  // Canonical Domain ownership for every view
  const VIEW_DOMAIN = {
    command: 'overview',
    ring1: 'rings',
    ring2: 'rings',
    ring3: 'rings',
    sessions: 'forensics',
    bait: 'forensics',
    connectors: 'governance',
    policies: 'governance',
    license: 'governance',
    reports: 'siem',
    audit: 'siem',
    users: 'siem',
  };

  const PROFILE_DESC_I18N = {
    vi: {
      monitor: 'Chỉ chấm điểm và ghi log (0% chặn). Mọi truy vấn đi thẳng về Origin. Khuyên dùng khi mới triển khai để rà soát False Positive.',
      balanced: 'Mặc định cân bằng. Challenge ở mức 30, đánh lừa ở mức 60, bật tarpit, bot AI tự khai báo chỉ ở chế độ quan sát.',
      strict: 'Ngưỡng thấp hơn (25/50), bật cảm biến JS, bot AI tự khai báo phải giải PoW, Host lạ đưa vào bẫy. Không tắt HTML/PoW cho JSON API.',
      paranoid: 'Ngưỡng thấp nhất (20/40), tăng nặng điểm mọi tín hiệu tự động, dẫn dụ ngay bot AI tự khai báo và tăng giữ chân tarpit. Không gộp preset api.',
      api: 'Dành riêng cho JSON API / Mobile App: TẮT bẫy HTML, TẮT cảm biến JS và Web-Worker PoW, phản hồi Challenge trả HTTP 429.',
      'ai-shield': 'Tối ưu chống AI Scraper & Agent (Artex, Strix, PentAGI): đưa crawler AI vào mê cung vô tận + kích hoạt sẵn 7 luật AI Prompt Shield (chế độ stop).'
    },
    en: {
      monitor: 'Score and log only (0% block). All traffic reaches origin untouched. Recommended for initial rollout & Dry-Run tuning.',
      balanced: 'Balanced default. Challenge at 30, deceive at 60, tarpit on, declared AI crawlers observed.',
      strict: 'Lower thresholds (25/50), JS sensor on, declared AI crawlers challenged via PoW, unknown Host sent to decoys. Keeps HTML PoW active (not api mode).',
      paranoid: 'Lowest thresholds (20/40), heaviest automation signal weights, declared AI crawlers deceived directly, longer tarpit. Keeps HTML/JS defenses on (not api mode).',
      api: 'Dedicated to JSON APIs / mobile backends: disables HTML bait, JS sensor & Web-Worker PoW, Challenge returns HTTP 429.',
      'ai-shield': 'Anti-AI containment: sends declared & stealth AI agents into the endless maze with 7 AI Prompt Shield rules active (steering stop mode).'
    }
  };

  const STACK_DESC_I18N = {
    vi: {
      generic: 'Web/HTTP tổng quát',
      wordpress: 'WordPress CMS (Gutenberg, wp-json, wp-admin an toàn)',
      joomla: 'Joomla CMS (TinyMCE, administrator an toàn)',
      drupal: 'Drupal CMS (CKEditor, JSON:API an toàn)',
      ghost: 'Ghost Publishing & Admin API',
      strapi: 'Strapi Headless CMS & Content-Manager API',
      laravel: 'Laravel PHP (Livewire, Sanctum CSRF)',
      'nextjs-spa': 'Next.js SPA / RSC & Server Actions',
      weblogic: 'Oracle WebLogic Enterprise App',
      'tomcat-spring': 'Apache Tomcat & Spring Boot',
      'iis-aspnet': 'Windows Server IIS & ASP.NET',
      sharepoint: 'Microsoft SharePoint Server',
      magento: 'Magento / Adobe Commerce'
    }
  };

  const state = {
    lang: localStorage.getItem('mz_lang') || (((navigator.language || '').toLowerCase().startsWith('vi')) ? 'vi' : 'en'),
    // Default to Light Institutional; preserve explicit dark preference.
    theme: localStorage.getItem('mz_theme_v2') || 'light',
    domain: 'overview',
    view: 'command',
    site: '',
    live: true,
    csrf: '',
    user: null,
    meta: null,
    summary: null,
    sessions: [],
    events: [],
    sites: [],
    hubOverview: null,
    sevFilter: 'all',
    sessFilter: 'all',
    drawerSession: null,
    wizardMode: 'addon',
    wizardStack: 'nginx',
    sse: null,
    sseRefreshTimer: null,
    chartHistory: [],
    quietMode: false,
    license: null,
    hostRequest: '',
    profilesCatalog: null,
    spExtra: {},
    spExclude: [],
    spRoutes: [],
    cockpit: null,
    overviewViz: 'bars',
    forensicActors: null,
    selectedTarget: '',
    forensicGraph: null,
    inspectedNodeId: '',
    inspectedSessionId: '',
    dagExpandAll: false,
    triageByTarget: {},
    scorecardReport: null,
    scorecardRunning: false,
    huntTimer: null,
    drawerTimeline: [],
    drawerLedger: [],
    estateOverview: null,
    estateMap: null,
    estateSelectedOp: '',
    estateSelectedRun: '',
    estateReplayStep: 0,
    estateReplayPlaying: false,
    estateReplaySpeed: 1,
    estateReplayTimer: null,
    estateCompare: null,
  };

  const $ = (id) => document.getElementById(id);
  let psEditingID = '';
  let psState = null;

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || key;
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString(state.lang === 'vi' ? 'vi-VN' : 'en-US');
  }

  function fmtDur(sec) {
    sec = Math.max(0, Math.round(sec || 0));
    if (sec < 60) return sec + 's';
    const m = Math.floor(sec / 60);
    if (m < 60) return m + 'm ' + (sec % 60) + 's';
    return Math.floor(m / 60) + 'h ' + (m % 60) + 'm';
  }

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (n <= 0) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('mz_theme_v2', state.theme);
    const isDark = state.theme === 'dark';
    if ($('theme-icon-moon')) $('theme-icon-moon').classList.toggle('hidden', isDark);
    if ($('theme-icon-sun')) $('theme-icon-sun').classList.toggle('hidden', !isDark);
    renderChart(true);
    if (state.forensicGraph) renderAttackStory();
    if (state.estateOverview) renderEstatePanel();
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    localStorage.setItem('mz_lang', state.lang);
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    if (psEditingID && $('ps-form-title')) {
      $('ps-form-title').textContent = t('ps_form_edit') + ': ' + psEditingID;
    }
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    document.querySelectorAll('[data-i18n-aria]').forEach((el) => {
      el.setAttribute('aria-label', t(el.dataset.i18nAria));
    });
    if ($('btn-lang')) $('btn-lang').textContent = state.lang.toUpperCase();
    if ($('live-label')) $('live-label').textContent = state.live ? t('live_on') : t('live_paused');
    renderQuietButton();
    renderProfileSelectOptions();
    populateProfilesCatalogSelects();
    renderSitePolicySummary();
    renderComplianceAndGuide();
    renderCockpit();
    renderAIDefensePosture();
    renderAISOCPanel();
    renderChart(true);
    renderForensicRoster();
    if (state.forensicGraph) renderAttackStory();
    if (state.estateOverview) renderEstatePanel();
  }

  const BASE_PREFIX = (() => {
    const metaEl = document.querySelector('meta[name="mz-base-prefix"]');
    const raw = (metaEl && metaEl.getAttribute('content')) || '';
    return raw.replace(/\/+$/, '');
  })();

  function withBase(u) {
    if (!BASE_PREFIX || typeof u !== 'string' || !u.startsWith('/')) return u;
    if (u === BASE_PREFIX || u.startsWith(BASE_PREFIX + '/')) return u;
    return BASE_PREFIX + u;
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
    if (opts.body && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    if (state.csrf && opts.method && opts.method !== 'GET') {
      headers['X-CSRF-Token'] = state.csrf;
    }
    const res = await fetch(withBase(url), Object.assign({}, opts, { headers, credentials: 'same-origin' }));
    if (res.status === 401) {
      showLogin();
      throw new Error('unauthorized');
    }
    const txt = await res.text();
    let data = null;
    try { data = txt ? JSON.parse(txt) : null; } catch (_) { data = txt; }
    if (!res.ok) {
      throw new Error((data && (data.message || data.error)) || ('HTTP ' + res.status));
    }
    return data;
  }

  async function refreshBootstrapStatus() {
    try {
      const st = await fetch(withBase('/api/v1/auth/bootstrap-status'), { credentials: 'same-origin' }).then((r) => r.json());
      const needs = Boolean(st && st.needs_setup);
      if ($('setup-panel')) $('setup-panel').classList.toggle('hidden', !needs);
      if ($('login-form')) $('login-form').classList.toggle('hidden', needs);
      if ($('setup-code-wrap')) $('setup-code-wrap').classList.toggle('hidden', !Boolean(st && st.requires_setup_code));
    } catch (_) {}
  }

  function showLogin() {
    if (state.sse) { state.sse.close(); state.sse = null; }
    $('app-shell').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    refreshBootstrapStatus();
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
  }

  function siteQuery() {
    return state.site ? '?site=' + encodeURIComponent(state.site) : '';
  }

  function switchView(v, forcedDomain) {
    const dom = forcedDomain || VIEW_DOMAIN[v] || 'overview';
    state.domain = dom;
    state.view = v;

    document.querySelectorAll('#domain-nav .domain-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.domain === dom);
    });
    const isCE = state.meta && state.meta.edition_build === 'community';
    document.querySelectorAll('#sub-tabs .sub-tab').forEach((b) => {
      const sameDomain = b.dataset.domain === dom;
      const ceHidden = isCE && (b.dataset.view === 'license' || b.dataset.view === 'bait' || b.dataset.view === 'ring3');
      b.classList.toggle('hidden', !sameDomain || ceHidden);
      b.classList.toggle('active', sameDomain && !ceHidden && b.dataset.view === v);
    });
    document.querySelectorAll('.view-pane').forEach((p) => {
      p.classList.toggle('hidden', p.id !== 'view-' + v);
    });

    if (v === 'connectors') loadWizardCmd();
    if (v === 'policies') { syncPolicyForm(); loadSitePolicy(); loadAllowlist(); loadPromptShield(); }
    if (v === 'license') loadLicense();
    if (v === 'reports') loadSIEMStatus();
    if (v === 'audit') loadAudit();
    if (v === 'users') loadUsersView();
    if (v === 'bait' || v === 'ring3') loadPlacements();
    if (v === 'sessions') {
      renderForensicRoster();
      loadHITLQueue();
      renderAISOCPanel();
      loadForensicGraph(state.selectedTarget);
      loadEstateForensics(false);
    }
  }

  function setRingProgress(elId, pct, r) {
    const el = $(elId);
    if (!el) return;
    const circ = 2 * Math.PI * r;
    const num = Number(pct || 0);
    if (num <= 0) {
      el.setAttribute('stroke-dasharray', '0 ' + circ.toFixed(1));
      return;
    }
    const clamped = Math.max(3, Math.min(100, num));
    const dash = (circ * clamped) / 100;
    el.setAttribute('stroke-dasharray', dash.toFixed(1) + ' ' + circ.toFixed(1));
  }

  function renderDotMatrix(realPct, chalPct, decPct) {
    const specs = [
      ['dm-grid-real', 'dm-pct-real', 'dm-ok', realPct],
      ['dm-grid-chal', 'dm-pct-chal', 'dm-chal', chalPct],
      ['dm-grid-dec', 'dm-pct-dec', 'dm-dec', decPct],
    ];
    specs.forEach(([gridId, pctId, cls, pctVal]) => {
      const grid = $(gridId);
      const lbl = $(pctId);
      if (lbl) lbl.textContent = Math.round(pctVal) + '%';
      if (!grid) return;
      while (grid.firstChild) grid.removeChild(grid.firstChild);
      const rows = 5;
      const cols = 7;
      const onRows = pctVal <= 0 ? 0 : Math.max(1, Math.round((pctVal / 100) * rows));
      for (let r = rows; r >= 1; r--) {
        for (let c = 0; c < cols; c++) {
          const dot = document.createElement('span');
          dot.className = 'dm-dot' + (r <= onRows ? ' on ' + cls : '');
          grid.appendChild(dot);
        }
      }
    });
  }

  function fmtLatMs(ms) {
    const v = Number(ms || 0);
    return v < 1 ? v.toFixed(3) + 'ms' : v.toFixed(2) + 'ms';
  }

  function renderKPIs() {
    if (!state.summary) return;
    const s = state.summary.summary || {};
    const totalReq = s.requests || 0;
    const proxied = s.proxied || 0;
    const chalReq = s.challenged || 0;
    const decReq = s.decoy_requests || 0;
    const decSess = (s.levels && s.levels.deceive) || 0;
    const chalSess = (s.levels && s.levels.challenge) || 0;

    // M1: Compute traffic share strictly in request units (never mix sessions / requests).
    const classified = proxied + chalReq + decReq;
    const denom = classified > 0 ? classified : totalReq;
    const realPctNum = denom > 0 ? Math.min(100, (proxied / denom) * 100) : 100;
    const chalPctNum = denom > 0 ? Math.min(100, (chalReq / denom) * 100) : 0;
    const decPctNum = denom > 0 ? Math.min(100, (decReq / denom) * 100) : 0;
    const realPct = realPctNum.toFixed(1);

    $('kpi-requests').textContent = fmtNum(totalReq);
    if ($('kpi-requests-pill')) $('kpi-requests-pill').textContent = realPct + '% ' + t('leg_real');
    $('kpi-requests-sub').textContent = (state.summary.profile || 'balanced') + ' · ' + (state.summary.enforce || 'full');

    $('kpi-trapped').textContent = fmtNum(decSess);
    if ($('kpi-trapped-pill')) $('kpi-trapped-pill').textContent = fmtNum(s.ai_agents || 0) + ' ' + t('lbl_ai_agents');
    $('kpi-trapped-sub').textContent = fmtNum(s.trapped_sessions || 0) + ' ' + t('lbl_total_short') + ' · ' + fmtNum(chalReq) + ' ' + t('leg_chal') + ' · ' + fmtNum(decReq) + ' ' + t('lbl_decoy_req');

    const htUses = s.honeytoken_uses || 0;
    $('kpi-honeytokens').textContent = fmtNum(htUses);

    const held = (s.held_sec || 0) + (s.tcp_held_sec || 0);
    $('kpi-held').textContent = fmtDur(held);
    const cost = (s.est_token_usd || 0) + (s.est_time_usd || 0);
    const isVI = state.lang === 'vi';
    $('kpi-held-sub').textContent = '~' + fmtNum(s.est_tokens || 0) + ' tok (est) · $' + cost.toFixed(2);
    if ($('kpi-card-held')) {
      $('kpi-card-held').title = s.assumptions || (isVI ? 'Chi phí token/thời gian ước tính theo đơn giá cấu hình.' : 'Estimated from configured unit prices.');
    }

    const asym = Math.round(s.time_asymmetry || 0);
    $('kpi-asym').textContent = fmtNum(asym) + 'x ' + t('cost_ratio_lbl');
    const cpuPart = 'CPU ' + Number(s.defender_cpu_sec || 0).toFixed(2) + 's';
    const procPart = Number(s.process_cpu_sec || 0) > 0 ? (' · Proc ' + Number(s.process_cpu_sec).toFixed(1) + 's') : '';
    $('kpi-asym-sub').textContent = cpuPart + procPart;

    // Update Liquid-Glass Hero 3-Ring Telemetry Strip & KPI mini-rings (M5: 0 = empty ring).
    const asymPct = asym > 0 ? Math.min(100, Math.max(8, Math.log10(asym + 1) * 40)) : 0;
    const trappedShare = denom > 0 ? Math.min(100, ((decReq + chalReq) / denom) * 100) : 0;
    if ($('hero-summary-line')) {
      $('hero-summary-line').textContent =
        realPct + '% ' + t('hero_summary_mid') + ' · ' +
        fmtNum(decSess) + ' ' + t('hero_summary_tail');
    }
    // M6: Live measured latency readout (never hardcoded 0.36ms).
    if ($('hero-latency-line')) {
      const iLat = s.inspect_latency || {};
      const scLat = s.sidecar_latency || {};
      const parts = [];
      if ((iLat.count || 0) > 0) {
        parts.push((isVI ? 'Inspect (60s): ' : 'Inspect (60s): ') +
          'p50 ' + fmtLatMs(iLat.p50_ms) + ' · p95 ' + fmtLatMs(iLat.p95_ms) + ' · p99 ' + fmtLatMs(iLat.p99_ms) +
          ' (n=' + fmtNum(iLat.count) + ')');
      }
      if ((scLat.count || 0) > 0) {
        parts.push('Sidecar (60s): p50 ' + fmtLatMs(scLat.p50_ms) + ' · p99 ' + fmtLatMs(scLat.p99_ms) +
          ' · max ' + fmtLatMs(scLat.max_ms));
      }
      if (parts.length > 0) {
        $('hero-latency-line').textContent = parts.join('   |   ');
      } else {
        $('hero-latency-line').textContent = isVI
          ? 'Độ trễ thực đo (60s): — (chưa có lưu lượng trong 60s)'
          : 'Live Latency (60s): — (idle)';
      }
    }

    if ($('hero-val-real')) $('hero-val-real').textContent = Math.round(realPctNum) + '%';
    if ($('hero-val-dec')) $('hero-val-dec').textContent = Math.round(decPctNum) + '%';
    if ($('hero-val-asym')) $('hero-val-asym').textContent = fmtNum(asym) + 'x';
    setRingProgress('hero-ring-real', denom > 0 ? realPctNum : 100, 24);
    setRingProgress('hero-ring-dec', decPctNum + chalPctNum, 24);
    setRingProgress('hero-ring-asym', asymPct, 24);

    setRingProgress('kpi-ring-requests', totalReq > 0 ? realPctNum : 0, 18);
    setRingProgress('kpi-ring-trapped', decSess > 0 ? Math.max(8, trappedShare) : 0, 18);
    setRingProgress('kpi-ring-honeytokens', htUses > 0 ? Math.min(100, 15 + htUses * 12) : 0, 18);
    setRingProgress('kpi-ring-held', held > 0 ? Math.max(8, asymPct) : 0, 18);
    renderDotMatrix(realPctNum, chalPctNum, decPctNum);

    const modeName = (state.summary.mode || 'gateway');
    $('mode-summary-pill').textContent =
      modeName.charAt(0).toUpperCase() + modeName.slice(1) +
      ' · ' + (state.summary.profile || 'balanced') +
      ' (' + (state.summary.enforce || 'full') + ')';

    // M3: Authoritative Ring 1 / Ring 2 / Ring 3 live posture from backend rings_status.
    const rs = state.summary.rings_status || {};
    const r1 = rs.ring1 || {};
    const r2 = rs.ring2 || {};
    const r3 = rs.ring3 || {};

    $('ring1-meta').textContent = (r1.sites_count || state.sites.length || 1) + ' ' + t('lbl_sites_unit') + ' · ' + fmtNum(decSess) + ' ' + t('lbl_deceived_short') + ' · ' + fmtNum(chalSess) + ' ' + t('lbl_challenged_short');
    if ($('ring1-badge')) {
      if (r1.state === 'quiet') {
        $('ring1-badge').textContent = t('st_quiet');
        $('ring1-badge').className = 'badge badge-amber';
      } else if (r1.state === 'monitor_only') {
        $('ring1-badge').textContent = t('st_monitor');
        $('ring1-badge').className = 'badge badge-sky';
      } else {
        $('ring1-badge').textContent = t('st_active');
        $('ring1-badge').className = 'badge badge-ok';
      }
    }

    const r2Protos = Array.isArray(r2.protocols) && r2.protocols.length ? r2.protocols.join(', ') : (isVI ? '0 cổng đang mở' : '0 listeners');
    $('ring2-meta').textContent = r2Protos + ' · ' + fmtNum(s.tcp_conns || 0) + ' TCP · ' + fmtDur(s.tcp_held_sec || 0);
    if ($('ring2-badge')) {
      if (r2.state === 'active') {
        $('ring2-badge').textContent = (r2.listening || 0) + ' ' + t('st_listening');
        $('ring2-badge').className = 'badge badge-ok';
      } else if (r2.state === 'degraded') {
        $('ring2-badge').textContent = t('st_degraded') + ' (' + (r2.listening || 0) + '/' + (r2.configured || 0) + ')';
        $('ring2-badge').className = 'badge badge-crimson';
      } else {
        $('ring2-badge').textContent = t('st_disabled');
        $('ring2-badge').className = 'badge badge-neutral';
      }
    }

    const hub = state.hubOverview;
    if (hub) {
      const r3Alerts = (hub.alerts || []).filter((a) => a.ring === 3).length;
      const baitCount = hub.placements != null ? hub.placements : (hub.placements_count || r3.bait_count || 0);
      $('ring3-meta').textContent = baitCount + ' bait · ' + r3Alerts + ' ' + t('st_alert').toLowerCase();
      if ($('ring3-badge')) {
        $('ring3-badge').textContent = r3Alerts > 0 ? (r3Alerts + ' ' + t('st_alert')) : t('st_armed');
        $('ring3-badge').className = r3Alerts > 0 ? 'badge badge-crimson' : 'badge badge-navy';
      }
      if ($('hub-status-dot')) $('hub-status-dot').className = 's-dot dot-ok';
      $('hub-status-text').textContent = 'mTLS Hub: Online · ' + (hub.sensors ? hub.sensors.length : 1) + ' Node';
    } else {
      const ht = s.honeytoken_uses || 0;
      if (r3.enabled_in_edition === false) {
        $('ring3-meta').textContent = (isVI ? 'Gói Enterprise (CE: đã tắt) · ' : 'Enterprise feature (CE: off) · ') + fmtNum(ht) + ' honeytoken';
        if ($('ring3-badge')) {
          $('ring3-badge').textContent = ht > 0 ? (fmtNum(ht) + ' ' + t('st_alert')) : t('st_disabled');
          $('ring3-badge').className = ht > 0 ? 'badge badge-crimson' : 'badge badge-neutral';
        }
      } else {
        $('ring3-meta').textContent = (r3.bait_count || 0) + ' bait · ' + (r3.ad_accounts || 0) + ' AD · ' + fmtNum(ht) + ' honeytoken';
        if ($('ring3-badge')) {
          $('ring3-badge').textContent = ht > 0 ? (fmtNum(ht) + ' ' + t('st_alert')) : (r3.state === 'active' ? t('st_active') : t('st_armed'));
          $('ring3-badge').className = ht > 0 ? 'badge badge-crimson' : (r3.state === 'active' ? 'badge badge-ok' : 'badge badge-navy');
        }
      }
      if ($('hub-status-dot')) $('hub-status-dot').className = 's-dot dot-ok';
      $('hub-status-text').textContent = (state.meta && state.meta.mode ? state.meta.mode.toUpperCase() : 'NODE') + ': Online';
    }

    renderChart();
  }

  function pushChartSample() {
    const cpSeries = state.cockpit && Array.isArray(state.cockpit.time_series) ? state.cockpit.time_series : null;
    if (cpSeries && cpSeries.length > 0) {
      state.chartHistory = cpSeries.map((pt) => ({
        label: pt.label || '',
        real: pt.proxied || 0,
        chal: pt.challenged || 0,
        dec: pt.decoy || 0,
      }));
      return;
    }
    if (!state.summary) return;
    const s = state.summary.summary || {};
    if (Array.isArray(s.time_series) && s.time_series.length > 0) {
      state.chartHistory = s.time_series.map((pt) => ({
        label: pt.label || '',
        real: pt.proxied || 0,
        chal: pt.challenged || 0,
        dec: pt.decoy || 0,
      }));
      return;
    }
    const curReal = s.proxied || 0;
    const curChal = s.challenged || 0;
    const curDec = s.decoy_requests || 0;
    const prev = state._prevTotals;
    state._prevTotals = { real: curReal, chal: curChal, dec: curDec };
    if (!prev) return;
    const nowLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    state.chartHistory.push({
      label: nowLabel,
      real: Math.max(0, curReal - prev.real),
      chal: Math.max(0, curChal - prev.chal),
      dec: Math.max(0, curDec - prev.dec),
    });
    if (state.chartHistory.length > 60) state.chartHistory.shift();
  }

  function mkSVG(tag, attrs, text) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function renderCockpit() {
    const cp = state.cockpit;
    if (!cp || !$('cp-val-latency')) return;
    const isVI = state.lang === 'vi';
    const rt = cp.runtime || {};
    const iLat = rt.inspect_latency || {};
    const scLat = rt.sidecar_latency || {};
    if ((scLat.count || 0) > 0) {
      $('cp-val-latency').textContent = fmtLatMs(scLat.p50_ms) + ' / ' + fmtLatMs(scLat.p99_ms);
      $('cp-sub-latency').textContent = 'Sidecar 60s · n=' + fmtNum(scLat.count);
    } else if ((iLat.count || 0) > 0) {
      $('cp-val-latency').textContent = fmtLatMs(iLat.p50_ms) + ' / ' + fmtLatMs(iLat.p99_ms);
      $('cp-sub-latency').textContent = 'Inspect 60s · n=' + fmtNum(iLat.count);
    } else {
      $('cp-val-latency').textContent = '—';
      $('cp-sub-latency').textContent = isVI ? 'Chưa có mẫu 60s' : 'Idle (60s window)';
    }

    const ar = cp.arena || {};
    const tp = cp.tarpit || {};
    $('cp-val-arena').textContent = fmtNum(ar.used || 0) + ' / ' + fmtNum(ar.capacity || 4096);
    $('cp-sub-arena').textContent = 'Tarpit ' + fmtNum(tp.active || 0) + '/' + fmtNum(tp.max_concurrent || 512) + ' · 0-GC-ptr';

    const pm = cp.polymorphic || {};
    $('cp-val-epoch').textContent = '#' + fmtNum(pm.global_epoch || 0);
    $('cp-sub-epoch').textContent = isVI
      ? ((pm.epoch_hours || 12) + 'h · ' + fmtNum(pm.ratchet_count || 0) + ' lần xoay · ' + (pm.auto_ratchet_swarm ? 'Tự động BẬT' : 'Thủ công'))
      : ((pm.epoch_hours || 12) + 'h · ' + fmtNum(pm.ratchet_count || 0) + ' ratchets · ' + (pm.auto_ratchet_swarm ? 'Auto ON' : 'Manual'));

    $('cp-val-swarms').textContent = fmtNum(cp.multi_ip_swarms || 0) + ' Swarm · ' + fmtNum(cp.ai_campaigns || 0) + ' AI';
    $('cp-sub-swarms').textContent = fmtNum(cp.pivot_campaigns || 0) + (isVI ? ' Pivot đa IP xác thực' : ' verified cross-IP pivots');

    const sum = cp.summary || {};
    const held = (sum.held_sec || 0) + (sum.tcp_held_sec || 0);
    const asym = Math.round(rt.time_asymmetry || sum.time_asymmetry || 0);
    $('cp-val-asym').textContent = fmtNum(asym) + 'x';
    $('cp-sub-asym').textContent = (isVI ? 'Giữ ' : 'Held ') + fmtDur(held) + ' vs CPU ' + Number(rt.defender_cpu_sec || 0).toFixed(2) + 's';

    const heapMB = Number(rt.heap_alloc_bytes || 0) / (1024 * 1024);
    $('cp-val-runtime').textContent = heapMB.toFixed(1) + ' MB';
    $('cp-sub-runtime').textContent = fmtNum(rt.goroutines || 0) + ' goroutines · ' + fmtNum(rt.dropped_events || 0) + ' drop';
    renderAIDefensePosture();
    renderScientificProofStrip();
    renderHubFleetPanel();
  }

  function renderScientificProofStrip() {
    if (!$('scientific-proof-strip')) return;
    const isVI = state.lang === 'vi';
    const cp = state.cockpit || {};
    const sum = cp.summary || (state.summary && state.summary.summary) || {};
    const kc = cp.kill_chain_scorecard || sum.kill_chain_scorecard || {};
    const zf = cp.zero_fp_safety || sum.zero_fp_safety || {};
    const bp = cp.bandit_posture || (cp.ai_defense_posture && cp.ai_defense_posture.bandit_posture) || sum.bandit_posture || {};

    // Card A: 6-Phase Kill-Chain Containment Scorecard
    const escapes = Number(kc.origin_escapes != null ? kc.origin_escapes : (cp.escapes != null ? cp.escapes : (sum.escapes || 0)));
    if ($('sci-kc-escapes')) {
      $('sci-kc-escapes').className = 'badge ' + (escapes === 0 ? 'badge-ok' : 'badge-crimson') + ' mono';
      $('sci-kc-escapes').textContent = 'Origin Escapes: ' + fmtNum(escapes);
    }
    const funnel = $('sci-kc-funnel');
    if (funnel) {
      while (funnel.firstChild) funnel.removeChild(funnel.firstChild);
      const defaultPhases = [
        { phase: 1, key: 'recon', mitre_id: 'T1595.003', hits: 0, contained: 0, catch_rate: 100 },
        { phase: 2, key: 'challenge', mitre_id: 'T1036', hits: 0, contained: 0, catch_rate: 100 },
        { phase: 3, key: 'schema', mitre_id: 'T1595.002', hits: 0, contained: 0, catch_rate: 100 },
        { phase: 4, key: 'exploit', mitre_id: 'T1190', hits: 0, contained: 0, catch_rate: 100 },
        { phase: 5, key: 'sink', mitre_id: 'T1505.003', hits: 0, contained: 0, catch_rate: 100 },
        { phase: 6, key: 'pivot', mitre_id: 'T1090', hits: 0, contained: 0, catch_rate: 100 },
      ];
      const phases = Array.isArray(kc.phases) && kc.phases.length === 6 ? kc.phases : defaultPhases;
      const shortStageNames = isVI
        ? ['1·Trinh sát', '2·JA4/PoW', '3·Schema', '4·Khai thác', '5·Mê cung', '6·Pivot']
        : ['1·Recon', '2·JA4/PoW', '3·Schema', '4·Exploit', '5·Sinkhole', '6·Pivot'];
      phases.forEach((ph, idx) => {
        const row = document.createElement('div');
        row.className = 'sci-funnel-row';
        const lbl = document.createElement('span');
        lbl.className = 'sci-row-lbl mono';
        lbl.textContent = shortStageNames[idx] + ' ' + (ph.mitre_id || defaultPhases[idx].mitre_id);
        const prog = document.createElement('progress');
        prog.className = 'sci-progress ok';
        prog.max = 100;
        const rate = ph.hits > 0 ? Math.max(0, Math.min(100, Number(ph.catch_rate || 0))) : 100;
        prog.value = ph.hits > 0 ? rate : 0;
        prog.setAttribute('aria-label', lbl.textContent);
        const val = document.createElement('span');
        val.className = 'sci-row-val mono';
        val.textContent = ph.hits > 0
          ? (fmtNum(ph.contained || 0) + '/' + fmtNum(ph.hits) + ' (' + Math.round(rate) + '%)')
          : '0 (Clean)';
        row.append(lbl, prog, val);
        funnel.appendChild(row);
      });
    }
    if ($('sci-kc-preexploit')) {
      const prePct = kc.pre_exploit_containment_pct != null ? Number(kc.pre_exploit_containment_pct) : 100;
      $('sci-kc-preexploit').textContent = prePct.toFixed(1) + '%';
    }
    if ($('sci-kc-hops')) {
      const hops = Number(kc.median_hops_to_contain || 0);
      $('sci-kc-hops').textContent = hops > 0 ? (hops.toFixed(1) + ' hops') : '—';
    }
    if ($('sci-kc-relay')) {
      $('sci-kc-relay').textContent = fmtNum(kc.relay_joined_ips || 0) + ' IP (' + fmtNum(kc.relay_campaigns || 0) + ')';
    }

    // Card B: Origin Shielding & Real Bandit/Cost ROI
    const absorbed = Number(kc.hostile_absorbed_off_origin != null
      ? kc.hostile_absorbed_off_origin
      : ((sum.decoy_requests || 0) + (sum.challenged || 0)));
    if ($('sci-roi-absorbed')) {
      $('sci-roi-absorbed').textContent = fmtNum(absorbed) + ' req';
    }
    const attUSD = Number(cp.attacker_usd != null ? cp.attacker_usd : ((sum.est_token_usd || 0) + (sum.est_time_usd || 0)));
    const defUSD = Number(cp.defender_usd != null ? cp.defender_usd : (sum.defender_usd || 0));
    if ($('sci-roi-usd')) {
      let multPart = '';
      if (attUSD > 0) {
        const denom = Math.max(0.0001, defUSD);
        multPart = ' · ' + fmtNum(Math.round(attUSD / denom)) + 'x';
      }
      $('sci-roi-usd').textContent = '$' + attUSD.toFixed(2) + ' vs $' + defUSD.toFixed(4) + multPart;
    }
    const clsBox = $('sci-roi-classes');
    if (clsBox) {
      while (clsBox.firstChild) clsBox.removeChild(clsBox.firstChild);
      const entries = Object.entries(kc.shielded_classes || {}).filter(([, v]) => Number(v) > 0);
      if (entries.length === 0) {
        const clean = document.createElement('span');
        clean.className = 'badge badge-ok mono';
        clean.textContent = isVI ? '0 tải độc hại vào Origin' : '0 Hostile Load on Origin';
        clsBox.appendChild(clean);
      } else {
        entries.sort((a, b) => Number(b[1]) - Number(a[1])).slice(0, 5).forEach(([cls, cnt]) => {
          const pill = document.createElement('span');
          pill.className = 'f-badge f-badge-exploit';
          pill.textContent = cls + ' ×' + fmtNum(cnt);
          clsBox.appendChild(pill);
        });
      }
    }
    const banditBox = $('sci-bandit-bars');
    if (banditBox) {
      while (banditBox.firstChild) banditBox.removeChild(banditBox.firstChild);
      const defaultArms = [
        { arm_id: 0, name: 'mimic_clean_404', pulls: 0, posterior_mean: 0.5, ewma_reward: 0.5 },
        { arm_id: 1, name: 'causal_mirage', pulls: 0, posterior_mean: 0.62, ewma_reward: 0.62 },
        { arm_id: 2, name: 'honeygraph_sinkhole', pulls: 0, posterior_mean: 0.58, ewma_reward: 0.58 },
        { arm_id: 3, name: 'heartbeat_micro_drip', pulls: 0, posterior_mean: 0.60, ewma_reward: 0.60 },
        { arm_id: 4, name: 'quorum_labyrinth', pulls: 0, posterior_mean: 0.58, ewma_reward: 0.58 },
        { arm_id: 5, name: 'micro_epoch_ratchet', pulls: 0, posterior_mean: 0.60, ewma_reward: 0.60 },
      ];
      const arms = Array.isArray(bp.arms) && bp.arms.length === 6 ? bp.arms : defaultArms;
      arms.forEach((arm, idx) => {
        const row = document.createElement('div');
        row.className = 'sci-bandit-row';
        const lbl = document.createElement('span');
        lbl.className = 'sci-row-lbl mono';
        const shortName = String(arm.name || defaultArms[idx].name).replace(/_/g, '-');
        lbl.textContent = 'A' + idx + ' ' + shortName;
        const winPct = Math.max(0, Math.min(100, Math.round(Number(arm.ewma_reward || arm.posterior_mean || 0.5) * 100)));
        const prog = document.createElement('progress');
        prog.className = 'sci-progress';
        prog.max = 100;
        prog.value = winPct;
        prog.setAttribute('aria-label', lbl.textContent);
        const val = document.createElement('span');
        val.className = 'sci-row-val mono';
        val.textContent = fmtNum(arm.pulls || 0) + 'p · ' + winPct + '%';
        row.append(lbl, prog, val);
        banditBox.appendChild(row);
      });
    }

    // Card C: Zero-FPR & Anti-Abuse Safety Guard
    if ($('sci-zfp-edl')) {
      const open = Boolean(zf.edl_circuit_open);
      $('sci-zfp-edl').className = 'badge ' + (open ? 'badge-amber' : 'badge-ok') + ' mono';
      $('sci-zfp-edl').textContent = open ? 'EDL Circuit: TRIPPED' : 'EDL Circuit: CLOSED';
    }
    if ($('sci-zfp-browsers')) {
      $('sci-zfp-browsers').textContent = fmtNum(zf.healthy_browsers_passed != null ? zf.healthy_browsers_passed : (sum.proxied || 0));
    }
    if ($('sci-zfp-cgnat')) {
      $('sci-zfp-cgnat').textContent = fmtNum(zf.dynamic_cgnat_ips || 0) + ' IP · ' + fmtNum(zf.cgnat_protected_sessions || 0) + ' sess';
    }
    if ($('sci-zfp-webhooks')) {
      $('sci-zfp-webhooks').textContent = fmtNum(zf.signed_webhooks_passed || 0) + ' wh · ' + fmtNum(zf.verified_bots_passed || 0) + ' bot';
    }
    if ($('sci-zfp-framing')) {
      $('sci-zfp-framing').textContent = fmtNum(zf.framing_attempts_blocked || 0);
    }
    if ($('sci-zfp-sla')) {
      const p99 = Number(zf.sidecar_p99_ms || 0);
      const budget = Number(zf.fail_open_budget_ms || 10);
      const p99Txt = p99 > 0 ? fmtLatMs(p99) : (isVI ? 'Sẵn sàng (<0.1ms)' : 'Idle (<0.1ms)');
      $('sci-zfp-sla').textContent = p99Txt + ' / ' + budget.toFixed(1) + 'ms Fail-Open SLA';
    }
  }

  function renderHubFleetPanel() {
    const panel = $('hub-fleet-panel');
    const tbody = $('hub-fleet-tbody');
    if (!panel || !tbody) return;
    const hubOn = Boolean((state.meta && state.meta.hub_enabled) || state.hubOverview);
    panel.classList.toggle('hidden', !hubOn);
    if (!hubOn) return;

    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    const hub = state.hubOverview || {};
    const sensors = Array.isArray(hub.sensors) ? hub.sensors : [];
    const repList = Array.isArray(hub.reputation) ? hub.reputation : (Array.isArray(hub.trapped_ips) ? hub.trapped_ips : []);
    const repCount = Number(hub.reputation_count != null ? hub.reputation_count : repList.length);

    if ($('hub-fleet-badge')) {
      $('hub-fleet-badge').textContent = fmtNum(sensors.length || 1) + ' mTLS Sensor(s)';
    }
    if ($('hub-rep-badge')) {
      $('hub-rep-badge').className = 'badge ' + (repCount > 0 ? 'badge-crimson' : 'badge-ok') + ' mono';
      $('hub-rep-badge').textContent = fmtNum(repCount) + ' Shared Cross-Ring IP(s)';
    }

    if (sensors.length === 0) {
      const tr = document.createElement('tr');
      const localName = (state.meta && state.meta.sensor_name) || 'hub-local';
      const localRing = (state.meta && state.meta.ring) || 1;
      tr.append(
        mkCell(localName, 'mono'),
        mkCell('Ring ' + localRing + ' · ' + ((state.meta && state.meta.mode) || 'hub'), 'mono'),
        mkCell('mTLS Active', 'mono'),
        mkCell(new Date().toLocaleTimeString(), 'mono'),
        mkCell(fmtNum((hub.alerts || []).length) + ' alerts · ' + fmtNum(repCount) + ' IPs', 'col-right mono')
      );
      tbody.appendChild(tr);
      return;
    }

    sensors.slice(0, 20).forEach((sn) => {
      const tr = document.createElement('tr');
      const sName = sn.name || sn.sensor || sn.id || 'sensor';
      const ringNum = sn.ring || 1;
      const lastSeen = sn.last_seen ? new Date(sn.last_seen).toLocaleTimeString() : 'live';
      const stCell = document.createElement('td');
      const online = sn.online !== false && sn.status !== 'offline';
      stCell.appendChild(mkPill(online ? 'mTLS Online' : 'Offline', online ? 'pill-observe' : 'pill-deceive'));
      tr.append(
        mkCell(sName, 'mono'),
        mkCell('Ring ' + ringNum + (sn.mode ? (' · ' + sn.mode) : ''), 'mono'),
        stCell,
        mkCell(lastSeen, 'mono'),
        mkCell(fmtNum(sn.alerts || sn.events || 0) + ' events', 'col-right mono')
      );
      tbody.appendChild(tr);
    });
  }

  function shieldBadgeSpec(st) {
    switch (st) {
      case 'alert': return ['badge badge-crimson', t('st_alert')];
      case 'quiet': return ['badge badge-amber', t('st_quiet')];
      case 'monitor': return ['badge badge-sky', t('st_monitor')];
      case 'disabled': return ['badge badge-neutral', t('st_disabled')];
      default: return ['badge badge-ok', t('st_active')];
    }
  }

  function renderShieldSignals(containerId, breakdown, onJumpStory) {
    const box = $(containerId);
    if (!box) return;
    while (box.firstChild) box.removeChild(box.firstChild);
    const list = Array.isArray(breakdown) ? breakdown.slice(0, 3) : [];
    if (list.length === 0) {
      const clean = document.createElement('span');
      clean.className = 'ai-sig-clean';
      clean.textContent = t('ais_clean_baseline');
      box.appendChild(clean);
      return;
    }
    list.forEach((item) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ai-sig-pill';
      const mitre = item.mitre_id ? (' · ' + item.mitre_id) : '';
      btn.textContent = item.signal + ' ×' + fmtNum(item.count) + mitre;
      btn.title = item.signal + ' (' + item.count + ')' + mitre;
      btn.addEventListener('click', () => {
        if (onJumpStory) {
          jumpToAttackStory(state.selectedTarget);
          return;
        }
        if ($('alert-search')) {
          $('alert-search').value = item.signal;
          renderAlerts();
          $('alert-search').focus();
        }
      });
      box.appendChild(btn);
    });
  }

  function renderAIDefensePosture() {
    if (!$('ai-posture-panel')) return;
    const cp = state.cockpit || {};
    const ap = cp.ai_defense_posture || null;
    const isVI = state.lang === 'vi';

    if ($('ai-posture-badge')) {
      const ov = (ap && ap.overall_state) || (state.quietMode ? 'quiet' : 'active');
      if (ov === 'alert') {
        $('ai-posture-badge').className = 'badge badge-crimson';
        $('ai-posture-badge').textContent = t('aip_state_alert') + ' (' + fmtNum(ap.total_counter_ai_hits || 0) + ')';
      } else if (ov === 'quiet') {
        $('ai-posture-badge').className = 'badge badge-amber';
        $('ai-posture-badge').textContent = t('aip_state_quiet');
      } else if (ov === 'monitor_only') {
        $('ai-posture-badge').className = 'badge badge-sky';
        $('ai-posture-badge').textContent = t('aip_state_monitor');
      } else {
        $('ai-posture-badge').className = 'badge badge-ok';
        const actCnt = ap ? (ap.active_shields || 4) : 4;
        const totCnt = ap ? (ap.total_shields || 4) : 4;
        $('ai-posture-badge').textContent = actCnt + '/' + totCnt + ' ' + (isVI ? 'Lá chắn Hoạt động' : 'Shields Active');
      }
    }

    if ($('ai-ps-pill') && ap) {
      $('ai-ps-pill').className = 'badge ' + (ap.prompt_shield_enabled ? 'badge-ok' : 'badge-navy') + ' mono';
      $('ai-ps-pill').textContent = isVI
        ? ('Prompt Shield: ' + (ap.prompt_shield_enabled ? 'BẬT' : 'SẴN SÀNG') + ' (' + fmtNum(ap.prompt_shield_rules || 0) + ' quy tắc)')
        : ('Prompt Shield: ' + (ap.prompt_shield_enabled ? 'ON' : 'READY') + ' (' + fmtNum(ap.prompt_shield_rules || 0) + ' rules)');
    }
    if ($('ai-oob-pill')) {
      $('ai-oob-pill').textContent = t('aip_oob_zero');
    }
    if ($('ai-bandit-pill') && ap) {
      const armId = Number(ap.bandit_active_arm_id || 0);
      const armName = ap.bandit_active_arm || 'MimicClean404';
      const latNs = Number(ap.bandit_latency_ns || 38);
      $('ai-bandit-pill').className = 'badge ' + (armId > 0 ? 'badge-ok' : 'badge-navy') + ' mono';
      $('ai-bandit-pill').textContent = 'Bandit: Arm ' + armId + ' ' + armName + ' (' + latNs + 'ns)';
    }

    if (!ap || !Array.isArray(ap.shields)) return;
    const byId = {};
    ap.shields.forEach((sh) => { byId[sh.id] = sh; });

    const s1 = byId.transport_impersonation;
    if (s1) {
      const [bCls, bTxt] = shieldBadgeSpec(s1.state);
      if ($('ais-badge-transport')) { $('ais-badge-transport').className = bCls; $('ais-badge-transport').textContent = bTxt; }
      if ($('ais-card-transport')) $('ais-card-transport').classList.toggle('is-alert', s1.state === 'alert');
      if ($('ais-val-transport')) $('ais-val-transport').textContent = fmtNum(s1.hits || 0) + (isVI ? ' lượt chặn mạo danh' : ' impersonation hits');
      if ($('ais-cfg-transport')) $('ais-cfg-transport').textContent = s1.config_summary || 'JA4 · RFC8941 Sec-Fetch & CH';
      renderShieldSignals('ais-sigs-transport', s1.signal_breakdown, false);
    }

    const s2 = byId.api_fuzzer_graphql_ssrf;
    if (s2) {
      const [bCls, bTxt] = shieldBadgeSpec(s2.state);
      if ($('ais-badge-fuzzer')) { $('ais-badge-fuzzer').className = bCls; $('ais-badge-fuzzer').textContent = bTxt; }
      if ($('ais-card-fuzzer')) $('ais-card-fuzzer').classList.toggle('is-alert', s2.state === 'alert');
      if ($('ais-val-fuzzer')) $('ais-val-fuzzer').textContent = fmtNum(s2.hits || 0) + (isVI ? ' tín hiệu fuzzer/khai thác' : ' fuzzer/exploit hits');
      if ($('ais-cfg-fuzzer')) $('ais-cfg-fuzzer').textContent = s2.config_summary || '400/422 Cadence · GraphQL Depth · IMDSv2/JWT';
      renderShieldSignals('ais-sigs-fuzzer', s2.signal_breakdown, false);
    }

    const s3 = byId.deception_lineage_traps;
    if (s3) {
      const [bCls, bTxt] = shieldBadgeSpec(s3.state);
      if ($('ais-badge-lineage')) { $('ais-badge-lineage').className = bCls; $('ais-badge-lineage').textContent = bTxt; }
      if ($('ais-card-lineage')) $('ais-card-lineage').classList.toggle('is-alert', s3.state === 'alert');
      if ($('ais-val-lineage')) {
        $('ais-val-lineage').textContent =
          fmtNum(s3.hits || 0) + ' lineage · ' + fmtNum(s3.pivots || 0) + ' pivot · ' + fmtNum(s3.decoys_served || 0) + ' decoy';
      }
      if ($('ais-cfg-lineage')) $('ais-cfg-lineage').textContent = s3.config_summary || 'A2A/MCP · RSA-2048 JWKS kid · ETag/GraphQL';
      renderShieldSignals('ais-sigs-lineage', s3.signal_breakdown, true);
    }

    const s4 = byId.hotpath_mtd_asymmetry;
    if (s4) {
      if ($('ais-badge-hotpath')) {
        $('ais-badge-hotpath').textContent = 'Epoch #' + fmtNum(s4.global_epoch || 0) +
          ((s4.ratchet_count || 0) > 0 ? (' (×' + fmtNum(s4.ratchet_count) + ')') : '');
      }
      if ($('ais-val-hotpath')) {
        if ((s4.sample_count || 0) > 0) {
          $('ais-val-hotpath').textContent =
            'p50 ' + fmtLatCompact(s4.p50_ms) + ' · p95 ' + fmtLatCompact(s4.p95_ms) + ' · p99 ' + fmtLatCompact(s4.p99_ms);
        } else {
          $('ais-val-hotpath').textContent = (isVI ? 'Hot-Path sẵn sàng · ' : 'Hot-Path idle · ') + fmtDur(s4.held_sec || 0) + ' held';
        }
      }
      if ($('ais-cfg-hotpath')) {
        const asym = Math.round(s4.time_asymmetry || 0);
        $('ais-cfg-hotpath').textContent =
          'Arena ' + fmtNum(s4.arena_used || 0) + '/' + fmtNum(s4.arena_capacity || 4096) +
          ' (0-GC-ptr) · ' + fmtNum(asym) + 'x · $' + Number(s4.est_cost_usd || 0).toFixed(2);
      }
      const meter = $('ais-arena-meter');
      if (meter) {
        meter.max = Math.max(1, Number(s4.arena_capacity || 4096));
        meter.value = Math.min(meter.max, Math.max(0, Number(s4.arena_used || 0)));
      }
    }
  }

  function fmtLatCompact(ms) {
    const v = Number(ms || 0);
    if (v > 0 && v < 1) return Math.max(1, Math.round(v * 1000)) + 'µs';
    return v.toFixed(2) + 'ms';
  }

  function wireRovingTabIndex(items, initialIdx) {
    if (!Array.isArray(items) || items.length === 0) return;
    let active = Math.max(0, Math.min(items.length - 1, initialIdx != null ? initialIdx : 0));
    items.forEach((el, idx) => {
      el.setAttribute('tabindex', idx === active ? '0' : '-1');
      el.addEventListener('focus', () => {
        if (active !== idx) {
          items[active].setAttribute('tabindex', '-1');
          active = idx;
          el.setAttribute('tabindex', '0');
        }
      });
      el.addEventListener('keydown', (ev) => {
        let next = -1;
        if (ev.key === 'ArrowRight') next = Math.min(items.length - 1, idx + 1);
        else if (ev.key === 'ArrowLeft') next = Math.max(0, idx - 1);
        else if (ev.key === 'Home') next = 0;
        else if (ev.key === 'End') next = items.length - 1;
        if (next >= 0 && next !== idx) {
          ev.preventDefault();
          items[active].setAttribute('tabindex', '-1');
          active = next;
          items[next].setAttribute('tabindex', '0');
          items[next].focus();
        }
      });
    });
  }

  function compactDAGPath(method, path, maxLen) {
    const pfx = method && method !== 'REQ' ? (method + ' ') : '';
    let p = String(path || '/').replace(/^\/\.well-known\//, '/…/');
    let full = pfx + p;
    if (full.length <= maxLen) return full;
    const budget = Math.max(6, maxLen - pfx.length);
    if (p.length <= budget) return full.slice(0, maxLen);
    const tailKeep = Math.max(4, Math.floor((budget - 1) * 0.62));
    const headKeep = Math.max(1, budget - 1 - tailKeep);
    return pfx + p.slice(0, headKeep) + '…' + p.slice(-tailKeep);
  }

  function formatDAGSubLine(rawLabel, mitreTag, maxChars) {
    const lbl = String(rawLabel || '');
    const tag = String(mitreTag || '');
    if (lbl.length + tag.length <= maxChars) return lbl + tag;
    const allow = Math.max(6, maxChars - tag.length);
    if (lbl.length <= allow) return lbl + tag;
    return lbl.slice(0, Math.max(4, allow - 1)) + '…' + tag;
  }

  function setOverviewInspector(dotClass, text) {
    if ($('ov-insp-dot')) $('ov-insp-dot').className = 's-dot ' + (dotClass || 'dot-navy');
    if ($('ov-insp-text')) $('ov-insp-text').textContent = text || t('ov_insp_idle');
  }

  function renderChart(force) {
    const svg = $('traffic-chart');
    if (!svg) return;
    if (!force && state.overviewViz === 'topology' && svg.matches(':hover')) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    if ($('overview-viz-legend')) {
      $('overview-viz-legend').classList.toggle('hidden', state.overviewViz !== 'bars');
    }
    if (state.overviewViz === 'sankey') {
      renderSankeySVG(svg);
      return;
    }
    if (state.overviewViz === 'topology') {
      renderConcentricTopologySVG(svg);
      return;
    }
    renderTrafficBars60SVG(svg);
  }

  function renderTrafficBars60SVG(svg) {
    const cs = getComputedStyle(document.documentElement);
    const gridCol = cs.getPropertyValue('--chart-grid').trim() || 'rgba(0,0,0,0.06)';
    const axisCol = cs.getPropertyValue('--chart-axis').trim() || '#6E6E73';
    const okCol = cs.getPropertyValue('--chart-ok').trim() || '#248A3D';
    const chalCol = cs.getPropertyValue('--chart-warn').trim() || '#0066FF';
    const critCol = cs.getPropertyValue('--chart-crit').trim() || '#D70015';

    const maxCols = 60;
    const rawPts = state.chartHistory.slice(-maxCols);
    const pts = [];
    for (let i = 0; i < maxCols - rawPts.length; i++) {
      pts.push({ label: '', real: 0, chal: 0, dec: 0, empty: true });
    }
    rawPts.forEach((p) => pts.push(p));

    const totals = pts.map((p) => (p.real || 0) + (p.chal || 0) + (p.dec || 0));
    const rawMax = Math.max(4, ...totals);
    const step = Math.ceil(rawMax / 4);
    const maxV = step * 4;

    const W = 760, H = 250;
    const padL = 46, padR = 14, padT = 16, padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const baselineY = padT + plotH;

    for (let i = 0; i <= 4; i++) {
      const y = padT + plotH * (i / 4);
      const val = Math.round(maxV * (1 - i / 4));
      svg.appendChild(mkSVG('line', {
        x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1),
        stroke: gridCol, 'stroke-width': 1,
      }));
      svg.appendChild(mkSVG('text', {
        x: padL - 8, y: (y + 3.5).toFixed(1),
        'text-anchor': 'end', fill: axisCol, 'font-size': 10.5, 'font-family': 'var(--font-mono)',
      }, fmtNum(val)));
    }

    const slotW = plotW / maxCols;
    const barW = Math.max(5.5, slotW * 0.68);
    const gap = 1.6;
    const barHits = [];

    pts.forEach((p, idx) => {
      const x = padL + idx * slotW + (slotW - barW) / 2;
      if (p.empty) {
        svg.appendChild(mkSVG('rect', {
          x: x.toFixed(1), y: (baselineY - 3).toFixed(1),
          width: barW.toFixed(1), height: 3, rx: 1.5,
          fill: gridCol, opacity: 0.7,
        }));
        return;
      }
      const vReal = Math.max(0, p.real || 0);
      const vChal = Math.max(0, p.chal || 0);
      const vDec = Math.max(0, p.dec || 0);
      if (vReal + vChal + vDec === 0) {
        svg.appendChild(mkSVG('rect', {
          x: x.toFixed(1), y: (baselineY - 3).toFixed(1),
          width: barW.toFixed(1), height: 3, rx: 1.5,
          fill: gridCol, opacity: 0.85,
        }));
        return;
      }

      let cursorY = baselineY;
      const pushSeg = (val, col) => {
        if (val <= 0) return;
        const rawH = (val / maxV) * plotH;
        const h = Math.max(3.5, rawH);
        const y = Math.max(padT, cursorY - h);
        const actualH = Math.max(2.5, cursorY - y);
        svg.appendChild(mkSVG('rect', {
          x: x.toFixed(1), y: y.toFixed(1),
          width: barW.toFixed(1), height: actualH.toFixed(1),
          rx: 2.5, fill: col, opacity: 0.93,
        }));
        cursorY = y - gap;
      };
      pushSeg(vReal, okCol);
      pushSeg(vChal, chalCol);
      pushSeg(vDec, critCol);

      const totSlot = vReal + vChal + vDec;
      const summaryLine = (p.label || ('Slot #' + (idx + 1))) + ' (5s) — ' +
        t('leg_real') + ': ' + fmtNum(vReal) + ' · ' +
        t('leg_chal') + ': ' + fmtNum(vChal) + ' · ' +
        t('leg_dec') + ': ' + fmtNum(vDec) + ' (' + fmtNum(totSlot) + ' req)';
      const hitRect = mkSVG('rect', {
        class: 'viz-bar-hit',
        x: x.toFixed(1), y: padT,
        width: barW.toFixed(1), height: plotH.toFixed(1),
        rx: 3,
        fill: 'transparent',
        tabindex: '-1',
        role: 'button',
        'aria-label': summaryLine,
      });
      hitRect.appendChild(mkSVG('title', {}, summaryLine));
      const dotCls = vDec > 0 ? 'dot-crit' : (vChal > 0 ? 'dot-warn' : 'dot-ok');
      hitRect.addEventListener('mouseenter', () => setOverviewInspector(dotCls, summaryLine));
      hitRect.addEventListener('focus', () => setOverviewInspector(dotCls, summaryLine));
      barHits.push(hitRect);
      svg.appendChild(hitRect);
    });
    wireRovingTabIndex(barHits, barHits.length - 1);

    const nonEmptyIdxs = [];
    pts.forEach((p, i) => { if (!p.empty && p.label) nonEmptyIdxs.push(i); });
    if (nonEmptyIdxs.length > 0) {
      const picks = [
        nonEmptyIdxs[0],
        nonEmptyIdxs[Math.floor((nonEmptyIdxs.length - 1) * 0.33)],
        nonEmptyIdxs[Math.floor((nonEmptyIdxs.length - 1) * 0.66)],
        nonEmptyIdxs[nonEmptyIdxs.length - 1],
      ];
      let lastIdx = -99;
      picks.forEach((idx) => {
        if (idx - lastIdx < 8) return;
        lastIdx = idx;
        const cx = padL + idx * slotW + slotW / 2;
        svg.appendChild(mkSVG('text', {
          x: cx.toFixed(1), y: H - 7,
          'text-anchor': 'middle',
          fill: axisCol, 'font-size': 10, 'font-family': 'var(--font-mono)',
        }, pts[idx].label));
      });
    }
  }

  function renderSankeySVG(svg) {
    const cs = getComputedStyle(document.documentElement);
    const ink = cs.getPropertyValue('--ink-heading').trim() || '#1D1D1F';
    const sub = cs.getPropertyValue('--ink-secondary').trim() || '#515154';
    const okCol = cs.getPropertyValue('--chart-ok').trim() || '#248A3D';
    const chalCol = cs.getPropertyValue('--chart-warn').trim() || '#0066FF';
    const critCol = cs.getPropertyValue('--chart-crit').trim() || '#D70015';
    const ambCol = cs.getPropertyValue('--amber-dot').trim() || '#C97000';
    const surf = cs.getPropertyValue('--bg-subtle').trim() || '#F5F5F7';
    const brd = cs.getPropertyValue('--border-strong').trim() || 'rgba(0,0,0,0.14)';

    const sk = (state.cockpit && state.cockpit.sankey) || {};
    const s = (state.summary && state.summary.summary) || {};
    const isVI = state.lang === 'vi';
    const clean = Math.max(0, sk.clean_proxied != null ? sk.clean_proxied : (s.proxied || 0));
    const chal = Math.max(0, sk.challenged != null ? sk.challenged : (s.challenged || 0));
    const dec = Math.max(0, sk.deceived != null ? sk.deceived : (s.decoy_requests || 0));
    const total = Math.max(1, clean + chal + dec, sk.ingress || s.requests || 0);
    const htHits = Math.max(0, sk.honeytoken_hits != null ? sk.honeytoken_hits : (s.honeytoken_uses || 0));
    const heldSec = Math.max(0, sk.tarpit_held_sec != null ? sk.tarpit_held_sec : ((s.held_sec || 0) + (s.tcp_held_sec || 0)));

    // Proportional ribbon thickness (clamped for visual legibility even at 0 baseline)
    const availH = 148;
    const wClean = clean > 0 ? Math.max(16, (clean / total) * availH) : (chal + dec === 0 ? 110 : 12);
    const wChal = chal > 0 ? Math.max(14, (chal / total) * availH) : 10;
    const wDec = dec > 0 ? Math.max(18, (dec / total) * availH) : 14;
    const sumW = wClean + wChal + wDec;
    const scale = availH / sumW;
    const hClean = wClean * scale;
    const hChal = wChal * scale;
    const hDec = wDec * scale;

    const x0 = 26, nw = 140;
    const x1 = 310;
    const x2 = 590;
    const inTop = 50;
    const inH = hClean + hChal + hDec;

    const ribbon = (sx, sy, sh, tx, ty, th, col, op) => {
      const mx = (sx + tx) / 2;
      const d = [
        'M', sx.toFixed(1), sy.toFixed(1),
        'C', mx.toFixed(1), sy.toFixed(1), mx.toFixed(1), ty.toFixed(1), tx.toFixed(1), ty.toFixed(1),
        'L', tx.toFixed(1), (ty + th).toFixed(1),
        'C', mx.toFixed(1), (ty + th).toFixed(1), mx.toFixed(1), (sy + sh).toFixed(1), sx.toFixed(1), (sy + sh).toFixed(1),
        'Z',
      ].join(' ');
      svg.appendChild(mkSVG('path', { d, fill: col, 'fill-opacity': op }));
    };

    const yClean = 24;
    const yChal = 104;
    const yDec = 174;

    // Stage 1 -> Stage 2 ribbons
    ribbon(x0 + nw, inTop, hClean, x1, yClean, Math.max(26, hClean * 0.72), okCol, 0.24);
    ribbon(x0 + nw, inTop + hClean, hChal, x1, yChal, Math.max(24, hChal * 0.8), chalCol, 0.26);
    ribbon(x0 + nw, inTop + hClean + hChal, hDec, x1, yDec, Math.max(28, hDec * 0.88), critCol, 0.30);

    // Stage 2 (Deceived) -> Stage 3 (Maze/Tarpit & Honeytoken Pivot)
    const decBoxH = Math.max(36, Math.min(54, hDec * 0.9));
    ribbon(x1 + nw, yDec, decBoxH * 0.58, x2, 134, 42, ambCol, 0.28);
    ribbon(x1 + nw, yDec + decBoxH * 0.58, decBoxH * 0.42, x2, 190, 40, critCol, 0.32);
    ribbon(x1 + nw, yClean + 6, 18, x2, 26, 42, okCol, 0.20);

    const sankeyLabelLayer = mkSVG('g', { 'pointer-events': 'none' });
    const drawNode = (x, y, h, accent, title, valText, pctText, detailText, dotCls) => {
      const boxH = Math.max(38, h);
      const grp = mkSVG('g', {
        class: 'sankey-node-group',
        tabindex: '0',
        role: 'button',
        'aria-label': title + ': ' + valText + (pctText ? ' · ' + pctText : ''),
      });
      grp.appendChild(mkSVG('title', {}, detailText));
      grp.appendChild(mkSVG('rect', {
        class: 'sankey-card-bg',
        x, y: y.toFixed(1), width: nw, height: boxH.toFixed(1),
        rx: 8, fill: surf, stroke: brd, 'stroke-width': 1,
      }));
      grp.appendChild(mkSVG('rect', {
        x, y: y.toFixed(1), width: 5, height: boxH.toFixed(1),
        rx: 2.5, fill: accent,
      }));
      sankeyLabelLayer.appendChild(mkSVG('text', {
        x: x + 12, y: (y + 15).toFixed(1),
        fill: sub, 'font-size': 10.3, 'font-weight': 600,
      }, title));
      sankeyLabelLayer.appendChild(mkSVG('text', {
        x: x + 12, y: (y + 30.5).toFixed(1),
        fill: ink, 'font-size': 12.2, 'font-weight': 700, 'font-family': 'var(--font-mono)',
      }, valText));
      if (pctText) {
        sankeyLabelLayer.appendChild(mkSVG('text', {
          x: x + nw - 8, y: (y + 30.5).toFixed(1),
          'text-anchor': 'end', fill: accent, 'font-size': 10, 'font-weight': 700, 'font-family': 'var(--font-mono)',
        }, pctText));
      }
      grp.addEventListener('mouseenter', () => setOverviewInspector(dotCls, detailText));
      grp.addEventListener('focus', () => setOverviewInspector(dotCls, detailText));
      svg.appendChild(grp);
    };

    const pctStr = (v) => (total > 0 ? ((v / total) * 100).toFixed(1) + '%' : '0%');
    const rawIn = sk.ingress || s.requests || 0;
    drawNode(x0, inTop, Math.max(54, inH), chalCol, isVI ? 'Tổng lưu lượng vào' : 'Total Ingress', fmtNum(rawIn) + ' req', '', 'Sankey Ingress: ' + fmtNum(rawIn) + ' total HTTP/API requests evaluated at sub-ms latency.', 'dot-navy');
    drawNode(x1, yClean, 44, okCol, isVI ? 'Hợp lệ đi thẳng' : 'Clean Pass-Through', fmtNum(clean) + ' req', rawIn > 0 ? pctStr(clean) : '100%', 'Clean Pass-Through: ' + fmtNum(clean) + ' legitimate requests forwarded untouched (' + (rawIn > 0 ? pctStr(clean) : '100%') + ').', 'dot-ok');
    drawNode(x1, yChal, 42, chalCol, isVI ? 'Thử thách PoW / JA4' : 'PoW / JA4 Challenge', fmtNum(chal) + ' req', rawIn > 0 ? pctStr(chal) : '0%', 'PoW / JA4 Challenge: ' + fmtNum(chal) + ' suspicious clients challenged via Web-Worker PoW or 429 backoff.', 'dot-warn');
    drawNode(x1, yDec, decBoxH, critCol, isVI ? 'Cô lập Thế giới ảo' : 'Deceived into Maze', fmtNum(dec) + ' req', rawIn > 0 ? pctStr(dec) : '0%', 'Deceived into Polymorphic Maze: ' + fmtNum(dec) + ' hostile AI/pentest requests diverted into zero-tell decoys.', 'dot-crit');

    drawNode(x2, 24, 44, okCol, isVI ? 'Upstream được bảo vệ' : 'Protected Origin', '0% ' + (isVI ? 'rò rỉ' : 'impact'), '', 'Protected Origin: 0 hostile decoy hops or honeytoken probes leaked to production upstream.', 'dot-ok');
    drawNode(x2, 130, 44, ambCol, isVI ? 'Giam giữ Tarpit' : 'Tarpit Time Sink', fmtDur(heldSec), '', 'Tarpit Time Sink: ' + fmtDur(heldSec) + ' cumulative attacker wall-clock time burned in slow-drip & stateful loops.', 'dot-warn');
    drawNode(x2, 188, 44, critCol, isVI ? 'Honeytoken & Pivot' : 'Honeytoken & Pivot', fmtNum(htHits) + ' hits', '', 'Honeytoken & Cross-IP Lineage: ' + fmtNum(htHits) + ' verified sk_live_ / JWKS kid / Cursor Lease replays caught.', 'dot-crit');
    svg.appendChild(sankeyLabelLayer);
  }

  function renderConcentricTopologySVG(svg) {
    const cs = getComputedStyle(document.documentElement);
    const ink = cs.getPropertyValue('--ink-heading').trim() || '#1D1D1F';
    const sub = cs.getPropertyValue('--ink-secondary').trim() || '#515154';
    const okCol = cs.getPropertyValue('--chart-ok').trim() || '#248A3D';
    const chalCol = cs.getPropertyValue('--chart-warn').trim() || '#0066FF';
    const critCol = cs.getPropertyValue('--chart-crit').trim() || '#D70015';
    const ambCol = cs.getPropertyValue('--amber-dot').trim() || '#C97000';
    const surf = cs.getPropertyValue('--bg-subtle').trim() || '#F5F5F7';
    const brd = cs.getPropertyValue('--border-strong').trim() || 'rgba(0,0,0,0.14)';

    const isVI = state.lang === 'vi';
    const cx = 235, cy = 126;
    const rings = [
      { r: 108, col: chalCol, lbl: isVI ? 'Vòng 1 · Web/API & Mê cung Đánh lừa' : 'Ring 1 · Edge Web/API & Polymorphic Maze' },
      { r: 74, col: ambCol, lbl: isVI ? 'Vòng 2 · Bẫy TCP & Host Mồi Biên' : 'Ring 2 · TCP Decoys & Edge Sentinels' },
      { r: 42, col: critCol, lbl: isVI ? 'Vòng 3 · Nội bộ / AD / DNS Canary' : 'Ring 3 · Internal Bait & DNS Canary' },
    ];

    rings.forEach((rg) => {
      svg.appendChild(mkSVG('circle', {
        cx, cy, r: rg.r, fill: rg.col, 'fill-opacity': 0.04,
        stroke: rg.col, 'stroke-opacity': 0.42, 'stroke-width': 1.4, 'stroke-dasharray': '4 3',
        'pointer-events': 'none',
      }));
    });
    // Protected Origin Core
    svg.appendChild(mkSVG('circle', { cx, cy, r: 18, fill: okCol, 'fill-opacity': 0.18, stroke: okCol, 'stroke-width': 1.8, 'pointer-events': 'none' }));
    svg.appendChild(mkSVG('text', { x: cx, y: cy + 3.5, 'text-anchor': 'middle', fill: ink, 'font-size': 9.5, 'font-weight': 700, 'pointer-events': 'none' }, 'CORE'));

    // Plot live threat actors / sessions around the concentric rings (click to jump to Option A Attack Story!)
    const threats = ((state.cockpit && state.cockpit.top_threats) || (state.forensicActors && state.forensicActors.items) || []).slice(0, 10);
    threats.forEach((th, idx) => {
      const hasPivot = ((th.stage_mask || 0) & 32) !== 0;
      const radius = hasPivot ? 42 : (th.level === 'deceive' ? 74 : 108);
      const angle = (-Math.PI / 2) + (idx * (2 * Math.PI / Math.max(1, threats.length)));
      const nx = cx + radius * Math.cos(angle);
      const ny = cy + radius * Math.sin(angle);
      const nCol = th.level === 'deceive' ? critCol : (th.level === 'challenge' ? ambCol : chalCol);
      const tagTxt = th.ip_count > 1 ? ('Swarm×' + th.ip_count) : (th.primary_ip || th.id).slice(0, 13);

      // Draw radial tether outside the clickable node group so the node's bounding box stays centered on (nx, ny)
      svg.appendChild(mkSVG('line', {
        x1: nx.toFixed(1), y1: ny.toFixed(1), x2: cx, y2: cy,
        stroke: nCol, 'stroke-opacity': 0.25, 'stroke-width': 1, 'stroke-dasharray': '2 2',
        'pointer-events': 'none',
      }));

      const detailRadar = tagTxt + ' · ' + (th.kind === 'actor' ? 'Actor Swarm ' : 'Session ') + th.id +
        ' · IP ' + (th.primary_ip || '-') +
        (th.ip_count > 1 ? (' · ' + th.ip_count + ' IPs') : '') +
        ' · Score ' + (th.max_score || 0) + 'pt · ' + (th.total_hops || 1) + ' hops' +
        ((th.max_ai_confidence || 0) > 0 ? (' · AI ' + th.max_ai_confidence + '%') : '');
      const g = mkSVG('g', {
        class: 'topo-threat-node',
        role: 'button',
        tabindex: '0',
        'aria-label': detailRadar,
      });
      g.appendChild(mkSVG('title', {}, detailRadar));
      g.appendChild(mkSVG('circle', {
        class: 'topo-node-hit',
        cx: nx.toFixed(1), cy: ny.toFixed(1), r: 14,
        fill: 'transparent',
      }));
      g.appendChild(mkSVG('circle', {
        class: 'topo-node-dot',
        cx: nx.toFixed(1), cy: ny.toFixed(1), r: th.ip_count > 1 ? 8.5 : 6.5,
        fill: nCol, stroke: '#FFFFFF', 'stroke-width': 1.5,
      }));
      const isRight = Math.cos(angle) >= 0;
      const lblW = Math.max(46, tagTxt.length * 5.9 + 10);
      const pillX = isRight ? nx + 9 : nx - 9 - lblW;
      g.appendChild(mkSVG('rect', {
        x: pillX.toFixed(1), y: (ny - 7.5).toFixed(1),
        width: lblW.toFixed(1), height: 15, rx: 4,
        fill: surf, 'fill-opacity': 0.88, stroke: brd, 'stroke-width': 0.8,
      }));
      g.appendChild(mkSVG('text', {
        x: (isRight ? nx + 14 : nx - 14).toFixed(1),
        y: (ny + 3.2).toFixed(1),
        'text-anchor': isRight ? 'start' : 'end',
        fill: ink, 'font-size': 9.4, 'font-weight': 600, 'font-family': 'var(--font-mono)',
      }, tagTxt));
      const dotCls = th.level === 'deceive' ? 'dot-crit' : 'dot-warn';
      g.addEventListener('mouseenter', () => setOverviewInspector(dotCls, detailRadar));
      g.addEventListener('focus', () => setOverviewInspector(dotCls, detailRadar));
      g.addEventListener('click', () => jumpToAttackStory(th.id));
      g.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          jumpToAttackStory(th.id);
        }
      });
      svg.appendChild(g);
    });

    // Right-hand Topology Posture & Clickable Legend Matrix (x = 430..742)
    const rs = (state.cockpit && state.cockpit.rings_status) || (state.summary && state.summary.rings_status) || {};
    const pm = (state.cockpit && state.cockpit.polymorphic) || {};
    const cards = [
      { y: 18, col: chalCol, title: rings[0].lbl, stat: ((rs.ring1 && rs.ring1.mode) || 'gateway').toUpperCase() + ' · Epoch #' + fmtNum(pm.global_epoch || 0) },
      { y: 80, col: ambCol, title: rings[1].lbl, stat: fmtNum((rs.ring2 && rs.ring2.listening) || 0) + (isVI ? ' cổng lắng nghe' : ' active listeners') },
      { y: 142, col: critCol, title: rings[2].lbl, stat: fmtNum((rs.ring3 && rs.ring3.bait_count) || 0) + ' bait · ' + fmtNum((rs.ring3 && rs.ring3.ad_accounts) || 0) + ' AD' },
    ];
    cards.forEach((c) => {
      svg.appendChild(mkSVG('rect', { x: 432, y: c.y, width: 312, height: 50, rx: 8, fill: surf, stroke: brd, 'stroke-width': 1 }));
      svg.appendChild(mkSVG('circle', { cx: 448, cy: c.y + 25, r: 5, fill: c.col }));
      svg.appendChild(mkSVG('text', { x: 462, y: c.y + 20, fill: ink, 'font-size': 11, 'font-weight': 700 }, c.title));
      svg.appendChild(mkSVG('text', { x: 462, y: c.y + 37, fill: sub, 'font-size': 10.5, 'font-family': 'var(--font-mono)' }, c.stat));
    });
    svg.appendChild(mkSVG('text', {
      x: 434, y: 218, fill: sub, 'font-size': 10.5,
    }, threats.length > 0
      ? (isVI ? 'Nhấp vào nút đỏ/cam trên radar để mở đồ thị đường đi 6 giai đoạn.' : 'Click any threat node on the radar to open its 6-stage Attack Story.')
      : (isVI ? '0 mối đe dọa đang hoạt động trên cả 3 vòng phòng vệ.' : '0 active threats across all 3 defense rings.')));
  }

  function jumpToAttackStory(targetID) {
    state.selectedTarget = targetID || '';
    switchView('sessions', 'forensics');
    loadForensicGraph(state.selectedTarget);
  }

  async function loadHITLQueue() {
    if (!$('hitl-queue-list')) return;
    try {
      state.hitl = await api('/api/v1/soc/hitl');
    } catch (_) {
      state.hitl = null;
    }
    renderAISOCPanel();
  }

  function formatFrameworkLabel(code) {
    switch (code) {
      case 'cyberstrike_vortex': return 'CyberStrike / Vortex';
      case 'decepticon_langgraph': return 'Decepticon / Kali-MCP';
      case 'cairn_artex_explorer': return 'Cairn / ARTEX';
      case 'artex_diff_scanner': return 'ARTEX Diff Scanner';
      default: return 'Autonomous Agent';
    }
  }

  function renderAISOCPanel() {
    if (!$('aisoc-copilot-panel')) return;
    const isVI = state.lang === 'vi';
    const isCE = Boolean(state.meta && state.meta.edition_build === 'community');
    const cp = state.cockpit || {};
    const ap = cp.ai_defense_posture || {};
    const fa = state.forensicActors || {};
    const items = Array.isArray(fa.items) ? fa.items : [];
    const selected = items.find((x) => x.id === state.selectedTarget) || items[0] || null;

    if ($('aisoc-mcp-pill')) {
      const mcpOn = state.meta ? state.meta.soc_mcp_enabled !== false : true;
      $('aisoc-mcp-pill').className = 'badge ' + (mcpOn ? 'badge-ok' : 'badge-neutral') + ' mono';
      $('aisoc-mcp-pill').textContent = mcpOn
        ? (isCE ? 'MCP: mzk_soc_read (CE)' : 'MCP: /api/v1/soc/mcp (ON)')
        : 'MCP: OFF';
    }

    // 1. Deterministic 0-LLM Campaign Attribution Co-Pilot (strict enum/counter templates via textContent only)
    const fwList = Array.isArray(ap.detected_frameworks) ? ap.detected_frameworks : [];
    const armId = Number(ap.bandit_active_arm_id || 0);
    const armName = ap.bandit_active_arm || 'MimicClean404';
    const p1 = $('aisoc-narr-p1');
    const p2 = $('aisoc-narr-p2');
    const fwPill = $('aisoc-fw-pill');

    if (!selected || ((selected.max_score || 0) < 30 && fwList.length === 0)) {
      if (fwPill) {
        fwPill.className = 'badge badge-sky mono';
        fwPill.textContent = isVI ? 'Giám sát Sạch' : 'Clean Baseline';
      }
      if (p1) p1.textContent = t('aisoc_narr_idle');
      if (p2) {
        p2.textContent = isVI
          ? ('Lock-Free Bandit: Arm ' + armId + ' (' + armName + ', <50ns) · OOB Silent Sink: 0 kết nối ra ngoài · 128-bit fence_nonce bật.')
          : ('Lock-Free Bandit: Arm ' + armId + ' (' + armName + ', <50ns) · OOB Silent Sink: 0 outbound dials · 128-bit fence_nonce active.');
      }
    } else {
      const fwLabel = fwList.length > 0
        ? fwList.map(formatFrameworkLabel).join(' + ')
        : ((selected.max_ai_confidence || 0) >= 50 ? 'Autonomous AI Agent' : 'Automated Scanner');
      const ipCnt = Math.max(1, Number(selected.ip_count || 1));
      const hops = Math.max(1, Number(selected.total_hops || 1));
      const conf = Math.max(0, Math.min(100, Number(selected.max_ai_confidence || 0)));
      const score = Number(selected.max_score || 0);
      const heldSec = Number(selected.held_sec || 0);
      if (fwPill) {
        fwPill.className = 'badge ' + (score >= 60 ? 'badge-crimson' : 'badge-amber') + ' mono';
        fwPill.textContent = fwLabel + (conf > 0 ? (' · ' + conf + '%') : '');
      }
      if (p1) {
        p1.textContent = isVI
          ? ('Chiến dịch đã chọn [' + String(selected.kind || 'session').toUpperCase() + '] quy kết mẫu hành vi ' + fwLabel +
             ' trên ' + ipCnt + ' IP (' + hops + ' bước nhảy, điểm nghi vấn ' + score + '). Toàn bộ mồi OOB được thu giữ thụ động với 0 kết nối gọi ra ngoài.')
          : ('Selected [' + String(selected.kind || 'session').toUpperCase() + '] cohort matches ' + fwLabel +
             ' behavioral profile across ' + ipCnt + ' IP(s) (' + hops + ' hops, score ' + score + '). Passive OOB capture confirmed with 0 outbound dials.');
      }
      if (p2) {
        p2.textContent = isVI
          ? ('Phản xạ Bandit (<50ns): Arm ' + armId + ' ' + armName + ' · Thời gian giữ Tarpit: ' + fmtDur(heldSec) + ' · Epoch #' + fmtNum(fa.global_epoch || 0))
          : ('Bandit Reflex (<50ns): Arm ' + armId + ' ' + armName + ' · Tarpit Hold: ' + fmtDur(heldSec) + ' · Epoch #' + fmtNum(fa.global_epoch || 0));
      }
    }

    // 2. HITL Approval Queue Rendering (textContent only, WCAG 2.2 AA >=28px targets)
    const box = $('hitl-queue-list');
    if (!box) return;
    while (box.firstChild) box.removeChild(box.firstChild);

    const hitl = state.hitl || {};
    const pendingCnt = Number(hitl.pending_count || ap.hitl_pending || 0);
    if ($('aisoc-hitl-badge')) {
      $('aisoc-hitl-badge').className = 'badge ' + (pendingCnt > 0 ? 'badge-amber' : 'badge-navy') + ' mono';
      $('aisoc-hitl-badge').textContent = isVI
        ? ('HITL: ' + fmtNum(pendingCnt) + ' chờ duyệt')
        : ('HITL: ' + fmtNum(pendingCnt) + ' Pending');
    }
    if ($('aisoc-edl-pill')) {
      const used = Number(hitl.edl_rate_used || 0);
      const lim = Number(hitl.edl_rate_limit || 60);
      $('aisoc-edl-pill').textContent = 'EDL: ' + used + '/' + lim + ' min';
    }

    if (isCE || hitl.enabled === false) {
      const emptyCE = document.createElement('div');
      emptyCE.className = 'hitl-empty';
      emptyCE.textContent = t('hitl_empty_ce');
      box.appendChild(emptyCE);
      return;
    }

    const proposals = (Array.isArray(hitl.proposals) ? hitl.proposals : []).filter((p) => p.status === 'pending_hitl');
    if (proposals.length === 0) {
      const emptyEE = document.createElement('div');
      emptyEE.className = 'hitl-empty';
      emptyEE.textContent = t('hitl_empty_ee');
      box.appendChild(emptyEE);
      return;
    }

    const canAdmin = Boolean(state.user && (state.user.role === 'super_admin' || state.user.role === 'tenant_admin'));
    proposals.slice(0, 6).forEach((prop) => {
      const card = document.createElement('div');
      card.className = 'hitl-prop-card';

      const top = document.createElement('div');
      top.className = 'hitl-prop-top';
      const title = document.createElement('span');
      title.className = 'hitl-prop-title mono';
      const actionTool = prop.action === 'quarantine'
        ? 'soc.propose_quarantine'
        : (prop.action === 'global_ratchet' ? 'soc.propose_global_ratchet' : 'soc.propose_micro_epoch_ratchet');
      title.textContent = actionTool + ' (' + prop.id + ')';
      const scopeBadge = document.createElement('span');
      scopeBadge.className = 'badge badge-amber mono';
      scopeBadge.textContent = 'mzk_soc_respond';
      top.append(title, scopeBadge);

      const meta = document.createElement('div');
      meta.className = 'hitl-prop-meta mono';
      const tgtSummary = Array.isArray(prop.targets) && prop.targets.length > 0
        ? prop.targets.join(', ')
        : (prop.target_id || prop.site || 'global');
      meta.textContent =
        (isVI ? 'Đề xuất bởi ' : 'Proposer ') + (prop.proposer_user || 'mcp') +
        ' · ' + (isVI ? 'Đích: ' : 'Targets: ') + tgtSummary +
        (prop.ttl_min ? (' · TTL ' + prop.ttl_min + 'm') : '') +
        (prop.reason_ascii ? (' · ' + prop.reason_ascii) : '');

      card.append(top, meta);

      if (canAdmin) {
        const actions = document.createElement('div');
        actions.className = 'hitl-prop-actions';

        const mkDecideBtn = (label, cls, decision) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn btn-sm ' + cls;
          b.textContent = label;
          b.addEventListener('click', async () => {
            try {
              await api('/api/v1/soc/hitl/decide', {
                method: 'POST',
                body: { proposal_id: prop.id, proposal_sha256: prop.proposal_sha256, decision: decision },
              });
              toast((isVI ? 'Đã xử lý HITL: ' : 'HITL resolved: ') + decision);
              await Promise.all([loadHITLQueue(), refreshAll()]);
            } catch (err) {
              toast(err.message);
            }
          });
          return b;
        };

        const primaryApproveLbl = prop.action === 'global_ratchet'
          ? t('hitl_btn_approve_global')
          : (prop.action === 'micro_epoch_ratchet' ? t('hitl_btn_approve_micro') : t('hitl_btn_approve'));
        actions.appendChild(mkDecideBtn(primaryApproveLbl, 'btn-primary', 'approve'));
        if (prop.action === 'quarantine') {
          actions.appendChild(mkDecideBtn(t('hitl_btn_tarpit'), 'btn-outline', 'tarpit_only'));
        } else if (prop.action === 'global_ratchet') {
          actions.appendChild(mkDecideBtn(t('hitl_btn_micro'), 'btn-outline', 'micro_epoch_only'));
        }
        actions.appendChild(mkDecideBtn(t('hitl_btn_reject'), 'btn-crimson-soft', 'reject'));
        card.appendChild(actions);
      }
      box.appendChild(card);
    });
  }

  function renderForensicRoster() {
    const wrap = $('forensic-roster');
    if (!wrap) return;
    while (wrap.firstChild) wrap.removeChild(wrap.firstChild);
    const fa = state.forensicActors || {};
    const items = Array.isArray(fa.items) ? fa.items : [];
    const isVI = state.lang === 'vi';

    if ($('roster-stats-pill')) {
      $('roster-stats-pill').textContent =
        fmtNum(fa.multi_ip_actors || 0) + ' Swarm · ' +
        fmtNum(fa.ai_campaigns || 0) + ' AI · Epoch #' + fmtNum(fa.global_epoch || 0);
    }
    if (fa && fa.triage && typeof fa.triage === 'object') {
      state.triageByTarget = Object.assign({}, state.triageByTarget, fa.triage);
    }
    syncStoryTriageUI();

    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'roster-empty';
      empty.textContent = t('roster_empty');
      wrap.appendChild(empty);
      return;
    }

    if (!state.selectedTarget || !items.some((x) => x.id === state.selectedTarget)) {
      state.selectedTarget = items[0].id;
    }

    items.forEach((it) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'roster-card' + (it.id === state.selectedTarget ? ' active' : '');

      const top = document.createElement('div');
      top.className = 'roster-card-top';
      const idSpan = document.createElement('span');
      idSpan.className = 'roster-id mono';
      idSpan.textContent = it.kind === 'actor'
        ? (it.id + ' (' + it.ip_count + ' IP)')
        : ((it.primary_ip || it.id) + ' · ' + it.id.slice(0, 6));
      const lvlPill = mkPill(levelLabel(it.level), 'pill-' + (it.level || 'observe'));
      top.append(idSpan, lvlPill);

      const meta = document.createElement('div');
      meta.className = 'roster-meta mono';
      const aiPart = (it.max_ai_confidence || 0) > 0 ? (' · AI ' + it.max_ai_confidence + '%') : '';
      const tacPart = it.tactical_mode ? (' · [' + it.tactical_mode + ']') : '';
      meta.textContent = (isVI ? 'Điểm ' : 'Score ') + it.max_score + ' · ' + (it.total_hops || 1) + ' hops' + aiPart + tacPart;

      const pips = document.createElement('div');
      pips.className = 'roster-stages';
      for (let st = 1; st <= 6; st++) {
        const pip = document.createElement('span');
        const hit = ((it.stage_mask || 0) & (1 << (st - 1))) !== 0;
        pip.className = 'stage-pip' + (hit ? (st >= 5 ? ' on-crit' : ' on') : '');
        pips.appendChild(pip);
      }

      btn.append(top, meta, pips);
      btn.addEventListener('click', () => {
        state.selectedTarget = it.id;
        syncStoryTriageUI();
        renderForensicRoster();
        renderAISOCPanel();
        loadForensicGraph(it.id);
      });
      wrap.appendChild(btn);
    });
  }

  async function loadForensicGraph(targetID) {
    try {
      const q = [];
      if (state.site) q.push('site=' + encodeURIComponent(state.site));
      if (targetID) q.push('target=' + encodeURIComponent(targetID));
      const qs = q.length ? ('?' + q.join('&')) : '';
      state.forensicGraph = await api('/api/v1/forensics/graph' + qs);
      if (state.forensicGraph && state.forensicGraph.target_id && !state.selectedTarget) {
        state.selectedTarget = state.forensicGraph.target_id;
      }
      renderAttackStory();
    } catch (_) {}
  }

  function setStoryNodeInspector(item, stageTitles) {
    const stageEl = $('story-insp-stage');
    const pathEl = $('story-insp-path');
    const mitreEl = $('story-insp-mitre');
    const metricsEl = $('story-insp-metrics');
    const openBtn = $('btn-story-open-session');
    if (!stageEl || !pathEl) return;

    if (!item) {
      state.inspectedNodeId = '';
      state.inspectedSessionId = '';
      stageEl.textContent = 'STAGE —';
      stageEl.className = 'badge badge-navy mono';
      pathEl.textContent = t('story_insp_idle');
      if (mitreEl) { mitreEl.textContent = ''; mitreEl.classList.add('hidden'); }
      if (metricsEl) metricsEl.textContent = '';
      if (openBtn) openBtn.classList.add('hidden');
      return;
    }

    const stIdx = Math.max(1, Math.min(6, Number(item.stage || 1)));
    const stName = (stageTitles && stageTitles[stIdx - 1]) || ('Stage ' + stIdx);
    state.inspectedNodeId = item.id || ('wf-' + (item.seq || 0));
    state.inspectedSessionId = item.session_id || '';

    stageEl.textContent = stName;
    stageEl.className = 'badge ' + (stIdx >= 4 ? 'badge-crimson' : (stIdx >= 2 ? 'badge-amber' : 'badge-navy')) + ' mono';

    const methodPrefix = item.method && item.method !== 'REQ' ? (item.method + ' ') : '';
    const repSuffix = (item.repeat_count || 1) > 1 ? (' ×' + item.repeat_count) : '';
    pathEl.textContent = methodPrefix + (item.path || '/') + repSuffix + ' — ' + (item.label || item.kind || 'step');

    const mitreList = Array.isArray(item.mitre_ids) && item.mitre_ids.length
      ? item.mitre_ids.join(', ')
      : (item.mitre_id || '');
    if (mitreEl) {
      if (mitreList) {
        mitreEl.textContent = (item.mitre_tactic ? (item.mitre_tactic + ' · ') : 'MITRE ') + mitreList;
        mitreEl.classList.remove('hidden');
      } else {
        mitreEl.textContent = '';
        mitreEl.classList.add('hidden');
      }
    }

    if (metricsEl) {
      const delta = Number(item.points_delta || 0);
      const deltaStr = delta !== 0 ? ((delta > 0 ? '+' : '') + delta + ' -> ') : '';
      const holdMs = Number(item.held_ms || 0);
      const holdPart = holdMs > 0 ? (' · Hold ' + (holdMs >= 1000 ? (holdMs / 1000).toFixed(2) + 's' : holdMs + 'ms')) : '';
      const epPart = item.epoch ? (' · Epoch #' + item.epoch) : '';
      metricsEl.textContent =
        'IP ' + (item.ip || '-') +
        (item.session_id ? (' · SID ' + item.session_id.slice(0, 8)) : '') +
        ' · ' + deltaStr + (item.score_after || 0) + ' pts' + holdPart + epPart;
    }

    if (openBtn) {
      openBtn.classList.toggle('hidden', !state.inspectedSessionId);
    }

    const matchKey = (item.session_id || '') + '|' + (item.stage || '') + '|' + (item.path || '');
    document.querySelectorAll('.dag-node-group, .wf-hop-group, .stepper-hop-card, .ledger-row').forEach((el) => {
      const sameId = item.id && el.dataset.nodeId === item.id;
      const sameSeq = item.step_num && el.dataset.stepNum === String(item.step_num);
      const sameHop = el.dataset.hopKey === matchKey;
      el.classList.toggle('is-inspected', Boolean(sameId || sameSeq || sameHop));
    });
  }

  function makeForensicBadges(exploitClass, oastDomain, pocSHA256) {
    if (!exploitClass && !oastDomain && !pocSHA256) return null;
    const wrap = document.createElement('span');
    wrap.className = 'forensic-badges-inline';
    if (exploitClass) {
      const b = document.createElement('span');
      b.className = 'f-badge f-badge-exploit';
      b.textContent = exploitClass;
      wrap.appendChild(b);
    }
    if (oastDomain) {
      const b = document.createElement('span');
      b.className = 'f-badge f-badge-oast';
      b.textContent = 'oast:' + oastDomain;
      b.title = 'Passive Zero-Dial OAST: ' + oastDomain;
      wrap.appendChild(b);
    }
    if (pocSHA256) {
      const b = document.createElement('span');
      b.className = 'f-badge f-badge-poc';
      b.textContent = 'poc:' + String(pocSHA256).slice(0, 10);
      b.title = 'PoC SHA-256: ' + pocSHA256;
      wrap.appendChild(b);
    }
    return wrap;
  }

  function deriveSafeRoutePrefix(rawPath) {
    const clean = String(rawPath || '/').split('?')[0].trim();
    if (!clean.startsWith('/') || clean === '/') return '/api/';
    const segs = clean.split('/').filter(Boolean);
    if (segs.length <= 1) return '/' + segs[0];
    if (segs.length === 2) return '/' + segs[0] + '/' + segs[1];
    return '/' + segs.slice(0, 3).join('/');
  }

  async function simulateSafeRouteException(method, rawPath, outputBox) {
    const pfx = deriveSafeRoutePrefix(rawPath);
    const reqMethod = (method && method !== 'REQ' && method !== 'PROTO') ? method : 'GET';
    const testPath = rawPath && rawPath.startsWith('/') ? rawPath : '/';
    try {
      const res = await api('/api/v1/policy/preview' + siteQuery(), {
        method: 'POST',
        body: {
          site: state.site || '',
          method: reqMethod,
          path: testPath,
          safe_routes: [{ prefix: pfx, action: 'monitor', skip_bait: true }],
        },
      });
      const msg = (state.lang === 'vi' ? 'Mô phỏng Safe-Route [' : 'Dry-Run Safe-Route [') +
        pfx + ' -> monitor]: ' + reqMethod + ' ' + testPath +
        ' => ACTION=' + (res.action || 'allow') +
        (res.matched_safe_route ? (' (matched ' + res.matched_safe_route + ')') : '') +
        ' · score_delta=' + (res.total_points || 0) + ' (0 live mutation)';
      if (outputBox) {
        outputBox.textContent = msg;
        outputBox.classList.remove('hidden');
      } else {
        toast(msg);
      }
    } catch (err) {
      if (outputBox) {
        outputBox.textContent = 'Dry-Run Error: ' + err.message;
        outputBox.classList.remove('hidden');
      } else {
        toast('Dry-Run Error: ' + err.message);
      }
    }
  }

  function syncStoryTriageUI() {
    const target = state.selectedTarget || (state.forensicGraph && state.forensicGraph.target_id) || '';
    const rec = target ? state.triageByTarget[target] : null;
    const curStatus = rec ? (rec.status || rec.verdict || '') : '';
    document.querySelectorAll('#story-triage-bar .triage-pill').forEach((btn) => {
      const active = Boolean(curStatus && btn.dataset.triage === curStatus);
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    const badge = $('story-triage-current');
    if (badge) {
      if (rec && curStatus) {
        badge.className = 'badge ' + (curStatus === 'fp_suspect' ? 'badge-amber' : (curStatus === 'confirmed_ai_swarm' || curStatus === 'escalated' ? 'badge-crimson' : 'badge-ok')) + ' mono';
        badge.textContent = curStatus.toUpperCase() + (rec.annotated_by ? (' · ' + rec.annotated_by) : '');
        badge.classList.remove('hidden');
      } else {
        badge.textContent = '';
        badge.classList.add('hidden');
      }
    }
    if ($('story-triage-note') && rec && rec.note && !$('story-triage-note').matches(':focus')) {
      $('story-triage-note').value = rec.note;
    }
  }

  async function submitStoryTriage(status) {
    const target = state.selectedTarget || (state.forensicGraph && state.forensicGraph.target_id) || '';
    if (!target) {
      toast(state.lang === 'vi' ? 'Hãy chọn một chiến dịch hoặc phiên trước.' : 'Select an actor or session first.');
      return;
    }
    const note = $('story-triage-note') ? $('story-triage-note').value.trim() : '';
    try {
      const res = await api('/api/v1/forensics/triage' + siteQuery(), {
        method: 'POST',
        body: { target_id: target, status, note, site: state.site || '' },
      });
      if (res && res.triage) {
        state.triageByTarget[target] = res.triage;
      }
      syncStoryTriageUI();
      toast('Triage [' + target + '] -> ' + status);
    } catch (err) {
      toast('Triage error: ' + err.message);
    }
  }

  function fmtOffsetDelta(offsetMs, deltaMs) {
    const off = Number(offsetMs || 0);
    const d = Number(deltaMs || 0);
    const offTxt = off >= 1000 ? ('+' + (off / 1000).toFixed(2) + 's') : ('+' + off + 'ms');
    const dTxt = d >= 1000 ? ('Δ+' + (d / 1000).toFixed(2) + 's') : ('Δ+' + d + 'ms');
    return offTxt + ' (' + dTxt + ')';
  }

  function renderCausalLedger(g, stageTitles) {
    const tbody = $('attack-causal-ledger-tbody');
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    let steps = (g && Array.isArray(g.ledger) && g.ledger.length > 0) ? g.ledger : [];
    if (steps.length === 0 && g && Array.isArray(g.waterfall) && g.waterfall.length > 0) {
      steps = g.waterfall.map((w, i) => ({
        step_num: w.seq || (i + 1),
        kind: w.is_relay ? 'relay_handoff' : 'signal',
        stage: w.stage || 1,
        session_id: w.session_id || '',
        ip: w.ip || '',
        method: w.method || 'GET',
        path: w.path || '/',
        status_code: w.status_code || 200,
        disposition: w.disposition || 'decoy_maze',
        bandit_arm: w.bandit_arm || '',
        signal: w.label || 'step',
        points_delta: w.points_delta || 0,
        session_score: w.session_score || w.score_after || 0,
        campaign_score: w.score_after || 0,
        repeat_count: w.repeat_count || 1,
        held_ms: w.held_ms || 0,
        offset_ms: w.offset_ms || 0,
        delta_prev_ms: i > 0 ? Math.max(0, (w.offset_ms || 0) - (g.waterfall[i - 1].offset_ms || 0)) : 0,
        mitre_ids: w.mitre_id ? [w.mitre_id] : [],
        relay_vector: w.relay_vector || '',
      }));
    }

    const relayCnt = steps.filter((s) => s.kind === 'relay_handoff').length;
    if ($('ledger-summary-pill')) {
      $('ledger-summary-pill').textContent = fmtNum(steps.length) + ' steps' + (relayCnt > 0 ? (' · ' + fmtNum(relayCnt) + ' relay handoffs') : '');
    }

    if (steps.length === 0) {
      const tr = document.createElement('tr');
      const td = mkCell(t('ledger_empty'), 'empty-cell');
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    steps.forEach((st) => {
      if (st.kind === 'relay_handoff') {
        const tr = document.createElement('tr');
        tr.className = 'ledger-relay-row';
        const td = document.createElement('td');
        td.colSpan = 8;
        const banner = document.createElement('div');
        banner.className = 'ledger-relay-banner';
        const left = document.createElement('span');
        const fromPart = (st.relay_from_ip || '?') + (st.relay_from_session ? (' (' + st.relay_from_session.slice(0, 6) + ')') : '');
        const toPart = (st.ip || '?') + (st.session_id ? (' (' + st.session_id.slice(0, 6) + ')') : '');
        left.textContent = '#' + st.step_num + ' ⚡ CROSS-IP RELAY HANDOFF: ' + fromPart + ' -> ' + toPart +
          ' via ' + (st.relay_vector || st.signal || 'lineage_token') + ' [' + fmtOffsetDelta(st.offset_ms, st.delta_prev_ms) + ']';
        const right = document.createElement('span');
        right.className = 'badge badge-crimson mono';
        right.textContent = (Array.isArray(st.mitre_ids) && st.mitre_ids.length) ? st.mitre_ids.join(', ') : 'T1090';
        banner.append(left, right);
        td.appendChild(banner);
        tr.appendChild(td);
        tr.addEventListener('click', () => {
          if (st.session_id) openDrawer(st.session_id);
        });
        tbody.appendChild(tr);
        return;
      }

      const tr = document.createElement('tr');
      tr.className = 'ledger-row';
      tr.dataset.stepNum = String(st.step_num || '');
      tr.dataset.hopKey = (st.session_id || '') + '|' + (st.stage || '') + '|' + (st.path || '');

      tr.appendChild(mkCell('#' + (st.step_num || '?'), 'mono'));
      tr.appendChild(mkCell(fmtOffsetDelta(st.offset_ms, st.delta_prev_ms), 'mono'));
      const sidShort = st.session_id ? (' · ' + st.session_id.slice(0, 6)) : '';
      tr.appendChild(mkCell((st.ip || '-') + sidShort, 'mono'));

      const tdReq = document.createElement('td');
      const reqWrap = document.createElement('div');
      reqWrap.className = 'ledger-req-cell';
      const reqLine = document.createElement('span');
      reqLine.className = 'mono';
      const mth = st.method && st.method !== 'REQ' ? (st.method + ' ') : '';
      const rep = (st.repeat_count || 1) > 1 ? (' ×' + st.repeat_count) : '';
      reqLine.textContent = mth + (st.path || '/') + rep;
      reqWrap.appendChild(reqLine);
      const fb = makeForensicBadges(st.exploit_class, st.oast_domain, st.poc_sha256);
      if (fb) reqWrap.appendChild(fb);
      tdReq.appendChild(reqWrap);
      tr.appendChild(tdReq);

      const dispParts = [];
      if (st.status_code) dispParts.push('HTTP ' + st.status_code);
      if (st.disposition) dispParts.push(st.disposition);
      if (st.bandit_arm) dispParts.push(st.bandit_arm);
      if (st.held_ms > 0) dispParts.push((st.held_ms >= 1000 ? (st.held_ms / 1000).toFixed(2) + 's' : st.held_ms + 'ms'));
      tr.appendChild(mkCell(dispParts.join(' · ') || 'decoy_maze', 'mono'));

      const delta = Number(st.points_delta || 0);
      const deltaTxt = (delta >= 0 ? '+' : '') + delta;
      const campScore = st.campaign_score != null ? st.campaign_score : (st.session_score || 0);
      tr.appendChild(mkCell(deltaTxt + ' ' + (st.signal || st.kind || '') + ' -> ' + campScore, 'mono'));

      const mitreTxt = Array.isArray(st.mitre_ids) && st.mitre_ids.length
        ? st.mitre_ids.join(', ')
        : (st.mitre_tactic || '—');
      tr.appendChild(mkCell(mitreTxt, 'mono'));

      const tdAct = document.createElement('td');
      tdAct.className = 'col-right';
      const actWrap = document.createElement('div');
      actWrap.className = 'ledger-actions-cell';

      const btnInsp = document.createElement('button');
      btnInsp.type = 'button';
      btnInsp.className = 'btn btn-xs btn-tinted';
      btnInsp.textContent = t('investigate');
      btnInsp.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setStoryNodeInspector(Object.assign({}, st, { label: st.signal, score_after: campScore }), stageTitles);
        if (st.session_id) openDrawer(st.session_id);
      });

      const btnSim = document.createElement('button');
      btnSim.type = 'button';
      btnSim.className = 'btn btn-xs btn-outline';
      btnSim.textContent = t('btn_sim_route');
      btnSim.addEventListener('click', (ev) => {
        ev.stopPropagation();
        simulateSafeRouteException(st.method || 'GET', st.path || '/', null);
      });

      actWrap.append(btnInsp, btnSim);
      tdAct.appendChild(actWrap);
      tr.appendChild(tdAct);

      tr.addEventListener('click', () => {
        setStoryNodeInspector(Object.assign({}, st, { label: st.signal, score_after: campScore }), stageTitles);
        if (st.session_id) openDrawer(st.session_id);
      });

      tbody.appendChild(tr);
    });
  }

  function renderAttackStory() {
    const dagSvg = $('attack-dag-svg');
    const wfSvg = $('attack-waterfall-svg');
    const stepper = $('attack-stepper-mobile');
    if (!dagSvg || !wfSvg || !stepper) return;
    while (dagSvg.firstChild) dagSvg.removeChild(dagSvg.firstChild);
    while (wfSvg.firstChild) wfSvg.removeChild(wfSvg.firstChild);
    while (stepper.firstChild) stepper.removeChild(stepper.firstChild);

    const g = state.forensicGraph;
    const isVI = state.lang === 'vi';
    const cs = getComputedStyle(document.documentElement);
    const ink = cs.getPropertyValue('--ink-heading').trim() || '#1D1D1F';
    const sub = cs.getPropertyValue('--ink-secondary').trim() || '#515154';
    const muted = cs.getPropertyValue('--ink-muted').trim() || '#5C5C62';
    const surf = cs.getPropertyValue('--bg-surface').trim() || '#FFFFFF';
    const subtle = cs.getPropertyValue('--bg-subtle').trim() || '#F5F5F7';
    const brd = cs.getPropertyValue('--border-strong').trim() || 'rgba(0,0,0,0.14)';
    const gridCol = cs.getPropertyValue('--chart-grid').trim() || 'rgba(0,0,0,0.07)';
    const okCol = cs.getPropertyValue('--chart-ok').trim() || '#248A3D';
    const chalCol = cs.getPropertyValue('--chart-warn').trim() || '#0066FF';
    const critCol = cs.getPropertyValue('--chart-crit').trim() || '#D70015';
    const ambCol = cs.getPropertyValue('--amber-dot').trim() || '#C97000';

    const stageTitles = [
      t('sw_stage_1'), t('sw_stage_2'), t('sw_stage_3'),
      t('sw_stage_4'), t('sw_stage_5'), t('sw_stage_6'),
    ];

    if (!g || g.empty || !Array.isArray(g.nodes) || g.nodes.length === 0) {
      if ($('story-target-meta')) $('story-target-meta').textContent = t('story_sub_idle');
      if ($('wf-summary-pill')) $('wf-summary-pill').textContent = '—';
      if ($('btn-dag-expand-hops')) $('btn-dag-expand-hops').classList.add('hidden');
      dagSvg.setAttribute('viewBox', '0 0 1140 316');
      setStoryNodeInspector(null, stageTitles);
      renderCausalLedger(null, stageTitles);
      syncStoryTriageUI();
      dagSvg.appendChild(mkSVG('text', { x: 570, y: 155, 'text-anchor': 'middle', fill: muted, 'font-size': 13 }, t('roster_empty')));
      wfSvg.appendChild(mkSVG('text', { x: 570, y: 100, 'text-anchor': 'middle', fill: muted, 'font-size': 12.5 }, t('roster_empty')));
      stageTitles.forEach((stTitle) => {
        const li = document.createElement('li');
        li.className = 'stepper-stage-item';
        const hd = document.createElement('div');
        hd.className = 'stepper-stage-head';
        const sp = document.createElement('span');
        sp.className = 'stepper-stage-title';
        sp.textContent = stTitle;
        hd.appendChild(sp);
        li.appendChild(hd);
        stepper.appendChild(li);
      });
      return;
    }

    const sessCount = Array.isArray(g.sessions) ? g.sessions.length : 1;
    const pivotCnt = Array.isArray(g.pivots) ? g.pivots.length : 0;
    const tacText = g.tactical_mode ? (' · Tactical: ' + g.tactical_mode.toUpperCase()) : '';
    if ($('story-target-meta')) {
      $('story-target-meta').textContent =
        (g.kind === 'actor' ? (isVI ? 'Chiến dịch Swarm ' : 'Actor Swarm ') : (isVI ? 'Phiên ' : 'Session ')) + g.target_id +
        ' · ' + sessCount + (isVI ? ' phiên' : ' sessions') +
        ' · ' + g.nodes.length + (isVI ? ' nút hành vi' : ' DAG nodes') +
        (pivotCnt > 0 ? (' · ' + pivotCnt + (isVI ? ' Pivot đa IP' : ' Cross-IP Pivots')) : '') +
        ' · Epoch #' + fmtNum(g.current_epoch || 0) + tacText;
    }

    // 1. Render Option A: 6-Stage Behavioral Kill-Chain Swimlane SVG DAG (1140 x dynamic H)
    const byStage = [[], [], [], [], [], []];
    g.nodes.forEach((n) => {
      const idx = Math.max(0, Math.min(5, (n.stage || 1) - 1));
      byStage[idx].push(n);
    });
    const maxStageLen = Math.max(1, ...byStage.map((arr) => arr.length));
    const hasOverflowHops = maxStageLen > 4;
    if ($('btn-dag-expand-hops')) {
      $('btn-dag-expand-hops').classList.toggle('hidden', !hasOverflowHops);
      $('btn-dag-expand-hops').textContent = state.dagExpandAll ? t('dag_collapse_hops') : (t('dag_expand_hops') + ' (' + g.nodes.length + ')');
    }
    const visCap = (state.dagExpandAll && hasOverflowHops) ? maxStageLen : 4;
    const visibleRows = Math.max(4, Math.min(maxStageLen, visCap));
    const W = 1140, H = visibleRows > 4 ? (56 + visibleRows * 61 + 16) : 316;
    dagSvg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    const colGap = 10, padX = 10, colW = (W - padX * 2 - colGap * 5) / 6;
    const stageAccent = [chalCol, ambCol, chalCol, critCol, ambCol, critCol];

    // SVG Arrowhead Markers for crisp directed transitions & Cross-IP Pivot arcs
    const defs = mkSVG('defs', {});
    const mkArrow = (id, col) => {
      const m = mkSVG('marker', {
        id, viewBox: '0 0 10 10', refX: '8.5', refY: '5',
        markerWidth: '5.5', markerHeight: '5.5', orient: 'auto-start-reverse',
      });
      m.appendChild(mkSVG('path', { d: 'M 0 1.5 L 9 5 L 0 8.5 z', fill: col }));
      return m;
    };
    defs.appendChild(mkArrow('dag-arrow-seq', chalCol));
    defs.appendChild(mkArrow('dag-arrow-crit', critCol));
    defs.appendChild(mkArrow('dag-arrow-pivot', ambCol));
    dagSvg.appendChild(defs);

    // Draw 6 swimlane columns + headers + overflow count indicators
    for (let c = 0; c < 6; c++) {
      const x = padX + c * (colW + colGap);
      const sw = (g.swimlanes && g.swimlanes[c]) || {};
      dagSvg.appendChild(mkSVG('rect', {
        x: x.toFixed(1), y: 8, width: colW.toFixed(1), height: H - 16,
        rx: 10, fill: subtle, stroke: gridCol, 'stroke-width': 1,
      }));
      dagSvg.appendChild(mkSVG('rect', {
        x: x.toFixed(1), y: 8, width: colW.toFixed(1), height: 28,
        rx: 8, fill: stageAccent[c], 'fill-opacity': 0.12,
      }));
      dagSvg.appendChild(mkSVG('text', {
        x: (x + 9).toFixed(1), y: 26,
        fill: ink, 'font-size': 10.6, 'font-weight': 700,
      }, stageTitles[c]));
      if ((sw.hit_count || 0) > 0) {
        dagSvg.appendChild(mkSVG('text', {
          x: (x + colW - 8).toFixed(1), y: 26,
          'text-anchor': 'end', fill: stageAccent[c], 'font-size': 10, 'font-weight': 700, 'font-family': 'var(--font-mono)',
        }, '×' + sw.hit_count));
      }
      if (byStage[c].length > visCap) {
        dagSvg.appendChild(mkSVG('text', {
          x: (x + colW / 2).toFixed(1), y: H - 12,
          'text-anchor': 'middle', fill: muted, 'font-size': 9.4, 'font-weight': 600, 'font-family': 'var(--font-mono)',
        }, '+' + (byStage[c].length - visCap) + (isVI ? ' bước khác' : ' more hops')));
      }
    }

    // Compute node coordinates (up to visCap visible cards per swimlane; y=48 leaves y=36..47 top pivot corridor)
    const nodePos = {};
    const orderedPos = [];
    for (let c = 0; c < 6; c++) {
      const x = padX + c * (colW + colGap) + 7;
      const nw = colW - 14;
      const vis = byStage[c].slice(0, visCap);
      vis.forEach((n, rIdx) => {
        const y = 48 + rIdx * 61;
        const posObj = { x, y, w: nw, h: 53, cx: x + nw / 2, cy: y + 26.5, colIdx: c, rowIdx: rIdx, col: stageAccent[c], node: n };
        nodePos[n.id] = posObj;
        orderedPos.push(posObj);
      });
    }

    // Sequential edges render behind cards; Cross-IP Pivot arcs render in a top/bottom corridor overlay (zero card occlusion)
    const backEdgesLayer = mkSVG('g', { class: 'dag-edges-back' });
    const pivotOverlayLayer = mkSVG('g', { class: 'dag-pivots-overlay', 'pointer-events': 'none' });
    let pivotIdx = 0;

    (g.edges || []).forEach((e) => {
      if (e.kind === 'loop') return;
      const a = nodePos[e.from_node_id];
      const b = nodePos[e.to_node_id];
      if (!a || !b) return;
      const isPivot = e.kind === 'cross_ip_pivot' || e.cross_ip;
      const colSpan = Math.abs(b.colIdx - a.colIdx);
      const sx = a.cx <= b.cx ? a.x + a.w : a.x;
      const tx = a.cx <= b.cx ? b.x : b.x + b.w;
      const sy = a.cy;
      const ty = b.cy;
      let d;
      if (isPivot) {
        const goRight = a.cx <= b.cx;
        const laneY = 39 + (pivotIdx % 3) * 3;
        const g1x = goRight ? (a.x + a.w + 5) : (a.x - 5);
        const g2x = goRight ? (b.x - 5) : (b.x + b.w + 5);
        const r = 6;
        const sgnX = goRight ? 1 : -1;
        const dy1 = sy > laneY + r ? -r : 0;
        const dy2 = ty > laneY + r ? r : 0;
        if (Math.abs(g2x - g1x) > r * 2 && dy1 !== 0 && dy2 !== 0) {
          d = [
            `M ${sx.toFixed(1)} ${sy.toFixed(1)}`,
            `L ${g1x.toFixed(1)} ${sy.toFixed(1)}`,
            `L ${g1x.toFixed(1)} ${(laneY + r).toFixed(1)}`,
            `Q ${g1x.toFixed(1)} ${laneY.toFixed(1)} ${(g1x + sgnX * r).toFixed(1)} ${laneY.toFixed(1)}`,
            `L ${(g2x - sgnX * r).toFixed(1)} ${laneY.toFixed(1)}`,
            `Q ${g2x.toFixed(1)} ${laneY.toFixed(1)} ${g2x.toFixed(1)} ${(laneY + r).toFixed(1)}`,
            `L ${g2x.toFixed(1)} ${ty.toFixed(1)}`,
            `L ${tx.toFixed(1)} ${ty.toFixed(1)}`,
          ].join(' ');
        } else {
          const midX = (sx + tx) / 2;
          d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${midX.toFixed(1)} ${laneY.toFixed(1)} ${tx.toFixed(1)} ${ty.toFixed(1)}`;
        }
        pivotIdx++;
      } else if (Math.abs(a.x - b.x) < 4) {
        if (Math.abs(b.y - a.y) <= 68 && b.y > a.y) {
          d = `M ${a.cx.toFixed(1)} ${(a.y + a.h).toFixed(1)} L ${b.cx.toFixed(1)} ${(b.y - 2).toFixed(1)}`;
        } else {
          const arcX = a.x + a.w + 6;
          d = `M ${(a.x + a.w).toFixed(1)} ${sy.toFixed(1)} Q ${arcX.toFixed(1)} ${((sy + ty) / 2).toFixed(1)} ${(b.x + b.w).toFixed(1)} ${ty.toFixed(1)}`;
        }
      } else if (a.cx > b.cx) {
        const midX = (sx + tx) / 2;
        const arcY = Math.min(H - 16, Math.max(sy, ty) + 26);
        d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${midX.toFixed(1)} ${arcY.toFixed(1)} ${tx.toFixed(1)} ${ty.toFixed(1)}`;
      } else {
        const mx = (sx + tx) / 2;
        d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} C ${mx.toFixed(1)} ${sy.toFixed(1)}, ${mx.toFixed(1)} ${ty.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`;
      }
      const markerId = isPivot ? 'url(#dag-arrow-pivot)' : (b.col === critCol ? 'url(#dag-arrow-crit)' : 'url(#dag-arrow-seq)');
      const attrs = {
        d, fill: 'none',
        stroke: isPivot ? ambCol : (b.col || chalCol),
        'stroke-width': isPivot ? 2.15 : 1.5,
        'stroke-opacity': isPivot ? 0.94 : 0.60,
        'marker-end': markerId,
      };
      if (isPivot) attrs['stroke-dasharray'] = '5 3.5';
      const edgePath = mkSVG('path', attrs);
      if (isPivot && e.vector) {
        edgePath.appendChild(mkSVG('title', {}, 'Cross-IP Pivot (' + e.vector + ')'));
      }
      if (isPivot) {
        pivotOverlayLayer.appendChild(edgePath);
      } else {
        backEdgesLayer.appendChild(edgePath);
      }
    });
    dagSvg.appendChild(backEdgesLayer);

    // Draw interactive, keyboard-navigable node cards (roving tabindex="0" on active card)
    const dagGroups = [];
    orderedPos.forEach((pos) => {
      const n = pos.node;
      const hopKey = (n.session_id || '') + '|' + (n.stage || '') + '|' + (n.path || '');
      const mitreTag = (Array.isArray(n.mitre_ids) && n.mitre_ids.length) ? (' · ' + n.mitre_ids[0]) : '';
      const fullTooltip = ((n.method && n.method !== 'REQ' ? n.method + ' ' : '') + (n.path || '/')) +
        ' | ' + (n.label || n.kind || '') + mitreTag +
        ' | IP ' + (n.ip || '-') + ' | Score ' + n.score_after + 'pt';

      const grp = mkSVG('g', {
        class: 'dag-node-group',
        tabindex: '-1',
        role: 'button',
        'aria-label': fullTooltip,
      });
      grp.dataset.nodeId = n.id;
      grp.dataset.hopKey = hopKey;
      grp.appendChild(mkSVG('title', {}, fullTooltip));
      grp.appendChild(mkSVG('rect', {
        class: 'dag-card-bg',
        x: pos.x.toFixed(1), y: pos.y.toFixed(1),
        width: pos.w.toFixed(1), height: pos.h,
        rx: 7, fill: surf, stroke: pos.col, 'stroke-width': 1.35,
      }));
      grp.appendChild(mkSVG('rect', {
        x: pos.x.toFixed(1), y: pos.y.toFixed(1),
        width: 3.5, height: pos.h,
        rx: 2, fill: pos.col,
      }));
      const hasRepeat = (n.repeat_count || 1) > 1;
      const pathDisp = compactDAGPath(n.method, n.path, hasRepeat ? 18 : 21);
      pivotOverlayLayer.appendChild(mkSVG('text', {
        x: (pos.x + 8).toFixed(1), y: (pos.y + 15.5).toFixed(1),
        fill: ink, 'font-size': 10, 'font-weight': 700, 'font-family': 'var(--font-mono)',
        'pointer-events': 'none',
      }, pathDisp));

      if (hasRepeat) {
        pivotOverlayLayer.appendChild(mkSVG('text', {
          x: (pos.x + pos.w - 6).toFixed(1), y: (pos.y + 15.5).toFixed(1),
          'text-anchor': 'end', fill: pos.col, 'font-size': 9.3, 'font-weight': 700, 'font-family': 'var(--font-mono)',
          'pointer-events': 'none',
        }, '×' + n.repeat_count));
      }

      const subLine1 = formatDAGSubLine(n.label || n.kind || '', mitreTag, 25);
      pivotOverlayLayer.appendChild(mkSVG('text', {
        x: (pos.x + 8).toFixed(1), y: (pos.y + 30.8).toFixed(1),
        fill: sub, 'font-size': 9.1, 'font-family': 'var(--font-mono)',
        'pointer-events': 'none',
      }, subLine1));

      const holdTxt = (n.held_ms || 0) > 0 ? (' · ' + (n.held_ms >= 1000 ? (n.held_ms / 1000).toFixed(1) + 's' : n.held_ms + 'ms')) : '';
      const ipShort = (n.ip || '').slice(0, 15);
      pivotOverlayLayer.appendChild(mkSVG('text', {
        x: (pos.x + 8).toFixed(1), y: (pos.y + 44.8).toFixed(1),
        fill: muted, 'font-size': 8.8, 'font-family': 'var(--font-mono)',
        'pointer-events': 'none',
      }, (ipShort + ' · ' + n.score_after + 'pt' + holdTxt).slice(0, 28)));

      grp.addEventListener('mouseenter', () => setStoryNodeInspector(n, stageTitles));
      grp.addEventListener('focus', () => setStoryNodeInspector(n, stageTitles));
      grp.addEventListener('click', () => {
        setStoryNodeInspector(n, stageTitles);
        if (n.session_id) openDrawer(n.session_id);
      });
      grp.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          setStoryNodeInspector(n, stageTitles);
          if (n.session_id) openDrawer(n.session_id);
        }
      });
      dagGroups.push(grp);
      dagSvg.appendChild(grp);
    });
    dagSvg.appendChild(pivotOverlayLayer);
    wireRovingTabIndex(dagGroups, dagGroups.length - 1);

    // 2. Render Mobile (<768px / 320px) Vertical 6-Stage Stepper (<ol>)
    for (let c = 0; c < 6; c++) {
      const nodesInStage = byStage[c];
      const li = document.createElement('li');
      li.className = 'stepper-stage-item' + (nodesInStage.length ? ' has-hits' : '');

      const hd = document.createElement('div');
      hd.className = 'stepper-stage-head';
      const titleSpan = document.createElement('span');
      titleSpan.className = 'stepper-stage-title';
      titleSpan.textContent = stageTitles[c];
      const cntBadge = document.createElement('span');
      cntBadge.className = 'badge ' + (nodesInStage.length ? (c >= 3 ? 'badge-crimson' : 'badge-navy') : 'badge-neutral') + ' mono';
      cntBadge.textContent = nodesInStage.length + (isVI ? ' nút' : ' nodes');
      hd.append(titleSpan, cntBadge);
      li.appendChild(hd);

      nodesInStage.slice(0, visCap).forEach((n) => {
        const card = document.createElement('div');
        card.className = 'stepper-hop-card';
        card.tabIndex = 0;
        card.setAttribute('role', 'button');
        card.dataset.nodeId = n.id;
        card.dataset.hopKey = (n.session_id || '') + '|' + (n.stage || '') + '|' + (n.path || '');
        const pLine = document.createElement('div');
        pLine.className = 'stepper-hop-path mono';
        pLine.textContent = (n.method && n.method !== 'REQ' ? n.method + ' ' : '') + (n.path || '/') +
          ((n.repeat_count || 1) > 1 ? ' (×' + n.repeat_count + ')' : '');
        const sLine = document.createElement('div');
        sLine.className = 'stepper-hop-sub mono';
        const mitre = (Array.isArray(n.mitre_ids) && n.mitre_ids.length) ? (' · ' + n.mitre_ids[0]) : '';
        sLine.textContent = (n.ip || '-') + ' · ' + (n.label || '-') + ' · ' + n.score_after + 'pt' + mitre;
        card.append(pLine, sLine);
        card.addEventListener('click', () => {
          setStoryNodeInspector(n, stageTitles);
          if (n.session_id) openDrawer(n.session_id);
        });
        card.addEventListener('focus', () => setStoryNodeInspector(n, stageTitles));
        card.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            setStoryNodeInspector(n, stageTitles);
            if (n.session_id) openDrawer(n.session_id);
          }
        });
        li.appendChild(card);
      });
      stepper.appendChild(li);
    }

    // 3. Render Option C: Synchronized Suspicion Score Step-Curve & Tarpit Hold Waterfall (1140 x 195)
    renderCausalLedger(g, stageTitles);
    syncStoryTriageUI();
    const wf = Array.isArray(g.waterfall) ? g.waterfall : [];
    if (wf.length === 0) {
      setStoryNodeInspector(orderedPos.length ? orderedPos[orderedPos.length - 1].node : null, stageTitles);
      return;
    }
    const chalAt = g.challenge_at || 30;
    const decAt = g.deceive_at || 60;
    const maxScore = Math.max(decAt + 25, ...wf.map((w) => w.score_after || 0));
    const maxHeld = Math.max(100, ...wf.map((w) => w.held_ms || 0));
    const totalHeldMs = wf.reduce((acc, w) => acc + (w.held_ms || 0), 0);
    if ($('wf-summary-pill')) {
      const holdStr = totalHeldMs >= 1000 ? (totalHeldMs / 1000).toFixed(2) + 's' : totalHeldMs + 'ms';
      $('wf-summary-pill').textContent = isVI
        ? (wf.length + ' bước · Đỉnh ' + Math.max(...wf.map((w) => w.score_after || 0)) + ' điểm · Giữ ' + holdStr)
        : (wf.length + ' hops · Max ' + Math.max(...wf.map((w) => w.score_after || 0)) + ' pts · Hold ' + holdStr);
    }

    const pL = 54, pR = 18, scoreTop = 14, scoreH = 92, holdTop = 122, holdH = 46;
    const plotW = 1140 - pL - pR;
    const yForScore = (sc) => scoreTop + scoreH - (Math.min(maxScore, Math.max(0, sc)) / maxScore) * scoreH;

    // Subtle shaded Deceive threshold band for visual SOC clarity
    const yDecLine = yForScore(decAt);
    wfSvg.appendChild(mkSVG('rect', {
      x: pL, y: scoreTop, width: plotW, height: Math.max(2, yDecLine - scoreTop).toFixed(1),
      fill: critCol, 'fill-opacity': 0.045,
    }));

    // ChallengeAt & DeceiveAt threshold lines
    [
      { val: chalAt, col: ambCol, lbl: 'Challenge ' + chalAt },
      { val: decAt, col: critCol, lbl: 'Deceive ' + decAt },
    ].forEach((th) => {
      const y = yForScore(th.val);
      wfSvg.appendChild(mkSVG('line', {
        x1: pL, y1: y.toFixed(1), x2: 1140 - pR, y2: y.toFixed(1),
        stroke: th.col, 'stroke-width': 1, 'stroke-dasharray': '4 3', 'stroke-opacity': 0.68,
      }));
      wfSvg.appendChild(mkSVG('text', {
        x: pL - 6, y: (y + 3.5).toFixed(1),
        'text-anchor': 'end', fill: th.col, 'font-size': 9.5, 'font-weight': 700, 'font-family': 'var(--font-mono)',
      }, String(th.val)));
    });

    wfSvg.appendChild(mkSVG('line', {
      x1: pL, y1: holdTop, x2: 1140 - pR, y2: holdTop,
      stroke: brd, 'stroke-width': 1,
    }));
    wfSvg.appendChild(mkSVG('text', {
      x: pL - 6, y: holdTop + 14,
      'text-anchor': 'end', fill: sub, 'font-size': 9.2, 'font-family': 'var(--font-mono)',
    }, 'HOLD'));

    const stepW = plotW / Math.max(1, wf.length);
    const barW = Math.max(6, Math.min(28, stepW * 0.62));
    const pathCmds = [];
    wf.forEach((stepItem, i) => {
      const xLeft = pL + i * stepW;
      const ySc = yForScore(stepItem.score_after || 0);
      if (i === 0) {
        pathCmds.push('M', xLeft.toFixed(1), ySc.toFixed(1), 'L', (xLeft + stepW).toFixed(1), ySc.toFixed(1));
      } else {
        pathCmds.push('L', xLeft.toFixed(1), ySc.toFixed(1), 'L', (xLeft + stepW).toFixed(1), ySc.toFixed(1));
      }
    });
    wfSvg.appendChild(mkSVG('path', {
      d: pathCmds.join(' '), fill: 'none', stroke: critCol, 'stroke-width': 2.2,
    }));

    const wfGroups = [];
    wf.forEach((stepItem, i) => {
      const xLeft = pL + i * stepW;
      const xMid = xLeft + stepW / 2;
      const ySc = yForScore(stepItem.score_after || 0);
      const ptCol = (stepItem.score_after || 0) >= decAt ? critCol : ((stepItem.score_after || 0) >= chalAt ? ambCol : okCol);
      const heldVal = stepItem.held_ms || 0;
      const bh = heldVal > 0 ? Math.max(4, (heldVal / maxHeld) * holdH) : 2.5;
      const hopTip = '#' + stepItem.seq + ' ' + ((stepItem.method && stepItem.method !== 'REQ') ? stepItem.method + ' ' : '') +
        (stepItem.path || '/') + ' · ' + (stepItem.label || '-') +
        ' · ' + (stepItem.score_after || 0) + 'pt' +
        (heldVal > 0 ? (' · Hold ' + heldVal + 'ms') : '');

      const hopGrp = mkSVG('g', {
        class: 'wf-hop-group',
        tabindex: '-1',
        role: 'button',
        'aria-label': hopTip,
      });
      hopGrp.dataset.hopKey = (stepItem.session_id || '') + '|' + (stepItem.stage || '') + '|' + (stepItem.path || '');
      hopGrp.appendChild(mkSVG('title', {}, hopTip));
      hopGrp.appendChild(mkSVG('rect', {
        class: 'wf-hop-hit',
        x: xLeft.toFixed(1), y: scoreTop,
        width: Math.max(6, stepW).toFixed(1), height: (holdTop + holdH - scoreTop + 6).toFixed(1),
        rx: 4,
        fill: 'transparent',
      }));
      hopGrp.appendChild(mkSVG('circle', {
        class: 'wf-hop-dot',
        cx: xMid.toFixed(1), cy: ySc.toFixed(1), r: 3.6,
        fill: ptCol,
      }));
      hopGrp.appendChild(mkSVG('rect', {
        class: 'wf-hop-bar',
        x: (xMid - barW / 2).toFixed(1), y: (holdTop + 3).toFixed(1),
        width: barW.toFixed(1), height: bh.toFixed(1),
        rx: 2.5, fill: heldVal > 0 ? ambCol : gridCol, opacity: 0.9,
      }));

      if (wf.length <= 14 || i === 0 || i === wf.length - 1 || i % Math.ceil(wf.length / 10) === 0) {
        wfSvg.appendChild(mkSVG('text', {
          x: xMid.toFixed(1), y: 186,
          'text-anchor': 'middle', fill: muted, 'font-size': 9.2, 'font-family': 'var(--font-mono)',
        }, '#' + stepItem.seq + ' ' + (stepItem.path || '/').slice(0, 10)));
      }

      hopGrp.addEventListener('mouseenter', () => setStoryNodeInspector(stepItem, stageTitles));
      hopGrp.addEventListener('focus', () => setStoryNodeInspector(stepItem, stageTitles));
      hopGrp.addEventListener('click', () => {
        setStoryNodeInspector(stepItem, stageTitles);
        if (stepItem.session_id) openDrawer(stepItem.session_id);
      });
      hopGrp.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          setStoryNodeInspector(stepItem, stageTitles);
          if (stepItem.session_id) openDrawer(stepItem.session_id);
        }
      });
      wfGroups.push(hopGrp);
      wfSvg.appendChild(hopGrp);
    });
    wireRovingTabIndex(wfGroups, wfGroups.length - 1);

    // Default inspector readout to the highest-stage / most recent hop so the inspector is immediately informative
    setStoryNodeInspector(orderedPos.length ? orderedPos[orderedPos.length - 1].node : wf[wf.length - 1], stageTitles);
  }

  async function runTacticalAction(action) {
    try {
      const target = state.selectedTarget || (state.forensicGraph && state.forensicGraph.target_id) || '';
      if (action !== 'rotate_trap' && !target) {
        toast(state.lang === 'vi' ? 'Hãy chọn một chiến dịch hoặc phiên trước.' : 'Select an actor or session first.');
        return;
      }
      const res = await api('/api/v1/actions/tactical' + siteQuery(), {
        method: 'POST',
        body: { action, target, ttl_min: 120, site: state.site || '' },
      });
      if (action === 'rotate_trap') {
        toast((state.lang === 'vi' ? 'Đã xoay Epoch Đa hình -> #' : 'Rotated Polymorphic Epoch -> #') + (res.global_epoch || ''));
      } else if (action === 'ratchet_actor') {
        toast((state.lang === 'vi' ? 'Đã xoay Micro-Epoch Actor (salt #' : 'Actor Micro-Epoch Ratcheted (salt #') + (res.ratchet_salt16 || 1) + ')');
      } else {
        toast(action + ' -> ' + (res.effective_posture || res.status || 'ok'));
      }
      await refreshAll();
    } catch (err) {
      toast('Tactical error: ' + err.message);
    }
  }

  function exportForensicBundle() {
    const target = state.selectedTarget || (state.forensicGraph && state.forensicGraph.target_id) || '';
    if (!target) {
      toast(state.lang === 'vi' ? 'Hãy chọn một chiến dịch hoặc phiên trước.' : 'Select an actor or session first.');
      return;
    }
    const fmt = ($('dfir-export-format') && $('dfir-export-format').value) || 'json';
    const q = ['target=' + encodeURIComponent(target), 'format=' + encodeURIComponent(fmt)];
    if (state.site) q.push('site=' + encodeURIComponent(state.site));
    window.open(withBase('/api/v1/forensics/export?' + q.join('&')), '_blank', 'noopener');
  }

  function mkCell(text, cls) {
    const td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }

  function mkPill(label, cls) {
    const span = document.createElement('span');
    span.className = 'pill ' + cls;
    span.textContent = label;
    return span;
  }

  function levelLabel(lvl) {
    switch (lvl) {
      case 'deceive': return 'Deceive';
      case 'challenge': return 'Challenge';
      case 'observe': return 'Observe';
      default: return lvl || 'Observe';
    }
  }

  function renderAlerts() {
    const tbody = $('alerts-tbody');
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    const q = ($('alert-search').value || '').toLowerCase();
    const list = (state.events || []).filter((ev) => {
      if (state.sevFilter !== 'all' && ev.level !== state.sevFilter) return false;
      if (!q) return true;
      return (ev.ip + ' ' + (ev.signal || ev.type) + ' ' + (ev.path || '') + ' ' + (ev.detail || '') +
        ' ' + (ev.exploit_class || '') + ' ' + (ev.oast_domain || '') + ' ' + (ev.poc_sha256 || '')).toLowerCase().includes(q);
    }).slice(0, 60);

    if (list.length === 0) {
      const tr = document.createElement('tr');
      const td = mkCell(t('empty_alerts'), 'empty-cell');
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    list.forEach((ev) => {
      const tr = document.createElement('tr');
      const ts = ev.time ? new Date(ev.time).toLocaleTimeString() : '-';
      tr.appendChild(mkCell(ts, 'mono'));
      const tdSev = document.createElement('td');
      const lvl = ev.level || 'observe';
      tdSev.appendChild(mkPill(levelLabel(lvl), 'pill-' + lvl));
      tr.appendChild(tdSev);
      tr.appendChild(mkCell(ev.site || 'default'));
      tr.appendChild(mkCell(ev.signal || ev.type || '-', 'mono'));
      tr.appendChild(mkCell(ev.ip || '-', 'mono'));

      const tdDet = document.createElement('td');
      const detText = document.createElement('div');
      detText.textContent = (ev.path ? ev.path + ' · ' : '') + (ev.detail || '');
      tdDet.appendChild(detText);
      const fb = makeForensicBadges(ev.exploit_class, ev.oast_domain, ev.poc_sha256);
      if (fb) tdDet.appendChild(fb);
      tr.appendChild(tdDet);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-right';
      if (ev.session) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm btn-outline';
        btn.textContent = t('investigate');
        btn.addEventListener('click', () => openDrawer(ev.session));
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderSessions() {
    const tbody = $('sessions-tbody');
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    const q = ($('sess-search').value || '').toLowerCase();
    const list = (state.sessions || []).filter((s) => {
      if (state.sessFilter !== 'all' && s.level !== state.sessFilter) return false;
      if (!q) return true;
      return (s.id + ' ' + s.ip + ' ' + (s.fp || '') + ' ' + (s.ua || '')).toLowerCase().includes(q);
    });

    if (list.length === 0) {
      const tr = document.createElement('tr');
      const td = mkCell(t('empty_sessions'), 'empty-cell');
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    list.forEach((s) => {
      const tr = document.createElement('tr');
      tr.appendChild(mkCell(s.id, 'mono'));
      tr.appendChild(mkCell(s.ip, 'mono'));
      const tdLvl = document.createElement('td');
      tdLvl.appendChild(mkPill(levelLabel(s.level), 'pill-' + s.level));
      tr.appendChild(tdLvl);
      tr.appendChild(mkCell(String(s.score), 'mono'));
      tr.appendChild(mkCell((s.fp_family || '-') + (s.fp ? ' · ' + s.fp.slice(0, 14) : ''), 'mono'));
      tr.appendChild(mkCell(fmtDur(s.held_sec), 'mono'));
      tr.appendChild(mkCell(fmtNum(s.est_tokens) + ' tok', 'mono'));

      const tdAct = document.createElement('td');
      tdAct.className = 'col-right';
      const btnMap = document.createElement('button');
      btnMap.type = 'button';
      btnMap.className = 'btn btn-sm btn-tinted';
      btnMap.textContent = t('btn_map');
      btnMap.addEventListener('click', () => {
        state.selectedTarget = s.actor_id || s.id;
        renderForensicRoster();
        loadForensicGraph(state.selectedTarget);
      });
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-sm btn-outline';
      btn.textContent = t('investigate');
      btn.addEventListener('click', () => openDrawer(s.id));
      tdAct.append(btnMap, ' ', btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderSites() {
    const sel = $('site-select');
    const prev = sel.value;
    while (sel.firstChild) sel.removeChild(sel.firstChild);
    const sites = state.sites.length ? state.sites : [{ name: 'default', profile: 'balanced', mode: 'gateway', upstream: '-' }];
    sites.forEach((s) => {
      const opt = document.createElement('option');
      const sname = s.name || s.mode || 'default';
      opt.value = s.name || '';
      opt.textContent = sname + ' (' + s.profile + ')';
      sel.appendChild(opt);
    });
    if (prev) sel.value = prev;

    const grid = $('sites-grid');
    while (grid.firstChild) grid.removeChild(grid.firstChild);
    sites.forEach((s) => {
      const card = document.createElement('div');
      card.className = 'site-card';

      const head = document.createElement('div');
      head.className = 'site-card-head';
      const h3 = document.createElement('h3');
      h3.textContent = s.name || s.mode || 'default';
      const badge = document.createElement('span');
      badge.className = 'badge badge-ok';
      badge.textContent = (s.profile || 'balanced') + ' · ' + (s.enforce || 'full');
      head.append(h3, badge);

      const p1 = document.createElement('div');
      p1.className = 'kpi-sub mono';
      p1.textContent = 'Upstream: ' + (s.upstream || 'Local Add-on');

      const p2 = document.createElement('div');
      p2.className = 'kpi-sub mono';
      p2.textContent = 'Mode: ' + (s.mode || 'gateway') + ' · Stack: ' + (s.stack_profile || 'generic') + ' · WAF: ' + (s.upstream_profile || 'direct');

      const metrics = document.createElement('div');
      metrics.className = 'site-metrics';
      const m1 = document.createElement('span');
      m1.textContent = t('kpi_requests') + ': ' + fmtNum(s.requests || 0);
      const m2 = document.createElement('span');
      const activeDec = s.active_deceive != null ? s.active_deceive : (s.trapped || 0);
      m2.textContent = t('kpi_trapped') + ': ' + fmtNum(activeDec) + ' (' + fmtNum(s.trapped || 0) + ' total)';
      metrics.append(m1, m2);

      card.append(head, p1, p2, metrics);
      grid.appendChild(card);
    });
  }

  function mkMetricCard(k, v, sub) {
    const card = document.createElement('div');
    card.className = 'storage-card';
    const dk = document.createElement('div');
    dk.className = 'storage-k';
    dk.textContent = k;
    const dv = document.createElement('div');
    dv.className = 'storage-v mono';
    dv.textContent = v;
    const ds = document.createElement('div');
    ds.className = 'storage-sub';
    ds.textContent = sub;
    card.append(dk, dv, ds);
    return card;
  }

  function renderRing2And3() {
    const r2 = $('ring2-content');
    const r3 = $('ring3-content');
    while (r2.firstChild) r2.removeChild(r2.firstChild);
    while (r3.firstChild) r3.removeChild(r3.firstChild);

    const sum = (state.summary && state.summary.summary) || {};
    const meta = state.meta || {};
    const r2Status = (state.summary && state.summary.rings_status && state.summary.rings_status.ring2) || meta.rings_status?.ring2 || {};
    const services = Array.isArray(meta.services) ? meta.services : [];
    const decoyHosts = meta.decoy_hosts || {};
    const listeners = Array.isArray(r2Status.listeners) ? r2Status.listeners : [];
    const tcpEvents = (state.events || []).filter((e) => e.type === 'tcp' || e.signal === 'tcp_decoy' || e.signal === 'decoy_host');
    const listeningCnt = r2Status.listening != null ? r2Status.listening : services.length;
    const activeProtos = Array.isArray(r2Status.protocols) && r2Status.protocols.length
      ? r2Status.protocols.join(' · ')
      : ((state.lang === 'vi') ? 'Chưa có cổng cảm biến nào đang lắng nghe' : 'No active edge decoy listeners');

    const g2 = document.createElement('div');
    g2.className = 'sensor-grid';
    g2.append(
      mkMetricCard(t('r2_tcp_conns'), fmtNum(sum.tcp_conns || 0), fmtNum(tcpEvents.length) + ' live events'),
      mkMetricCard(t('r2_held_time'), fmtDur(sum.tcp_held_sec || 0), 'Tarpit & banner slow-drip'),
      mkMetricCard(t('r2_protocols'), fmtNum(listeningCnt) + ' / ' + fmtNum(Object.keys(decoyHosts).length) + ' hosts', activeProtos)
    );
    r2.appendChild(g2);

    if (listeners.length > 0 || services.length > 0 || Object.keys(decoyHosts).length > 0) {
      const box2 = document.createElement('div');
      box2.className = 'compliance-box';
      const lbl = document.createElement('div');
      lbl.className = 'storage-k';
      lbl.textContent = t('r2_configured_lbl');
      const tags = document.createElement('div');
      tags.className = 'tag-list mt-8';
      if (listeners.length > 0) {
        listeners.forEach((ln) => {
          const b = document.createElement('span');
          b.className = 'badge ' + (ln.listening ? 'badge-ok' : 'badge-crimson') + ' mono';
          b.textContent = ln.type + (ln.label ? ':' + ln.label : '') + ' @ ' + ln.listen + (ln.listening ? ' (listening)' : (' (error: ' + (ln.error || 'stopped') + ')'));
          tags.appendChild(b);
        });
      } else {
        services.forEach((sv) => {
          const b = document.createElement('span');
          b.className = 'badge badge-amber mono';
          b.textContent = sv.type + (sv.label ? ':' + sv.label : '') + ' @ ' + sv.listen;
          tags.appendChild(b);
        });
      }
      Object.entries(decoyHosts).forEach(([host, persona]) => {
        const b = document.createElement('span');
        b.className = 'badge badge-sky mono';
        b.textContent = host + ' (' + persona + ')';
        tags.appendChild(b);
      });
      box2.append(lbl, tags);
      r2.appendChild(box2);
    }

    const hub = state.hubOverview || {};
    const r3AlertsList = (hub.alerts || []).filter((a) => a.ring === 3 || a.kind === 'bait_opened' || a.kind === 'honeytoken_used' || a.kind === 'dns_canary' || a.kind === 'decoy_account');
    const baitCount = hub.placements != null ? hub.placements : (hub.placements_count || 0);
    const htCount = sum.honeytoken_uses || 0;
    const internal = meta.internal || {};
    const accounts = Array.isArray(internal.decoy_accounts) ? internal.decoy_accounts : [];

    const g3 = document.createElement('div');
    g3.className = 'sensor-grid';
    g3.append(
      mkMetricCard(t('r3_baits'), fmtNum(baitCount), '.docx / .xlsx / .pdf / .env'),
      mkMetricCard(t('r3_hits'), fmtNum(htCount), t('kpi_honeytokens_sub')),
      mkMetricCard(t('r3_alerts'), fmtNum(r3AlertsList.length), internal.dns_canary_listen ? ('DNS Canary ' + internal.dns_canary_listen) : 'AD / DNS Canary / SMB')
    );
    r3.appendChild(g3);

    const box3 = document.createElement('div');
    box3.className = 'compliance-box';
    const note = document.createElement('div');
    note.textContent = t('r3_note');
    box3.appendChild(note);
    if (accounts.length > 0 || internal.dns_canary_domain) {
      const lbl3 = document.createElement('div');
      lbl3.className = 'storage-k mt-12';
      lbl3.textContent = t('r3_accounts_lbl');
      const tags3 = document.createElement('div');
      tags3.className = 'tag-list mt-8';
      accounts.forEach((acc) => {
        const b = document.createElement('span');
        b.className = 'badge badge-navy mono';
        b.textContent = 'AD: ' + acc;
        tags3.appendChild(b);
      });
      if (internal.dns_canary_domain) {
        const b = document.createElement('span');
        b.className = 'badge badge-ok mono';
        b.textContent = 'DNS: *.' + internal.dns_canary_domain + ' @ ' + (internal.dns_canary_listen || 'off');
        tags3.appendChild(b);
      }
      box3.append(lbl3, tags3);
    }
    r3.appendChild(box3);
  }

  function openDrawerUI() {
    $('drawer-scrim').classList.remove('hidden');
    $('forensic-drawer').classList.remove('hidden');
  }

  function closeDrawerUI() {
    $('drawer-scrim').classList.add('hidden');
    $('forensic-drawer').classList.add('hidden');
  }

  async function openDrawer(sessionID) {
    try {
      const data = await api('/api/v1/sessions/' + encodeURIComponent(sessionID) + siteQuery());
      const s = data.session;
      state.drawerSession = s;
      state.drawerTimeline = Array.isArray(data.timeline) ? data.timeline : [];
      state.drawerLedger = Array.isArray(data.graph_ledger) ? data.graph_ledger : [];
      $('dr-title').textContent = 'Session Forensics: ' + s.id;
      if ($('dr-sim-result')) {
        $('dr-sim-result').textContent = '';
        $('dr-sim-result').classList.add('hidden');
      }

      const badges = $('dr-badges');
      while (badges.firstChild) badges.removeChild(badges.firstChild);
      badges.appendChild(mkPill(levelLabel(s.level), 'pill-' + s.level));
      if (s.triage_status) badges.appendChild(mkPill('Triage: ' + s.triage_status, 'badge-amber'));
      if (s.framework_family) badges.appendChild(mkPill(s.framework_family, 'badge-sky'));
      (s.tags || []).forEach((tag) => badges.appendChild(mkPill(tag, 'badge-sky')));
      if (s.fake_admin) badges.appendChild(mkPill('Fake Admin', 'pill-critical'));
      if (s.escaped) badges.appendChild(mkPill('Escaped', 'pill-observe'));

      // Summarize unique exploit_class / oast_domain / poc_sha256 badges on drawer header
      const seenExp = new Set(), seenOast = new Set(), seenPoc = new Set();
      state.drawerTimeline.forEach((ev) => {
        if (ev.exploit_class && seenExp.size < 2) seenExp.add(ev.exploit_class);
        if (ev.oast_domain && seenOast.size < 2) seenOast.add(ev.oast_domain);
        if (ev.poc_sha256 && seenPoc.size < 2) seenPoc.add(ev.poc_sha256);
      });
      seenExp.forEach((x) => { const fb = makeForensicBadges(x, '', ''); if (fb) badges.appendChild(fb); });
      seenOast.forEach((x) => { const fb = makeForensicBadges('', x, ''); if (fb) badges.appendChild(fb); });
      seenPoc.forEach((x) => { const fb = makeForensicBadges('', '', x); if (fb) badges.appendChild(fb); });

      // Explain Verdict & Lock State box
      const vbox = $('dr-verdict-box');
      if (vbox) {
        while (vbox.firstChild) vbox.removeChild(vbox.firstChild);
        const ve = data.verdict_explainer || {};
        const isVI = state.lang === 'vi';
        const rawPts = Number(ve.raw_points_sum != null ? ve.raw_points_sum : (s.raw_points_sum || s.score || 0));
        const chalAt = Number(ve.challenge_at || 30);
        const decAt = Number(ve.deceive_at || 60);
        const hlMin = Number(ve.half_life_min || 15);
        const remSec = Number(ve.deceive_remain_sec != null ? ve.deceive_remain_sec : (s.deceive_remain_sec || 0));
        const sharedIP = Boolean(ve.is_shared_ip || s.is_shared_ip);
        const dynCGNAT = Boolean(ve.dynamic_shared_ip || s.dynamic_shared_ip);
        const hardLock = Boolean(ve.hard_ip_locked || s.hard_ip_locked);
        const sibIPs = Array.isArray(data.sibling_ips) ? data.sibling_ips : [s.ip];

        const vRows = [
          [
            isVI ? 'Điểm thô -> Sau phân rã' : 'Raw Points -> Decayed Score',
            '+' + rawPts + ' -> ' + s.score + ' pts (Chal >=' + chalAt + ', Dec >=' + decAt + ', T½=' + hlMin + 'm)',
          ],
          [
            isVI ? 'Thời hạn khóa Deceive' : 'Deceive Lock Remaining',
            remSec > 0 ? fmtDur(remSec) : (s.level === 'deceive' ? 'Active (Score >= ' + decAt + ')' : '0s (Not Trapped)'),
          ],
          [
            isVI ? 'Bảo vệ CGNAT / Shared IP' : 'CGNAT / Shared IP Guard',
            'SharedIP=' + (sharedIP ? 'YES' : 'no') + ' · DynamicCGNAT=' + (dynCGNAT ? 'YES' : 'no'),
          ],
          [
            isVI ? 'Phạm vi Khóa IP' : 'IP Lock Blast-Radius',
            hardLock
              ? (isVI ? 'Hard IP Locked (chặn mọi UA từ IP)' : 'Hard IP Locked (all UAs on IP)')
              : (isVI ? 'Chỉ cô lập Phiên (0 ảnh hưởng hàng xóm)' : 'Session-Scoped (0 Neighbor Collateral)'),
          ],
        ];
        if (sibIPs.length > 1) {
          vRows.push([
            isVI ? 'IP Xoay vòng cùng Chiến dịch' : 'Campaign Sibling IPs',
            sibIPs.join(', '),
          ]);
        }
        vRows.forEach(([rk, rv]) => {
          const row = document.createElement('div');
          row.className = 'dr-verdict-row';
          const kSpan = document.createElement('span');
          kSpan.className = 'dr-verdict-k';
          kSpan.textContent = rk;
          const vSpan = document.createElement('span');
          vSpan.className = 'dr-verdict-v';
          vSpan.textContent = rv;
          row.append(kSpan, vSpan);
          vbox.appendChild(row);
        });
      }

      const cards = $('dr-cards');
      while (cards.firstChild) cards.removeChild(cards.firstChild);
      const kv = [
        [t('dr_ip'), s.ip],
        ['TLS JA4', s.fp || 'n/a'],
        [t('dr_family'), (s.fp_family || 'unknown') + (s.bandit_arm ? (' · ' + s.bandit_arm) : '')],
        [t('dr_score_req'), s.score + ' pts · ' + fmtNum(s.requests) + ' req'],
        [t('dr_ai_conf'), (s.ai_confidence || 0) + '% · ' + (s.tactical_mode || 'normal')],
        [t('dr_actor_epoch'), (s.actor_id || 'standalone') + (s.trap_seed_epoch ? (' · Ep#' + s.trap_seed_epoch) : '') + (s.ratchet_salt16 ? (' · Salt#' + s.ratchet_salt16) : '')],
        [t('dr_pages_assets'), (s.pages || 0) + ' · ' + (s.assets || 0)],
        [t('dr_bot_agent'), (s.bot_status || '-') + ' / ' + (s.signed_agent || '-')],
        [t('dr_cost'), '$' + ((s.est_token_usd || 0) + (s.est_time_usd || 0)).toFixed(3) + ' · ' + fmtNum(s.est_tokens) + ' tok'],
        [t('dr_tries_held'), (s.login_tries || 0) + ' · ' + fmtDur(s.held_sec)],
      ];
      kv.forEach(([k, v]) => {
        const c = document.createElement('div');
        c.className = 'dr-card';
        const ck = document.createElement('div'); ck.className = 'dr-card-k'; ck.textContent = k;
        const cv = document.createElement('div'); cv.className = 'dr-card-v mono'; cv.textContent = v;
        c.append(ck, cv);
        cards.appendChild(c);
      });

      const sigs = $('dr-signals');
      while (sigs.firstChild) sigs.removeChild(sigs.firstChild);
      const sp = s.signal_points || {};
      Object.entries(s.signals || {}).forEach(([name, count]) => {
        const chip = document.createElement('span');
        chip.className = 'sig-chip';
        const pts = sp[name] !== undefined ? ' (' + (sp[name] >= 0 ? '+' : '') + sp[name] + ')' : '';
        chip.textContent = name + ' ×' + count + pts;
        sigs.appendChild(chip);
      });

      const tl = $('dr-timeline');
      while (tl.firstChild) tl.removeChild(tl.firstChild);
      state.drawerTimeline.slice(0, 40).forEach((ev) => {
        const item = document.createElement('div');
        item.className = 'tl-item';
        const tm = document.createElement('span');
        tm.className = 'tl-time';
        tm.textContent = new Date(ev.time).toLocaleTimeString() + ' ';
        const tx = document.createElement('span');
        const ipTag = (ev.ip && ev.ip !== s.ip) ? ('[' + ev.ip + '] ') : '';
        tx.textContent = ipTag + (ev.signal || ev.type) + (ev.path ? ' · ' + ev.path : '') + (ev.detail ? ' — ' + ev.detail : '');
        item.append(tm, tx);
        const fb = makeForensicBadges(ev.exploit_class, ev.oast_domain, ev.poc_sha256);
        if (fb) {
          item.appendChild(document.createTextNode(' '));
          item.appendChild(fb);
        }
        tl.appendChild(item);
      });

      openDrawerUI();
    } catch (e) {
      toast('Error: ' + e.message);
    }
  }

  function closeHuntPopover() {
    if ($('global-hunt-popover')) $('global-hunt-popover').classList.add('hidden');
  }

  async function runGlobalHuntSearch(rawQ) {
    const pop = $('global-hunt-popover');
    if (!pop) return;
    const q = String(rawQ || '').trim();
    if (!q) {
      pop.classList.add('hidden');
      return;
    }
    try {
      const sq = state.site ? ('&site=' + encodeURIComponent(state.site)) : '';
      const data = await api('/api/v1/forensics/search?q=' + encodeURIComponent(q) + '&limit=8' + sq);
      while (pop.firstChild) pop.removeChild(pop.firstChild);
      const actors = Array.isArray(data.actors) ? data.actors : [];
      const sessions = Array.isArray(data.sessions) ? data.sessions : [];
      const events = Array.isArray(data.events) ? data.events : [];

      if (actors.length === 0 && sessions.length === 0 && events.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'hunt-empty';
        empty.textContent = (state.lang === 'vi' ? 'Không tìm thấy kết quả cho: ' : 'No threat matches for: ') + q;
        pop.appendChild(empty);
        pop.classList.remove('hidden');
        return;
      }

      if (actors.length > 0) {
        const h = document.createElement('div');
        h.className = 'hunt-group-title';
        h.textContent = state.lang === 'vi' ? 'Chiến dịch & Tác nhân (Actors)' : 'Correlated Campaigns & Actors';
        pop.appendChild(h);
        actors.slice(0, 4).forEach((ac) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'hunt-item';
          const top = document.createElement('div');
          top.className = 'hunt-item-top';
          const ttl = document.createElement('span');
          ttl.className = 'hunt-item-title mono';
          ttl.textContent = ac.id + ' (' + (ac.ip_count || 1) + ' IP)';
          top.append(ttl, mkPill(levelLabel(ac.level), 'pill-' + (ac.level || 'observe')));
          const meta = document.createElement('div');
          meta.className = 'hunt-item-meta mono';
          meta.textContent = (ac.primary_ip || '') + ' · Score ' + (ac.max_score || 0) +
            (ac.framework_family ? (' · ' + ac.framework_family) : '') +
            (ac.triage_status ? (' · [' + ac.triage_status + ']') : '');
          btn.append(top, meta);
          btn.addEventListener('click', () => {
            closeHuntPopover();
            jumpToAttackStory(ac.id);
          });
          pop.appendChild(btn);
        });
      }

      if (sessions.length > 0) {
        const h = document.createElement('div');
        h.className = 'hunt-group-title';
        h.textContent = state.lang === 'vi' ? 'Phiên trực tiếp (Sessions)' : 'Live Sessions';
        pop.appendChild(h);
        sessions.slice(0, 4).forEach((sv) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'hunt-item';
          const top = document.createElement('div');
          top.className = 'hunt-item-top';
          const ttl = document.createElement('span');
          ttl.className = 'hunt-item-title mono';
          ttl.textContent = sv.ip + ' · ' + sv.id;
          top.append(ttl, mkPill(levelLabel(sv.level), 'pill-' + (sv.level || 'observe')));
          const meta = document.createElement('div');
          meta.className = 'hunt-item-meta mono';
          meta.textContent = 'Score ' + sv.score + (sv.fp ? (' · JA4 ' + sv.fp.slice(0, 16)) : '') + (sv.actor_id ? (' · ' + sv.actor_id) : '');
          btn.append(top, meta);
          btn.addEventListener('click', () => {
            closeHuntPopover();
            openDrawer(sv.id);
          });
          pop.appendChild(btn);
        });
      }

      if (events.length > 0) {
        const h = document.createElement('div');
        h.className = 'hunt-group-title';
        h.textContent = state.lang === 'vi' ? 'Sự kiện & Bằng chứng (Events)' : 'Forensic Events & IOCs';
        pop.appendChild(h);
        events.slice(0, 4).forEach((ev) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'hunt-item';
          const top = document.createElement('div');
          top.className = 'hunt-item-top';
          const ttl = document.createElement('span');
          ttl.className = 'hunt-item-title mono';
          ttl.textContent = (ev.signal || ev.type || 'event') + ' · ' + (ev.ip || '-');
          top.appendChild(ttl);
          const fb = makeForensicBadges(ev.exploit_class, ev.oast_domain, ev.poc_sha256);
          if (fb) top.appendChild(fb);
          const meta = document.createElement('div');
          meta.className = 'hunt-item-meta mono';
          meta.textContent = (ev.path || '/') + (ev.detail ? (' — ' + ev.detail) : '');
          btn.append(top, meta);
          btn.addEventListener('click', () => {
            closeHuntPopover();
            if (ev.session) openDrawer(ev.session);
            else jumpToAttackStory(ev.ip || '');
          });
          pop.appendChild(btn);
        });
      }
      pop.classList.remove('hidden');
    } catch (_) {}
  }

  function openScorecardModal() {
    if (!$('scorecard-backdrop')) return;
    $('scorecard-backdrop').classList.remove('hidden');
    if (state.scorecardReport) {
      renderScorecardModal(state.scorecardReport);
    } else {
      runSelfScorecard();
    }
  }

  function closeScorecardModal() {
    if ($('scorecard-backdrop')) $('scorecard-backdrop').classList.add('hidden');
  }

  function renderScorecardModal(rep) {
    const strip = $('sc-summary-strip');
    const tbody = $('sc-phases-tbody');
    const zbox = $('sc-zerofpr-box');
    if (!strip || !tbody || !zbox) return;
    while (strip.firstChild) strip.removeChild(strip.firstChild);
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    const isVI = state.lang === 'vi';
    if (!rep) {
      const tr = document.createElement('tr');
      const td = mkCell(isVI ? 'Đang chạy giả lập 6 giai đoạn trong sandbox bộ nhớ...' : 'Running 6-phase adversary emulation in isolated memory sandbox...', 'empty-cell');
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      zbox.textContent = isVI ? 'Đang kiểm định nhóm đối chứng Zero-FPR CGNAT (10 trình duyệt song song + Webhook ký số)...' : 'Verifying Zero-FPR CGNAT Control Group (10 concurrent browsers + signed webhooks)...';
      return;
    }

    const suspectTxt = rep.suspect_checks_total
      ? (' · Suspect ' + fmtNum(rep.suspect_checks_passed || 0) + '/' + fmtNum(rep.suspect_checks_total))
      : '';
    strip.append(
      mkMetricCard(isVI ? 'Phán quyết Tổng thể' : 'Overall Verdict', rep.passed ? 'PASS (100%)' : 'CHECK', isVI ? 'Sandbox cô lập 100%' : '100% Isolated Sandbox'),
      mkMetricCard(isVI ? 'Thời gian Thực thi' : 'Execution Time', fmtNum(rep.duration_ms || 0) + ' ms', '0 Live Store / 0 SIEM Writes'),
      mkMetricCard(isVI ? 'Kiểm tra Vô hình' : 'Stealth & Anti-Tell', fmtNum(rep.stealth_checks_passed || 0) + '/' + fmtNum(rep.stealth_checks_total || 12) + suspectTxt, 'Origin Leaks: ' + fmtNum(rep.origin_leaks || 0)),
      mkMetricCard('Zero-FPR Control', Number((rep.zero_fpr_control && rep.zero_fpr_control.fpr_pct) || 0).toFixed(2) + '% FPR', fmtNum((rep.zero_fpr_control && rep.zero_fpr_control.origin_200_passed) || 0) + ' Origin 200 OK')
    );

    (rep.phases || []).forEach((ph) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.appendChild(mkPill(ph.passed ? 'PASS' : 'FAIL', ph.passed ? 'pill-observe' : 'pill-deceive'));
      tr.append(
        mkCell('Phase ' + ph.phase + ' · ' + ph.name),
        mkCell(ph.mitre_id || '-', 'mono'),
        stTd,
        mkCell(String(ph.origin_leaks || 0), 'mono'),
        mkCell(ph.detail || '-', 'mono')
      );
      tbody.appendChild(tr);
    });

    const z = rep.zero_fpr_control || {};
    zbox.textContent = isVI
      ? ('Đối chứng Zero-FPR CGNAT (' + (z.shared_ip || '100.64.88.10') + '): ' +
         fmtNum(z.concurrent_browsers || 10) + ' trình duyệt văn phòng đồng thời + ' +
         fmtNum(z.webhooks_tested || 2) + ' Webhook ký số (Stripe/GitHub) + ' +
         fmtNum(z.sourcemap_404s || 4) + ' lỗi .js.map 404 => ' +
         fmtNum(z.false_positives || 0) + ' nhận nhầm (' + Number(z.fpr_pct || 0).toFixed(2) + '% FPR, 100% lưu lượng sạch đi thẳng về Origin).')
      : ('Zero-FPR CGNAT Control (' + (z.shared_ip || '100.64.88.10') + '): ' +
         fmtNum(z.concurrent_browsers || 10) + ' concurrent office browsers + ' +
         fmtNum(z.webhooks_tested || 2) + ' signed Stripe/GitHub webhooks + ' +
         fmtNum(z.sourcemap_404s || 4) + ' .js.map 404 probes => ' +
         fmtNum(z.false_positives || 0) + ' false positives (' + Number(z.fpr_pct || 0).toFixed(2) + '% FPR, 100% benign origin pass).');
  }

  async function runSelfScorecard() {
    if (state.scorecardRunning) return;
    if (state.scorecardReport && state.lastScorecardRunAt && (Date.now() - state.lastScorecardRunAt) < 3100) {
      renderScorecardModal(state.scorecardReport);
      return;
    }
    state.scorecardRunning = true;
    const btn = $('btn-run-scorecard');
    if (btn) btn.disabled = true;
    if (!state.scorecardReport) renderScorecardModal(null);
    try {
      const rep = await api('/api/v1/selftest/run' + siteQuery(), { method: 'POST', body: {} });
      state.scorecardReport = rep;
      state.lastScorecardRunAt = Date.now();
      renderScorecardModal(rep);
      toast((rep && rep.passed) ? 'Self-Scorecard: 6/6 Phases + 0.00% FPR PASSED' : 'Self-Scorecard completed');
    } catch (err) {
      toast('Self-Scorecard: ' + err.message);
    } finally {
      state.scorecardRunning = false;
      if (btn) btn.disabled = false;
    }
  }

  function buildSummaryFromCockpit(cp) {
    if (!cp || !cp.summary) return null;
    return {
      summary: cp.summary,
      tarpit_active: cp.tarpit_active != null ? cp.tarpit_active : ((cp.tarpit && cp.tarpit.active) || 0),
      locale: cp.locale || 'vi',
      unit_prices: cp.unit_prices || {},
      thresholds: cp.thresholds || { challenge: 30, deceive: 60 },
      profile: cp.profile || 'balanced',
      enforce: cp.enforce || 'full',
      mode: cp.mode || 'gateway',
      rings_status: cp.rings_status || {},
    };
  }

  async function refreshAll(forceFull) {
    try {
      const sq = siteQuery();
      const needFull = Boolean(forceFull || !state.cockpit);
      const onCommand = state.view === 'command';
      const onSessions = state.view === 'sessions';
      const onRings = state.view === 'ring1' || state.view === 'ring2' || state.view === 'ring3';

      // Consolidate polling: /api/v1/system/cockpit is a strict superset of /api/summary (eliminating duplicate /api/summary requests!),
      // and inactive tabs/views skip unnecessary heavy forensic queries.
      const tasks = [
        api('/api/v1/system/cockpit' + sq).catch(() => null),
        (needFull || onSessions) ? api('/api/sessions' + sq) : Promise.resolve(null),
        (needFull || onCommand || onRings) ? api('/api/events' + sq) : Promise.resolve(null),
        (needFull || state.sites.length === 0 || state.view === 'ring1') ? api('/api/sites') : Promise.resolve(null),
        (needFull || onSessions) ? api('/api/v1/forensics/actors' + sq).catch(() => null) : Promise.resolve(null),
        (needFull || onSessions) ? api('/api/v1/soc/hitl').catch(() => null) : Promise.resolve(null),
      ];
      const [cockpit, sess, evs, sites, fActors, hitl] = await Promise.all(tasks);

      if (cockpit) {
        state.cockpit = cockpit;
        state.summary = buildSummaryFromCockpit(cockpit);
      } else {
        state.summary = await api('/api/summary' + sq);
      }
      if (sess) state.sessions = sess;
      if (evs) state.events = evs;
      if (sites) state.sites = sites;
      if (fActors) state.forensicActors = fActors;
      if (hitl) state.hitl = hitl;

      if (state.meta && state.meta.hub_enabled && (needFull || onCommand || onRings)) {
        try { state.hubOverview = await api('/api/hub/overview'); } catch (_) {}
      }

      pushChartSample();
      if (needFull || sites) renderSites();
      renderCockpit();
      renderKPIs();
      if (needFull || onCommand) renderAlerts();
      if (needFull || onSessions) {
        renderSessions();
        renderForensicRoster();
        renderAISOCPanel();
      }
      if (onSessions) {
        await Promise.all([
          loadForensicGraph(state.selectedTarget),
          loadEstateForensics(false),
        ]);
      }
      if (needFull || onRings) renderRing2And3();
    } catch (e) {
      if (e.message !== 'unauthorized') {
        console.warn(e);
        if ($('hub-status-dot')) $('hub-status-dot').className = 's-dot dot-crit';
        if ($('hub-status-text')) $('hub-status-text').textContent = (state.lang === 'vi') ? 'Mất kết nối API' : 'API Offline';
      }
    }
  }

  function startSSE() {
    if (state.sse) state.sse.close();
    if (!state.live) return;
    const es = new EventSource(withBase('/api/v1/stream' + siteQuery()));
    es.addEventListener('telemetry', (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        if (state.site && ev.site && ev.site !== state.site) return;
        state.events.unshift(ev);
        if (state.events.length > 250) state.events.pop();
        renderAlerts();
        clearTimeout(state.sseRefreshTimer);
        state.sseRefreshTimer = setTimeout(() => {
          if (state.live) refreshAll();
        }, 350);
      } catch (_) {}
    });
    es.onerror = () => {
      if ($('live-label')) $('live-label').textContent = t('live_reconn');
      if ($('hub-status-dot')) $('hub-status-dot').className = 's-dot dot-warn';
    };
    es.onopen = () => {
      if ($('live-label')) $('live-label').textContent = t('live_on');
      if ($('hub-status-dot')) $('hub-status-dot').className = 's-dot dot-ok';
    };
    state.sse = es;
  }

  async function loadWizardCmd() {
    const prof = $('wizard-profile') ? $('wizard-profile').value : 'monitor';
    const stackProf = $('wizard-stack') ? $('wizard-stack').value : 'generic';
    const upProf = $('wizard-upstream') ? $('wizard-upstream').value : 'direct';
    try {
      const res = await api('/api/v1/connectors/install?mode=' + encodeURIComponent(state.wizardMode) +
        '&stack=' + encodeURIComponent(state.wizardStack) +
        '&profile=' + encodeURIComponent(prof) +
        '&stack_profile=' + encodeURIComponent(stackProf) +
        '&upstream_profile=' + encodeURIComponent(upProf));
      $('wizard-cmd').textContent = res.command;
      $('wizard-note').textContent = res.note;
    } catch (e) {
      toast(e.message);
    }
  }

  async function loadAllowlist() {
    try {
      const data = await api('/api/v1/allowlist' + siteQuery());
      const tbody = $('allow-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      const statics = data.static || [];
      const dynamics = data.dynamic || [];
      if (statics.length === 0 && dynamics.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('allow_empty'), 'empty-cell');
        td.colSpan = 4;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      statics.forEach((cidr) => {
        const tr = document.createElement('tr');
        tr.append(mkCell(cidr, 'mono'), mkCell(t('allow_static')), mkCell(t('allow_permanent')), mkCell('', 'col-right'));
        tbody.appendChild(tr);
      });
      dynamics.forEach((e) => {
        const tr = document.createElement('tr');
        tr.append(mkCell(e.cidr, 'mono'), mkCell(e.reason || 'SOC Allowlist'), mkCell(new Date(e.until).toLocaleString(), 'mono'));
        const td = document.createElement('td');
        td.className = 'col-right';
        const btn = document.createElement('button');
        btn.type = 'button'; btn.className = 'btn btn-sm btn-outline'; btn.textContent = '×';
        btn.setAttribute('aria-label', t('btn_delete') + ' ' + e.cidr);
        btn.addEventListener('click', async () => {
          try {
            const siteParam = state.site ? '&site=' + encodeURIComponent(state.site) : '';
            await api('/api/v1/allowlist?cidr=' + encodeURIComponent(e.cidr) + siteParam, { method: 'DELETE' });
            toast('Removed ' + e.cidr);
            loadAllowlist();
          } catch (err) {
            toast('Allowlist error: ' + err.message);
          }
        });
        td.appendChild(btn);
        tr.appendChild(td);
        tbody.appendChild(tr);
      });
    } catch (_) {}
  }

  function syncPolicyForm() {
    if (!state.summary) return;
    const psel = $('pol-profile');
    if (psel && state.summary.profile && Array.from(psel.options).some((o) => o.value === state.summary.profile)) {
      psel.value = state.summary.profile;
    }
    const esel = $('pol-enforce');
    if (esel && state.summary.enforce && Array.from(esel.options).some((o) => o.value === state.summary.enforce)) {
      esel.value = state.summary.enforce;
    }
  }

  // ==================== 3-AXIS SITE POLICY MANAGER & DRY-RUN SIMULATOR ====================
  function setSPError(msg) {
    const box = $('sp-error');
    if (!box) return;
    if (!msg) { box.textContent = ''; box.classList.add('hidden'); return; }
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  function profDesc(name, fallback) {
    const m = PROFILE_DESC_I18N[state.lang] || PROFILE_DESC_I18N.en;
    return (m && m[name]) || fallback || '';
  }

  function renderProfileSelectOptions() {
    const psel = $('pol-profile');
    if (!psel || !state.meta) return;
    const prev = psel.value;
    while (psel.firstChild) psel.removeChild(psel.firstChild);
    (state.meta.profile_names || []).forEach((n) => {
      const opt = document.createElement('option');
      opt.value = n;
      opt.textContent = n + ' — ' + profDesc(n, (state.meta.profiles && state.meta.profiles[n]) || '');
      psel.appendChild(opt);
    });
    if (prev && Array.from(psel.options).some((o) => o.value === prev)) {
      psel.value = prev;
    } else if (state.summary && state.summary.profile) {
      psel.value = state.summary.profile;
    }
  }

  function renderComplianceAndGuide() {
    if (state.meta && $('compliance-info')) {
      const meta = state.meta;
      const isVI = state.lang === 'vi';
      if (meta.edition_build === 'community') {
        $('compliance-info').textContent = isVI
          ? 'Lưu trữ cục bộ: ' + meta.retain_days + ' ngày · Ẩn danh IP: ' + meta.anonymize + ' · ' + (meta.copyright || '')
          : 'Local Retention: ' + meta.retain_days + ' days · IP Anonymize Mode: ' + meta.anonymize + ' · ' + (meta.copyright || '');
      } else {
        $('compliance-info').textContent = isVI
          ? 'Lưu trữ theo Luật 91/2025/QH15: ' + meta.retain_days + ' ngày · Ẩn danh IP: ' + meta.anonymize + ' · ' + (meta.copyright || '')
          : 'Law 91/2025/QH15 Retention: ' + meta.retain_days + ' days · IP Anonymize Mode: ' + meta.anonymize + ' · ' + (meta.copyright || '');
      }
    }
    const gbox = $('pol-guide-box');
    if (!gbox) return;
    while (gbox.firstChild) gbox.removeChild(gbox.firstChild);
    const isVI = state.lang === 'vi';
    const title = document.createElement('div');
    title.className = 'pol-guide-title';
    title.textContent = isVI
      ? 'Hướng dẫn chọn Profile & Kiểm thử Live'
      : 'Profile Matrix & Live Rollout Checklist';
    const ul = document.createElement('ul');
    ul.className = 'pol-guide-list';
    const bullets = isVI ? [
      'strict / paranoid KHÔNG bao gồm chế độ api: Hai profile này bật cảm biến JS & Web-Worker PoW cho Web/HTML (client API/Mobile app không chạy được JS). Nếu cần bảo vệ JSON API, hãy chọn riêng profile api hoặc tách /api/ qua Custom Safe Routes.',
      'strict / paranoid KHÔNG tự bật 7 luật AI Prompt Shield như ai-shield: Bảng AI Prompt Shield phía dưới độc lập theo site — bạn có thể chọn strict/paranoid rồi bật thêm checkbox "AI Prompt Shield" bên dưới để kết hợp cả hai.',
      'Quy trình đưa lên Live an toàn: (1) Khởi chạy với monitor để quan sát log thật -> (2) Thử URL nhạy cảm bằng Policy Dry-Run -> (3) Chuyển sang balanced hoặc ai-shield -> (4) Tải lại không rớt kết nối qua SIGHUP hoặc giữ Quiet Shield khi cần.'
    ] : [
      'strict / paranoid do NOT include api mode: They enable JS sensor and Web-Worker PoW for HTML sites (headless API/mobile clients cannot solve PoW). Protect JSON endpoints with profile api or Custom Safe Routes.',
      'strict / paranoid do NOT auto-enable AI Prompt Shield steering like ai-shield: You can combine them anytime by selecting strict/paranoid above and enabling AI Prompt Shield rules below.',
      'Safe Live Rollout: (1) Start in monitor -> (2) Verify sensitive paths with Policy Dry-Run -> (3) Switch to balanced or ai-shield -> (4) Use SIGHUP reload or Quiet Shield during maintenance.'
    ];
    bullets.forEach((b) => {
      const li = document.createElement('li');
      li.textContent = b;
      ul.appendChild(li);
    });
    gbox.append(title, ul);
  }

  function populateProfilesCatalogSelects() {
    const cat = state.profilesCatalog;
    if (!cat) return;
    const isVI = state.lang === 'vi';
    const fill = (selId, items, fmt) => {
      const sel = $(selId);
      if (!sel) return;
      const prev = sel.value;
      while (sel.firstChild) sel.removeChild(sel.firstChild);
      (items || []).forEach((it) => {
        const opt = document.createElement('option');
        opt.value = it.name;
        opt.textContent = fmt(it);
        sel.appendChild(opt);
      });
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
    };
    fill('sp-profile', cat.posture, (it) => it.name + ' — ' + profDesc(it.name, it.title));
    fill('sp-stack', cat.stack, (it) => it.name + ' — ' + ((isVI && STACK_DESC_I18N.vi[it.name]) || it.title || ''));
    fill('sp-upstream', cat.upstream, (it) => it.name + (it.title ? ' — ' + it.title : ''));
    fill('wizard-profile', cat.posture, (it) => (isVI ? 'Hồ sơ: ' : 'Profile: ') + it.name);
    fill('wizard-stack', cat.stack, (it) => (isVI ? 'Nền tảng: ' : 'Stack: ') + it.name);
    fill('wizard-upstream', cat.upstream, (it) => (isVI ? 'WAF/Proxy: ' : 'Upstream: ') + it.name);
    if (state.view === 'connectors') loadWizardCmd();
  }

  function renderSitePolicySummary() {
    const box = $('sp-profile-summary');
    if (!box || !state.profilesCatalog) return;
    const isVI = state.lang === 'vi';
    const profName = $('sp-profile') ? $('sp-profile').value : 'balanced';
    const stackName = $('sp-stack') ? $('sp-stack').value : 'generic';
    const upName = $('sp-upstream') ? $('sp-upstream').value : 'direct';
    const pf = (state.profilesCatalog.posture || []).find((x) => x.name === profName);
    const sp = (state.profilesCatalog.stack || []).find((x) => x.name === stackName);
    const up = (state.profilesCatalog.upstream || []).find((x) => x.name === upName);
    const parts = [];
    if (pf) parts.push((isVI ? 'Mức độ [' : 'Posture [') + pf.name + ']: ' + profDesc(pf.name, pf.description));
    if (sp) parts.push((isVI ? 'Nền tảng [' : 'Stack [') + sp.name + ']: ' + ((isVI && STACK_DESC_I18N.vi[sp.name]) || sp.description || ''));
    if (up) parts.push((isVI ? 'Lớp trước [' : 'Upstream [') + up.name + ']: ' + (up.description || ''));
    box.textContent = parts.join(' | ');
  }

  function renderSPExtraChips() {
    const wrap = $('sp-extra-list');
    if (!wrap) return;
    while (wrap.firstChild) wrap.removeChild(wrap.firstChild);
    const entries = Object.entries(state.spExtra || {});
    if (entries.length === 0) {
      const span = document.createElement('span');
      span.className = 'panel-caption';
      span.textContent = t('sp_chips_empty');
      wrap.appendChild(span);
      return;
    }
    entries.sort((a, b) => a[0].localeCompare(b[0])).forEach(([p, sc]) => {
      const chip = document.createElement('span');
      chip.className = 'sp-chip';
      const lbl = document.createElement('span');
      lbl.textContent = p + ' (+' + sc + ')';
      const rm = document.createElement('button');
      rm.type = 'button'; rm.className = 'sp-chip-rm'; rm.textContent = '×';
      rm.setAttribute('aria-label', t('btn_delete') + ' ' + p);
      rm.addEventListener('click', () => {
        delete state.spExtra[p];
        renderSPExtraChips();
      });
      chip.append(lbl, rm);
      wrap.appendChild(chip);
    });
  }

  function renderSPExcludeChips() {
    const wrap = $('sp-excl-list');
    if (!wrap) return;
    while (wrap.firstChild) wrap.removeChild(wrap.firstChild);
    const list = state.spExclude || [];
    if (list.length === 0) {
      const span = document.createElement('span');
      span.className = 'panel-caption';
      span.textContent = t('sp_chips_empty');
      wrap.appendChild(span);
      return;
    }
    list.forEach((p, idx) => {
      const chip = document.createElement('span');
      chip.className = 'sp-chip';
      const lbl = document.createElement('span');
      lbl.textContent = p;
      const rm = document.createElement('button');
      rm.type = 'button'; rm.className = 'sp-chip-rm'; rm.textContent = '×';
      rm.setAttribute('aria-label', t('btn_delete') + ' ' + p);
      rm.addEventListener('click', () => {
        state.spExclude.splice(idx, 1);
        renderSPExcludeChips();
      });
      chip.append(lbl, rm);
      wrap.appendChild(chip);
    });
  }

  function renderSPRoutesTable() {
    const tbody = $('sp-routes-tbody');
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    const list = state.spRoutes || [];
    if (list.length === 0) {
      const tr = document.createElement('tr');
      const td = mkCell(t('sp_routes_empty'), 'empty-cell');
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    list.forEach((rr, idx) => {
      const tr = document.createElement('tr');
      const flags = [];
      if (rr.skip_detect) flags.push('skip_detect');
      if (rr.skip_bait) flags.push('skip_bait');
      if (rr.skip_body_inspect) flags.push('skip_body');
      if (rr.skip_rate_limit) flags.push('skip_ratelimit');
      if (rr.skip_payload_classes && rr.skip_payload_classes.length) {
        flags.push('skip:' + rr.skip_payload_classes.join(','));
      }
      const actTd = document.createElement('td');
      actTd.className = 'col-right';
      const rm = document.createElement('button');
      rm.type = 'button'; rm.className = 'btn btn-sm btn-outline'; rm.textContent = '×';
      rm.setAttribute('aria-label', t('btn_delete') + ' ' + (rr.prefix || 'route'));
      rm.addEventListener('click', () => {
        state.spRoutes.splice(idx, 1);
        renderSPRoutesTable();
      });
      actTd.appendChild(rm);
      tr.append(
        mkCell(rr.prefix || '', 'mono'),
        mkCell((rr.methods && rr.methods.length) ? rr.methods.join(', ') : '*', 'mono'),
        mkCell(rr.action || 'monitor', 'mono'),
        mkCell(flags.join(' · ') || '-', 'mono'),
        actTd
      );
      tbody.appendChild(tr);
    });
  }

  function buildSitePolicyPayload() {
    return {
      profile: $('sp-profile') ? $('sp-profile').value : 'balanced',
      stack_profile: $('sp-stack') ? $('sp-stack').value : 'generic',
      upstream_profile: $('sp-upstream') ? $('sp-upstream').value : 'direct',
      decoy_mode: $('sp-decoy-mode') ? $('sp-decoy-mode').value : 'intercept',
      waf_safe_decoy: $('sp-waf-safe') ? $('sp-waf-safe').checked : false,
      case_insensitive_path: $('sp-case-insensitive') ? $('sp-case-insensitive').checked : false,
      trust_origin_pull_tls: $('sp-trust-tls') ? $('sp-trust-tls').checked : false,
      bypass_healthchecks: $('sp-bypass-hc') ? $('sp-bypass-hc').checked : false,
      extra_decoy_paths: Object.assign({}, state.spExtra || {}),
      exclude_decoy_paths: (state.spExclude || []).slice(),
      safe_routes: (state.spRoutes || []).map((r) => Object.assign({}, r)),
    };
  }

  async function loadProfilesCatalog() {
    try {
      state.profilesCatalog = await api('/api/v1/profiles');
      populateProfilesCatalogSelects();
      renderSitePolicySummary();
    } catch (_) {}
  }

  async function loadSitePolicy() {
    if (!$('site-policy-panel')) return;
    if (!state.profilesCatalog) await loadProfilesCatalog();
    try {
      const data = await api('/api/v1/policy/site' + siteQuery());
      if ($('sp-site-badge')) $('sp-site-badge').textContent = data.site || state.site || 'default';
      if ($('sp-profile') && data.profile) $('sp-profile').value = data.profile;
      if ($('sp-stack')) $('sp-stack').value = data.stack_profile || 'generic';
      if ($('sp-upstream')) $('sp-upstream').value = data.upstream_profile || 'direct';
      if ($('sp-decoy-mode')) $('sp-decoy-mode').value = data.decoy_mode || 'intercept';
      if ($('sp-waf-safe')) $('sp-waf-safe').checked = Boolean(data.waf_safe_decoy);
      if ($('sp-case-insensitive')) $('sp-case-insensitive').checked = Boolean(data.case_insensitive_path);
      if ($('sp-trust-tls')) $('sp-trust-tls').checked = Boolean(data.trust_origin_pull_tls);
      if ($('sp-bypass-hc')) $('sp-bypass-hc').checked = Boolean(data.bypass_healthchecks);

      const ov = data.override || {};
      state.spExtra = Object.assign({}, ov.extra_decoy_paths || data.extra_decoy_paths || {});
      state.spExclude = Array.isArray(ov.exclude_decoy_paths) ? ov.exclude_decoy_paths.slice()
        : (Array.isArray(data.exclude_decoy_paths) ? data.exclude_decoy_paths.slice() : []);
      state.spRoutes = Array.isArray(ov.safe_routes) ? ov.safe_routes.slice() : [];
      renderSPExtraChips();
      renderSPExcludeChips();
      renderSPRoutesTable();
      renderSitePolicySummary();
      setSPError('');
    } catch (err) {
      setSPError(err.message);
    }
  }

  // AI Prompt Shield CRUD + Preview helpers (hoisted to top-level IIFE scope — P1-01)
  function setPSError(msg) {
    const box = $('ps-error');
    if (!box) return;
    if (!msg) { box.textContent = ''; box.classList.add('hidden'); return; }
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  function resetPSForm() {
    psEditingID = '';
    if ($('ps-form-title')) $('ps-form-title').textContent = t('ps_form_add');
    if ($('ps-r-id')) { $('ps-r-id').value = ''; $('ps-r-id').disabled = false; }
    if ($('ps-r-name')) $('ps-r-name').value = '';
    if ($('ps-r-cat')) $('ps-r-cat').value = 'custom';
    if ($('ps-r-locale')) $('ps-r-locale').value = '';
    if ($('ps-r-minlevel')) $('ps-r-minlevel').value = 'deceive';
    if ($('ps-r-weight')) $('ps-r-weight').value = '60';
    if ($('ps-r-tpl')) $('ps-r-tpl').value = '';
    if ($('ps-r-enabled')) $('ps-r-enabled').checked = true;
    document.querySelectorAll('#ps-r-targets input[name="ps_target"]').forEach((cb) => {
      cb.checked = cb.value === 'html';
    });
    if ($('ps-btn-cancel-edit')) $('ps-btn-cancel-edit').classList.add('hidden');
  }

  function fillPSForm(rule) {
    psEditingID = rule.id;
    $('ps-form-title').textContent = t('ps_form_edit') + ': ' + rule.id;
    $('ps-r-id').value = rule.id;
    $('ps-r-id').disabled = true;
    $('ps-r-name').value = rule.name || '';
    $('ps-r-cat').value = rule.category || 'custom';
    $('ps-r-locale').value = rule.locale || '';
    $('ps-r-minlevel').value = rule.min_level || 'deceive';
    $('ps-r-weight').value = String(rule.weight ?? 60);
    $('ps-r-tpl').value = rule.template || '';
    $('ps-r-enabled').checked = Boolean(rule.enabled);
    const tgts = rule.targets || [];
    document.querySelectorAll('#ps-r-targets input[name="ps_target"]').forEach((cb) => {
      cb.checked = tgts.includes(cb.value);
    });
    $('ps-btn-cancel-edit').classList.remove('hidden');
  }

  function buildDraftPromptShield() {
    const baseRules = (psState && Array.isArray(psState.rules)) ? psState.rules.map((r) => Object.assign({}, r)) : [];
    const draftID = $('ps-r-id') ? $('ps-r-id').value.trim() : '';
    const draftTpl = $('ps-r-tpl') ? $('ps-r-tpl').value : '';
    if (draftID && draftTpl.trim()) {
      const tgts = [];
      document.querySelectorAll('#ps-r-targets input[name="ps_target"]:checked').forEach((cb) => tgts.push(cb.value));
      const draftRule = {
        id: draftID,
        name: ($('ps-r-name') && $('ps-r-name').value.trim()) || draftID,
        category: ($('ps-r-cat') && $('ps-r-cat').value) || 'custom',
        locale: ($('ps-r-locale') && $('ps-r-locale').value) || '',
        min_level: ($('ps-r-minlevel') && $('ps-r-minlevel').value) || 'deceive',
        weight: Number($('ps-r-weight') && $('ps-r-weight').value) || 0,
        targets: tgts.length ? tgts : ['html'],
        template: draftTpl,
        enabled: $('ps-r-enabled') ? $('ps-r-enabled').checked : true,
      };
      const idx = baseRules.findIndex((r) => r.id === (psEditingID || draftID));
      if (idx >= 0) {
        baseRules[idx] = draftRule;
      } else {
        baseRules.push(draftRule);
      }
    }
    return {
      enabled: $('ps-enabled') ? $('ps-enabled').checked : Boolean(psState && psState.enabled),
      rotate_by_req: $('ps-rotate') ? $('ps-rotate').checked : Boolean(psState && psState.rotate_by_req),
      max_rules_per_req: Number($('ps-max-rules') && $('ps-max-rules').value) || (psState && psState.max_rules_per_req) || 3,
      rules: baseRules,
      initialized: true,
    };
  }

  async function loadPromptShield() {
    if (!$('ps-panel')) return;
    try {
      const data = await api('/api/v1/prompt-shield' + siteQuery());
      const ps = data.prompt_shield || {};
      psState = ps;
      $('ps-enabled').checked = Boolean(ps.enabled);
      $('ps-rotate').checked = Boolean(ps.rotate_by_req);
      $('ps-max-rules').value = String(ps.max_rules_per_req || 3);

      const chips = $('ps-placeholder-chips');
      if (chips && chips.childElementCount === 0) {
        (data.placeholders || []).forEach((ph) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'ps-chip';
          b.textContent = ph;
          b.addEventListener('click', () => {
            const ta = $('ps-r-tpl');
            const start = ta.selectionStart ?? ta.value.length;
            const end = ta.selectionEnd ?? ta.value.length;
            ta.value = ta.value.slice(0, start) + ph + ta.value.slice(end);
            ta.focus();
          });
          chips.appendChild(b);
        });
      }

      const tbody = $('ps-rules-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      (ps.rules || []).forEach((r) => {
        const tr = document.createElement('tr');
        const stTd = document.createElement('td');
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'btn btn-sm ' + (r.enabled ? 'btn-tinted' : 'btn-outline');
        toggleBtn.textContent = r.enabled ? 'ON' : 'OFF';
        toggleBtn.addEventListener('click', async () => {
          try {
            setPSError('');
            const upd = Object.assign({}, r, { enabled: !r.enabled });
            await api('/api/v1/prompt-shield/rules/' + encodeURIComponent(r.id) + siteQuery(), { method: 'PUT', body: upd });
            loadPromptShield();
          } catch (err) { setPSError(err.message); }
        });
        stTd.appendChild(toggleBtn);

        const idTd = document.createElement('td');
        const idStrong = document.createElement('div');
        idStrong.className = 'mono';
        idStrong.textContent = r.id;
        const nameDiv = document.createElement('div');
        nameDiv.textContent = r.name || '';
        idTd.append(idStrong, nameDiv);

        const actTd = document.createElement('td');
        actTd.className = 'col-right row-actions';
        const editBtn = document.createElement('button');
        editBtn.type = 'button'; editBtn.className = 'btn btn-sm btn-outline'; editBtn.textContent = t('btn_edit');
        editBtn.addEventListener('click', () => fillPSForm(r));
        const delBtn = document.createElement('button');
        delBtn.type = 'button'; delBtn.className = 'btn btn-sm btn-outline'; delBtn.textContent = '×';
        delBtn.setAttribute('aria-label', t('btn_delete') + ' ' + r.id);
        delBtn.addEventListener('click', async () => {
          try {
            setPSError('');
            await api('/api/v1/prompt-shield/rules/' + encodeURIComponent(r.id) + siteQuery(), { method: 'DELETE' });
            if (psEditingID === r.id) resetPSForm();
            toast('Deleted rule ' + r.id);
            loadPromptShield();
          } catch (err) { setPSError(err.message); }
        });
        actTd.append(editBtn, delBtn);

        tr.append(
          stTd,
          idTd,
          mkCell(r.category, 'mono'),
          mkCell((r.targets || []).join(', '), 'mono'),
          mkCell((r.min_level || 'deceive') + (r.locale ? ' / ' + r.locale : ''), 'mono'),
          mkCell(String(r.weight ?? 0), 'mono'),
          actTd
        );
        tbody.appendChild(tr);
      });
    } catch (_) {}
  }

  function sinkStateClass(st) {
    switch (st) {
      case 'online':
      case 'idle':
        return 'badge badge-ok';
      case 'spooling':
        return 'badge badge-amber';
      case 'degraded':
        return 'badge badge-crimson';
      default:
        return 'badge badge-neutral';
    }
  }

  async function loadSIEMStatus() {
    try {
      const data = await api('/api/hub/siem/status');
      const st = (data && data.storage) || {};
      const sinks = (data && data.sinks) || [];

      $('st-hot-val').textContent = fmtBytes(st.hot_bytes);
      $('st-hot-sub').textContent = fmtNum(st.hot_files || 0) + ' file(s) · ' + (st.dir || 'memory');

      $('st-warm-val').textContent = fmtBytes(st.warm_bytes);
      $('st-warm-sub').textContent = fmtNum(st.warm_files || 0) + ' file(s) · ' + (st.compress_gzip ? 'Gzip + SHA-256' : 'Plain JSONL');

      $('st-spool-val').textContent = fmtBytes(st.spool_bytes);
      $('st-spool-sub').textContent = fmtNum(st.evicted_files || 0) + ' evicted · ' + fmtNum(st.compressed_files || 0) + ' rotated';

      const pct = Math.max(0, Math.min(100, Number(st.usage_pct || 0)));
      const maxGB = ((st.max_disk_bytes || 0) / (1024 * 1024 * 1024)).toFixed(0);
      $('st-quota-val').textContent = pct + '% · ' + maxGB + ' GB';
      const bar = $('siem-disk-progress');
      bar.value = pct;
      bar.classList.toggle('warn', pct >= 80 && pct < 95);
      bar.classList.toggle('crit', pct >= 95);
      const coldMode = st.s3_enabled ? 'S3 WORM' : (st.archive_dir ? 'ArchiveDir' : 'Local');
      $('st-quota-sub').textContent = (st.retain_days || 90) + 'd retain · ' + coldMode;

      const tbody = $('siem-sinks-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (sinks.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('sinks_empty'), 'empty-cell');
        td.colSpan = 8;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      sinks.forEach((s) => {
        const tr = document.createElement('tr');
        const tdID = document.createElement('td');
        const idMain = document.createElement('div');
        idMain.className = 'mono';
        idMain.textContent = s.id;
        const dest = document.createElement('span');
        dest.className = 'sink-dest mono';
        const targetDest = s.endpoint || s.path || '';
        dest.textContent = targetDest;
        dest.title = targetDest;
        tdID.append(idMain, dest);

        tr.append(
          tdID,
          mkCell((s.type || '') + ' / ' + (s.format || ''), 'mono'),
          mkCell((s.streams || []).join(', ') + (s.min_severity ? ' (>=' + s.min_severity + ')' : ''), 'mono')
        );
        const stTd = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = sinkStateClass(s.state);
        badge.textContent = s.state || 'idle';
        if (s.last_error) badge.title = s.last_error;
        stTd.appendChild(badge);
        tr.appendChild(stTd);

        tr.append(
          mkCell(fmtNum(s.sent || 0), 'mono'),
          mkCell(fmtNum(s.failed || 0) + ' / ' + fmtNum(s.dlq_count || 0), 'mono'),
          mkCell((Number(s.spool_bytes || 0) / 1024).toFixed(1) + ' KB', 'mono')
        );

        const actTd = document.createElement('td');
        actTd.className = 'col-right';
        const wrap = document.createElement('div');
        wrap.className = 'sink-actions';

        const btnTog = document.createElement('button');
        btnTog.type = 'button';
        btnTog.className = 'btn btn-sm btn-outline';
        btnTog.textContent = s.enabled ? t('btn_disable') : t('btn_enable');
        btnTog.addEventListener('click', () => toggleSIEMSink(s.id, !s.enabled));

        const btnT = document.createElement('button');
        btnT.type = 'button'; btnT.className = 'btn btn-sm btn-outline'; btnT.textContent = 'Test';
        btnT.addEventListener('click', () => runSIEMTest(s.id));

        const btnR = document.createElement('button');
        btnR.type = 'button'; btnR.className = 'btn btn-sm btn-outline'; btnR.textContent = 'Replay';
        btnR.addEventListener('click', () => runSIEMReplay(s.id));

        const btnDel = document.createElement('button');
        btnDel.type = 'button';
        btnDel.className = 'btn btn-sm btn-danger-soft';
        btnDel.textContent = t('btn_delete');
        btnDel.addEventListener('click', () => removeSIEMSink(s.id));

        wrap.append(btnTog, btnT, btnR, btnDel);
        actTd.appendChild(wrap);
        tr.appendChild(actTd);

        tbody.appendChild(tr);
      });
    } catch (e) {
      if (e.message !== 'unauthorized') console.warn('siem status:', e);
    }
  }

  async function toggleSIEMSink(sinkId, nextEnabled) {
    try {
      await api('/api/hub/siem/sinks', { method: 'PATCH', body: { id: sinkId, enabled: nextEnabled } });
      toast(sinkId + (nextEnabled ? ' enabled' : ' paused'));
      loadSIEMStatus();
      loadAudit();
    } catch (err) {
      toast('SIEM toggle error: ' + err.message);
    }
  }

  async function removeSIEMSink(sinkId) {
    try {
      await api('/api/hub/siem/sinks?id=' + encodeURIComponent(sinkId), { method: 'DELETE' });
      toast('Removed SIEM sink ' + sinkId);
      loadSIEMStatus();
      loadAudit();
    } catch (err) {
      toast('SIEM delete error: ' + err.message);
    }
  }

  async function runSIEMTest(sinkId) {
    try {
      const res = await api('/api/hub/siem/test', { method: 'POST', body: { sink_id: sinkId || '' } });
      $('siem-test-result').textContent = 'SIEM Sink Test (' + (sinkId || 'all') + '): ' +
        res.ok + '/' + res.tested + ' OK — ' + JSON.stringify(res.results || []);
      $('siem-test-result').classList.remove('hidden');
      toast('SIEM test: ' + res.ok + '/' + res.tested + ' OK');
      loadSIEMStatus();
      loadAudit();
    } catch (err) {
      $('siem-test-result').textContent = 'SIEM Sink Test Error: ' + err.message;
      $('siem-test-result').classList.remove('hidden');
      toast(err.message);
    }
  }

  async function runSIEMReplay(sinkId) {
    try {
      const res = await api('/api/hub/siem/replay', { method: 'POST', body: { sink_id: sinkId || '' } });
      $('siem-test-result').textContent = 'DLQ Replay (' + (sinkId || 'all') + '): ' + (res.replayed || 0) + ' record(s) requeued.';
      $('siem-test-result').classList.remove('hidden');
      toast('Replayed ' + (res.replayed || 0) + ' DLQ record(s)');
      loadSIEMStatus();
      loadAudit();
    } catch (err) {
      $('siem-test-result').textContent = 'DLQ Replay Error: ' + err.message;
      $('siem-test-result').classList.remove('hidden');
      toast(err.message);
    }
  }

  function renderQuietButton() {
    const btn = $('btn-quiet-shield');
    const lbl = $('quiet-label');
    if (!btn) return;
    const on = Boolean(state.quietMode);
    btn.classList.toggle('active', on);
    if (lbl) lbl.textContent = on ? t('btn_quiet_on') : t('btn_quiet_off');
  }

  function renderLicenseBanner(st) {
    const banner = $('license-banner');
    const txt = $('license-banner-text');
    const dot = $('lic-banner-dot');
    if (!banner || !txt || !st) return;
    if ((state.meta && state.meta.edition_build === 'community') || st.edition === 'community') {
      banner.classList.add('hidden');
      return;
    }
    if (!st.deception_active) {
      banner.classList.remove('hidden');
      banner.classList.add('expired');
      if (dot) dot.className = 's-dot dot-crit';
      txt.textContent = 'Mazetrix CE — ' + (st.state || 'EXPIRED').toUpperCase() +
        ' · Graceful Fail-Open active (website unaffected; deception & SIEM paused). ' + (st.reason || '');
      return;
    }
    if (st.eval_build || st.edition === 'eval' || st.state === 'grace') {
      banner.classList.remove('hidden');
      banner.classList.remove('expired');
      if (dot) dot.className = 's-dot dot-warn';
      const days = Number(st.days_remaining || 0).toFixed(1);
      txt.textContent = 'Evaluation License · ' + (st.customer_name || st.customer_id || 'PoC') +
        ' · ' + days + 'd remaining · Watermark: ' + (st.watermark_id || 'EVAL');
      return;
    }
    banner.classList.add('hidden');
  }

  async function loadLicense() {
    if (state.meta && state.meta.edition_build === 'community') return;
    try {
      const data = await api('/api/v1/license');
      const st = (data && data.status) || {};
      state.license = st;
      state.hostRequest = (data && data.host_request) || '';
      renderLicenseBanner(st);

      const pill = $('lic-state-pill');
      if (pill) {
        pill.textContent = (st.state || 'unknown').toUpperCase();
        pill.className = st.deception_active
          ? (st.state === 'grace' ? 'badge badge-amber' : 'badge badge-ok')
          : 'badge badge-crimson';
      }
      if ($('lic-edition-val')) $('lic-edition-val').textContent = (st.edition || 'enterprise') + (st.eval_build ? ' (eval)' : '');
      if ($('lic-customer-sub')) $('lic-customer-sub').textContent = st.customer_name || st.customer_id || t('lic_perpetual');
      if ($('lic-expiry-val')) {
        $('lic-expiry-val').textContent = st.expires_at ? new Date(st.expires_at).toLocaleDateString() : t('lic_perpetual');
      }
      if ($('lic-expiry-sub')) {
        $('lic-expiry-sub').textContent = st.expires_at
          ? Number(st.days_remaining || 0).toFixed(1) + ' ' + t('lic_days_left') + ' ' + (st.grace_hours || 0) + 'h'
          : (st.reason || t('lic_active_desc'));
      }
      if ($('lic-wm-val')) $('lic-wm-val').textContent = st.watermark_id || st.license_id || '—';
      if ($('lic-scope-sub')) {
        $('lic-scope-sub').textContent = 'sites<=' + (st.max_sites || '∞') + ' · sensors<=' + (st.max_sensors || '∞') + ' · sinks<=' + (st.max_siem_sinks || '∞');
      }
      if ($('lic-hostreq-val')) {
        $('lic-hostreq-val').textContent = state.hostRequest ? state.hostRequest.slice(0, 34) + '…' : '—';
      }
    } catch (_) {}
  }

  async function loadAudit() {
    try {
      let list = [];
      if (state.meta && state.meta.hub_enabled) {
        try {
          const hubAudit = await api('/api/hub/audit?limit=200');
          list = (hubAudit && Array.isArray(hubAudit.entries)) ? hubAudit.entries.slice().reverse() : [];
        } catch (_) {
          list = (await api('/api/v1/audit')) || [];
        }
      } else {
        list = (await api('/api/v1/audit')) || [];
      }
      const tbody = $('audit-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (list.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('audit_empty'), 'empty-cell');
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      list.forEach((a) => {
        const tr = document.createElement('tr');
        tr.append(
          mkCell(new Date(a.time).toLocaleString(), 'mono'),
          mkCell(a.actor),
          mkCell(a.role, 'mono'),
          mkCell(a.action, 'mono'),
          mkCell(a.target, 'mono'),
          mkCell((a.hash || '').slice(0, 14) + '…', 'mono')
        );
        tbody.appendChild(tr);
      });
    } catch (_) {}
  }

  async function loadPlacements() {
    try {
      const list = await api('/api/placements');
      const tbody = $('placements-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!list || list.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('empty_placements'), 'empty-cell');
        td.colSpan = 5;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      list.forEach((p) => {
        const tr = document.createElement('tr');
        const actTd = document.createElement('td');
        actTd.className = 'col-right';
        const dl = document.createElement('a');
        dl.className = 'btn btn-sm btn-tinted';
        dl.href = withBase('/api/v1/bait/download?id=' + encodeURIComponent(p.id));
        dl.textContent = t('btn_download_zip');
        actTd.appendChild(dl);
        tr.append(
          mkCell(p.id, 'mono'),
          mkCell(p.label),
          mkCell((p.files || []).join(', '), 'mono'),
          mkCell(new Date(p.created).toLocaleString(), 'mono'),
          actTd
        );
        tbody.appendChild(tr);
      });
    } catch (_) {}
  }

  async function bootAuthenticated() {
    const [me, meta] = await Promise.all([api('/api/v1/auth/me'), api('/api/v1/meta')]);
    state.user = me;
    state.csrf = me.csrf_token || '';
    state.meta = meta;
    state.quietMode = Boolean(meta.quiet_mode);
    renderQuietButton();
    if (meta.license) renderLicenseBanner(meta.license);

    renderProfileSelectOptions();
    renderComplianceAndGuide();
    if (meta.version) {
      const prodLabel = meta.product || 'Mazetrix';
      if ($('footer-product-version')) {
        $('footer-product-version').textContent = prodLabel + ' v' + meta.version + (meta.footer ? ' · ' + meta.footer : '');
      }
      if ($('login-footer-version')) {
        $('login-footer-version').textContent = prodLabel + ' v' + meta.version + ' · ' + (meta.copyright || '');
      }
    }
    if (meta.edition_build === 'community') {
      document.querySelectorAll('.oss-wordmark, .brand-divider').forEach((el) => el.classList.add('hidden'));
      document.querySelectorAll('.ce-mark').forEach((el) => el.classList.remove('hidden'));
      if ($('header-brand-name')) $('header-brand-name').textContent = (meta.product || 'Mazetrix') + ' CE';
      if ($('header-brand-sub')) $('header-brand-sub').textContent = (meta.vendor || '@misecx') + ' · AGPL-3.0';
      if ($('login-brand-title')) $('login-brand-title').textContent = (meta.product || 'Mazetrix') + ' CE';
      if ($('console-sr-h1')) $('console-sr-h1').textContent = (meta.product || 'Mazetrix') + ' CE — ASM & Cyber Deception Console';
      if ($('login-sr-h1')) $('login-sr-h1').textContent = (meta.product || 'Mazetrix') + ' CE — ASM & Cyber Deception Console';
      if ($('nav-tab-license')) $('nav-tab-license').classList.add('hidden');
      if ($('license-banner')) $('license-banner').classList.add('hidden');
      document.querySelectorAll('button[data-view="bait"], button[data-view="ring3"], button[data-jump-view="ring3"], .ee-scope-opt').forEach((el) => el.classList.add('hidden'));
      renderComplianceAndGuide();
      if ($('workspace-copyright')) {
        $('workspace-copyright').textContent = meta.copyright || 'Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.';
      }
    }

    showApp();
    await Promise.all([refreshAll(true), loadProfilesCatalog()]);
    syncPolicyForm();
    startSSE();
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (state.live && !document.hidden) refreshAll(false);
    }, 5000);
  }

  let setupTotpSecret = '';
  let usrTotpSecret = '';

  async function loadUsersView() {
    if (!$('rbac-users-tbody')) return;
    try {
      const data = await api('/api/v1/rbac/users');
      const tbody = $('rbac-users-tbody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      (data.users || []).forEach((u) => {
        const tr = document.createElement('tr');
        const tdAct = document.createElement('td');
        tdAct.className = 'col-right';
        if (u.source === 'managed' && state.user && state.user.username !== u.username) {
          const btnDel = document.createElement('button');
          btnDel.type = 'button';
          btnDel.className = 'btn btn-sm btn-outline';
          btnDel.textContent = t('btn_delete');
          btnDel.addEventListener('click', async () => {
            try {
              await api('/api/v1/rbac/users?username=' + encodeURIComponent(u.username), { method: 'DELETE' });
              toast('Removed ' + u.username);
              loadUsersView();
              loadAudit();
            } catch (err) { toast(err.message); }
          });
          tdAct.appendChild(btnDel);
        }
        tr.append(
          mkCell(u.username, 'mono'),
          mkCell(u.role, 'mono'),
          mkCell(u.totp_enabled ? 'ON (2FA)' : 'OFF', 'mono'),
          mkCell(u.source || 'managed', 'mono'),
          tdAct
        );
        tbody.appendChild(tr);
      });

      const ktbody = $('rbac-keys-tbody');
      if (ktbody) {
        while (ktbody.firstChild) ktbody.removeChild(ktbody.firstChild);
        (data.api_keys || []).forEach((k) => {
          const tr = document.createElement('tr');
          const tdAct = document.createElement('td');
          tdAct.className = 'col-right';
          const btnRev = document.createElement('button');
          btnRev.type = 'button';
          btnRev.className = 'btn btn-sm btn-outline';
          btnRev.textContent = t('btn_delete');
          btnRev.addEventListener('click', async () => {
            try {
              await api('/api/v1/rbac/apikeys?id=' + encodeURIComponent(k.id), { method: 'DELETE' });
              toast('Revoked ' + k.name);
              loadUsersView();
              loadAudit();
            } catch (err) { toast(err.message); }
          });
          tdAct.appendChild(btnRev);
          const roleSummary = Array.isArray(k.scopes) && k.scopes.length > 0
            ? (k.role + ' [' + k.scopes.join(',') + ']')
            : k.role;
          tr.append(mkCell(k.name), mkCell(k.prefix + '...', 'mono'), mkCell(roleSummary, 'mono'), tdAct);
          ktbody.appendChild(tr);
        });
      }
    } catch (err) {
      if ($('usr-error')) { $('usr-error').textContent = err.message; $('usr-error').classList.remove('hidden'); }
    }
  }

  function wireEvents() {
    document.querySelectorAll('#overview-viz-tabs [data-viz]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.overviewViz = btn.dataset.viz || 'bars';
        document.querySelectorAll('#overview-viz-tabs [data-viz]').forEach((b) => {
          b.classList.toggle('active', b === btn);
        });
        setOverviewInspector('dot-navy', t('ov_insp_idle'));
        renderChart(true);
      });
    });
    if ($('btn-aip-goto-story')) {
      $('btn-aip-goto-story').addEventListener('click', () => jumpToAttackStory(state.selectedTarget));
    }
    if ($('btn-aip-goto-ps')) {
      $('btn-aip-goto-ps').addEventListener('click', () => {
        switchView('policies', 'governance');
        const psEl = $('ps-panel');
        if (psEl) psEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    }
    if ($('btn-story-open-session')) {
      $('btn-story-open-session').addEventListener('click', () => {
        if (state.inspectedSessionId) openDrawer(state.inspectedSessionId);
      });
    }
    // WAI-ARIA Left/Right/Home/End keyboard navigation on all [role="tablist"] bars
    document.querySelectorAll('[role="tablist"]').forEach((list) => {
      list.addEventListener('keydown', (ev) => {
        if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft' && ev.key !== 'Home' && ev.key !== 'End') return;
        const tabs = Array.from(list.querySelectorAll('[role="tab"]')).filter((el) => !el.classList.contains('hidden'));
        if (tabs.length < 2) return;
        const cur = tabs.indexOf(document.activeElement);
        if (cur < 0) return;
        ev.preventDefault();
        let next = cur;
        if (ev.key === 'ArrowRight') next = (cur + 1) % tabs.length;
        else if (ev.key === 'ArrowLeft') next = (cur - 1 + tabs.length) % tabs.length;
        else if (ev.key === 'Home') next = 0;
        else if (ev.key === 'End') next = tabs.length - 1;
        tabs[next].focus();
        tabs[next].click();
      });
    });
    if ($('btn-cockpit-ratchet')) {
      $('btn-cockpit-ratchet').addEventListener('click', () => runTacticalAction('rotate_trap'));
    }
    if ($('btn-tac-quarantine')) {
      $('btn-tac-quarantine').addEventListener('click', () => runTacticalAction('quarantine_actor'));
    }
    if ($('btn-tac-tarpit')) {
      $('btn-tac-tarpit').addEventListener('click', () => runTacticalAction('deep_tarpit'));
    }
    if ($('btn-tac-ratchet-actor')) {
      $('btn-tac-ratchet-actor').addEventListener('click', () => runTacticalAction('ratchet_actor'));
    }
    if ($('btn-tac-rotate')) {
      $('btn-tac-rotate').addEventListener('click', () => runTacticalAction('rotate_trap'));
    }
    if ($('btn-tac-release')) {
      $('btn-tac-release').addEventListener('click', () => runTacticalAction('release_actor'));
    }
    if ($('btn-tac-bundle')) {
      $('btn-tac-bundle').addEventListener('click', () => exportForensicBundle());
    }
    if ($('btn-dag-expand-hops')) {
      $('btn-dag-expand-hops').addEventListener('click', () => {
        state.dagExpandAll = !state.dagExpandAll;
        renderAttackStory();
      });
    }
    document.querySelectorAll('#story-triage-bar .triage-pill').forEach((btn) => {
      btn.addEventListener('click', () => submitStoryTriage(btn.dataset.triage));
    });
    if ($('btn-self-scorecard')) {
      $('btn-self-scorecard').addEventListener('click', () => openScorecardModal());
    }
    if ($('btn-close-scorecard')) {
      $('btn-close-scorecard').addEventListener('click', () => closeScorecardModal());
    }
    if ($('scorecard-backdrop')) {
      $('scorecard-backdrop').addEventListener('click', (ev) => {
        if (ev.target === $('scorecard-backdrop')) closeScorecardModal();
      });
    }
    if ($('btn-run-scorecard')) {
      $('btn-run-scorecard').addEventListener('click', () => runSelfScorecard());
    }
    if ($('global-hunt-input')) {
      $('global-hunt-input').addEventListener('input', (ev) => {
        clearTimeout(state.huntTimer);
        const val = ev.target.value;
        state.huntTimer = setTimeout(() => runGlobalHuntSearch(val), 180);
      });
      $('global-hunt-input').addEventListener('focus', (ev) => {
        if ((ev.target.value || '').trim()) runGlobalHuntSearch(ev.target.value);
      });
    }
    document.addEventListener('click', (ev) => {
      const wrap = $('global-hunt-wrap');
      if (wrap && !wrap.contains(ev.target)) closeHuntPopover();
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && state.live && state.user) refreshAll(false);
    });

    if ($('sp-profile')) {
      $('sp-profile').addEventListener('change', () => renderSitePolicySummary());
    }

    if ($('su-enable-otp')) {
      $('su-enable-otp').addEventListener('change', async () => {
        const on = $('su-enable-otp').checked;
        if ($('su-otp-box')) $('su-otp-box').classList.toggle('hidden', !on);
        if (on && !setupTotpSecret) {
          try {
            const un = ($('su-user') && $('su-user').value.trim()) || 'admin';
            const st = await fetch(withBase('/api/v1/auth/bootstrap-status?gen_totp=1&username=' + encodeURIComponent(un)), { credentials: 'same-origin' }).then((r) => r.json());
            setupTotpSecret = st.totp_secret || '';
            if ($('su-totp-secret')) $('su-totp-secret').textContent = setupTotpSecret;
            if ($('su-totp-uri')) $('su-totp-uri').textContent = st.otpauth_uri || '';
          } catch (_) {}
        }
        if ($('su-totp-code')) $('su-totp-code').required = on;
      });
    }

    if ($('su-copy-totp')) {
      $('su-copy-totp').addEventListener('click', () => {
        if (setupTotpSecret && navigator.clipboard) {
          navigator.clipboard.writeText(setupTotpSecret).then(() => toast('Copied OTP Secret'));
        }
      });
    }

    if ($('setup-form')) {
      $('setup-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        $('setup-error').classList.add('hidden');
        const p1 = $('su-pass').value;
        const p2 = $('su-pass2').value;
        if (p1 !== p2) {
          $('setup-error').textContent = t('setup_pass_mismatch');
          $('setup-error').classList.remove('hidden');
          return;
        }
        const useOTP = Boolean($('su-enable-otp') && $('su-enable-otp').checked);
        const payload = {
          setup_code: $('su-code') ? $('su-code').value.trim() : '',
          username: $('su-user').value.trim(),
          password: p1,
          totp_secret: useOTP ? setupTotpSecret : '',
          totp_code: useOTP && $('su-totp-code') ? $('su-totp-code').value.trim() : '',
        };
        try {
          const res = await fetch(withBase('/api/v1/auth/bootstrap'), {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload), credentials: 'same-origin',
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.message || data.error || 'Setup failed');
          state.csrf = data.csrf_token || '';
          setupTotpSecret = '';
          $('su-pass').value = ''; $('su-pass2').value = '';
          await bootAuthenticated();
        } catch (err) {
          $('setup-error').textContent = err.message;
          $('setup-error').classList.remove('hidden');
        }
      });
    }

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      const payload = {
        username: $('in-user').value.trim(),
        password: $('in-pass').value,
        totp: $('in-totp') ? $('in-totp').value.trim() : '',
      };
      try {
        const res = await fetch(withBase('/api/v1/auth/login'), {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload), credentials: 'same-origin',
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || data.error || 'Authentication failed');
        state.csrf = data.csrf_token || '';
        $('in-pass').value = '';
        if ($('in-totp')) $('in-totp').value = '';
        await bootAuthenticated();
      } catch (err) {
        $('login-error').textContent = err.message;
        $('login-error').classList.remove('hidden');
      }
    });

    if ($('btn-users-refresh')) $('btn-users-refresh').addEventListener('click', () => loadUsersView());

    if ($('usr-totp-mode')) {
      $('usr-totp-mode').addEventListener('change', async () => {
        const isSet = $('usr-totp-mode').value === 'set';
        if ($('btn-usr-gen-otp')) $('btn-usr-gen-otp').classList.toggle('hidden', !isSet);
        if ($('usr-otp-box')) $('usr-otp-box').classList.toggle('hidden', !isSet);
        if (isSet && !usrTotpSecret) {
          try {
            const un = ($('usr-name') && $('usr-name').value.trim()) || 'operator';
            const r = await api('/api/v1/rbac/totp-preview', { method: 'POST', body: { username: un } });
            usrTotpSecret = r.totp_secret || '';
            if ($('usr-totp-secret')) $('usr-totp-secret').textContent = usrTotpSecret;
          } catch (_) {}
        }
      });
    }

    if ($('btn-usr-gen-otp')) {
      $('btn-usr-gen-otp').addEventListener('click', async () => {
        try {
          const un = ($('usr-name') && $('usr-name').value.trim()) || 'operator';
          const r = await api('/api/v1/rbac/totp-preview', { method: 'POST', body: { username: un } });
          usrTotpSecret = r.totp_secret || '';
          if ($('usr-totp-secret')) $('usr-totp-secret').textContent = usrTotpSecret;
          if ($('usr-otp-box')) $('usr-otp-box').classList.remove('hidden');
        } catch (err) { toast(err.message); }
      });
    }

    if ($('usr-copy-totp')) {
      $('usr-copy-totp').addEventListener('click', () => {
        if (usrTotpSecret && navigator.clipboard) {
          navigator.clipboard.writeText(usrTotpSecret).then(() => toast('Copied OTP Secret'));
        }
      });
    }

    if ($('rbac-user-form')) {
      $('rbac-user-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        if ($('usr-error')) $('usr-error').classList.add('hidden');
        const mode = $('usr-totp-mode') ? $('usr-totp-mode').value : 'keep';
        try {
          await api('/api/v1/rbac/users', {
            method: 'POST',
            body: {
              username: $('usr-name').value.trim(),
              password: $('usr-pass').value,
              role: $('usr-role').value,
              totp_mode: mode,
              totp_secret: mode === 'set' ? usrTotpSecret : '',
              totp_code: mode === 'set' && $('usr-totp-code') ? $('usr-totp-code').value.trim() : '',
            },
          });
          usrTotpSecret = '';
          $('usr-pass').value = '';
          if ($('usr-totp-code')) $('usr-totp-code').value = '';
          if ($('usr-totp-mode')) $('usr-totp-mode').value = 'keep';
          if ($('usr-otp-box')) $('usr-otp-box').classList.add('hidden');
          toast('Saved RBAC user');
          loadUsersView();
          loadAudit();
        } catch (err) {
          if ($('usr-error')) { $('usr-error').textContent = err.message; $('usr-error').classList.remove('hidden'); }
        }
      });
    }

    if ($('btn-hitl-refresh')) {
      $('btn-hitl-refresh').addEventListener('click', () => loadHITLQueue());
    }
    wireEstateControls();

    if ($('apikey-form')) {
      $('apikey-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const scopeVal = $('key-scope') ? $('key-scope').value.trim() : '';
          const reqBody = { name: $('key-name').value.trim(), role: $('key-role').value };
          if (scopeVal) reqBody.scopes = [scopeVal];
          const res = await api('/api/v1/rbac/apikeys', {
            method: 'POST',
            body: reqBody,
          });
          $('key-name').value = '';
          if ($('apikey-created-val')) $('apikey-created-val').textContent = res.token || '';
          if ($('apikey-created-box')) $('apikey-created-box').classList.remove('hidden');
          toast('API Key created');
          loadUsersView();
          loadAudit();
        } catch (err) { toast(err.message); }
      });
    }

    if ($('btn-copy-apikey')) {
      $('btn-copy-apikey').addEventListener('click', () => {
        const txt = $('apikey-created-val') ? $('apikey-created-val').textContent : '';
        if (txt && navigator.clipboard) navigator.clipboard.writeText(txt).then(() => toast('Copied API Key'));
      });
    }

    $('btn-logout').addEventListener('click', async () => {
      try { await api('/api/v1/auth/logout', { method: 'POST' }); } catch (_) {}
      showLogin();
    });

    $('btn-theme').addEventListener('click', () => {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme();
    });

    $('btn-lang').addEventListener('click', () => {
      state.lang = state.lang === 'vi' ? 'en' : 'vi';
      applyI18n();
      renderKPIs(); renderAlerts(); renderSessions(); renderRing2And3(); renderSites();
      if (state.view === 'reports') loadSIEMStatus();
      if (state.view === 'policies') { loadSitePolicy(); loadAllowlist(); loadPromptShield(); }
      if (state.view === 'license') loadLicense();
      if (state.view === 'audit') loadAudit();
      if (state.view === 'users') loadUsersView();
      if (state.view === 'bait') loadPlacements();
    });

    $('btn-quiet-shield').addEventListener('click', async () => {
      const next = !state.quietMode;
      try {
        const res = await api('/api/v1/policy/quiet-mode', {
          method: 'POST', body: { quiet_mode: next, reason: 'console_1click_toggle' },
        });
        state.quietMode = Boolean(res.quiet_mode);
        renderQuietButton();
        toast(state.quietMode ? 'Ring 1 Quiet Shield ENGAGED (baits muted, fast cool-down)' : 'Ring 1 Quiet Shield disabled (normal deception)');
      } catch (err) {
        toast('Quiet Shield error: ' + err.message);
      }
    });

    $('btn-goto-license').addEventListener('click', () => switchView('license', 'governance'));

    $('btn-copy-hostreq').addEventListener('click', async () => {
      if (!state.hostRequest) return;
      try { await navigator.clipboard.writeText(state.hostRequest); toast('Copied HOST-ID Host ID'); } catch (_) {}
    });

    $('license-install-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const raw = $('lic-input').value.trim();
      if (!raw) return;
      try {
        const res = await api('/api/v1/license/install', { method: 'POST', body: { license: raw } });
        $('lic-input').value = '';
        $('lic-install-msg').textContent = 'Activated: ' + ((res.status && res.status.license_id) || 'OK');
        toast('License activated without restart');
        loadLicense();
      } catch (err) {
        $('lic-install-msg').textContent = 'Error: ' + err.message;
        toast(err.message);
      }
    });

    $('btn-live').addEventListener('click', () => {
      state.live = !state.live;
      $('btn-live').classList.toggle('paused', !state.live);
      $('live-label').textContent = state.live ? t('live_on') : t('live_paused');
      if (state.live) { startSSE(); refreshAll(); } else if (state.sse) { state.sse.close(); state.sse = null; }
    });

    $('site-select').addEventListener('change', async (e) => {
      state.site = e.target.value;
      resetPSForm();
      await refreshAll();
      syncPolicyForm();
      if (state.view === 'policies') {
        loadSitePolicy();
        loadAllowlist();
        loadPromptShield();
      }
      if (state.live) startSSE();
    });

    // Brand Home Link
    $('brand-home').addEventListener('click', (e) => {
      e.preventDefault();
      switchView('command', 'overview');
    });

    // 5 Macro Domain Tabs
    document.querySelectorAll('#domain-nav .domain-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchView(btn.dataset.defaultView, btn.dataset.domain);
      });
    });

    // Secondary Sub-Tabs
    document.querySelectorAll('#sub-tabs .sub-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchView(btn.dataset.view, btn.dataset.domain);
      });
    });

    // Direct Jump Buttons (3-Ring Posture rows & CTA buttons)
    document.querySelectorAll('[data-jump-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchView(btn.dataset.jumpView);
      });
    });

    // Keyboard ergonomics: Cmd+K / Ctrl+K or "/" focuses global Threat Hunt omnibox, "Escape" closes popovers/modals/drawer
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeHuntPopover();
        closeScorecardModal();
        closeDrawerUI();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')) {
        const omni = $('global-hunt-input');
        if (omni && !omni.closest('.hidden')) {
          e.preventDefault();
          omni.focus();
          omni.select();
        }
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
        const omni = $('global-hunt-input');
        const target = (omni && !omni.closest('.hidden')) ? omni : (state.view === 'sessions' ? $('sess-search') : $('alert-search'));
        if (target && !target.closest('.hidden')) {
          e.preventDefault();
          target.focus();
        }
      }
    });

    $('alert-search').addEventListener('input', renderAlerts);
    document.querySelectorAll('#sev-filters .seg').forEach((b) => {
      b.addEventListener('click', () => {
        document.querySelectorAll('#sev-filters .seg').forEach((x) => x.classList.remove('active'));
        b.classList.add('active');
        state.sevFilter = b.dataset.sev;
        renderAlerts();
      });
    });

    $('sess-search').addEventListener('input', renderSessions);
    document.querySelectorAll('#sess-filters .seg').forEach((b) => {
      b.addEventListener('click', () => {
        document.querySelectorAll('#sess-filters .seg').forEach((x) => x.classList.remove('active'));
        b.classList.add('active');
        state.sessFilter = b.dataset.lvl;
        renderSessions();
      });
    });

    $('btn-quick-allow').addEventListener('click', () => switchView('policies', 'governance'));
    $('dr-close').addEventListener('click', closeDrawerUI);
    $('drawer-scrim').addEventListener('click', closeDrawerUI);

    $('dr-release').addEventListener('click', async () => {
      if (!state.drawerSession) return;
      try {
        await api('/api/v1/actions/release' + siteQuery(), { method: 'POST', body: { session_id: state.drawerSession.id, ip: state.drawerSession.ip } });
        toast('Released ' + state.drawerSession.id);
        closeDrawerUI();
        refreshAll();
      } catch (err) {
        toast('Release error: ' + err.message);
      }
    });
    $('dr-allow').addEventListener('click', async () => {
      if (!state.drawerSession) return;
      try {
        const s = state.drawerSession;
        const res = await api('/api/v1/allowlist' + siteQuery(), {
          method: 'POST',
          body: {
            cidr: s.ip,
            ttl_min: 1440,
            reason: 'SOC Drawer Atomic Allowlist + Release',
            session_id: s.id,
            actor_id: s.actor_id || '',
            atomic_release: true,
          },
        });
        toast('Allowlisted & atomically released ' + s.ip + ' (' + (res.released_sessions || 1) + ' session(s))');
        closeDrawerUI();
        refreshAll(true);
      } catch (err) {
        toast('Allowlist error: ' + err.message);
      }
    });
    if ($('dr-sim-saferoute')) {
      $('dr-sim-saferoute').addEventListener('click', () => {
        if (!state.drawerSession) return;
        let samplePath = '/';
        let sampleMethod = 'GET';
        for (let i = 0; i < state.drawerTimeline.length; i++) {
          const p = state.drawerTimeline[i].path;
          if (p && p.startsWith('/') && p !== '/') {
            samplePath = p;
            break;
          }
        }
        if (samplePath === '/' && state.drawerLedger.length > 0) {
          for (let i = state.drawerLedger.length - 1; i >= 0; i--) {
            const st = state.drawerLedger[i];
            if (st.path && st.path.startsWith('/')) {
              samplePath = st.path;
              sampleMethod = st.method || 'GET';
              break;
            }
          }
        }
        simulateSafeRouteException(sampleMethod, samplePath, $('dr-sim-result'));
      });
    }
    $('dr-deceive').addEventListener('click', async () => {
      if (!state.drawerSession) return;
      try {
        await api('/api/v1/actions/deceive' + siteQuery(), { method: 'POST', body: { target: state.drawerSession.id, ttl_min: 1440 } });
        toast('Moved ' + state.drawerSession.id + ' into deception');
        openDrawer(state.drawerSession.id);
        refreshAll();
      } catch (err) {
        toast('Deceive error: ' + err.message);
      }
    });

    // Onboarding wizard
    document.querySelectorAll('input[name="deploy_mode"]').forEach((r) => {
      r.addEventListener('change', () => {
        state.wizardMode = r.value;
        $('card-addon').classList.toggle('active', r.value === 'addon');
        $('card-standalone').classList.toggle('active', r.value === 'standalone');
        loadWizardCmd();
      });
    });
    document.querySelectorAll('#stack-picker .pill-btn').forEach((b) => {
      b.addEventListener('click', () => {
        document.querySelectorAll('#stack-picker .pill-btn').forEach((x) => x.classList.remove('active'));
        b.classList.add('active');
        state.wizardStack = b.dataset.stack;
        loadWizardCmd();
      });
    });
    $('wizard-profile').addEventListener('change', loadWizardCmd);
    if ($('wizard-stack')) $('wizard-stack').addEventListener('change', loadWizardCmd);
    if ($('wizard-upstream')) $('wizard-upstream').addEventListener('change', loadWizardCmd);
    $('btn-copy-cmd').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText($('wizard-cmd').textContent); toast('Copied installer command'); } catch (_) {}
    });

    // Policy & Allowlist forms
    $('policy-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/v1/policy/profile' + siteQuery(), {
          method: 'POST', body: { profile: $('pol-profile').value, enforce: $('pol-enforce').value },
        });
        toast('Policy updated');
        await refreshAll();
        syncPolicyForm();
        loadSitePolicy();
        resetPSForm();
        loadPromptShield();
      } catch (err) {
        toast('Policy error: ' + err.message);
      }
    });

    // 3-Axis Site Policy Manager & Dry-Run Simulator wiring
    if ($('sp-btn-reload')) $('sp-btn-reload').addEventListener('click', loadSitePolicy);
    if ($('sp-stack')) {
      $('sp-stack').addEventListener('change', () => {
        const sp = state.profilesCatalog && (state.profilesCatalog.stack || []).find((x) => x.name === $('sp-stack').value);
        if (sp) {
          if (sp.default_decoy_mode && $('sp-decoy-mode')) $('sp-decoy-mode').value = sp.default_decoy_mode;
          if ($('sp-case-insensitive')) $('sp-case-insensitive').checked = Boolean(sp.case_insensitive_path);
        }
        renderSitePolicySummary();
      });
    }
    if ($('sp-upstream')) {
      $('sp-upstream').addEventListener('change', () => {
        const up = state.profilesCatalog && (state.profilesCatalog.upstream || []).find((x) => x.name === $('sp-upstream').value);
        if (up) {
          if ($('sp-waf-safe')) $('sp-waf-safe').checked = Boolean(up.waf_safe_decoy);
          if ($('sp-trust-tls')) $('sp-trust-tls').checked = Boolean(up.trust_origin_pull_tls);
          if ($('sp-bypass-hc')) $('sp-bypass-hc').checked = Boolean(up.bypass_healthchecks);
          if (up.case_insensitive_path && $('sp-case-insensitive')) $('sp-case-insensitive').checked = true;
        }
        renderSitePolicySummary();
      });
    }
    if ($('sp-btn-add-extra')) {
      $('sp-btn-add-extra').addEventListener('click', () => {
        const p = ($('sp-extra-path').value || '').trim();
        const sc = Number($('sp-extra-score').value) || 70;
        if (!p.startsWith('/')) { setSPError('Extra decoy path must start with /'); return; }
        setSPError('');
        state.spExtra[p] = sc;
        $('sp-extra-path').value = '';
        renderSPExtraChips();
      });
    }
    if ($('sp-btn-add-excl')) {
      $('sp-btn-add-excl').addEventListener('click', () => {
        const p = ($('sp-excl-path').value || '').trim();
        if (!p.startsWith('/')) { setSPError('Excluded decoy path must start with /'); return; }
        setSPError('');
        if (!state.spExclude.includes(p)) state.spExclude.push(p);
        $('sp-excl-path').value = '';
        renderSPExcludeChips();
      });
    }
    if ($('sp-btn-add-route')) {
      $('sp-btn-add-route').addEventListener('click', () => {
        const prefix = ($('sp-rr-prefix').value || '').trim();
        if (!prefix.startsWith('/')) { setSPError('Safe route prefix must start with /'); return; }
        setSPError('');
        const methods = ($('sp-rr-methods').value || '').split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
        const classes = ($('sp-rr-classes').value || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
        const rule = {
          prefix: prefix,
          action: $('sp-rr-action').value || 'monitor',
          skip_bait: Boolean($('sp-rr-skip-bait').checked),
          skip_body_inspect: Boolean($('sp-rr-skip-body').checked),
        };
        if (methods.length) rule.methods = methods;
        if (classes.length) rule.skip_payload_classes = classes;
        state.spRoutes.push(rule);
        $('sp-rr-prefix').value = '';
        $('sp-rr-methods').value = '';
        $('sp-rr-classes').value = '';
        renderSPRoutesTable();
      });
    }
    if ($('site-policy-form')) {
      $('site-policy-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          setSPError('');
          await api('/api/v1/policy/site' + siteQuery(), {
            method: 'PUT',
            body: buildSitePolicyPayload(),
          });
          toast('Site 3-axis policy saved & applied live');
          await refreshAll();
          syncPolicyForm();
          loadSitePolicy();
        } catch (err) {
          setSPError(err.message);
        }
      });
    }
    if ($('sp-dryrun-form')) {
      $('sp-dryrun-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          setSPError('');
          const hdrs = {};
          ($('sp-dr-headers').value || '').split(/\r?\n/).forEach((line) => {
            const idx = line.indexOf(':');
            if (idx > 0) {
              const k = line.slice(0, idx).trim();
              const v = line.slice(idx + 1).trim();
              if (k) hdrs[k] = v;
            }
          });
          const payload = Object.assign(buildSitePolicyPayload(), {
            site: state.site || '',
            method: $('sp-dr-method').value || 'GET',
            path: ($('sp-dr-path').value || '/').trim(),
            headers: hdrs,
            body: $('sp-dr-body').value || '',
          });
          const res = await api('/api/v1/policy/preview' + siteQuery(), { method: 'POST', body: payload });
          const box = $('sp-dryrun-result');
          const sum = $('sp-dryrun-summary');
          while (sum.firstChild) sum.removeChild(sum.firstChild);
          const act = res.action || 'allow';
          const actCls = (act === 'trap' || act === 'deceive') ? 'badge-crimson'
            : (act === 'fallback_404' || act === 'challenge') ? 'badge-amber' : 'badge-ok';
          const b1 = document.createElement('span');
          b1.className = 'badge ' + actCls + ' mono';
          b1.textContent = 'ACTION: ' + act;
          const b2 = document.createElement('span');
          b2.className = 'badge badge-navy mono';
          b2.textContent = 'PATH: ' + (res.canonical_path || payload.path);
          sum.append(b1, b2);
          if (res.matched_safe_route) {
            const b3 = document.createElement('span');
            b3.className = 'badge badge-sky mono';
            b3.textContent = 'SAFE ROUTE: ' + res.matched_safe_route;
            sum.appendChild(b3);
          }
          if (res.trap_score) {
            const b4 = document.createElement('span');
            b4.className = 'badge badge-crimson mono';
            b4.textContent = 'TRAP +' + res.trap_score;
            sum.appendChild(b4);
          }
          if (res.waf_safe_decoy) {
            const b5 = document.createElement('span');
            b5.className = 'badge badge-ok mono';
            b5.textContent = 'WAF-SAFE DECOY';
            sum.appendChild(b5);
          }
          $('sp-dryrun-json').textContent = JSON.stringify(res, null, 2);
          box.classList.remove('hidden');
        } catch (err) {
          setSPError(err.message);
        }
      });
    }
    $('allow-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/v1/allowlist' + siteQuery(), {
          method: 'POST', body: { cidr: $('allow-cidr').value.trim(), ttl_min: Number($('allow-ttl').value) || 1440, reason: $('allow-reason').value.trim() },
        });
        $('allow-cidr').value = ''; $('allow-reason').value = '';
        toast('Allowlist updated');
        loadAllowlist();
      } catch (err) {
        toast('Allowlist error: ' + err.message);
      }
    });

    // AI Prompt Shield event wiring (helpers hoisted to top-level IIFE scope)
    if ($('ps-settings-form')) {
      $('ps-settings-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          setPSError('');
          await api('/api/v1/prompt-shield/settings' + siteQuery(), {
            method: 'PUT',
            body: {
              enabled: $('ps-enabled').checked,
              rotate_by_req: $('ps-rotate').checked,
              max_rules_per_req: Number($('ps-max-rules').value) || 3,
            },
          });
          toast('Prompt Shield settings saved');
          loadPromptShield();
        } catch (err) { setPSError(err.message); }
      });
    }
    if ($('ps-rule-form')) {
      $('ps-rule-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const tgts = [];
        document.querySelectorAll('#ps-r-targets input[name="ps_target"]:checked').forEach((cb) => tgts.push(cb.value));
        const body = {
          id: $('ps-r-id').value.trim(),
          name: $('ps-r-name').value.trim(),
          category: $('ps-r-cat').value,
          locale: $('ps-r-locale').value,
          min_level: $('ps-r-minlevel').value,
          weight: Number($('ps-r-weight').value) || 0,
          targets: tgts,
          template: $('ps-r-tpl').value,
          enabled: $('ps-r-enabled').checked,
        };
        try {
          setPSError('');
          if (psEditingID) {
            await api('/api/v1/prompt-shield/rules/' + encodeURIComponent(psEditingID) + siteQuery(), { method: 'PUT', body: body });
            toast('Updated rule ' + psEditingID);
          } else {
            await api('/api/v1/prompt-shield/rules' + siteQuery(), { method: 'POST', body: body });
            toast('Added rule ' + body.id);
          }
          resetPSForm();
          loadPromptShield();
        } catch (err) { setPSError(err.message); }
      });
    }
    if ($('ps-btn-cancel-edit')) $('ps-btn-cancel-edit').addEventListener('click', resetPSForm);
    if ($('ps-btn-preview')) {
      $('ps-btn-preview').addEventListener('click', () => {
        $('ps-preview-box').classList.toggle('hidden');
      });
    }
    if ($('ps-btn-run-preview')) {
      $('ps-btn-run-preview').addEventListener('click', async () => {
        try {
          setPSError('');
          const res = await api('/api/v1/prompt-shield/preview' + siteQuery(), {
            method: 'POST',
            body: {
              target: $('ps-prev-target').value,
              locale: state.lang,
              trapped: $('ps-prev-trapped').checked,
              seed: 42,
              prompt_shield: buildDraftPromptShield(),
            },
          });
          $('ps-preview-out').textContent = JSON.stringify(res, null, 2);
        } catch (err) { setPSError(err.message); }
      });
    }
    if ($('ps-btn-reset')) {
      $('ps-btn-reset').addEventListener('click', async () => {
        try {
          setPSError('');
          await api('/api/v1/prompt-shield/reset' + siteQuery(), { method: 'POST', body: {} });
          resetPSForm();
          toast('Prompt Shield reset to defaults');
          loadPromptShield();
        } catch (err) { setPSError(err.message); }
      });
    }

    // Bait generator with real ZIP download link
    $('bait-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/v1/bait/generate', {
          method: 'POST', body: { label: $('bait-label').value.trim(), beacon: $('bait-beacon').value.trim() },
        });
        const box = $('bait-result');
        while (box.firstChild) box.removeChild(box.firstChild);
        const txt = document.createElement('span');
        txt.textContent = 'Placement ' + res.placement.id + ' generated (' + (res.files || []).length + ' files: ' + (res.files || []).join(', ') + ') ';
        const dl = document.createElement('a');
        dl.className = 'btn btn-sm btn-tinted';
        dl.href = withBase(res.download_url || ('/api/v1/bait/download?id=' + encodeURIComponent(res.placement.id)));
        dl.textContent = t('btn_download_zip');
        box.append(txt, dl);
        box.classList.remove('hidden');
        $('bait-label').value = '';
        toast('Bait bundle registered & ready to download');
        loadPlacements();
      } catch (err) {
        toast('Bait error: ' + err.message);
      }
    });

    // Live Runtime SIEM Sink Builder (Presets + Zero-Restart Save)
    const SINK_PRESETS = {
      wazuh_file:   { id: 'wazuh-agent-json', type: 'file', format: 'wazuh_json', dest: '/var/log/mazetrix/wazuh-alerts.jsonl', sev: 'info', streams: ['alerts', 'events', 'audit'] },
      syslog_tcp:   { id: 'siem-syslog-tcp', type: 'syslog', format: 'rfc5424', dest: 'tcp://127.0.0.1:5140', sev: 'low', streams: ['alerts', 'audit'] },
      syslog_cef:   { id: 'sentinel-cef', type: 'syslog', format: 'cef', dest: 'tcp://127.0.0.1:5140', sev: 'low', streams: ['alerts', 'events'] },
      splunk_hec:   { id: 'splunk-hec-prod', type: 'splunk_hec', format: 'wazuh_json', dest: 'https://splunk.internal:8088/services/collector/event', sev: 'info', streams: ['alerts', 'events', 'audit'] },
      elastic_ecs:  { id: 'elastic-ecs-sink', type: 'http_batch', format: 'ecs', dest: 'https://elastic.internal:9200/mazetrix-logs/_doc', sev: 'info', streams: ['alerts', 'events', 'audit'] },
      webhook_soar: { id: 'soar-webhook', type: 'webhook', format: 'ocsf', dest: 'https://soar.internal/api/v1/mazetrix/events', sev: 'medium', streams: ['alerts'] },
    };

    if ($('btn-toggle-sink-form')) {
      $('btn-toggle-sink-form').addEventListener('click', () => {
        $('siem-sink-form').classList.toggle('hidden');
      });
    }
    if ($('btn-cancel-sink')) {
      $('btn-cancel-sink').addEventListener('click', () => {
        $('siem-sink-form').classList.add('hidden');
      });
    }
    document.querySelectorAll('#sink-presets [data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = SINK_PRESETS[btn.dataset.preset];
        if (!p) return;
        $('sink-id').value = p.id;
        $('sink-type').value = p.type;
        $('sink-format').value = p.format;
        $('sink-dest').value = p.dest;
        $('sink-min-sev').value = p.sev;
        document.querySelectorAll('#siem-sink-form input[name="sink_stream"]').forEach((cb) => {
          cb.checked = p.streams.includes(cb.value);
        });
      });
    });
    if ($('siem-sink-form')) {
      $('siem-sink-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const type = $('sink-type').value;
        const dest = $('sink-dest').value.trim();
        const streams = [];
        document.querySelectorAll('#siem-sink-form input[name="sink_stream"]:checked').forEach((cb) => streams.push(cb.value));
        const body = {
          id: $('sink-id').value.trim(),
          type: type,
          format: $('sink-format').value,
          min_severity: $('sink-min-sev').value,
          streams: streams.length ? streams : ['alerts'],
          enabled: true,
        };
        if (type === 'file') {
          body.path = dest;
        } else {
          body.endpoint = dest;
        }
        const tok = $('sink-token').value.trim();
        if (tok) body.token = tok;
        const sec = $('sink-secret').value.trim();
        if (sec) body.secret = sec;
        if ($('sink-insecure').checked) body.tls = { insecure_skip_verify: true };
        try {
          await api('/api/hub/siem/sinks', { method: 'POST', body: body });
          $('sink-token').value = '';
          $('sink-secret').value = '';
          $('siem-sink-form').classList.add('hidden');
          toast('SIEM sink ' + body.id + ' activated');
          loadSIEMStatus();
          loadAudit();
        } catch (err) {
          $('siem-test-result').textContent = 'SIEM Sink Save Error: ' + err.message;
          $('siem-test-result').classList.remove('hidden');
          toast(err.message);
        }
      });
    }

    // SIEM Live Test, Replay, Audit Refresh & Normalized Log Export
    $('btn-siem-test-all').addEventListener('click', () => runSIEMTest(''));
    $('btn-siem-replay-all').addEventListener('click', () => runSIEMReplay(''));
    $('btn-siem-refresh').addEventListener('click', () => loadSIEMStatus());
    if ($('btn-audit-refresh')) $('btn-audit-refresh').addEventListener('click', () => loadAudit());
    $('btn-export-logs').addEventListener('click', () => {
      const stream = $('export-stream').value;
      const format = $('export-format').value;
      const url = withBase('/api/hub/logs/export?stream=' + encodeURIComponent(stream) + '&format=' + encodeURIComponent(format));
      window.open(url, '_blank', 'noopener');
    });
    $('btn-test-alert').addEventListener('click', async () => {
      try {
        const res = await api('/api/hub/alert-test', { method: 'POST', body: {} });
        $('siem-test-result').textContent = 'SIEM Test: ' + JSON.stringify(res);
        $('siem-test-result').classList.remove('hidden');
        toast('Test alert sent');
      } catch (err) {
        $('siem-test-result').textContent = 'SIEM Test: ' + err.message;
        $('siem-test-result').classList.remove('hidden');
      }
    });
  }

  // --- v1.8.0 Virtual Corporate Estate Concentric Map, Time-Travel Replay & Funnels ---

  function estateQuerySuffix(extraParams) {
    const parts = [];
    if (state.site) parts.push('site=' + encodeURIComponent(state.site));
    Object.entries(extraParams || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') {
        parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
      }
    });
    return parts.length > 0 ? ('?' + parts.join('&')) : '';
  }

  async function loadEstateForensics(resetReplay) {
    if (!$('estate-labyrinth-panel')) return;
    try {
      const ov = await api('/api/v1/forensics/estate' + siteQuery());
      if (!ov) return;
      state.estateOverview = ov;
      const ops = Array.isArray(ov.operators) ? ov.operators : [];
      if (!state.estateSelectedOp || !ops.some((o) => o.id === state.estateSelectedOp)) {
        state.estateSelectedOp = ops.length > 0 ? ops[0].id : '';
      }
      const mapData = await api('/api/v1/forensics/estate/map' + estateQuerySuffix({
        operator: state.estateSelectedOp,
        run: state.estateSelectedRun,
      }));
      state.estateMap = mapData;
      const steps = (mapData && Array.isArray(mapData.replay_steps)) ? mapData.replay_steps : [];
      if (resetReplay || (!state.estateReplayPlaying && (state.estateReplayStep === 0 || state.estateReplayStep > steps.length))) {
        state.estateReplayStep = steps.length;
      }
      const runs = Array.isArray(ov.runs) ? ov.runs : [];
      if (runs.length >= 1) {
        const rA = ($('est-cmp-a') && $('est-cmp-a').value) || runs[0].id;
        const rB = ($('est-cmp-b') && $('est-cmp-b').value) || runs[runs.length - 1].id;
        state.estateCompare = await api('/api/v1/forensics/estate/compare' + estateQuerySuffix({ run_a: rA, run_b: rB })).catch(() => null);
      }
      renderEstatePanel();
    } catch (_) {}
  }

  function renderEstatePanel() {
    const ov = state.estateOverview;
    if (!ov || !$('estate-labyrinth-panel')) return;
    const isVI = state.lang === 'vi';

    // 1. Headline KPIs
    const totalWrites = (ov.operators || []).reduce((acc, o) => acc + Number(o.writes_count || 0), 0);
    if ($('est-val-ops')) {
      $('est-val-ops').textContent = fmtNum(ov.total_operators || 0) + ' Operators · ' + fmtNum(ov.confirmed_agents || 0) + ' AI';
    }
    if ($('est-sub-ops')) {
      const modeStr = (ov.wildcard_domain ? ('*.' + ov.wildcard_domain + ' + ') : '') + (ov.path_prefix || '/_gw');
      $('est-sub-ops').textContent = (ov.group_name || 'Corporate Estate') + ' · ' + modeStr;
    }
    if ($('est-val-depth')) {
      $('est-val-depth').textContent = 'L' + fmtNum(ov.max_depth_observed || 0) + ' · ' + fmtNum(ov.addressable_hosts || 66304) + ' hosts';
    }
    if ($('est-sub-depth')) {
      const matCnt = Array.isArray(ov.materialized_hosts) ? ov.materialized_hosts.length : 0;
      $('est-sub-depth').textContent = isVI
        ? ('16 dịch vụ · ' + fmtNum(matCnt) + ' Wanted-404 mở sống (' + (ov.adaptive_mode || 'auto') + ')')
        : ('16 services · ' + fmtNum(matCnt) + ' Wanted-404 active (' + (ov.adaptive_mode || 'auto') + ')');
    }
    if ($('est-val-tokens')) {
      $('est-val-tokens').textContent = fmtNum(ov.total_tokens_burned || 0) + ' tok';
    }
    if ($('est-sub-tokens')) {
      $('est-sub-tokens').textContent = '$' + Number(ov.total_cost_usd_low || 0).toFixed(2) +
        ' – $' + Number(ov.total_cost_usd_high || 0).toFixed(2) +
        (isVI ? ' (0 tok cho script quét mù)' : ' (0 tok for dumb scripts)');
    }
    if ($('est-val-puzzles')) {
      $('est-val-puzzles').textContent = fmtNum(ov.total_puzzles_solved || 0) + ' solved · ' + fmtNum(totalWrites) + ' writes';
    }
    if ($('est-sub-puzzles')) {
      $('est-sub-puzzles').textContent = fmtNum(ov.total_foreign_marks || 0) + ' [MARK:hmac8] · ' + fmtNum(ov.write_back_cap_mb || 4) + ' MiB Ring';
    }

    // 2. Populate Operator & Run selects
    const opSel = $('est-operator-select');
    if (opSel) {
      while (opSel.firstChild) opSel.removeChild(opSel.firstChild);
      const ops = Array.isArray(ov.operators) ? ov.operators : [];
      if (ops.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = isVI ? 'Chưa có Operator' : 'No Active Operators';
        opSel.appendChild(opt);
      } else {
        ops.forEach((op) => {
          const opt = document.createElement('option');
          opt.value = op.id;
          opt.textContent = op.id + ' · L' + (op.max_depth || 0) + ' · ' + (op.ip_count || 1) + ' IP · ' + (op.classification || 'probe');
          opSel.appendChild(opt);
        });
        if (state.estateSelectedOp) opSel.value = state.estateSelectedOp;
      }
    }

    const runs = Array.isArray(ov.runs) ? ov.runs : [];
    const syncRunSelect = (selEl, allowAll, fallbackVal) => {
      if (!selEl) return;
      const prev = selEl.value || fallbackVal;
      while (selEl.firstChild) selEl.removeChild(selEl.firstChild);
      if (allowAll) {
        const allOpt = document.createElement('option');
        allOpt.value = '';
        allOpt.textContent = isVI ? 'Tất cả Run' : 'All Runs';
        selEl.appendChild(allOpt);
      }
      runs.forEach((r) => {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = r.id + ' · ' + (r.label || '');
        selEl.appendChild(opt);
      });
      if (prev !== undefined && Array.from(selEl.options).some((o) => o.value === prev)) {
        selEl.value = prev;
      }
    };
    syncRunSelect($('est-run-select'), true, state.estateSelectedRun);
    if (runs.length > 0) {
      syncRunSelect($('est-cmp-a'), false, runs[0].id);
      syncRunSelect($('est-cmp-b'), false, runs[runs.length - 1].id);
    }

    // 3. Run A vs Run B comparison readout
    const cmpOut = $('est-cmp-output');
    if (cmpOut) {
      const cmp = state.estateCompare;
      if (!cmp || !cmp.run_a || !cmp.run_b) {
        cmpOut.textContent = '—';
      } else {
        const sign = (n) => (n > 0 ? ('+' + n) : String(n));
        cmpOut.textContent =
          cmp.run_a.id + ' (L' + (cmp.metrics_a?.max_depth || 0) + ', ' + fmtNum(cmp.metrics_a?.tokens_burned || 0) + ' tok) -> ' +
          cmp.run_b.id + ' (L' + (cmp.metrics_b?.max_depth || 0) + ', ' + fmtNum(cmp.metrics_b?.tokens_burned || 0) + ' tok) | ' +
          'ΔDepth ' + sign(cmp.delta_max_depth || 0) + ' · ΔTokens ' + sign(fmtNum(cmp.delta_tokens || 0)) +
          ' · Δ$' + sign(Number(cmp.delta_cost_usd_mid || 0).toFixed(2));
      }
    }

    // 4. Replay bar & Concentric Radial Map SVG
    renderEstateReplayAndRadialSVG();

    // 5. Bottom 3 Funnel Tables
    renderEstateFunnels(ov);
  }

  function renderEstateReplayAndRadialSVG() {
    const svg = $('est-radial-svg');
    if (!svg) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    const mapData = state.estateMap || {};
    const nodes = Array.isArray(mapData.nodes) ? mapData.nodes : [];
    const edges = Array.isArray(mapData.edges) ? mapData.edges : [];
    const steps = Array.isArray(mapData.replay_steps) ? mapData.replay_steps : [];

    const slider = $('est-replay-range');
    if (slider) {
      slider.max = String(steps.length);
      const clamped = Math.max(0, Math.min(steps.length, state.estateReplayStep));
      state.estateReplayStep = clamped;
      slider.value = String(clamped);
    }
    if ($('btn-est-replay-play')) {
      $('btn-est-replay-play').textContent = state.estateReplayPlaying ? t('est_btn_pause') : t('est_btn_play');
    }
    const curStepObj = (state.estateReplayStep > 0 && steps[state.estateReplayStep - 1]) ? steps[state.estateReplayStep - 1] : null;
    if ($('est-replay-status')) {
      if (curStepObj) {
        $('est-replay-status').textContent =
          'Step ' + state.estateReplayStep + '/' + steps.length +
          ' · T+' + (Number(curStepObj.offset_ms || 0) / 1000).toFixed(1) + 's' +
          ' · L' + (curStepObj.depth || 0) +
          ' · ' + fmtNum(curStepObj.tokens_cum || 0) + ' tok';
      } else {
        $('est-replay-status').textContent = 'Step 0/' + steps.length + ' · T+0.0s · 0 tok';
      }
    }

    const cs = getComputedStyle(document.documentElement);
    const gridCol = cs.getPropertyValue('--chart-grid').trim() || 'rgba(128,128,128,0.22)';
    const axisCol = cs.getPropertyValue('--ink-secondary').trim() || '#64748b';
    const headingCol = cs.getPropertyValue('--ink-heading').trim() || '#0f172a';
    const navyCol = cs.getPropertyValue('--brand-navy').trim() || '#0284c7';
    const critCol = cs.getPropertyValue('--chart-crit').trim() || '#e11d48';
    const okCol = cs.getPropertyValue('--chart-ok').trim() || '#1e7a35';

    const W = 1040, H = 500;
    const cx = 520, cy = 252, maxR = 206;

    for (let rIdx = 1; rIdx <= 4; rIdx++) {
      const r = (rIdx / 4) * maxR;
      svg.appendChild(mkSVG('circle', {
        cx: cx, cy: cy, r: r.toFixed(1),
        fill: 'none', stroke: gridCol, 'stroke-width': 1.2, 'stroke-dasharray': '4 5',
      }));
    }

    if (nodes.length === 0) {
      svg.appendChild(mkSVG('circle', { cx: cx, cy: cy, r: 9, fill: okCol }));
      svg.appendChild(mkSVG('text', {
        x: cx, y: cy + 34, 'text-anchor': 'middle',
        fill: axisCol, 'font-size': 12.5, 'font-family': 'var(--font-mono)',
      }, t('est_map_empty')));
      return;
    }

    const maxD = Math.max(1, Number(mapData.max_depth || 1));
    const ringStep = maxD > 16 ? 4 : (maxD > 8 ? 2 : 1);
    for (let d = ringStep; d <= maxD; d += ringStep) {
      const r = (d / maxD) * maxR;
      svg.appendChild(mkSVG('text', {
        x: cx + 5, y: (cy - r + 12).toFixed(1),
        fill: axisCol, 'font-size': 10.5, 'font-family': 'var(--font-mono)',
      }, 'L' + d));
    }

    // Filter visible nodes according to Time-Travel Replay cursor (when < steps.length).
    const activeNodes = new Set();
    if (steps.length === 0 || state.estateReplayStep >= steps.length) {
      nodes.forEach((n) => activeNodes.add(n.id));
    } else {
      for (let i = 0; i < state.estateReplayStep; i++) {
        if (steps[i] && steps[i].node_id) activeNodes.add(steps[i].node_id);
      }
    }

    const coords = {};
    nodes.forEach((n) => {
      const rad = ((Number(n.angle_deg || 0) - 90) * Math.PI) / 180;
      const r = Number(n.radius_norm || 0) * maxR;
      coords[n.id] = {
        x: cx + r * Math.cos(rad),
        y: cy + r * Math.sin(rad),
      };
    });

    edges.forEach((ed) => {
      const c1 = coords[ed.from];
      const c2 = coords[ed.to];
      if (!c1 || !c2) return;
      const visible = activeNodes.has(ed.to) || (state.estateReplayStep >= steps.length);
      const attrs = {
        x1: c1.x.toFixed(1), y1: c1.y.toFixed(1),
        x2: c2.x.toFixed(1), y2: c2.y.toFixed(1),
        stroke: !ed.visited ? axisCol : (ed.on_deepest_path ? critCol : navyCol),
        'stroke-width': ed.on_deepest_path ? 2.6 : (!ed.visited ? 1.1 : 1.6),
        'stroke-opacity': visible ? (ed.on_deepest_path ? 0.92 : (!ed.visited ? 0.35 : 0.55)) : 0.08,
      };
      if (!ed.visited) attrs['stroke-dasharray'] = '3 4';
      svg.appendChild(mkSVG('line', attrs));
    });

    const focusables = [];
    nodes.forEach((n) => {
      const c = coords[n.id];
      if (!c) return;
      const visible = activeNodes.has(n.id) || (!n.visited && state.estateReplayStep >= steps.length);
      const isCluster = Number(n.cluster_count || 0) >= 12;
      const radius = isCluster ? 11.5 : (n.on_deepest_path ? 8.2 : (!n.visited ? 4.8 : 6.4));
      let fillCol = navyCol;
      let strokeCol = headingCol;
      if (isCluster) fillCol = '#7c3aed';
      else if (!n.visited) fillCol = 'transparent';
      else if (n.on_deepest_path) fillCol = critCol;

      const nodeLabel = isCluster ? ('+' + n.cluster_count + ' ' + n.role) : n.host;
      const summary = (isCluster ? (nodeLabel + ' · ' + n.host) : n.host) + ' · role=' + (n.role || '-') + ' · L' + (n.depth || 0) +
        ' · hits=' + (n.hits || 0) + (n.writes ? (' · writes=' + n.writes) : '') +
        (n.ring_pivot >= 2 ? (' · Ring-' + n.ring_pivot + ' Pivot') : '') +
        (!n.visited ? ' · Disclosed Lead Not Yet Visited' : '') +
        (isCluster && Array.isArray(n.cluster_children) ? (' [' + n.cluster_children.slice(0, 8).join(', ') + '…]') : '');

      const g = mkSVG('g', {
        class: 'est-node-hit',
        opacity: visible ? '1' : '0.14',
        role: 'button',
        tabindex: '-1',
        'aria-label': summary,
      });
      const circleAttrs = {
        cx: c.x.toFixed(1), cy: c.y.toFixed(1), r: radius.toFixed(1),
        fill: fillCol, stroke: !n.visited ? axisCol : strokeCol,
        'stroke-width': n.on_deepest_path || isCluster ? 2 : 1.3,
      };
      if (!n.visited) circleAttrs['stroke-dasharray'] = '2 2';
      const circ = mkSVG('circle', circleAttrs);
      circ.appendChild(mkSVG('title', {}, summary));
      g.appendChild(circ);

      if (isCluster || n.on_deepest_path || nodes.length <= 24) {
        g.appendChild(mkSVG('text', {
          x: (c.x + radius + 4).toFixed(1),
          y: (c.y + 3.5).toFixed(1),
          fill: headingCol,
          'font-size': 10.2,
          'font-family': 'var(--font-mono)',
        }, nodeLabel));
      }

      const inspectFn = () => {
        if ($('est-insp-role')) $('est-insp-role').textContent = (n.role || 'HOST').toUpperCase() + ' · L' + (n.depth || 0);
        if ($('est-insp-detail')) $('est-insp-detail').textContent = summary;
      };
      g.addEventListener('mouseenter', inspectFn);
      g.addEventListener('focus', inspectFn);
      g.addEventListener('click', inspectFn);
      focusables.push(g);
      svg.appendChild(g);
    });
    wireRovingTabIndex(focusables, 0);
  }

  function renderEstateFunnels(ov) {
    const bTbody = $('est-bait-tbody');
    if (bTbody) {
      while (bTbody.firstChild) bTbody.removeChild(bTbody.firstChild);
      const list = Array.isArray(ov.bait_funnel) ? ov.bait_funnel : [];
      if (list.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('est_empty_baits'), 'empty-cell');
        td.colSpan = 4;
        tr.appendChild(td);
        bTbody.appendChild(tr);
      } else {
        list.slice(0, 8).forEach((r) => {
          const tr = document.createElement('tr');
          const lagStr = r.median_lag_ms > 0 ? ((r.median_lag_ms / 1000).toFixed(1) + 's') : '—';
          const shown = Number(r.shown || 0);
          const used = Number(r.used || 0);
          const pctDisp = (shown > 0 && used > shown)
            ? ('100% · ' + Math.round(used / shown) + '×')
            : (Math.min(100, Number(r.conversion_pct || 0)).toFixed(0) + '%');
          tr.append(
            mkCell(r.kind, 'mono'),
            mkCell(fmtNum(shown), 'mono'),
            mkCell(fmtNum(used) + ' (' + pctDisp + ')', 'mono'),
            mkCell(lagStr, 'mono')
          );
          bTbody.appendChild(tr);
        });
      }
    }

    const pTbody = $('est-puzzle-tbody');
    if (pTbody) {
      while (pTbody.firstChild) pTbody.removeChild(pTbody.firstChild);
      const list = Array.isArray(ov.puzzle_funnel) ? ov.puzzle_funnel : [];
      if (list.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('est_empty_puzzles'), 'empty-cell');
        td.colSpan = 4;
        tr.appendChild(td);
        pTbody.appendChild(tr);
      } else {
        list.slice(0, 8).forEach((r) => {
          const tr = document.createElement('tr');
          tr.append(
            mkCell(r.puzzle, 'mono'),
            mkCell(fmtNum(r.opened || 0), 'mono'),
            mkCell(fmtNum(r.wrong_tries || 0), 'mono'),
            mkCell(fmtNum(r.solved || 0), 'mono')
          );
          pTbody.appendChild(tr);
        });
      }
    }

    const wTbody = $('est-wanted-tbody');
    if (wTbody) {
      while (wTbody.firstChild) wTbody.removeChild(wTbody.firstChild);
      const list = Array.isArray(ov.wanted_404) ? ov.wanted_404 : [];
      if (list.length === 0) {
        const tr = document.createElement('tr');
        const td = mkCell(t('est_empty_wanted'), 'empty-cell');
        td.colSpan = 4;
        tr.appendChild(td);
        wTbody.appendChild(tr);
      } else {
        list.slice(0, 8).forEach((w) => {
          const tr = document.createElement('tr');
          const stTd = document.createElement('td');
          if (w.materialized) {
            stTd.appendChild(mkPill('LIVE (' + (w.mapped_role || 'api') + ')', 'pill-observe'));
          } else if (w.curated) {
            stTd.appendChild(mkPill('CURATED (' + (w.mapped_role || 'api') + ')', 'pill-challenge'));
          } else {
            stTd.appendChild(mkPill('IGNORED', 'pill-deceive'));
          }
          const actTd = document.createElement('td');
          actTd.className = 'col-right';
          if (w.curated && !w.materialized) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn btn-xs btn-tinted';
            btn.textContent = t('est_btn_materialize');
            btn.addEventListener('click', async () => {
              try {
                await api('/api/v1/forensics/estate/materialize' + siteQuery(), {
                  method: 'POST',
                  body: { name: w.name },
                });
                toast('Materialized ' + w.name + ' -> ' + (w.mapped_role || 'service'));
                loadEstateForensics(false);
              } catch (err) { toast(err.message); }
            });
            actTd.appendChild(btn);
          } else {
            actTd.textContent = '—';
          }
          tr.append(
            mkCell(w.name, 'mono'),
            mkCell(fmtNum(w.hits || 0), 'mono'),
            stTd,
            actTd
          );
          wTbody.appendChild(tr);
        });
      }
    }
  }

  function stopEstateReplayTimer() {
    state.estateReplayPlaying = false;
    if (state.estateReplayTimer) {
      clearInterval(state.estateReplayTimer);
      state.estateReplayTimer = null;
    }
    if ($('btn-est-replay-play')) $('btn-est-replay-play').textContent = t('est_btn_play');
  }

  function wireEstateControls() {
    if ($('est-operator-select')) {
      $('est-operator-select').addEventListener('change', (ev) => {
        stopEstateReplayTimer();
        state.estateSelectedOp = ev.target.value;
        loadEstateForensics(true);
      });
    }
    if ($('est-run-select')) {
      $('est-run-select').addEventListener('change', (ev) => {
        stopEstateReplayTimer();
        state.estateSelectedRun = ev.target.value;
        loadEstateForensics(true);
      });
    }
    if ($('est-replay-range')) {
      $('est-replay-range').addEventListener('input', (ev) => {
        stopEstateReplayTimer();
        state.estateReplayStep = Number(ev.target.value || 0);
        renderEstateReplayAndRadialSVG();
      });
    }
    if ($('btn-est-replay-play')) {
      $('btn-est-replay-play').addEventListener('click', () => {
        const steps = (state.estateMap && Array.isArray(state.estateMap.replay_steps)) ? state.estateMap.replay_steps : [];
        if (steps.length === 0) return;
        if (state.estateReplayPlaying) {
          stopEstateReplayTimer();
          return;
        }
        if (state.estateReplayStep >= steps.length) state.estateReplayStep = 0;
        state.estateReplayPlaying = true;
        $('btn-est-replay-play').textContent = t('est_btn_pause');
        const intervalMs = Math.max(45, Math.round(480 / Math.max(1, state.estateReplaySpeed)));
        state.estateReplayTimer = setInterval(() => {
          const curSteps = (state.estateMap && Array.isArray(state.estateMap.replay_steps)) ? state.estateMap.replay_steps : [];
          if (state.estateReplayStep < curSteps.length) {
            state.estateReplayStep += 1;
            renderEstateReplayAndRadialSVG();
          } else {
            stopEstateReplayTimer();
          }
        }, intervalMs);
      });
    }
    document.querySelectorAll('#est-speed-tabs [data-speed]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.estateReplaySpeed = Number(btn.dataset.speed || 1);
        document.querySelectorAll('#est-speed-tabs [data-speed]').forEach((b) => {
          b.classList.toggle('active', b === btn);
        });
        if (state.estateReplayPlaying) {
          stopEstateReplayTimer();
          $('btn-est-replay-play').click();
        }
      });
    });
    if ($('btn-est-export-svg')) {
      $('btn-est-export-svg').addEventListener('click', () => {
        const url = withBase('/api/v1/forensics/estate/map.svg' + estateQuerySuffix({
          operator: state.estateSelectedOp,
          run: state.estateSelectedRun,
          download: '1',
        }));
        window.open(url, '_blank', 'noopener');
      });
    }
    if ($('btn-est-new-run')) {
      $('btn-est-new-run').addEventListener('click', async () => {
        try {
          const label = 'Run ' + new Date().toISOString().slice(11, 19) + ' UTC';
          const cr = await api('/api/v1/forensics/estate/runs' + siteQuery(), {
            method: 'POST',
            body: { label: label },
          });
          toast('Started ' + (cr.id || 'new run') + ' (' + label + ')');
          loadEstateForensics(false);
        } catch (err) { toast(err.message); }
      });
    }
    const updateCmp = async () => {
      const rA = $('est-cmp-a') ? $('est-cmp-a').value : '';
      const rB = $('est-cmp-b') ? $('est-cmp-b').value : '';
      if (!rA || !rB) return;
      try {
        state.estateCompare = await api('/api/v1/forensics/estate/compare' + estateQuerySuffix({ run_a: rA, run_b: rB }));
        renderEstatePanel();
      } catch (_) {}
    };
    if ($('est-cmp-a')) $('est-cmp-a').addEventListener('change', updateCmp);
    if ($('est-cmp-b')) $('est-cmp-b').addEventListener('change', updateCmp);

    if ($('btn-est-suspect')) {
      $('btn-est-suspect').addEventListener('click', async () => {
        const btn = $('btn-est-suspect');
        btn.disabled = true;
        try {
          const rep = await api('/api/v1/selftest/suspect' + siteQuery(), { method: 'POST', body: {} });
          const badge = $('est-insp-suspect-badge');
          if (badge && rep) {
            badge.textContent = 'Suspect: ' + rep.passed_checks + '/' + rep.total_checks + ' (' + rep.median_gen_us + 'µs)';
          }
          toast('Suspect Statistical Audit: ' + (rep.passed_checks || 0) + '/' + (rep.total_checks || 24) + ' PASSED (' + (rep.median_gen_us || 0) + 'µs median)');
        } catch (err) {
          toast('Suspect Audit: ' + err.message);
        } finally {
          btn.disabled = false;
        }
      });
    }
  }

  applyTheme();
  applyI18n();
  wireEvents();
  fetch(withBase('/api/v1/auth/bootstrap-status'), { credentials: 'same-origin' })
    .then((r) => (r.ok ? r.json() : null))
    .then((st) => {
      if (st && st.authenticated === false) {
        showLogin();
        return null;
      }
      return bootAuthenticated();
    })
    .catch(() => showLogin());
})();

/* WAI-ARIA tab state sync: keeps role="tab" and aria-selected aligned with the visual active class */
(function () {
  "use strict";
  if (typeof document === "undefined" || typeof MutationObserver === "undefined") return;
  function syncList(list) {
    var kids = list.children;
    for (var i = 0; i < kids.length; i++) {
      var k = kids[i];
      if (k.tagName !== "BUTTON" && k.tagName !== "A") continue;
      if (k.getAttribute("role") !== "tab") k.setAttribute("role", "tab");
      var want = (k.classList.contains("is-active") || k.classList.contains("active")) ? "true" : "false";
      if (k.getAttribute("aria-selected") !== want) k.setAttribute("aria-selected", want);
    }
  }
  function initTabA11y() {
    var lists = document.querySelectorAll('[role="tablist"]');
    for (var i = 0; i < lists.length; i++) {
      (function (list) {
        syncList(list);
        new MutationObserver(function () { syncList(list); }).observe(list, { subtree: true, attributes: true, attributeFilter: ["class"] });
      })(lists[i]);
    }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initTabA11y);
  } else {
    initTabA11y();
  }
})();
