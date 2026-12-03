// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package maze

type lexicon struct {
	systems, teams, verbs, objects, intervals, states, envs, errors, components,
	artifacts, stores, access, actions, sections, slugWords []string
	templates []string
	labels    map[string]string
}

var labelsEN = map[string]string{
	"related": "Related documents", "index": "Document index", "updated": "Last updated", "owner": "Owner",
	"home": "Home", "trouble": "Trouble viewing this page?", "shard": "Archive shard", "next": "Next shard",
	"note": "Operational note", "ref": "Reference", "class": "Classification: Internal",
	"inventory": "Service matrix", "col_service": "Service", "col_owner": "Owner",
	"col_state": "Status", "col_cadence": "Review cycle", "col_checked": "Last verified",
}

var labelsVI = map[string]string{
	"related": "Tài liệu liên quan", "index": "Mục lục tài liệu", "updated": "Cập nhật lần cuối", "owner": "Đơn vị quản lý",
	"home": "Trang chủ", "trouble": "Không xem được trang này?", "shard": "Phân mảnh lưu trữ", "next": "Phân mảnh tiếp theo",
	"note": "Ghi chú vận hành", "ref": "Tham chiếu", "class": "Phân loại: Nội bộ",
	"inventory": "Bảng trạng thái dịch vụ", "col_service": "Dịch vụ", "col_owner": "Đơn vị phụ trách",
	"col_state": "Trạng thái", "col_cadence": "Chu kỳ rà soát", "col_checked": "Kiểm tra gần nhất",
}

var defaultTemplatesEN = []string{
	"The {system} service {verb} {object} {interval}.",
	"Before {action}, confirm that {system} reports {state} in {env}.",
	"{team} owns the {system} {artifact} and reviews it {interval}.",
	"If {system} returns {error}, restart the {component} and check the {artifact}.",
	"Credentials for {system} are rotated {interval} and kept in the {store}.",
	"Access to {env} requires {access} approved by {team}.",
	"During the last review, {team} found that {system} still {verb} {object} from {env}.",
	"The {component} of {system} must be {state} before {action}.",
	"A copy of the {artifact} for {system} is kept in the {store} for {team}.",
	"When {system} is {state}, {team} can begin {action} without {access}.",
}

var defaultTemplatesVI = []string{
	"Dịch vụ {system} {verb} {object} {interval}.",
	"Trước khi {action}, cần xác nhận {system} ở trạng thái {state} tại {env}.",
	"{team} quản lý {artifact} của {system} và rà soát {interval}.",
	"Nếu {system} trả về {error}, hãy khởi động lại {component} và kiểm tra {artifact}.",
	"Thông tin đăng nhập của {system} được thay đổi {interval} và lưu trong {store}.",
	"Truy cập {env} cần có {access} do {team} phê duyệt.",
	"Trong đợt rà soát gần nhất, {team} phát hiện {system} vẫn {verb} {object} từ {env}.",
	"Thành phần {component} của {system} phải ở trạng thái {state} trước khi {action}.",
	"Một bản sao {artifact} của {system} được lưu tại {store} cho {team}.",
	"Khi {system} ở trạng thái {state}, {team} có thể {action} mà không cần {access}.",
}

var lexEN = lexicon{
	systems:    []string{"billing-api", "auth-gateway", "ldap-sync", "payments-core", "report-engine", "customer-portal", "inventory-db", "mail-relay", "vpn-concentrator", "backup-agent", "ci-runner", "search-indexer", "session-cache", "audit-collector", "hr-portal", "file-share", "erp-bridge", "sso-broker", "log-shipper", "data-warehouse"},
	teams:      []string{"Platform Operations", "Infrastructure", "Security Engineering", "Data Services", "Core Systems IT", "Service Desk", "Network Operations", "Release Management", "Identity Team", "Database Administration"},
	verbs:      []string{"synchronizes", "exports", "validates", "archives", "replicates", "rotates", "reconciles", "publishes", "compresses", "indexes"},
	objects:    []string{"account records", "access logs", "configuration snapshots", "service tokens", "nightly reports", "customer exports", "schema migrations", "queue backlogs", "certificate bundles", "audit trails"},
	intervals:  []string{"every 15 minutes", "hourly", "nightly at 02:00", "weekly", "every quarter", "on each deployment", "every 90 days", "on the first Monday of the month"},
	states:     []string{"healthy", "in sync", "read-only", "degraded", "ready", "drained"},
	envs:       []string{"production", "staging", "the disaster recovery site", "the internal network", "the DMZ", "the management VLAN"},
	errors:     []string{"error 502", "a timeout", "a certificate mismatch", "an authentication failure", "replication lag", "a full disk warning"},
	components: []string{"worker pool", "connection broker", "scheduler", "sidecar proxy", "message consumer", "cache layer"},
	artifacts:  []string{"runbook", "configuration file", "deployment manifest", "access matrix", "recovery plan", "firewall rule set", "service inventory"},
	stores:     []string{"secrets vault", "shared password manager", "sealed configuration store", "operations wiki", "key management service"},
	access:     []string{"a VPN profile", "a privileged account", "a jump host session", "a change ticket", "two-person approval"},
	actions:    []string{"restarting the service", "rotating the keys", "failing over", "applying the patch", "restoring from backup", "changing the firewall rules"},
	sections:   []string{"runbooks", "incidents", "onboarding", "infrastructure", "credentials", "backups", "network", "api-reference", "change-log", "compliance"},
	slugWords:  []string{"rotation", "failover", "access", "recovery", "deploy", "migration", "audit", "gateway", "cluster", "legacy", "internal", "admin", "service", "account", "policy", "restore", "tunnel", "token", "schema", "export", "staging", "prod", "review", "checklist", "handover", "inventory", "upgrade", "hardening", "incident", "baseline"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexVI = lexicon{
	systems:    lexEN.systems,
	teams:      []string{"Phòng Vận hành Hạ tầng", "Trung tâm Công nghệ thông tin", "Phòng An toàn thông tin", "Phòng Dịch vụ Dữ liệu", "Khối Hệ thống lõi", "Bộ phận Hỗ trợ kỹ thuật", "Phòng Vận hành Mạng", "Ban Quản lý Phát hành", "Nhóm Quản lý Định danh", "Nhóm Quản trị Cơ sở dữ liệu"},
	verbs:      []string{"đồng bộ", "xuất", "kiểm tra", "lưu trữ", "sao chép", "xoay vòng", "đối soát", "công bố", "nén", "lập chỉ mục"},
	objects:    []string{"bản ghi tài khoản", "nhật ký truy cập", "bản chụp cấu hình", "mã truy cập dịch vụ", "báo cáo hằng đêm", "dữ liệu xuất của khách hàng", "kịch bản nâng cấp cơ sở dữ liệu", "hàng đợi tồn", "bộ chứng thư số", "dấu vết kiểm toán"},
	intervals:  []string{"mỗi 15 phút", "hằng giờ", "lúc 02:00 hằng đêm", "hằng tuần", "mỗi quý", "sau mỗi lần triển khai", "mỗi 90 ngày", "vào thứ Hai đầu tiên của tháng"},
	states:     []string{"hoạt động bình thường", "đã đồng bộ", "chỉ đọc", "suy giảm", "sẵn sàng", "đã ngắt tải"},
	envs:       []string{"môi trường production", "môi trường staging", "trung tâm dự phòng thảm họa", "mạng nội bộ", "vùng DMZ", "VLAN quản trị"},
	errors:     []string{"lỗi 502", "lỗi quá thời gian", "lỗi sai chứng thư", "lỗi xác thực", "độ trễ sao chép", "cảnh báo đầy đĩa"},
	components: []string{"nhóm tiến trình xử lý", "bộ môi giới kết nối", "bộ lập lịch", "proxy đi kèm", "bộ tiêu thụ thông điệp", "tầng bộ nhớ đệm"},
	artifacts:  []string{"quy trình vận hành", "tệp cấu hình", "bản mô tả triển khai", "ma trận phân quyền", "kế hoạch khôi phục", "bộ luật tường lửa", "danh mục dịch vụ"},
	stores:     []string{"kho bí mật", "trình quản lý mật khẩu dùng chung", "kho cấu hình niêm phong", "wiki vận hành", "dịch vụ quản lý khóa"},
	access:     []string{"hồ sơ VPN", "tài khoản đặc quyền", "phiên qua máy chủ trung gian", "phiếu thay đổi", "phê duyệt hai người"},
	actions:    []string{"khởi động lại dịch vụ", "xoay vòng khóa", "chuyển dự phòng", "cài bản vá", "khôi phục từ bản sao lưu", "thay đổi luật tường lửa"},
	sections:   lexEN.sections,
	slugWords:  lexEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

// --- Vertical Pack: banking --------------------------------------------------

var lexBankingEN = lexicon{
	systems:    []string{"core-banking", "napas-gateway", "swift-bridge", "citad-clearing", "card-switch", "aml-engine", "kyc-vault", "treasury-ledger", "atm-controller", "otp-broker", "fx-pricing", "credit-scoring", "hsm-proxy", "cbs-batch", "loan-origination"},
	teams:      []string{"Core Banking IT", "Card & Switching Ops", "Treasury Technology", "Payment Clearing Team", "HSM & Key Management", "AML & Compliance Engineering", "Digital Banking Ops", "Settlement & DR Team"},
	verbs:      []string{"reconciles", "clears", "settles", "signs", "audits", "batches", "archives", "rotates", "verifies", "replicates"},
	objects:    []string{"ISO 8583 switch logs", "NAPAS settlement batches", "SWIFT MT103 queues", "CITAD clearing files", "HSM key slots", "EOD general ledger snapshots", "cardholder audit trails", "AML screening alerts", "OTP delivery records", "treasury position reports"},
	intervals:  lexEN.intervals,
	states:     []string{"balanced", "in sync", "read-only", "cut-off locked", "ready for EOD", "active-passive"},
	envs:       []string{"the PCI-DSS cardholder zone", "the core banking VLAN", "the SWIFT alliance segment", "the DR clearing center", "the HSM enclave", "staging settlement"},
	errors:     []string{"ISO 8583 response 91", "HSM slot timeout", "clearing checksum mismatch", "BIC routing failure", "EOD ledger drift", "sequence gap warning"},
	components: []string{"switch router", "HSM crypto worker", "batch settlement runner", "clearing adapter", "message queue broker", "ledger journaler"},
	artifacts:  []string{"EOD settlement runbook", "HSM ceremony guide", "PCI segmentation matrix", "NAPAS reconciliation SOP", "SWIFT failover plan", "card switch inventory"},
	stores:     []string{"hardware security module vault", "dual-custody key store", "sealed compliance archive", "core ops wiki", "privileged access vault"},
	access:     []string{"dual-custody approval", "a hardware token session", "an HSM officer smartcard", "a CAB change ticket", "a privileged bastion session"},
	actions:    []string{"running end-of-day batch", "rotating ZMK/ZPK keys", "failing over the card switch", "replaying clearing files", "reconciling ledger breaks", "patching the SWIFT bridge"},
	sections:   []string{"core-banking", "clearing", "card-switch", "hsm-keys", "treasury", "aml-compliance", "eod-batch", "dr-failover", "pci-audit", "runbooks"},
	slugWords:  []string{"napas", "swift", "citad", "settlement", "clearing", "hsm", "zmk", "iso8583", "ledger", "eod", "card", "switch", "treasury", "aml", "kyc", "otp", "vault", "reconcile", "failover", "ceremony", "audit", "batch", "pci", "custody", "cutoff", "core", "atm", "fx", "credit", "bridge"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexBankingVI = lexicon{
	systems:    lexBankingEN.systems,
	teams:      []string{"Khối Ngân hàng lõi", "Phòng Vận hành Thẻ và Chuyển mạch", "Ban Thanh toán bù trừ", "Tổ Quản trị HSM và Khóa", "Phòng Công nghệ Nguồn vốn", "Phòng Tuân thủ và Phòng chống rửa tiền", "Trung tâm Ngân hàng số", "Đội Đối soát và Dự phòng thảm họa"},
	verbs:      []string{"đối soát", "thanh toán bù trừ", "quyết toán", "ký xác thực", "kiểm toán", "xử lý lô cuối ngày", "lưu trữ", "xoay vòng", "kiểm tra", "sao lưu"},
	objects:    []string{"nhật ký chuyển mạch ISO 8583", "lô quyết toán NAPAS", "hàng đợi điện SWIFT MT103", "tệp bù trừ CITAD", "khe khóa HSM", "bản chụp sổ cái cuối ngày", "dấu vết kiểm toán chủ thẻ", "cảnh báo rà soát AML", "bản ghi cấp mã OTP", "báo cáo trạng thái nguồn vốn"},
	intervals:  lexVI.intervals,
	states:     []string{"cân khớp", "đã đồng bộ", "chỉ đọc", "đã chốt cut-off", "sẵn sàng chạy EOD", "dự phòng nóng"},
	envs:       []string{"vùng dữ liệu thẻ PCI-DSS", "VLAN ngân hàng lõi", "phân vùng SWIFT", "trung tâm thanh toán dự phòng", "vùng bảo mật HSM", "môi trường đối soát kiểm thử"},
	errors:     []string{"mã phản hồi ISO 8583 91", "quá thời gian khe HSM", "sai lệch tổng kiểm tra bù trừ", "lỗi định tuyến điện BIC", "lệch số dư sổ cái EOD", "cảnh báo gián đoạn số thứ tự"},
	components: []string{"bộ định tuyến chuyển mạch", "tiến trình mật mã HSM", "bộ chạy lô cuối ngày", "bộ chuyển đổi bù trừ", "bộ môi giới hàng đợi điện", "tiến trình ghi sổ cái"},
	artifacts:  []string{"quy trình chạy lô cuối ngày", "tài liệu nghi thức tạo khóa HSM", "ma trận phân vùng PCI", "hướng dẫn đối soát NAPAS", "kế hoạch chuyển dự phòng SWIFT", "danh mục hệ thống thẻ"},
	stores:     []string{"kho mô-đun bảo mật HSM", "kho khóa hai người giám sát", "kho lưu trữ tuân thủ niêm phong", "wiki vận hành lõi", "kho quản lý tài khoản đặc quyền"},
	access:     []string{"phê duyệt hai người kiểm soát", "phiên thẻ cứng bảo mật", "thẻ thông minh quản trị HSM", "phiếu thay đổi CAB", "phiên qua máy chủ trung gian đặc quyền"},
	actions:    []string{"chạy lô khóa sổ cuối ngày", "xoay vòng khóa ZMK/ZPK", "chuyển dự phòng chuyển mạch thẻ", "chạy lại tệp bù trừ", "xử lý lệch đối soát sổ cái", "cập nhật bản vá cầu nối SWIFT"},
	sections:   lexBankingEN.sections,
	slugWords:  lexBankingEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

// --- Vertical Pack: government -----------------------------------------------

var lexGovEN = lexicon{
	systems:    []string{"citizen-portal", "egov-axis", "vneid-broker", "document-registry", "pki-ca-bridge", "tax-exchange", "land-cadastre", "civil-archive", "public-service-bus", "interagency-gateway", "dossier-workflow", "seal-verifier"},
	teams:      []string{"Digital Transformation Center", "Public Service Infrastructure", "Specialized PKI Operations", "Inter-Agency Data Division", "Information Security Bureau", "Electronic Archive Administration", "Network Operations Center"},
	verbs:      []string{"exchanges", "verifies", "registers", "seals", "archives", "synchronizes", "indexes", "dispatches", "audits", "reconciles"},
	objects:    []string{"administrative dossiers", "inter-agency directives", "digital signature certificates", "citizen verification logs", "one-stop service records", "cadastre extracts", "public archive manifests", "PKI revocation lists", "tax synchronization batches", "regulatory audit logs"},
	intervals:  lexEN.intervals,
	states:     []string{"compliant", "synchronized", "read-only", "under inspection", "ready", "sealed"},
	envs:       []string{"the dedicated data network", "the public service DMZ", "the archival enclave", "the provincial gateway", "the PKI signing zone", "staging verification"},
	errors:     []string{"certificate chain mismatch", "timestamp authority timeout", "inter-agency bus error 502", "schema validation failure", "CRL refresh lag", "archive quota warning"},
	components: []string{"document bus adapter", "PKI verifier daemon", "dossier queue worker", "directory sync agent", "gateway proxy", "archive indexer"},
	artifacts:  []string{"interconnection protocol", "PKI rotation procedure", "information security baseline", "dossier retention schedule", "incident response handbook", "network zoning matrix"},
	stores:     []string{"specialized CA vault", "sealed electronic archive", "central configuration registry", "operations repository", "key custody store"},
	access:     []string{"a specialized digital token", "dedicated VPN access", "written bureau approval", "an operator certificate", "dual-officer sign-off"},
	actions:    []string{"renewing signing certificates", "synchronizing agency directories", "failing over the service bus", "sealing quarterly archives", "patching the public gateway", "auditing access controls"},
	sections:   []string{"service-bus", "pki-ca", "dossiers", "interagency", "archives", "compliance", "network", "incidents", "baselines", "handover"},
	slugWords:  []string{"egov", "dossier", "pki", "signature", "axis", "citizen", "registry", "cadastre", "archive", "interagency", "certificate", "crl", "seal", "gateway", "directive", "audit", "compliance", "retention", "one-stop", "vneid", "tax", "bureau", "sync", "baseline", "failover", "token", "zoning", "workflow", "dispatch", "verify"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexGovVI = lexicon{
	systems:    lexGovEN.systems,
	teams:      []string{"Trung tâm Chuyển đổi số", "Phòng Hạ tầng Dịch vụ công", "Ban Vận hành Chứng thư số chuyên dùng", "Phòng Trục liên thông dữ liệu", "Phòng An toàn thông tin", "Tổ Quản trị Kho lưu trữ điện tử", "Trung tâm Giám sát Điều hành mạng"},
	verbs:      []string{"liên thông", "xác thực", "đăng ký", "đóng dấu thời gian", "lưu trữ", "đồng bộ", "lập chỉ mục", "phát hành", "kiểm toán", "đối chiếu"},
	objects:    []string{"hồ sơ thủ tục hành chính", "văn bản trên trục liên thông", "chứng thư chữ ký số chuyên dùng", "nhật ký xác thực định danh", "bản ghi một cửa điện tử", "trích lục địa chính", "bảng kê kho lưu trữ điện tử", "danh sách thu hồi CRL", "lô đồng bộ dữ liệu thuế", "nhật ký kiểm tra an toàn thông tin"},
	intervals:  lexVI.intervals,
	states:     []string{"đạt chuẩn", "đã đồng bộ", "chỉ đọc", "đang kiểm tra", "sẵn sàng", "đã niêm phong"},
	envs:       []string{"mạng truyền số liệu chuyên dùng", "vùng DMZ dịch vụ công", "phân vùng lưu trữ điện tử", "cổng liên thông cấp tỉnh", "vùng ký số chuyên dùng", "môi trường kiểm thử tích hợp"},
	errors:     []string{"lỗi chuỗi chứng thư số", "quá thời gian máy chủ dấu thời gian", "lỗi 502 trục liên thông", "lỗi kiểm tra lược đồ dữ liệu", "độ trễ cập nhật CRL", "cảnh báo hạn mức kho lưu trữ"},
	components: []string{"bộ kết nối trục văn bản", "tiến trình xác thực PKI", "bộ xử lý hàng đợi hồ sơ", "tác nhân đồng bộ danh mục", "proxy cổng dịch vụ", "bộ lập chỉ mục lưu trữ"},
	artifacts:  []string{"quy chế liên thông dữ liệu", "quy trình xoay vòng khóa PKI", "tiêu chuẩn an toàn thông tin cấp độ", "lịch lưu trữ hồ sơ điện tử", "sổ tay ứng cứu sự cố", "ma trận phân vùng mạng"},
	stores:     []string{"kho chứng thư số chuyên dùng", "kho lưu trữ điện tử niêm phong", "hệ thống quản lý cấu hình tập trung", "kho tài liệu vận hành", "kho quản lý khóa"},
	access:     []string{"thiết bị USB Token chuyên dùng", "kênh VPN mạng chuyên dùng", "văn bản phê duyệt lãnh đạo", "chứng thư số cán bộ vận hành", "xác nhận hai cán bộ phụ trách"},
	actions:    []string{"gia hạn chứng thư ký số", "đồng bộ danh mục dùng chung", "chuyển dự phòng trục dịch vụ", "niêm phong lưu trữ theo quý", "cập nhật bản vá cổng dịch vụ công", "rà soát phân quyền truy cập"},
	sections:   lexGovEN.sections,
	slugWords:  lexGovEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

// --- Vertical Pack: ecommerce ------------------------------------------------

var lexEcomEN = lexicon{
	systems:    []string{"checkout-api", "cart-service", "vnpay-webhook", "momo-connector", "inventory-sync", "fulfillment-hub", "promo-engine", "order-ledger", "warehouse-wms", "shipping-broker", "catalog-search", "flash-sale-cache", "loyalty-points", "refund-worker"},
	teams:      []string{"Checkout Engineering", "Payments & Reconciliation", "Marketplace Platform", "Fulfillment Tech", "Search & Catalog", "Site Reliability", "Order Fraud Prevention", "Warehouse Systems"},
	verbs:      []string{"reconciles", "reserves", "dispatches", "indexes", "settles", "validates", "syncs", "flushes", "batches", "exports"},
	objects:    []string{"checkout sessions", "payment webhook callbacks", "multi-warehouse stock counts", "shipping waybills", "refund ledgers", "voucher redemptions", "merchant payouts", "order state transitions", "flash-sale inventory locks", "fraud scoring events"},
	intervals:  lexEN.intervals,
	states:     []string{"healthy", "in sync", "warmed", "throttled", "ready for peak", "drained"},
	envs:       []string{"production storefront", "checkout PCI zone", "fulfillment staging", "peak-traffic DR cluster", "payment callback DMZ", "warehouse edge VLAN"},
	errors:     []string{"webhook HMAC mismatch", "stock reservation lock timeout", "carrier API 502", "cart cache eviction spike", "duplicate order idempotency hit", "payout batch lag"},
	components: []string{"checkout worker pool", "inventory lock manager", "webhook consumer", "Redis cart shard", "search ranker", "waybill generator"},
	artifacts:  []string{"flash-sale readiness checklist", "payment gateway SOP", "warehouse sync runbook", "refund reconciliation guide", "CDN failover plan", "API webhook inventory"},
	stores:     []string{"merchant secrets vault", "payment key store", "sealed config bucket", "SRE playbook wiki", "key rotation service"},
	access:     []string{"a production VPN profile", "merchant ops approval", "an on-call bastion session", "a release ticket", "two-engineer sign-off"},
	actions:    []string{"warming the flash-sale cache", "rotating webhook signing secrets", "replaying failed callbacks", "rebalancing warehouse stock", "draining checkout workers", "failing over the catalog index"},
	sections:   []string{"checkout", "payments", "inventory", "fulfillment", "promotions", "shipping", "webhooks", "flash-sale", "reconciliation", "runbooks"},
	slugWords:  []string{"checkout", "cart", "vnpay", "momo", "webhook", "inventory", "wms", "fulfillment", "waybill", "promo", "voucher", "refund", "payout", "merchant", "catalog", "flash-sale", "loyalty", "order", "sku", "stock", "carrier", "fraud", "idempotency", "cache", "shard", "peak", "sync", "ledger", "hmac", "callback"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexEcomVI = lexicon{
	systems:    lexEcomEN.systems,
	teams:      []string{"Nhóm Kỹ thuật Thanh toán", "Phòng Đối soát Cổng thanh toán", "Đội Nền tảng Thương mại", "Phòng Hệ thống Kho vận", "Nhóm Tìm kiếm và Danh mục", "Đội Vận hành Độ tin cậy SRE", "Nhóm Chống gian lận đơn hàng", "Phòng Công nghệ Nhà kho"},
	verbs:      []string{"đối soát", "giữ chỗ", "điều phối", "lập chỉ mục", "quyết toán", "xác thực", "đồng bộ", "xả đệm", "gom lô", "xuất"},
	objects:    []string{"phiên thanh toán giỏ hàng", "tín hiệu webhook cổng thanh toán", "tồn kho đa kênh", "vận đơn giao nhận", "sổ cái giao dịch hoàn tiền", "lượt áp dụng mã khuyến mãi", "lô chi trả đối tác bán hàng", "trạng thái chuyển đổi đơn hàng", "khóa tồn kho flash-sale", "sự kiện chấm điểm gian lận"},
	intervals:  lexVI.intervals,
	states:     []string{"ổn định", "đã đồng bộ", "đã làm nóng đệm", "đang giới hạn tải", "sẵn sàng cao điểm", "đã rút kết nối"},
	envs:       []string{"hệ thống bán hàng production", "vùng thanh toán PCI", "môi trường kiểm thử kho vận", "cụm dự phòng mùa cao điểm", "vùng DMZ nhận callback", "VLAN thiết bị nhà kho"},
	errors:     []string{"sai chữ ký HMAC webhook", "quá thời gian khóa giữ tồn kho", "lỗi 502 API đơn vị vận chuyển", "tăng đột biến xả bộ đệm giỏ hàng", "trùng khóa idempotency đơn hàng", "trễ lô đối soát chi trả"},
	components: []string{"nhóm worker thanh toán", "bộ quản lý khóa tồn kho", "bộ nhận thông điệp webhook", "phân mảnh Redis giỏ hàng", "bộ xếp hạng tìm kiếm", "bộ sinh mã vận đơn"},
	artifacts:  []string{"danh mục kiểm tra cao điểm flash-sale", "quy trình tích hợp cổng thanh toán", "hướng dẫn đồng bộ nhà kho", "quy trình đối soát hoàn tiền", "kế hoạch chuyển dự phòng CDN", "danh mục khóa API webhook"},
	stores:     []string{"kho bí mật đối tác thanh toán", "kho quản lý khóa tích hợp", "kho cấu hình niêm phong", "wiki vận hành SRE", "dịch vụ xoay vòng khóa"},
	access:     []string{"hồ sơ VPN vận hành", "phê duyệt khối thanh toán", "phiên máy chủ trung gian trực chiến", "phiếu phát hành", "xác nhận hai kỹ sư"},
	actions:    []string{"làm nóng bộ đệm flash-sale", "xoay vòng khóa ký webhook", "chạy lại các callback lỗi", "cân bằng tồn kho giữa các kho", "ngắt tải tiến trình thanh toán", "chuyển dự phòng chỉ mục sản phẩm"},
	sections:   lexEcomEN.sections,
	slugWords:  lexEcomEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

// --- Vertical Pack: enterprise -----------------------------------------------

var lexEntEN = lexicon{
	systems:    []string{"sap-erp-bridge", "ad-federation", "workday-sync", "sharepoint-archive", "citrix-broker", "procurement-portal", "mes-plant-gw", "bi-warehouse", "dlp-gateway", "siem-forwarder", "mdm-controller", "sso-idp", "expense-engine"},
	teams:      []string{"Enterprise ERP Team", "Identity & Active Directory", "Corporate Infrastructure", "Supply Chain IT", "SOC & Telemetry", "Digital Workplace Engineering", "Finance Systems", "Global Network Ops"},
	verbs:      []string{"replicates", "federates", "reconciles", "archives", "forwards", "enforces", "provisions", "exports", "rotates", "audits"},
	objects:    []string{"ERP journal postings", "Active Directory group policies", "HR provisioning feeds", "procurement approval workflows", "plant telemetry batches", "executive BI cubes", "DLP policy alerts", "SIEM correlation logs", "MDM compliance profiles", "SAML assertion certificates"},
	intervals:  lexEN.intervals,
	states:     []string{"healthy", "replicated", "read-only", "compliant", "ready", "in maintenance"},
	envs:       []string{"the corporate AD forest", "the SAP production cluster", "the plant OT bridge", "the enterprise DMZ", "the regional DR site", "the management enclave"},
	errors:     []string{"Kerberos ticket skew", "SAP RFC timeout", "LDAP bind failure", "SAML metadata expiry", "SIEM queue backpressure", "DLP connector lag"},
	components: []string{"RFC connection pool", "AD sync service", "SAML identity broker", "log forwarder daemon", "ETL pipeline runner", "policy controller"},
	artifacts:  []string{"ERP cutover runbook", "AD forest recovery guide", "SAML federation matrix", "SOC escalation playbook", "supply chain DR plan", "endpoint compliance baseline"},
	stores:     []string{"enterprise PAM vault", "central secret manager", "sealed IT governance share", "corporate ops wiki", "hardware KMS"},
	access:     []string{"a PAM checkout session", "corporate VPN with MFA", "ITIL change approval", "a jump host ticket", "managerial sign-off"},
	actions:    []string{"rotating SAML signing keys", "running ERP transport imports", "patching domain controllers", "rebuilding BI extracts", "updating DLP rules", "failing over the Citrix farm"},
	sections:   []string{"erp-sap", "identity-ad", "workplace", "supply-chain", "telemetry-soc", "finance", "governance", "dr-plans", "federation", "runbooks"},
	slugWords:  []string{"sap", "erp", "kerberos", "ldap", "saml", "adfs", "citrix", "workday", "sharepoint", "procurement", "mes", "dlp", "siem", "mdm", "pam", "itil", "cutover", "forest", "federation", "transport", "ledger", "warehouse", "telemetry", "compliance", "workplace", "provisioning", "enclave", "policy", "baseline", "handover"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexEntVI = lexicon{
	systems:    lexEntEN.systems,
	teams:      []string{"Phòng Hệ thống ERP", "Nhóm Quản trị Định danh và AD", "Phòng Hạ tầng Doanh nghiệp", "Ban Công nghệ Chuỗi cung ứng", "Trung tâm Giám sát An toàn mạng SOC", "Nhóm Kỹ thuật Không gian làm việc số", "Phòng Hệ thống Tài chính", "Trung tâm Vận hành Mạng toàn doanh nghiệp"},
	verbs:      []string{"sao chép", "liên kết định danh", "đối soát", "lưu trữ", "chuyển tiếp", "áp dụng", "cấp phát", "xuất", "xoay vòng", "kiểm toán"},
	objects:    []string{"bút toán kế toán tổng hợp ERP", "chính sách nhóm miền Active Directory", "luồng đồng bộ nhân sự", "quy trình phê duyệt mua sắm", "lô dữ liệu nhà máy", "khối báo cáo quản trị BI", "cảnh báo chính sách DLP", "nhật ký tương quan SIEM", "hồ sơ tuân thủ thiết bị MDM", "chứng thư ký xác thực SAML"},
	intervals:  lexVI.intervals,
	states:     []string{"ổn định", "đã sao chép", "chỉ đọc", "đạt chuẩn tuân thủ", "sẵn sàng", "đang bảo trì"},
	envs:       []string{"miền Active Directory nội bộ", "cụm SAP production", "cầu nối dữ liệu nhà máy", "vùng DMZ doanh nghiệp", "trung tâm dự phòng khu vực", "vùng quản trị tập trung"},
	errors:     []string{"lệch đồng hồ vé Kerberos", "quá thời gian kết nối SAP RFC", "lỗi xác thực LDAP", "hết hạn siêu dữ liệu SAML", "tắc nghẽn hàng đợi SIEM", "độ trễ kết nối DLP"},
	components: []string{"nhóm kết nối RFC", "dịch vụ đồng bộ AD", "bộ môi giới định danh SAML", "tiến trình chuyển tiếp nhật ký", "bộ chạy luồng ETL", "bộ điều khiển chính sách"},
	artifacts:  []string{"quy trình chuyển đổi ERP", "hướng dẫn khôi phục miền AD", "ma trận liên kết SAML", "sổ tay xử lý cảnh báo SOC", "kế hoạch dự phòng chuỗi cung ứng", "chuẩn tuân thủ thiết bị đầu cuối"},
	stores:     []string{"kho đặc quyền PAM doanh nghiệp", "hệ thống quản lý bí mật tập trung", "thư mục quản trị CNTT niêm phong", "wiki vận hành nội bộ", "hệ thống quản lý khóa phần cứng"},
	access:     []string{"phiên mượn quyền PAM", "VPN doanh nghiệp kèm MFA", "phiếu thay đổi ITIL đã duyệt", "phiên máy chủ trung gian", "phê duyệt cấp quản lý"},
	actions:    []string{"xoay vòng khóa ký SAML", "nhập gói vận chuyển ERP", "vá lỗi máy chủ miền", "tạo lại dữ liệu báo cáo BI", "cập nhật bộ luật DLP", "chuyển dự phòng cụm Citrix"},
	sections:   lexEntEN.sections,
	slugWords:  lexEntEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

// --- Vertical Pack: maritime -------------------------------------------------

var lexMaritimeEN = lexicon{
	systems:    []string{"coastal-portal-gw", "vessel-registry-sync", "ais-archive-node", "weather-bulletin-api", "port-clearance-hub", "conformance-desk", "nautical-notice-cms", "fleet-billing-svc", "satcom-provisioner", "station-inventory-db", "hydro-chart-mirror", "shore-relay-broker"},
	teams:      []string{"Maritime IT Operations", "Coastal Network Engineering", "Vessel Registry Support", "Nautical Information Desk", "Marine Telemetry Ops", "Port Integration Team", "Customer Billing Systems", "Shore Infrastructure Group"},
	verbs:      []string{"synchronizes", "validates", "archives", "publishes", "reconciles", "forwards", "batches", "indexes", "rotates", "verifies"},
	objects:    []string{"vessel administrative records", "coastal weather bulletins", "port call manifests", "conformance test dossiers", "AIS historical track digests", "maritime safety notices", "fleet subscription renewals", "hydrographic chart updates", "coastal station telemetry summaries", "shore-to-ship billing batches"},
	intervals:  lexEN.intervals,
	states:     []string{"nominal", "synchronized", "read-only", "queued", "verified", "in scheduled maintenance"},
	envs:       []string{"the coastal IT DMZ", "the shore archive cluster", "the maritime portal staging pool", "the regional mirror site", "the customer service enclave", "the administrative reporting zone"},
	errors:     []string{"AIS feed parser drift", "vessel registry sync timeout", "weather bulletin cache miss", "conformance PDF render delay", "archive partition rollover", "portal session store lag"},
	components: []string{"track ingest parser", "bulletin publisher worker", "registry lookup cache", "dossier export queue", "billing ledger sync", "chart tile mirror"},
	artifacts:  []string{"maritime portal cutover runbook", "vessel dossier archive guide", "coastal bulletin schedule", "AIS history retention note", "ASP conformance checklist", "shore IT disaster recovery plan"},
	stores:     []string{"shore IT secret store", "maritime portal configuration vault", "sealed administrative repository", "operations engineering wiki", "central certificate store"},
	access:     []string{"the administrative VPN", "dual-operator change ticket", "shore operations jump host", "engineering maintenance window", "department head sign-off"},
	actions:    []string{"rebuilding historical track indexes", "rotating portal API signing keys", "flushing weather bulletin caches", "exporting monthly conformance reports", "rebalancing coastal mirror nodes", "verifying archive checksums"},
	sections:   []string{"vessel-ops", "coastal-it", "bulletins", "conformance", "ais-archive", "port-services", "charts", "billing", "dr-plans", "runbooks"},
	slugWords:  []string{"vessel", "coastal", "ais", "bulletin", "port", "conformance", "maritime", "chart", "dossier", "registry", "manifest", "archive", "shore", "relay", "fleet", "station", "nautical", "hydro", "voyage", "berth", "harbor", "clearance", "schedule", "mirror", "index", "ledger", "notice", "track", "report", "handover"},
	templates:  defaultTemplatesEN,
	labels:     labelsEN,
}

var lexMaritimeVI = lexicon{
	systems:    lexMaritimeEN.systems,
	teams:      []string{"Phòng Công nghệ Thông tin Hàng hải", "Nhóm Kỹ thuật Mạng Duyên hải", "Bộ phận Hồ sơ Tàu biển", "Tổ Thông tin Hàng hải", "Nhóm Dữ liệu Hành trình", "Phòng Tích hợp Cảng vụ", "Nhóm Hệ thống Cước dịch vụ", "Phòng Hạ tầng Trung tâm Bờ"},
	verbs:      []string{"đồng bộ", "kiểm tra hợp lệ", "lưu trữ", "phát hành", "đối soát", "chuyển tiếp", "gom lô", "lập chỉ mục", "xoay vòng", "xác thực"},
	objects:    []string{"hồ sơ hành chính tàu biển", "bản tin thời tiết biển định kỳ", "danh mục khai báo cảng vụ", "hồ sơ thử phù hợp thiết bị", "bản tổng hợp dữ liệu lịch sử AIS", "thông báo an toàn hàng hải", "hồ sơ gia hạn dịch vụ đội tàu", "gói cập nhật hải đồ điện tử", "báo cáo vận hành trạm bờ", "lô đối soát cước dịch vụ khách hàng"},
	intervals:  lexVI.intervals,
	states:     []string{"ổn định", "đã đồng bộ", "chỉ đọc", "đang xếp hàng", "đã xác thực", "đang bảo trì định kỳ"},
	envs:       []string{"vùng DMZ CNTT duyên hải", "cụm lưu trữ trung tâm bờ", "môi trường thử nghiệm cổng thông tin", "điểm dự phòng khu vực", "phân vùng dịch vụ khách hàng", "vùng tổng hợp báo cáo hành chính"},
	errors:     []string{"lệch bộ phân tích bản tin AIS", "quá thời gian đồng bộ danh mục tàu", "trượt bộ đệm bản tin thời tiết", "chậm xuất hồ sơ thử phù hợp", "chuyển phân vùng lưu trữ lịch sử", "độ trễ kho phiên cổng web"},
	components: []string{"bộ phân tích dữ liệu lịch sử", "tiến trình phát hành bản tin", "bộ đệm tra cứu đăng ký tàu", "hàng đợi xuất hồ sơ", "dịch vụ đối soát cước", "máy chủ bản sao hải đồ"},
	artifacts:  []string{"quy trình chuyển đổi cổng thông tin hàng hải", "hướng dẫn lưu trữ hồ sơ tàu", "lịch phát hành bản tin duyên hải", "quy định lưu giữ dữ liệu AIS", "danh mục kiểm tra thử phù hợp", "kế hoạch dự phòng hạ tầng CNTT bờ"},
	stores:     []string{"kho cấu hình CNTT bờ", "kho khóa cổng thông tin hàng hải", "thư mục lưu trữ hành chính niêm phong", "wiki kỹ thuật vận hành", "kho chứng thư nội bộ"},
	access:     []string{"VPN quản trị nội bộ", "phiếu thay đổi có hai chữ ký", "máy chủ trung gian vận hành bờ", "khung giờ bảo trì đã duyệt", "xác nhận trưởng phòng kỹ thuật"},
	actions:    []string{"tạo lại chỉ mục dữ liệu lịch sử", "xoay vòng khóa ký API cổng web", "làm mới bộ đệm bản tin thời tiết", "xuất báo cáo thử phù hợp định kỳ", "cân bằng tải nút bản sao", "kiểm tra mã băm kho lưu trữ"},
	sections:   lexMaritimeEN.sections,
	slugWords:  lexMaritimeEN.slugWords,
	templates:  defaultTemplatesVI,
	labels:     labelsVI,
}

func lexFor(locale, verticalPack string) *lexicon {
	vi := locale == "vi"
	switch verticalPack {
	case "banking":
		if vi {
			return &lexBankingVI
		}
		return &lexBankingEN
	case "government":
		if vi {
			return &lexGovVI
		}
		return &lexGovEN
	case "ecommerce":
		if vi {
			return &lexEcomVI
		}
		return &lexEcomEN
	case "enterprise":
		if vi {
			return &lexEntVI
		}
		return &lexEntEN
	case "maritime":
		if vi {
			return &lexMaritimeVI
		}
		return &lexMaritimeEN
	default:
		if vi {
			return &lexVI
		}
		return &lexEN
	}
}
