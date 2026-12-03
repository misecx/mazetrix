"use strict";
(function () {
  const names = {
    1: ["Vòng 1: hệ thống công khai", "Website, API và dịch vụ công khai sau cổng Mê Trận"],
    2: ["Vòng 2: biên mạng", "Dịch vụ mồi và tên miền mồi ở rìa mạng"],
    3: ["Vòng 3: mạng nội bộ", "Tệp mồi, tài khoản mồi và máy chủ ảo bên trong"]
  };
  const fmtTime = (s) => (s ? new Date(s).toLocaleTimeString("vi-VN") : "");
  const fmtDateTime = (s) => (s ? new Date(s).toLocaleString("vi-VN") : "");

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderRows(id, list, cols, buildRow) {
    const tbody = document.getElementById(id);
    if (!tbody) return;
    tbody.replaceChildren();
    if (!list || list.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty", "Chưa có gì.");
      td.colSpan = cols;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const item of list) {
      tbody.appendChild(buildRow(item));
    }
  }

  async function load() {
    let r;
    try {
      r = await fetch("/api/rings", { credentials: "same-origin" });
    } catch (_e) {
      return;
    }
    const sub = document.getElementById("sub");
    if (!r.ok) {
      if (sub) sub.textContent = "Chưa đăng nhập: vui lòng đăng nhập tại / hoặc gửi header Authorization: Bearer.";
      return;
    }
    const o = await r.json();
    if (sub) sub.textContent = "Trung tâm " + (o.hub || "") + ", chạy từ " + fmtDateTime(o.started);

    const ringsEl = document.getElementById("rings");
    if (ringsEl) {
      ringsEl.replaceChildren();
      for (const g of o.rings || []) {
        const card = el("div", "ring");
        const meta = names[g.ring] || ["Vòng " + g.ring, ""];
        card.appendChild(el("h3", "", meta[0]));
        card.appendChild(el("p", "", meta[1]));
        const dl = el("dl");
        const stats = [
          ["Sự kiện", g.events],
          ["Địa chỉ đã thấy", g.addresses],
          ["Lần chuyển vào thế giới ảo", g.moved_to_virtual_world],
          ["Lần dùng bí mật giả", g.honeytoken_uses]
        ];
        for (const [k, v] of stats) {
          dl.appendChild(el("dt", "", k));
          dl.appendChild(el("dd", "", v ?? 0));
        }
        card.appendChild(dl);
        const sigRow = el("p", "sigrow");
        const top = Object.entries(g.signals || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
        if (top.length === 0) {
          sigRow.textContent = "Chưa có tín hiệu.";
        } else {
          for (const [k, v] of top) {
            sigRow.appendChild(el("span", "chip", k + " " + v));
          }
        }
        card.appendChild(sigRow);
        ringsEl.appendChild(card);
      }
    }

    renderRows("alerts", o.alerts || [], 7, (a) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", fmtTime(a.time)));
      const sevTd = el("td");
      const sevClass = a.severity === "high" ? "high" : "medium";
      sevTd.appendChild(el("span", "tag " + sevClass, a.severity === "high" ? "cao" : "vừa"));
      tr.appendChild(sevTd);
      tr.appendChild(el("td", "", a.ring));
      tr.appendChild(el("td", "", a.sensor || ""));
      tr.appendChild(el("td", "", a.kind || ""));
      tr.appendChild(el("td", "", a.ip || ""));
      const detailTd = el("td", "wide", a.detail || "");
      if (a.placement) {
        detailTd.appendChild(el("br"));
        detailTd.appendChild(el("b", "", "Mồi đặt tại: " + a.placement));
      }
      tr.appendChild(detailTd);
      return tr;
    });

    const rc = (o.alert_receivers || []).join(", ");
    const alertNote = document.getElementById("alertnote");
    if (alertNote) {
      alertNote.textContent =
        (rc ? "Nơi nhận: " + rc + ". " : "Chưa cấu hình nơi nhận cảnh báo (control.alert_webhook, control.alert_syslog). ") +
        "Đã gửi " + (o.alerts_sent || 0) +
        ", gộp vì trùng lặp " + (o.alerts_muted || 0) +
        ", lỗi " + (o.alerts_failed || 0) +
        ". Tệp mồi đã đăng ký: " + (o.placements || 0) +
        ". Tài khoản mồi: " + ((o.decoy_accounts || []).length) + ".";
    }

    renderRows("sensors", o.sensors || [], 7, (s) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", s.name || ""));
      tr.appendChild(el("td", "", s.ring));
      tr.appendChild(el("td", "", s.mode || ""));
      const stTd = el("td");
      stTd.appendChild(el("span", "tag " + (s.online ? "on" : "off"), s.online ? "đang chạy" : "mất liên lạc"));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", fmtTime(s.last_seen)));
      tr.appendChild(el("td", "num", s.events ?? 0));
      tr.appendChild(el("td", "num", s.caught_addresses ?? 0));
      return tr;
    });

    renderRows("rep", Object.entries(o.reputation || {}).sort(), 2, ([ip, u]) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", ip));
      tr.appendChild(el("td", "", fmtDateTime(u)));
      return tr;
    });

    renderRows("events", o.events || [], 6, (e) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", fmtTime(e.time)));
      tr.appendChild(el("td", "", e.ring));
      tr.appendChild(el("td", "", e.sensor || ""));
      tr.appendChild(el("td", "", e.signal || e.type || ""));
      tr.appendChild(el("td", "", e.ip || ""));
      tr.appendChild(el("td", "wide", e.detail || ""));
      return tr;
    });
  }

  load();
  setInterval(load, 3000);
})();
