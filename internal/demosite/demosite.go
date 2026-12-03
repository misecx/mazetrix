// Package demosite is a small ordinary website. It stands in for the real
// site in demos and tests, so the gateway has something genuine to protect.
package demosite

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type product struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Price int    `json:"price_vnd"`
	Blurb string `json:"blurb"`
}

var products = []product{
	{1, "Gói Lưu trữ Doanh nghiệp 1TB", 1490000, "Lưu trữ đám mây có mã hóa, sao lưu hằng ngày."},
	{2, "Dịch vụ Email Tên miền", 590000, "Hộp thư theo tên miền riêng, chống thư rác."},
	{3, "Máy chủ ảo VPS-4", 890000, "4 vCPU, 8 GB RAM, ổ SSD 160 GB."},
	{4, "Chứng thư SSL Mở rộng", 2400000, "Xác thực tổ chức, cấp trong 3 ngày."},
	{5, "Tường lửa Ứng dụng Web", 3200000, "Chặn tấn công phổ biến vào ứng dụng web."},
	{6, "Gói Giám sát 24/7", 4500000, "Theo dõi hệ thống và cảnh báo liên tục."},
	{7, "Sao lưu Cơ sở dữ liệu", 990000, "Sao lưu tự động, khôi phục theo thời điểm."},
	{8, "Tư vấn Chuyển đổi số", 12000000, "Khảo sát và lập lộ trình trong 4 tuần."},
}

func page(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", "demo-site/1.0")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s - Công ty Sao Việt</title>
<link rel="stylesheet" href="/static/site.css"></head>
<body><header><a href="/">Sao Việt</a><nav><a href="/products">Sản phẩm</a> <a href="/about">Giới thiệu</a> <a href="/contact">Liên hệ</a> <a href="/account">Tài khoản</a></nav></header>
<main id="content"><h1>%s</h1>
%s
</main><footer>&copy; 2026 Công ty Sao Việt</footer></body></html>
`, html.EscapeString(title), html.EscapeString(title), body)
}

// Handler returns the demo website.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString("<p>Giải pháp hạ tầng số cho doanh nghiệp vừa và nhỏ.</p><ul>")
		for _, p := range products[:4] {
			fmt.Fprintf(&b, `<li><a href="/products/%d">%s</a></li>`, p.ID, html.EscapeString(p.Name))
		}
		b.WriteString(`</ul><p><a href="/products">Xem tất cả sản phẩm</a></p>`)
		page(w, 200, "Trang chủ", b.String())
	})
	mux.HandleFunc("/products", func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString(`<form action="/search"><input name="q" placeholder="Tìm sản phẩm"><button>Tìm</button></form><ul>`)
		for _, p := range products {
			fmt.Fprintf(&b, `<li><a href="/products/%d">%s</a> - %d đ</li>`, p.ID, html.EscapeString(p.Name), p.Price)
		}
		b.WriteString("</ul>")
		page(w, 200, "Sản phẩm", b.String())
	})
	mux.HandleFunc("/products/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		for _, p := range products {
			if p.ID == id {
				page(w, 200, p.Name, fmt.Sprintf(`<p>%s</p><p><b>%d đ</b> mỗi năm</p><p><a href="/contact">Yêu cầu báo giá</a> &middot; <a href="/products">Quay lại</a></p>`, html.EscapeString(p.Blurb), p.Price))
				return
			}
		}
		page(w, 404, "Không tìm thấy", "<p>Sản phẩm không tồn tại.</p>")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := strings.ToLower(r.URL.Query().Get("q"))
		var b strings.Builder
		fmt.Fprintf(&b, "<p>Kết quả cho: <i>%s</i></p><ul>", html.EscapeString(q))
		for _, p := range products {
			if q != "" && strings.Contains(strings.ToLower(p.Name), q) {
				fmt.Fprintf(&b, `<li><a href="/products/%d">%s</a></li>`, p.ID, html.EscapeString(p.Name))
			}
		}
		b.WriteString("</ul>")
		page(w, 200, "Tìm kiếm", b.String())
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		page(w, 200, "Giới thiệu", "<p>Sao Việt cung cấp dịch vụ hạ tầng số từ năm 2012, phục vụ hơn 3.000 doanh nghiệp.</p>")
	})
	mux.HandleFunc("/contact", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			page(w, 200, "Liên hệ", "<p>Cảm ơn bạn. Chúng tôi sẽ phản hồi trong một ngày làm việc.</p>")
			return
		}
		page(w, 200, "Liên hệ", `<form method="post"><label>Họ tên <input name="name"></label><br><label>Email <input name="email"></label><br><label>Nội dung <textarea name="message"></textarea></label><br><button>Gửi</button></form>`)
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		msg := ""
		if r.Method == http.MethodPost {
			msg = `<p style="color:#b3261e">Sai tên đăng nhập hoặc mật khẩu.</p>`
		}
		page(w, 200, "Tài khoản", msg+`<form method="post"><label>Tên đăng nhập <input name="username"></label><br><label>Mật khẩu <input name="password" type="password"></label><br><button>Đăng nhập</button></form>`)
	})
	mux.HandleFunc("/api/products", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("/static/site.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		fmt.Fprint(w, "body{font:16px/1.6 system-ui,sans-serif;margin:0;color:#1d2733}header{display:flex;gap:24px;align-items:center;padding:14px 24px;background:#0b4a8f}header a{color:#fff;text-decoration:none;margin-right:14px}main{max-width:820px;margin:24px auto;padding:0 24px}footer{max-width:820px;margin:32px auto;padding:0 24px;color:#5b6875;font-size:13px}input,textarea{margin:4px 0 10px;padding:6px}")
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /account\n")
	})
	// A long article, like a real news or documentation page (~120 KB).
	mux.HandleFunc("/news/{slug}", func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		for i := 0; i < 400; i++ {
			fmt.Fprintf(&b, "<p>Đoạn %d. Sao Việt tiếp tục mở rộng hạ tầng trung tâm dữ liệu, nâng cấp đường truyền và bổ sung dịch vụ bảo mật cho khách hàng doanh nghiệp trên toàn quốc.</p>\n", i+1)
		}
		page(w, 200, "Tin tức: "+r.PathValue("slug"), b.String())
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok\n") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		page(w, 404, "Không tìm thấy", "<p>Trang bạn tìm không tồn tại.</p>")
	})
	return gzipped(mux)
}

// gzipped compresses answers for clients that accept it, as real web
// servers do. Measurements through the gateway then reflect real sites.
func gzipped(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		gz := gzip.NewWriter(w)
		defer gz.Close()
		h.ServeHTTP(gzipWriter{ResponseWriter: w, w: gz}, r)
	})
}

type gzipWriter struct {
	http.ResponseWriter
	w io.Writer
}

func (g gzipWriter) Write(b []byte) (int, error) { return g.w.Write(b) }
