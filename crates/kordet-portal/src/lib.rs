//! **Kordet Self-Hostable Receiver Portal (`kordet-portal`)**
//!
//! Generates a minimal, zero-knowledge receiver handoff page and a self-hostable Cloudflare
//! Worker script. Encryption keys stay strictly in the browser `#fragment` and are **never**
//! transmitted to the server.
//!
//! Note: Per Phase 1 & 2 scope, this crate ships **only self-hostable templates**—no hosted
//! SaaS deployment is configured here.

/// Renders a standalone HTML receiver handoff page for a transfer ID.
///
/// The client-side script reads `#k=<key>` strictly from `window.location.hash` to construct:
/// - A native `kordet://t/<id>#k=<key>` deep link button
/// - A copyable `kordet get "<full-url>"` CLI command
/// - A copyable `curl` manifest inspection fallback
pub fn render_receiver_html(transfer_id: &str, portal_base_url: &str) -> String {
    let safe_id = escape_html(transfer_id);
    let safe_base = escape_html(portal_base_url.trim_end_matches('/'));
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <title>Kordet Transfer · {safe_id}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #0E1014;
      --surface: #161920;
      --border: #262B36;
      --text: #F3F4F6;
      --muted: #9CA3AF;
      --accent: #F59E0B;
      --accent-ink: #0E1014;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: Inter, ui-sans-serif, system-ui, sans-serif;
      background: radial-gradient(circle at top, #1A1F2B, var(--bg) 55%);
      color: var(--text); padding: 24px;
    }}
    .card {{
      width: 100%; max-width: 620px; background: var(--surface);
      border: 1px solid var(--border); border-radius: 16px; padding: 28px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }}
    .badge {{
      display: inline-block; font-size: 12px; font-weight: 600;
      color: var(--accent); border: 1px solid #F59E0B55; background: #F59E0B1A;
      padding: 4px 10px; border-radius: 999px; margin-bottom: 14px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 24px; }}
    p {{ margin: 0 0 18px; color: var(--muted); line-height: 1.5; }}
    .btn {{
      display: inline-flex; align-items: center; justify-content: center;
      background: var(--accent); color: var(--accent-ink); font-weight: 700;
      border: 0; border-radius: 10px; padding: 12px 18px; cursor: pointer;
      text-decoration: none; margin-right: 10px;
    }}
    .code {{
      margin-top: 14px; background: #0B0D11; border: 1px solid var(--border);
      border-radius: 10px; padding: 12px 14px; font-family: "JetBrains Mono", monospace;
      font-size: 12px; word-break: break-all; color: #E5E7EB;
    }}
    .label {{ font-size: 12px; color: var(--muted); margin-top: 18px; display: block; }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">Zero-Knowledge · XChaCha20-Poly1305</span>
    <h1>Receive Kordet Transfer</h1>
    <p>Transfer ID: <code>{safe_id}</code>. Your decryption key stays strictly in your browser URL fragment (<code>#k=</code>) and is never sent to this server.</p>
    <div>
      <a id="open-app" class="btn" href="kordet://t/{safe_id}">Open in Kordet Desktop</a>
      <button id="copy-cli" class="btn" style="background:#262B36;color:#F3F4F6;">Copy CLI Command</button>
    </div>
    <span class="label">Kordet CLI (parallel resumable download + BLAKE3 verify)</span>
    <div id="cli-cmd" class="code">kordet get "{safe_base}/t/{safe_id}"</div>
    <span class="label">Self-hosted manifest probe (curl)</span>
    <div id="curl-cmd" class="code">curl -sSfL "{safe_base}/api/transfers/{safe_id}/manifest"</div>
  </main>
  <script>
    (function () {{
      var id = "{safe_id}";
      var hash = window.location.hash || "";
      var fullUrl = window.location.href;
      var deepLink = "kordet://t/" + encodeURIComponent(id) + hash;
      var cliCmd = 'kordet get "' + fullUrl + '" -o ./received';
      document.getElementById("open-app").setAttribute("href", deepLink);
      document.getElementById("cli-cmd").textContent = cliCmd;
      document.getElementById("copy-cli").addEventListener("click", function () {{
        if (navigator.clipboard) navigator.clipboard.writeText(cliCmd);
      }});
    }})();
  </script>
</body>
</html>
"#
    )
}

/// Returns the self-hostable Cloudflare Worker JavaScript template for `kordet-portal`.
pub fn cloudflare_worker_template() -> &'static str {
    r#"// Kordet Self-Hostable Receiver Portal (Cloudflare Worker)
// Deploy on your own Cloudflare account with `wrangler deploy`.
// Note: URL #fragments (containing encryption keys) are NEVER transmitted to Workers.

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const match = url.pathname.match(/^\/t\/([a-zA-Z0-9_-]+)$/);
    if (match) {
      const id = match[1];
      const base = url.origin;
      const html = renderHandoff(id, base);
      return new Response(html, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
        },
      });
    }
    const manifestMatch = url.pathname.match(/^\/api\/transfers\/([a-zA-Z0-9_-]+)\/manifest$/);
    if (manifestMatch && env.KORDET_BUCKET) {
      const obj = await env.KORDET_BUCKET.get(`transfers/${manifestMatch[1]}/manifest.json`);
      if (!obj) return new Response("Not Found", { status: 404 });
      return new Response(obj.body, {
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
    return new Response("Kordet Receiver Portal (self-hosted)", { status: 200 });
  },
};

function renderHandoff(id, base) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Kordet ${id}</title></head><body style="background:#0E1014;color:#F3F4F6;font-family:sans-serif;padding:40px"><h1>Kordet Transfer ${id}</h1><p><a id="dl" style="color:#F59E0B" href="kordet://t/${id}">Open in Kordet Desktop</a></p><pre id="cli">kordet get "${base}/t/${id}"</pre><script>const h=location.hash||"";document.getElementById("dl").href="kordet://t/${id}"+h;document.getElementById("cli").textContent='kordet get "'+location.href+'" -o ./received';</script></body></html>`;
}
"#
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_receiver_html_has_fragment_handling_and_no_referrer() {
        let html = render_receiver_html("tx-abc-123", "https://dl.example.com");
        assert!(html.contains("no-referrer"));
        assert!(html.contains("window.location.hash"));
        assert!(html.contains("kordet://t/tx-abc-123"));
        assert!(html.contains("kordet get"));
    }

    #[test]
    fn test_receiver_html_escapes_xss() {
        let html = render_receiver_html("<script>alert(1)</script>", "https://dl.example.com");
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn test_worker_template_present() {
        let js = cloudflare_worker_template();
        assert!(js.contains("KORDET_BUCKET"));
        assert!(js.contains("no-referrer"));
    }
}
