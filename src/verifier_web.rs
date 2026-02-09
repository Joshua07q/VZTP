// Web verifier endpoints and handlers.
use axum::{
    extract::{Form, Path, Query},
    response::Html,
    routing::get,
    Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use crate::{crypto, models::{RevocationPayload, ValentineSessionToken}, ui};

#[derive(Deserialize)]
struct VerifyForm {
    token_json: String,
}

fn proof_path(data_dir: &PathBuf, proof_hash: &str) -> PathBuf {
    data_dir.join("proofs").join(format!("{proof_hash}.json"))
}

fn revocation_path(data_dir: &PathBuf, bond_id: &str) -> PathBuf {
    data_dir.join("revocations").join(format!("{bond_id}.json"))
}

pub async fn run_verifier(data_dir: &PathBuf, port: u16) -> anyhow::Result<()> {
    let data_dir = data_dir.clone();
    let app = Router::new()
        .route("/", get(index))
        .route("/verify", get(verify_get).post(verify_post))
        .route(
            "/gift/{hash}",
            get({
                let data_dir = data_dir.clone();
                move |Path(hash): Path<String>| gift(data_dir.clone(), hash)
            }),
        );

    let app = app.route(
        "/revoke/{bond}",
        get({
            let data_dir = data_dir.clone();
            move |Path(bond): Path<String>| revoke_view(data_dir.clone(), bond)
        }),
    );

    let addr = format!("127.0.0.1:{}", port);
    ui::info(&format!("Verifier running at http://{}", addr));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Deserialize)]
struct RevocationProof {
    payload: RevocationPayload,
    sig_b64: String,
    pubkey_b64: String,
}

async fn revoke_view(data_dir: PathBuf, bond: String) -> Html<String> {
    let p = revocation_path(&data_dir, &bond);
    match std::fs::read_to_string(&p) {
        Ok(s) => match serde_json::from_str::<RevocationProof>(&s) {
            Ok(proof) => match verify_revocation(&bond, &proof) {
                Ok(detail) => Html(format!(
                    "<html><body style='font-family: system-ui; max-width: 860px; margin: 2rem auto; padding: 0 14px;'>\
                     <h1 style='color:#b91c1c;'>REVOKED</h1>\
                     <p>{}</p>\
                     <p>Bond: <code>{}</code></p>\
                     <p>File: <code>{}</code></p>\
                     </body></html>",
                    detail,
                    html_escape(&bond),
                    html_escape(&p.display().to_string())
                )),
                Err(e) => Html(format!(
                    "<html><body style='font-family: system-ui; max-width: 860px; margin: 2rem auto; padding: 0 14px;'>\
                     <h1 style='color:#b91c1c;'>INVALID REVOCATION</h1>\
                     <p>Bond: <code>{}</code></p>\
                     <pre>{}</pre>\
                     </body></html>",
                    html_escape(&bond),
                    html_escape(&e.to_string())
                )),
            },
            Err(e) => Html(format!(
                "<html><body style='font-family: system-ui; max-width: 860px; margin: 2rem auto; padding: 0 14px;'>\
                 <h1>Bad revocation JSON</h1>\
                 <p>Bond: <code>{}</code></p>\
                 <pre>{}</pre>\
                 </body></html>",
                html_escape(&bond),
                html_escape(&e.to_string())
            )),
        },
        Err(e) => Html(format!(
            "<html><body style='font-family: system-ui; max-width: 860px; margin: 2rem auto; padding: 0 14px;'>\
             <h1>Revocation Not Found</h1>\
             <p>Bond: <code>{}</code></p>\
             <p>Expected file: <code>{}</code></p>\
             <pre>{}</pre>\
             <p>Create it with <code>vztp revoke &lt;bond-id&gt; &lt;reason&gt;</code> on this machine.</p>\
             </body></html>",
            html_escape(&bond),
            html_escape(&p.display().to_string()),
            html_escape(&e.to_string())
        )),
    }
}

fn verify_revocation(bond: &str, proof: &RevocationProof) -> anyhow::Result<String> {
    if proof.payload.bond_id != bond {
        anyhow::bail!("bond id mismatch: payload has {}", proof.payload.bond_id);
    }
    let pk = crypto::verifying_key_from_b64(&proof.pubkey_b64)?;
    crypto::verify_json(&pk, &proof.sig_b64, &proof.payload)?;

    Ok(format!(
        "Revoked by <code>{}</code> at <code>{}</code>. Reason: <code>{}</code>.",
        html_escape(&proof.payload.revoked_by),
        html_escape(&proof.payload.revoked_at.to_rfc3339()),
        html_escape(&proof.payload.reason),
    ))
}

async fn index() -> Html<String> {
    Html(
        r#"
    <html><head><title>VZTP Verifier</title></head>
    <body style="font-family: system-ui; max-width: 720px; margin: 2rem auto;">
      <h1>VZTP Verifier</h1>
      <p>Paste the token JSON. We'll tell you if it's <b>VALID</b> or <b>COPIUM</b>.</p>
      <form action="/verify" method="post">
        <textarea name="token_json" rows="18" style="width: 100%;"></textarea>
        <button style="margin-top: 12px; padding: 10px 16px;">Verify</button>
      </form>
      <p style="margin-top: 16px; color: #666;">Gift links look like: <code>/gift/&lt;proof_hash&gt;</code></p>
    </body></html>
    "#
        .to_string(),
    )
}

static VERIFY_CACHE: OnceLock<Mutex<HashMap<String, (String, DateTime<Utc>)>>> = OnceLock::new();

fn cache_put(hash: &str, token_json: &str) {
    let m = VERIFY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = m.lock().unwrap();
    g.insert(hash.to_string(), (token_json.to_string(), Utc::now()));

    // crude size bound
    if g.len() > 256 {
        // Remove oldest-ish by timestamp.
        let mut v: Vec<_> = g.iter().map(|(k, (_t, at))| (k.clone(), *at)).collect();
        v.sort_by_key(|x| x.1);
        for (k, _) in v.into_iter().take(64) {
            g.remove(&k);
        }
    }
}

fn cache_get(hash: &str) -> Option<String> {
    let m = VERIFY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let g = m.lock().unwrap();
    g.get(hash).map(|(t, _at)| t.clone())
}

async fn gift(data_dir: PathBuf, hash: String) -> Html<String> {
    let p = proof_path(&data_dir, &hash);
    match std::fs::read_to_string(&p) {
        Ok(token_json) => Html(gift_html(&hash, &token_json)),
        Err(e) => Html(format!(
            "<html><body style='font-family: system-ui; max-width: 720px; margin: 2rem auto;'>\
             <h1>Gift Not Found</h1>\
             <p>Missing proof for hash: <code>{}</code></p>\
             <p>Expected file: <code>{}</code></p>\
             <pre>{}</pre>\
             <p>Generate it with <code>vztp share</code> on this machine.</p>\
             </body></html>",
            html_escape(&hash),
            html_escape(&p.display().to_string()),
            html_escape(&e.to_string())
        )),
    }
}

fn gift_html(hash: &str, token_json: &str) -> String {
    // Minimal "gift box" vibe without pulling in assets.
    format!(
        "<!doctype html>\
         <html><head><meta charset='utf-8'/><title>VZTP Gift</title>\
         <meta name='viewport' content='width=device-width,initial-scale=1'/>\
         <style>\
           :root {{ --bg:#0b1020; --card:#111a33; --ink:#e8eefc; --muted:#aab5d6; --a:#ff4d8d; --b:#5fe1ff; }}\
           body {{ margin:0; background:radial-gradient(900px 400px at 20% 0%, rgba(255,77,141,.25), transparent 60%),\
                              radial-gradient(900px 400px at 80% 0%, rgba(95,225,255,.20), transparent 60%), var(--bg);\
                   color:var(--ink); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial; }}\
           .wrap {{ max-width: 920px; margin: 0 auto; padding: 28px 18px 40px; }}\
           .card {{ background: linear-gradient(180deg, rgba(17,26,51,.92), rgba(17,26,51,.75));\
                    border:1px solid rgba(255,255,255,.08); border-radius: 16px; padding: 18px; box-shadow: 0 18px 60px rgba(0,0,0,.35); }}\
           .gift {{ display:flex; gap:16px; align-items:center; }}\
           .box {{ width:74px; height:74px; border-radius: 14px; background: linear-gradient(135deg, rgba(255,77,141,.95), rgba(95,225,255,.75));\
                   position:relative; box-shadow: 0 14px 40px rgba(0,0,0,.35); }}\
           .box:before {{ content:''; position:absolute; left:50%; top:0; width:12px; height:100%; transform:translateX(-50%);\
                         background:rgba(255,255,255,.35); border-radius: 10px; }}\
           .box:after {{ content:''; position:absolute; left:0; top:50%; width:100%; height:12px; transform:translateY(-50%);\
                        background:rgba(255,255,255,.35); border-radius: 10px; }}\
           h1 {{ margin: 0; font-size: 22px; letter-spacing:.2px; }}\
           p {{ margin: 8px 0 0; color: var(--muted); line-height: 1.35; }}\
           textarea {{ width:100%; box-sizing:border-box; margin-top: 14px; border-radius: 12px; border:1px solid rgba(255,255,255,.10);\
                      background: rgba(10,14,28,.75); color: var(--ink); padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}\
           .row {{ display:flex; gap:10px; flex-wrap:wrap; margin-top: 12px; }}\
           button {{ background: rgba(255,77,141,.18); border: 1px solid rgba(255,77,141,.45); color: var(--ink);\
                    padding: 10px 14px; border-radius: 12px; cursor:pointer; }}\
           button:hover {{ background: rgba(255,77,141,.26); }}\
           .hint {{ margin-top: 10px; font-size: 13px; color: var(--muted); }}\
           code {{ color: #cfe3ff; }}\
         </style>\
         </head><body><div class='wrap'>\
         <div class='card'>\
           <div class='gift'>\
             <div class='box' aria-hidden='true'></div>\
             <div>\
               <h1>VZTP Gift Link</h1>\
               <p>Proof hash: <code>{}</code>. This page contains the token JSON. You can verify it below.</p>\
             </div>\
           </div>\
           <form action='/verify' method='post'>\
             <textarea name='token_json' rows='18'>{}</textarea>\
             <div class='row'>\
               <button type='submit'>Verify</button>\
               <button type='button' onclick='navigator.clipboard.writeText(document.querySelector(\"textarea\").value)'>Copy Token</button>\
             </div>\
             <div class='hint'>If verification fails, it's revoked/expired or you copied the wrong token.</div>\
           </form>\
         </div>\
         </div></body></html>",
        html_escape(hash),
        html_escape(token_json)
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\"', "&quot;")
        .replace('\'', "&#39;")
}

async fn verify_get(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    if let Some(hash) = q.get("hash").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        if let Some(token_json) = cache_get(&hash) {
            return Html(render_verify_page(&hash, &token_json));
        }
        return Html(format!(
            "<html><body style='font-family: system-ui; max-width: 720px; margin: 2rem auto;'>\
             <h1>Missing cached token</h1>\
             <p>Hash: <code>{}</code></p>\
             <p>This verifier only caches tokens temporarily in memory. Paste token JSON on <a href='/'>home</a> again.</p>\
             </body></html>",
            html_escape(&hash)
        ));
    }

    index().await
}

async fn verify_post(Form(f): Form<VerifyForm>) -> Html<String> {
    let hash = crypto::hash_str(&f.token_json);
    cache_put(&hash, &f.token_json);
    Html(render_verify_page(&hash, &f.token_json))
}

fn render_verify_page(hash: &str, token_json: &str) -> String {
    let res = verify_token(token_json);
    let (title, color, detail) = match res {
        Ok(detail) => ("VALID", "green", detail),
        Err(e) => ("INVALID", "red", html_escape(&e.to_string())),
    };

    format!(
        "<!doctype html><html><head><meta charset='utf-8'/><title>VZTP Verify</title>\
         <meta name='viewport' content='width=device-width,initial-scale=1'/></head>\
         <body style='font-family: system-ui; max-width: 860px; margin: 2rem auto; padding: 0 14px;'>\
           <h1 style='margin: 0 0 8px;'>VZTP Verifier</h1>\
           <p style='margin: 0 0 18px; color:#666;'>Hash: <code>{hash}</code> | <a href='/verify?hash={hash}'>Permalink</a> | <a href='/gift/{hash}'>Gift view</a></p>\
           <h2 style='color:{color}; margin: 0 0 10px;'>{title}</h2>\
           <div style='padding:12px 14px; border:1px solid #ddd; border-radius:12px; background:#fafafa;'>\
             {detail}\
           </div>\
           <details style='margin-top: 14px;'><summary>Token JSON</summary>\
             <pre style='white-space: pre-wrap;'>{tok}</pre>\
           </details>\
         </body></html>",
        hash = html_escape(hash),
        title = title,
        color = color,
        detail = detail,
        tok = html_escape(token_json),
    )
}

fn verify_token(token_json: &str) -> anyhow::Result<String> {
    let token: ValentineSessionToken = serde_json::from_str(token_json)?;
    let payload = &token.payload;

    let a_pk = crypto::verifying_key_from_b64(&payload.a_pubkey_b64)?;
    let b_pk = crypto::verifying_key_from_b64(&payload.b_pubkey_b64)?;

    crypto::verify_json(&a_pk, &token.proposer_sig_b64, payload)?;
    crypto::verify_json(&b_pk, &token.accepter_sig_b64, payload)?;

    if Utc::now() > payload.expires_at {
        anyhow::bail!("token expired at {}", payload.expires_at.to_rfc3339());
    }

    Ok(format!(
        "<p><b>Bond:</b> {}</p><p><b>Expires:</b> {}</p><p><b>A:</b> {}<br/><b>B:</b> {}</p>",
        html_escape(&payload.bond_id),
        html_escape(&payload.expires_at.to_rfc3339()),
        html_escape(&payload.a_handle),
        html_escape(&payload.b_handle),
    ))
}
