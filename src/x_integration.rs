// X (Twitter) API integration helpers. Built to fail gracefully when plans/permissions block actions.
use anyhow::{anyhow, Context, Result};
use axum::{routing::get, Router};
use chrono::{DateTime, Duration, Utc};
use oauth2::{
    basic::BasicClient, AuthorizationCode, AuthUrl, ClientId, ClientSecret, CsrfToken,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken, Scope, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::oneshot;
use url::Url;

use crate::{storage::Store, ui};

#[derive(Debug, Clone)]
pub struct XConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
    pub scopes: Vec<String>,
}

impl XConfig {
    pub fn from_env() -> Result<Self> {
        let client_id = std::env::var("X_CLIENT_ID").context("X_CLIENT_ID missing")?;
        let client_secret = std::env::var("X_CLIENT_SECRET").ok();
        let redirect_url = std::env::var("X_REDIRECT_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:7878/callback".to_string());
        let scopes = std::env::var("X_SCOPES")
            .unwrap_or_else(|_| "tweet.read tweet.write users.read offline.access".to_string())
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        Ok(Self {
            client_id,
            client_secret,
            redirect_url,
            scopes,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
    pub token_type: String,
}

pub async fn ensure_user_token(store: &Store) -> Result<String> {
    if let Some((access, refresh, expires_at, _scopes, _token_type)) = store.get_x_tokens()? {
        if let Some(exp) = expires_at.as_deref() {
            if let Ok(dt) = DateTime::parse_from_rfc3339(exp) {
                let exp_utc = dt.with_timezone(&Utc);
                if Utc::now() + Duration::seconds(60) < exp_utc {
                    return Ok(access);
                }
            }
        } else {
            return Ok(access);
        }

        if let Some(refresh) = refresh {
            let cfg = XConfig::from_env()?;
            match oauth_refresh_flow(&cfg, &refresh).await {
                Ok(new) => {
                    store.set_x_tokens(
                        &new.access_token,
                        new.refresh_token.as_deref(),
                        new.expires_at.map(|d| d.to_rfc3339()).as_deref(),
                        &new.scopes.join(" "),
                        &new.token_type,
                    )?;
                    return Ok(new.access_token);
                }
                Err(e) => {
                    ui::warn(&format!("X refresh failed (falling back to PKCE): {}", e));
                }
            }
        }
    }

    let cfg = XConfig::from_env()?;
    ui::warn("No X token stored. Running OAuth2 PKCE auth... (one time)");
    let stored = oauth_pkce_flow(&cfg).await?;
    store.set_x_tokens(
        &stored.access_token,
        stored.refresh_token.as_deref(),
        stored.expires_at.map(|d| d.to_rfc3339()).as_deref(),
        &stored.scopes.join(" "),
        &stored.token_type,
    )?;
    ui::ok("X auth complete. Token stored.");
    Ok(stored.access_token)
}

async fn oauth_refresh_flow(cfg: &XConfig, refresh: &str) -> Result<StoredToken> {
    let token_url = TokenUrl::new("https://api.x.com/2/oauth2/token".to_string())?;

    let mut client = BasicClient::new(ClientId::new(cfg.client_id.clone()))
        .set_token_uri(token_url)
        .set_redirect_uri(RedirectUrl::new(cfg.redirect_url.clone())?);
    if let Some(ref secret) = cfg.client_secret {
        client = client.set_client_secret(ClientSecret::new(secret.clone()));
    }

    let http_client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build reqwest client")?;

    let token = client
        .exchange_refresh_token(&RefreshToken::new(refresh.to_string()))
        .request_async(&http_client)
        .await
        .context("refresh token exchange failed")?;

    token_to_stored(cfg, token)
}

async fn oauth_pkce_flow(cfg: &XConfig) -> Result<StoredToken> {
    let auth_url = AuthUrl::new("https://x.com/i/oauth2/authorize".to_string())?;
    let token_url = TokenUrl::new("https://api.x.com/2/oauth2/token".to_string())?;

    let mut client = BasicClient::new(ClientId::new(cfg.client_id.clone()))
        .set_auth_uri(auth_url)
        .set_token_uri(token_url)
        .set_redirect_uri(RedirectUrl::new(cfg.redirect_url.clone())?);
    if let Some(ref secret) = cfg.client_secret {
        client = client.set_client_secret(ClientSecret::new(secret.clone()));
    }

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let mut auth_req = client
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(pkce_challenge);
    for s in &cfg.scopes {
        auth_req = auth_req.add_scope(Scope::new(s.clone()));
    }
    let (auth_url, _csrf_state) = auth_req.url();

    ui::divider();
    ui::info("Open this URL in your browser and approve:");
    println!("{}", auth_url);
    ui::divider();

    // tiny callback server
    let (tx, rx) = oneshot::channel::<String>();
    let shared = Arc::new(tokio::sync::Mutex::new(Some(tx)));

    let app = Router::new().route(
        "/callback",
        get({
            let shared = shared.clone();
            move |q: axum::extract::Query<std::collections::HashMap<String, String>>| {
                let shared = shared.clone();
                async move {
                    if let Some(code) = q.get("code") {
                        if let Some(tx) = shared.lock().await.take() {
                            let _ = tx.send(code.to_string());
                        }
                        "OK: VZTP received the code. You can close this tab."
                    } else {
                        "Missing code param."
                    }
                }
            }
        }),
    );

    let url = Url::parse(&cfg.redirect_url)?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("redirect url missing host"))?;
    let port = url.port().unwrap_or(7878);
    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;

    ui::info(&format!("Listening on {} for OAuth callback...", addr));
    let server = tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;
        Result::<()>::Ok(())
    });

    let code = rx.await.context("did not receive OAuth code")?;
    server.abort();

    let http_client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build reqwest client")?;

    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.secret().to_string()))
        .request_async(&http_client)
        .await
        .context("token exchange failed")?;

    token_to_stored(cfg, token)
}

fn token_to_stored(cfg: &XConfig, token: impl TokenResponse) -> Result<StoredToken> {
    let access = token.access_token().secret().to_string();
    let refresh = token.refresh_token().map(|r| r.secret().to_string());
    let expires_at = token
        .expires_in()
        .map(|d| Utc::now() + Duration::seconds(d.as_secs() as i64));
    let scopes = token
        .scopes()
        .map(|v| v.iter().map(|s| s.to_string()).collect())
        .unwrap_or_else(|| cfg.scopes.clone());
    // X uses Bearer tokens; oauth2 v5 token types are intentionally generic, and we don't
    // need to branch behavior on token type for VZTP.
    let _ = token.token_type();
    let token_type = "Bearer".to_string();
    Ok(StoredToken {
        access_token: access,
        refresh_token: refresh,
        expires_at,
        scopes,
        token_type,
    })
}

pub async fn post_tweet(access_token: &str, text: &str) -> Result<String> {
    #[derive(Debug, Deserialize)]
    struct PostResp {
        data: Option<PostData>,
    }
    #[derive(Debug, Deserialize)]
    struct PostData {
        id: String,
    }

    let client = reqwest::Client::new();
    let res = client
        .post("https://api.x.com/2/tweets")
        .bearer_auth(access_token)
        .json(&serde_json::json!({ "text": text }))
        .send()
        .await
        .context("tweet post request failed")?;

    if !res.status().is_success() {
        let st = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(anyhow!("tweet post failed: HTTP {}: {}", st, body));
    }

    let decoded = res.json::<PostResp>().await.context("tweet post JSON decode failed")?;
    decoded
        .data
        .map(|d| d.id)
        .ok_or_else(|| anyhow!("tweet post failed: missing data.id"))
}

pub async fn fetch_tweet_text(access_token: &str, tweet_id: &str) -> Result<String> {
    #[derive(Debug, Deserialize)]
    struct GetResp {
        data: Option<GetData>,
    }
    #[derive(Debug, Deserialize)]
    struct GetData {
        text: String,
    }

    let client = reqwest::Client::new();
    let url = format!("https://api.x.com/2/tweets/{}", tweet_id);
    let res = client
        .get(url)
        .query(&[("tweet.fields", "text")])
        .bearer_auth(access_token)
        .send()
        .await
        .context("tweet lookup request failed")?;

    if !res.status().is_success() {
        let st = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(anyhow!("tweet lookup failed: HTTP {}: {}", st, body));
    }

    let decoded = res.json::<GetResp>().await.context("tweet lookup JSON decode failed")?;
    decoded
        .data
        .map(|d| d.text)
        .ok_or_else(|| anyhow!("tweet lookup returned no data.text"))
}
