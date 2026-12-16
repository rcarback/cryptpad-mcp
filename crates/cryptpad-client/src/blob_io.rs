//! HTTP download and chunked `/upload-blob` upload for encrypted `CryptPad` binary files.

use cryptpad_blob::{DecryptedBlob, decrypt_blob, encrypt_blob_chunks};
use cryptpad_crypto::{
    AccountKeys, CryptoError, derive_file2, parse_file_url, sign_attached, sign_detached,
};
use cryptpad_encoding::{encode_hash_b64, encode_standard_b64};
use serde::Serialize;
use serde_json::Value;

use crate::error::ClientError;
use crate::pad::{CryptPadClient, normalize_http_origin};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadCookieChallengeRequest<'a> {
    command: &'a str,
    public_key: &'a str,
    nonce: &'a str,
    id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadCookieSignedPayload<'a> {
    command: &'a str,
    public_key: &'a str,
    nonce: &'a str,
    id: &'a str,
    txid: &'a str,
    date: &'a Value,
}

#[derive(Serialize)]
struct AuthStepTwoRequest<'a> {
    sig: &'a str,
    txid: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadChunkRequest<'a> {
    chunk: &'a str,
    sig: &'a str,
    ed_public: &'a str,
}

impl CryptPadClient {
    /// Downloads and decrypts a `CryptPad` v2 encrypted binary file (`/blob/<prefix>/<id>`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Crypto`] if `file_url` is malformed or a required `/p/` password is
    /// missing, [`ClientError::InvalidUrl`] if `file_url` omits an `http://`/`https://` origin,
    /// [`ClientError::HttpStatus`] on a non-success HTTP response, or [`ClientError::Blob`] if
    /// blob decryption fails.
    pub async fn download_blob(
        &self,
        file_url: &str,
        password: Option<&str>,
    ) -> Result<DecryptedBlob, ClientError> {
        let parsed = parse_file_url(file_url)?;
        if parsed.has_password {
            let has_non_empty = match password {
                None => false,
                Some(pw) => !pw.is_empty(),
            };
            if !has_non_empty {
                return Err(ClientError::Crypto(CryptoError::PasswordRequired));
            }
        }

        let effective_password = if parsed.has_password { password } else { None };
        let base_origin = normalize_http_origin(&parsed.origin)?;
        let file_keys = derive_file2(&parsed.key_str, effective_password)?;
        let blob_id = file_keys.channel.0.as_str();
        let prefix = blob_id.get(..2).ok_or_else(|| {
            ClientError::InvalidProtocol("blob channel ID shorter than 2 characters".to_owned())
        })?;

        let url = format!("{base_origin}/blob/{prefix}/{blob_id}");
        let resp = self.http().get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(ClientError::HttpStatus {
                status: resp.status().as_u16(),
                context: "download blob",
            });
        }

        let bytes = resp.bytes().await?;
        Ok(decrypt_blob(&bytes, &file_keys.crypt_key)?)
    }

    /// Encrypts and uploads a binary file to a `CryptPad` instance using the Section 8.3 two-step
    /// `/api/auth/` `UPLOAD_COOKIE` handshake and the Section 9.2 chunked
    /// `/upload-blob/<prefix>/<id>` POST loop.
    ///
    /// WebSocket quota and finalization RPCs (`GET_FILE_SIZE`, `UPLOAD_STATUS`, and
    /// `UPLOAD_COMPLETE`) are out of scope for this stateless HTTP upload method.
    ///
    /// Returns the constructed v2 file capability URL (`{origin}/file/#/2/file/<key>/` or
    /// `{origin}/file/#/2/file/<key>/p/` when a non-empty `password` is supplied).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidUrl`] if `origin` is invalid, [`ClientError::Blob`] if
    /// metadata or chunk encryption fails, [`ClientError::AuthRejected`] or
    /// [`ClientError::HttpStatus`] if `/api/auth/` or `/upload-blob/` rejects the request, or
    /// transport/crypto errors.
    pub async fn upload_blob(
        &self,
        origin: &str,
        account: &AccountKeys,
        plaintext: &[u8],
        metadata: Value,
        password: Option<&str>,
    ) -> Result<String, ClientError> {
        let base_origin = normalize_http_origin(origin)?;

        let mut seed = [0u8; 18];
        rand::fill(&mut seed);
        let file_key_str = encode_hash_b64(&seed);
        let effective_password = password.filter(|pw| !pw.is_empty());

        let file_keys = derive_file2(&file_key_str, effective_password)?;
        let pieces = encrypt_blob_chunks(plaintext, &metadata, &file_keys.crypt_key)?;
        let blob_id = file_keys.channel.0.as_str();
        let prefix = blob_id.get(..2).ok_or_else(|| {
            ClientError::InvalidProtocol("blob channel ID shorter than 2 characters".to_owned())
        })?;

        let ed_pub_b64 = encode_standard_b64(&account.ed_public);
        let mut cookie =
            fetch_upload_cookie(self.http(), &base_origin, account, &ed_pub_b64, blob_id).await?;

        let upload_url = format!("{base_origin}/upload-blob/{prefix}/{blob_id}");
        let total_pieces = pieces.len();
        for (idx, piece) in pieces.iter().enumerate() {
            let chunk_b64 = encode_standard_b64(piece);
            let attached_sig = sign_attached(cookie.as_bytes(), &account.ed_secret)?;
            let sig_b64 = encode_standard_b64(&attached_sig);
            let body = UploadChunkRequest {
                chunk: &chunk_b64,
                sig: &sig_b64,
                ed_public: &ed_pub_b64,
            };

            let resp = self.http().post(&upload_url).json(&body).send().await?;
            if !resp.status().is_success() {
                return Err(ClientError::HttpStatus {
                    status: resp.status().as_u16(),
                    context: "upload blob chunk",
                });
            }

            let resp_val: Value = resp.json().await?;
            check_json_error(&resp_val)?;

            if let Some(next_cookie) = resp_val.get("cookie").and_then(Value::as_str) {
                next_cookie.clone_into(&mut cookie);
            } else if idx.saturating_add(1) < total_pieces {
                return Err(ClientError::InvalidProtocol(
                    "upload-blob response missing next cookie".to_owned(),
                ));
            }
        }

        if effective_password.is_some() {
            Ok(format!("{base_origin}/file/#/2/file/{file_key_str}/p/"))
        } else {
            Ok(format!("{base_origin}/file/#/2/file/{file_key_str}/"))
        }
    }
}

async fn fetch_upload_cookie(
    http: &reqwest::Client,
    base_origin: &str,
    account: &AccountKeys,
    ed_pub_b64: &str,
    blob_id: &str,
) -> Result<String, ClientError> {
    let auth_url = format!("{base_origin}/api/auth/");
    let mut nonce_bytes = [0u8; 24];
    rand::fill(&mut nonce_bytes);
    let nonce_b64 = encode_standard_b64(&nonce_bytes);

    let step1_req = UploadCookieChallengeRequest {
        command: "UPLOAD_COOKIE",
        public_key: ed_pub_b64,
        nonce: &nonce_b64,
        id: blob_id,
    };
    let step1_resp = http.post(&auth_url).json(&step1_req).send().await?;
    if !step1_resp.status().is_success() {
        return Err(ClientError::HttpStatus {
            status: step1_resp.status().as_u16(),
            context: "request UPLOAD_COOKIE challenge",
        });
    }
    let step1_val: Value = step1_resp.json().await?;
    check_json_error(&step1_val)?;

    let txid = step1_val
        .get("txid")
        .and_then(Value::as_str)
        .ok_or_else(|| ClientError::InvalidProtocol("/api/auth/ step 1 missing txid".to_owned()))?;
    let date = step1_val
        .get("date")
        .filter(|v| !v.is_null())
        .ok_or_else(|| ClientError::InvalidProtocol("/api/auth/ step 1 missing date".to_owned()))?;

    let signed_payload = UploadCookieSignedPayload {
        command: "UPLOAD_COOKIE",
        public_key: ed_pub_b64,
        nonce: &nonce_b64,
        id: blob_id,
        txid,
        date,
    };
    let payload_json = serde_json::to_string(&signed_payload)?;
    let sig_bytes = sign_detached(payload_json.as_bytes(), &account.ed_secret)?;
    let sig_b64 = encode_standard_b64(&sig_bytes);

    let step2_req = AuthStepTwoRequest {
        sig: &sig_b64,
        txid,
    };
    let step2_resp = http.post(&auth_url).json(&step2_req).send().await?;
    if !step2_resp.status().is_success() {
        return Err(ClientError::HttpStatus {
            status: step2_resp.status().as_u16(),
            context: "submit UPLOAD_COOKIE signature",
        });
    }
    let step2_val: Value = step2_resp.json().await?;
    check_json_error(&step2_val)?;

    if let Some(cookie) = step2_val.get("cookie").and_then(Value::as_str) {
        return Ok(cookie.to_owned());
    }
    if let Some(cookie) = step2_val.as_str() {
        return Ok(cookie.to_owned());
    }
    Err(ClientError::InvalidProtocol(
        "/api/auth/ step 2 missing upload cookie".to_owned(),
    ))
}

fn check_json_error(val: &Value) -> Result<(), ClientError> {
    if let Some(err_val) = val.get("error")
        && !err_val.is_null()
        && *err_val != Value::Bool(false)
    {
        let msg = match err_val {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null | Value::Array(_) | Value::Object(_) => serde_json::to_string(err_val)?,
        };
        return Err(ClientError::AuthRejected(msg));
    }
    Ok(())
}
