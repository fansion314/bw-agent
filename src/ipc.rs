use crate::config::Paths;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::{Zeroize, Zeroizing};

pub const VERSION: u32 = 1;
const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    pub id: String,
    pub method: String,
    pub params: Value,
}

impl Drop for Request {
    fn drop(&mut self) {
        wipe_value(&mut self.params);
    }
}

pub fn wipe_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe_value),
        Value::Object(values) => values.values_mut().for_each(wipe_value),
        _ => {}
    }
}

#[derive(Serialize, Deserialize)]
pub struct Response {
    pub version: u32,
    pub id: String,
    pub data: Option<Value>,
    pub error: Option<RpcError>,
}

impl Drop for Response {
    fn drop(&mut self) {
        if let Some(data) = &mut self.data {
            wipe_value(data);
        }
    }
}

#[derive(Debug, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl Response {
    pub fn result(request: &Request, result: Result<Value>) -> Self {
        match result {
            Ok(data) => Self {
                version: VERSION,
                id: request.id.clone(),
                data: Some(data),
                error: None,
            },
            Err(error) => Self {
                version: VERSION,
                id: request.id.clone(),
                data: None,
                error: Some(RpcError {
                    code: error
                        .downcast_ref::<crate::vault::LoginChallenge>()
                        .map_or("operation_failed", |challenge| challenge.code())
                        .into(),
                    message: format!("{error:#}"),
                }),
            },
        }
    }
}

pub async fn read_frame<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let length = stream.read_u32().await? as usize;
    if length == 0 || length > MAX_FRAME {
        bail!("Invalid management frame length");
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn write_frame<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    if bytes.len() > MAX_FRAME {
        bail!("Management response exceeds the frame limit");
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn call(paths: &Paths, method: &str, params: Value) -> Result<Value> {
    let mut stream = UnixStream::connect(paths.control_socket())
        .await
        .context("Daemon is not running; run `bw-agent daemon start`")?;
    let credentials = stream.peer_cred()?;
    // SAFETY: geteuid has no preconditions.
    if credentials.uid() != unsafe { libc::geteuid() } {
        bail!("Daemon belongs to another user");
    }
    let request = Request {
        version: VERSION,
        id: uuid::Uuid::new_v4().to_string(),
        method: method.into(),
        params,
    };
    write_frame(&mut stream, &request).await?;
    let mut response: Response =
        tokio::time::timeout(std::time::Duration::from_secs(180), read_frame(&mut stream))
            .await
            .context("Daemon request timed out")??;
    if response.version != VERSION || response.id != request.id {
        bail!("Management protocol mismatch");
    }
    if let Some(error) = response.error.take() {
        return Err(error.into());
    }
    Ok(response.data.take().unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_oversized_frame_before_allocating() {
        let (mut writer, mut reader) = tokio::io::duplex(8);
        writer.write_u32((MAX_FRAME + 1) as u32).await.unwrap();
        assert!(read_frame::<Value>(&mut reader).await.is_err());
    }
}
