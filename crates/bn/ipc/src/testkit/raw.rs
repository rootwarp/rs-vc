//! An HTTP/2 client in raw frames, for what a server does after its last frame. A real client
//! closes at once there.

use std::io;
use std::path::Path;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// A connection with no call on it.
pub struct RawPeer(UnixStream);

impl RawPeer {
    /// Connects to `path` and waits until the server has acknowledged our SETTINGS.
    pub async fn connect(path: &Path) -> Self {
        let mut peer = Self(UnixStream::connect(path).await.expect("connect"));
        let start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
        peer.0.write_all(start).await.expect("the preface");
        while peer.frame().await.expect("the server's SETTINGS") != (0x4, 0x1, Vec::new()) {}
        peer
    }

    /// The next frame: its type, flags and payload. `None` at the end of the stream.
    async fn frame(&mut self) -> Option<(u8, u8, Vec<u8>)> {
        let mut header = [0u8; 9];
        match self.0.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("the frames end in an error: {e}"),
        }
        let [l0, l1, l2, kind, flags, ..] = header;
        let mut payload = vec![0u8; u32::from_be_bytes([0, l0, l1, l2]) as usize];
        self.0.read_exact(&mut payload).await.expect("a payload");
        Some((kind, flags, payload))
    }

    /// Reads to the end of the stream and answers each PING: a server that stops gracefully
    /// waits for one answer.
    pub async fn read_to_the_end(&mut self) {
        while let Some((kind, flags, payload)) = self.frame().await {
            if (kind, flags) == (0x6, 0) {
                let mut pong = vec![0, 0, 8, 0x6, 0x1, 0, 0, 0, 0];
                pong.extend(payload);
                self.0.write_all(&pong).await.expect("the PING answer");
            }
        }
    }

    /// Sends a WINDOW_UPDATE of one byte for the connection, as a client does while it reads.
    pub async fn window_update(&mut self) -> io::Result<()> {
        let frame = [0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        self.0.write_all(&frame).await
    }
}
