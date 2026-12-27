use super::*;
use protocol::{Close, FileAttributes, Init, Open, OpenFlags, Read, SftpHandle, Version, Write};

/// Synchronous ordering over asynchronous I/O. The deadline covers each
/// protocol exchange. Set a separate overall deadline for long transfers.
pub struct Client<S> {
    wire: Option<Wire<S>>,
    version: Version,
}

struct Wire<S> {
    io: S,
    deadline: Duration,
    next: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Client<S> {
    pub async fn connect(stream: S) -> Result<Self> {
        Self::connect_with_timeout(stream, DEFAULT_TIMEOUT).await
    }

    pub async fn connect_with_timeout(mut stream: S, deadline: Duration) -> Result<Self> {
        let version = timeout(deadline, async {
            write(&mut stream, Packet::Init(Init::new())).await?;
            match read(&mut stream).await? {
                Some(Packet::Version(version)) if version.version == protocol::VERSION => {
                    Ok(version)
                }
                _ => Err(Error::Version),
            }
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(Self {
            wire: Some(Wire {
                io: stream,
                deadline,
                next: 1,
            }),
            version,
        })
    }

    pub fn version(&self) -> &Version {
        &self.version
    }

    /// For operations beyond upload/download, construct a v3 request using the
    /// supplied ID. The caller owns handling of SFTP status responses.
    pub async fn request(&mut self, make: impl FnOnce(u32) -> Packet) -> Result<Packet> {
        let mut wire = self.wire.take().ok_or(Error::Closed)?;
        let response = wire.exchange(make).await?;
        self.wire = Some(wire);
        Ok(response)
    }

    /// Replace a remote file incrementally. Failed transfers may leave a
    /// partial file. Applications requiring atomic publication must stage it.
    pub async fn upload(
        &mut self,
        name: &str,
        mut source: impl AsyncRead + Unpin + Send,
    ) -> Result<u64> {
        let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
        let handle = self.open(name, flags).await?;
        let mut wire = self.wire.take().ok_or(Error::Closed)?;
        let result = wire.upload(&handle, &mut source).await;
        self.finish(wire, handle, result).await
    }

    pub async fn download(
        &mut self,
        name: &str,
        mut sink: impl AsyncWrite + Unpin + Send,
    ) -> Result<u64> {
        let handle = self.open(name, OpenFlags::READ).await?;
        let mut wire = self.wire.take().ok_or(Error::Closed)?;
        let result = wire.download(&handle, &mut sink).await;
        self.finish(wire, handle, result).await
    }

    pub async fn close(mut self) -> Result<()> {
        let mut wire = self.wire.take().ok_or(Error::Closed)?;
        timeout(wire.deadline, wire.io.shutdown())
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(())
    }

    async fn open(&mut self, name: &str, flags: OpenFlags) -> Result<SftpHandle> {
        if name.is_empty() || name.len() > 4096 {
            return Err(Error::Limit);
        }
        match self
            .request(|id| {
                Packet::Open(Open {
                    id,
                    filename: name.into(),
                    pflags: flags,
                    attrs: FileAttributes::default(),
                })
            })
            .await?
        {
            // A remote handle is an opaque byte string, not a pathname.
            Packet::Handle(h) if (1..=256).contains(&h.handle.as_bytes().len()) => Ok(h.handle),
            Packet::Status(s) if s.status_code != StatusCode::Ok => {
                Err(Error::Status(s.status_code))
            }
            _ => {
                self.wire.take();
                Err(Error::Protocol)
            }
        }
    }

    async fn finish(
        &mut self,
        mut wire: Wire<S>,
        handle: SftpHandle,
        result: Result<u64>,
    ) -> Result<u64> {
        // Only complete requests have reusable framing.
        if matches!(
            result,
            Err(Error::Protocol | Error::Timeout | Error::Closed | Error::Io(_) | Error::Limit)
        ) {
            return result;
        }
        let close = wire
            .exchange(|id| Packet::Close(Close { id, handle }))
            .await?;
        status(close)?;
        self.wire = Some(wire);
        result
    }
}

fn status(packet: Packet) -> Result<()> {
    match packet {
        Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
        Packet::Status(s) => Err(Error::Status(s.status_code)),
        _ => Err(Error::Protocol),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Wire<S> {
    async fn exchange(&mut self, make: impl FnOnce(u32) -> Packet) -> Result<Packet> {
        let id = self.next;
        self.next = id.wrapping_add(1);
        let request = make(id);
        if request.get_request_id() != id
            || matches!(request, Packet::Init(_) | Packet::Version(_))
            || response_id(&request).is_ok()
        {
            return Err(Error::Protocol);
        }
        timeout(self.deadline, async {
            write(&mut self.io, request).await?;
            let reply = read(&mut self.io).await?.ok_or(Error::Closed)?;
            if response_id(&reply)? != id {
                return Err(Error::Protocol);
            }
            Ok(reply)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn upload(
        &mut self,
        handle: &SftpHandle,
        source: &mut (impl AsyncRead + Unpin),
    ) -> Result<u64> {
        let mut offset = 0u64;
        let mut buffer = vec![0; CHUNK];
        loop {
            let len = source.read(&mut buffer).await?;
            if len == 0 {
                return Ok(offset);
            }
            status(
                self.exchange(|id| {
                    Packet::Write(Write {
                        id,
                        handle: handle.clone(),
                        offset,
                        data: buffer[..len].to_vec(),
                    })
                })
                .await?,
            )?;
            offset = offset.checked_add(len as u64).ok_or(Error::Limit)?;
        }
    }

    async fn download(
        &mut self,
        handle: &SftpHandle,
        sink: &mut (impl AsyncWrite + Unpin),
    ) -> Result<u64> {
        let mut offset = 0u64;
        loop {
            match self
                .exchange(|id| {
                    Packet::Read(Read {
                        id,
                        handle: handle.clone(),
                        offset,
                        len: CHUNK as u32,
                    })
                })
                .await?
            {
                Packet::Data(data) if !data.data.is_empty() && data.data.len() <= CHUNK => {
                    sink.write_all(&data.data).await?;
                    offset = offset
                        .checked_add(data.data.len() as u64)
                        .ok_or(Error::Limit)?;
                }
                Packet::Status(s) if s.status_code == StatusCode::Eof => {
                    sink.flush().await?;
                    return Ok(offset);
                }
                Packet::Status(s) if s.status_code != StatusCode::Ok => {
                    return Err(Error::Status(s.status_code));
                }
                _ => return Err(Error::Protocol),
            }
        }
    }
}
