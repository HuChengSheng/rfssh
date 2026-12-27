use super::*;
use russh_sftp::server::StatusReply;

/// Serve a single authenticated, authorized SFTP channel to EOF.
pub async fn serve<S, H>(stream: S, handler: H) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler + Send,
{
    serve_with_timeout(stream, handler, DEFAULT_TIMEOUT).await
}

/// Each turn includes waiting for the next packet, the storage operation and
/// sending its response. An expired deadline drops the handler and stream.
pub async fn serve_with_timeout<S, H>(
    mut stream: S,
    mut handler: H,
    deadline: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler + Send,
{
    timeout(deadline, async {
        let Some(Packet::Init(init)) = read(&mut stream).await? else {
            return Err(Error::Version);
        };
        if init.version < protocol::VERSION {
            return Err(Error::Version);
        }
        let version = handler
            .init(init.version, init.extensions)
            .await
            .map_err(|err| Error::Status(err.into().status_code))?;
        if version.version != protocol::VERSION {
            return Err(Error::Version);
        }
        write(&mut stream, Packet::Version(version)).await
    })
    .await
    .map_err(|_| Error::Timeout)??;

    loop {
        let complete = timeout(deadline, async {
            let Some(packet) = read(&mut stream).await? else {
                return Ok::<_, Error>(true);
            };
            let id = packet.get_request_id();
            let reply = match dispatch(&mut handler, packet).await {
                Ok(packet) => packet,
                Err(err) => {
                    let StatusReply {
                        status_code,
                        error_message,
                        language_tag,
                    } = err.into();
                    Packet::status(
                        id,
                        status_code,
                        error_message.as_deref().unwrap_or(""),
                        language_tag.as_deref().unwrap_or(""),
                    )
                }
            };
            if response_id(&reply)? != id {
                return Err(Error::Protocol);
            }
            write(&mut stream, reply).await?;
            Ok(false)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        if complete {
            return Ok(());
        }
    }
}

async fn dispatch<H: Handler>(
    handler: &mut H,
    packet: Packet,
) -> std::result::Result<Packet, H::Error> {
    use Packet::*;
    let id = packet.get_request_id();
    Ok(match packet {
        Open(p) => handler
            .open(id, p.filename, p.pflags, p.attrs)
            .await?
            .into(),
        Close(p) => handler.close(id, p.handle).await?.into(),
        Read(p) => handler
            .read(id, p.handle, p.offset, p.len.min(CHUNK as u32))
            .await?
            .into(),
        Write(p) => handler.write(id, p.handle, p.offset, p.data).await?.into(),
        Lstat(p) => handler.lstat(id, p.path).await?.into(),
        Fstat(p) => handler.fstat(id, p.handle).await?.into(),
        Stat(p) => handler.stat(id, p.path).await?.into(),
        SetStat(p) => handler.setstat(id, p.path, p.attrs).await?.into(),
        FSetStat(p) => handler.fsetstat(id, p.handle, p.attrs).await?.into(),
        OpenDir(p) => handler.opendir(id, p.path).await?.into(),
        ReadDir(p) => handler.readdir(id, p.handle).await?.into(),
        MkDir(p) => handler.mkdir(id, p.path, p.attrs).await?.into(),
        RmDir(p) => handler.rmdir(id, p.path).await?.into(),
        Remove(p) => handler.remove(id, p.filename).await?.into(),
        Rename(p) => handler.rename(id, p.oldpath, p.newpath).await?.into(),
        RealPath(p) => handler.realpath(id, p.path).await?.into(),
        ReadLink(p) => handler.readlink(id, p.path).await?.into(),
        Symlink(p) => handler.symlink(id, p.linkpath, p.targetpath).await?.into(),
        Extended(p) => handler.extended(id, p.request, p.data).await?,
        _ => Packet::error(id, StatusCode::BadMessage),
    })
}
