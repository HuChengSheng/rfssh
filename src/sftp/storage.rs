use super::{CHUNK, Handler, StatusCode};
use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle, OpenFlags, SftpHandle, SftpString, Status,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
};

/// Restricted example handler exposing one pre-opened file as "file".
/// Remote strings are never resolved as OS paths. Only one handle can be
/// active at a time. The host selects a regular file and an access mode.
/// Writes are in-place, so use a fresh staging file for untrusted uploads.
pub struct SingleFile {
    file: File,
    quota: u64,
    writable: bool,
    handle: Option<(SftpHandle, OpenFlags)>,
    next: u64,
}

type Reply<T> = std::result::Result<T, StatusCode>;

impl SingleFile {
    pub fn read_only(file: File, quota: u64) -> Self {
        Self {
            file,
            quota,
            writable: false,
            handle: None,
            next: 0,
        }
    }

    pub fn read_write(file: File, quota: u64) -> Self {
        Self {
            writable: true,
            ..Self::read_only(file, quota)
        }
    }

    fn access(&self, handle: &SftpHandle, required: OpenFlags) -> Reply<()> {
        if self
            .handle
            .as_ref()
            .is_some_and(|(name, flags)| name == handle && flags.contains(required))
        {
            Ok(())
        } else {
            Err(StatusCode::PermissionDenied)
        }
    }

    async fn attrs(&self, id: u32) -> Reply<Attrs> {
        let meta = self
            .file
            .metadata()
            .await
            .map_err(|_| StatusCode::Failure)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes {
                size: Some(meta.len().min(self.quota)),
                ..FileAttributes::default()
            },
        })
    }
}

fn success(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

impl Handler for SingleFile {
    type Error = StatusCode;
    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Reply<Handle> {
        let writes = flags.contains(OpenFlags::WRITE);
        let allowed = OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
        if filename != "file"
            || self.handle.is_some()
            || !allowed.contains(flags)
            || (!writes && flags.bits() != OpenFlags::READ.bits())
            || (writes && !self.writable)
        {
            return Err(StatusCode::PermissionDenied);
        }
        if flags.contains(OpenFlags::TRUNCATE) {
            self.file
                .set_len(0)
                .await
                .map_err(|_| StatusCode::Failure)?;
        }
        self.next = self.next.checked_add(1).ok_or(StatusCode::Failure)?;
        let handle = SftpHandle::from(self.next.to_string());
        self.handle = Some((handle.clone(), flags));
        Ok(Handle { id, handle })
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Reply<Data> {
        self.access(&handle, OpenFlags::READ)?;
        let size = u64::from(len)
            .min(self.quota.saturating_sub(offset))
            .min(CHUNK as u64);
        if size == 0 {
            return Err(StatusCode::Eof);
        }
        let mut data = vec![0; size as usize];
        self.file
            .seek(SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;
        let read = self
            .file
            .read(&mut data)
            .await
            .map_err(|_| StatusCode::Failure)?;
        if read == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(read);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Reply<Status> {
        self.access(&handle, OpenFlags::WRITE)?;
        if offset > self.quota || data.len() as u64 > self.quota - offset {
            return Err(StatusCode::PermissionDenied);
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;
        self.file
            .write_all(&data)
            .await
            .map_err(|_| StatusCode::Failure)?;
        self.file.flush().await.map_err(|_| StatusCode::Failure)?;
        Ok(success(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Reply<Status> {
        self.access(&handle, OpenFlags::empty())?;
        self.handle.take();
        Ok(success(id))
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Reply<Attrs> {
        if path != "file" {
            return Err(StatusCode::PermissionDenied);
        }
        self.attrs(id).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Reply<Attrs> {
        self.access(&handle, OpenFlags::empty())?;
        self.attrs(id).await
    }
}
