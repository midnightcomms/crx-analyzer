//! A short, connection-bound exclusive lease keeps analysis out of the
//! browser handover. Disconnects, partial frames and timeouts release it.
use crate::{linux_setup, report_store, Request, Response};
use serde_json::json;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

struct DeadlineReader<'a, R> {
    input: &'a mut R,
    deadline: Instant,
}
impl<R: Read + AsRawFd> Read for DeadlineReader<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
            let mut fd = libc::pollfd { fd: self.input.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let result = unsafe { libc::poll(&mut fd, 1, remaining.as_millis().min(i32::MAX as u128) as i32) };
            if result == 0 { return Err(io::ErrorKind::TimedOut.into()); }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                return Err(error);
            }
            return self.input.read(bytes);
        }
    }
}

fn prepare() -> Result<(File, u64), String> {
    if !crate::packaged_mode() || !std::env::args().skip(2).any(|arg| crate::authorized_origin(&arg)) {
        return Err("Finish update is available only from the installed extension's native connection.".into());
    }
    let guard = linux_setup::operation_lock(true)?;
    let store = report_store::ReportStore::open_default()?;
    store.list("", "", 1, 0)?;
    Ok((guard, store.report_count()?))
}

pub fn serve<R: Read + AsRawFd, W: Write>(request: Request, input: &mut R, output: &mut W) -> io::Result<()> {
    let (_guard, count) = match prepare() {
        Ok(ready) => ready,
        Err(error) => return crate::write_frame(output, &Response { request_id: request.request_id,
            ok: false, result: None, error: Some(error) }),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    crate::write_frame(output, &Response {request_id: request.request_id, ok: true, error: None,
        result: Some(json!({"extension_id":crate::PACKAGED_EXTENSION_ID.trim(),
            "legacy_extension_id":crate::DEV_EXTENSION_ID.trim(), "library_readable":true,
            "report_count":count, "expires_at_ms":report_store::now_ms()+30_000}))})?;
    let mut reader = DeadlineReader {input, deadline};
    loop {
        let body = match crate::read_frame(&mut reader) {
            Ok(Some(body)) => body,
            Ok(None) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(()),
            Err(error) => return Err(error),
        };
        let next: Request = match serde_json::from_slice(&body) {
            Ok(next) => next,
            Err(_) => return Err(io::ErrorKind::InvalidData.into()),
        };
        let finished = next.operation == "finish_extension_handover";
        crate::write_frame(output, &Response {request_id: next.request_id, ok: finished,
            result: finished.then(|| json!({"released":true})),
            error: (!finished).then(|| "Finish or close this update connection before starting another operation.".into())})?;
        if finished { return Ok(()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    #[test]
    fn partial_frames_expire_without_waiting_for_the_writer() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut input = unsafe { File::from_raw_fd(fds[0]) };
        let mut sender = unsafe { File::from_raw_fd(fds[1]) };
        sender.write_all(&[1]).unwrap();
        let mut reader = DeadlineReader {input: &mut input, deadline: Instant::now()+Duration::from_millis(20)};
        assert_eq!(crate::read_frame(&mut reader).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
