// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The AF_UNIX stream socket and listener on Windows, over socket2's
//! `Domain::UNIX`, as OpenVMM's `support/unix_socket` builds them.
//!
//! What socket2 does not do is here:
//!
//! - The wait. Each socket's network events are selected for an event of its
//!   own, for `FD_READ | FD_WRITE | FD_CLOSE` (`FD_ACCEPT` for a listener),
//!   which also makes the socket nonblocking: a read or a write that would
//!   block returns `WouldBlock`, as on a Unix socket in nonblocking mode. A
//!   `Poll` waits on the event and asks [`wsa_poll`] what the socket is ready
//!   for, see `crate::poll`. The vsock worker selects every socket for one
//!   event of its own instead, and reads the network events off it as edges,
//!   the way mio reports them on Unix: see [`Watch`].
//! - The owner check. Before a connect, the stream checks who owns the socket
//!   file and refuses one that another user owns, see
//!   `sandbox::windows::dacl::trusted_owner`.
//! - The DACL. Windows checks an AF_UNIX connect against the socket file's
//!   DACL, and a bind takes no security descriptor, so the file gets what its
//!   directory passes down. The listener therefore puts a protected DACL for
//!   the user and SYSTEM on its socket file between the bind and the listen,
//!   and a bind fails when it cannot.
//!
//! Neither check holds against a user who can replace files in the socket's
//! directory between the check and the connect, so the socket belongs in a
//! directory only the user can write. A stale socket file is a reparse point
//! with the AF_UNIX tag, see [`stale_socket_file`].

use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::windows::io::{
    AsHandle, AsRawHandle, AsRawSocket, BorrowedHandle, FromRawSocket, OwnedHandle, RawSocket,
};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::Networking::WinSock::{
    WSAEnumNetworkEvents, WSAEventSelect, WSAGetLastError, WSAPoll, WSAStartup, FD_ACCEPT,
    FD_CLOSE, FD_CLOSE_BIT, FD_READ, FD_WRITE, POLLERR, POLLHUP, POLLNVAL, POLLWRNORM, SOCKET,
    SOCKET_ERROR, WSADATA, WSANETWORKEVENTS, WSAPOLLFD,
};
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, FileDispositionInfo, GetFileInformationByHandleEx,
    SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_AF_UNIX;

use crate::poll::{AsSource, Source};
use crate::sandbox::windows::dacl;
use crate::win32::{Event, Sid};

/// The last Winsock error as an `io::Error`.
pub(crate) fn wsa_error() -> io::Error {
    // SAFETY: reads the calling thread's last Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// Fills the `revents` of each of `fds`, without waiting.
///
/// # Errors
///
/// Errors if `WSAPoll` fails.
pub(crate) fn wsa_poll(fds: &mut [WSAPOLLFD]) -> io::Result<()> {
    if fds.is_empty() {
        return Ok(());
    }
    // SAFETY: `fds` holds `len` valid entries, and the caller keeps each
    // socket open for the call.
    if unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 0) } < 0 {
        return Err(wsa_error());
    }
    Ok(())
}

/// Starts Winsock once for the process, for a socket this process did not
/// create with socket2, which starts it itself.
///
/// # Errors
///
/// Errors with the `WSAStartup` result when it failed, on every call.
fn winsock_init() -> io::Result<()> {
    static RESULT: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let code = *RESULT.get_or_init(|| {
        // SAFETY: plain data, for which all zeroes is valid.
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: `data` is a writable `WSADATA` and the version is 2.2.
        unsafe { WSAStartup(0x0202, &mut data) }
    });
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code)),
    }
}

/// Selects the network events `events` of `socket` for `event`, or none with
/// `events` zero. A selection makes the socket nonblocking.
///
/// # Errors
///
/// Errors if Winsock refuses the selection.
fn select(socket: &impl AsRawSocket, event: &Event, events: u32) -> io::Result<()> {
    // SAFETY: the socket and the event are open for the call.
    let r = unsafe {
        WSAEventSelect(
            socket.as_raw_socket() as SOCKET,
            event.as_raw_handle() as isize,
            events as i32,
        )
    };
    if r == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// Returns a new AF_UNIX stream socket.
fn unix_socket() -> io::Result<Socket> {
    Socket::new(Domain::UNIX, Type::STREAM, None)
}

/// The gateway's stream socket on Windows: an AF_UNIX socket, in nonblocking
/// mode, with the event its network events are selected for.
pub(crate) struct UnixStream {
    /// The socket.
    sock: Socket,
    /// The event set when a network event is recorded on the socket.
    event: Event,
}

impl UnixStream {
    /// Connects to the socket listening at `path`.
    ///
    /// The stream it returns is already nonblocking. The socket file is
    /// checked first, see [`check_socket_owner`]: hvi does not connect to a
    /// socket another user bound.
    ///
    /// # Errors
    ///
    /// Errors if nothing listens at `path` or the socket cannot be created,
    /// and if another user owns the socket file.
    pub(crate) fn connect(path: &str) -> io::Result<Self> {
        let addr = SockAddr::unix(path)?;
        check_socket_owner(path)
            .map_err(|e| io::Error::new(e.kind(), format!("refusing Unix socket {path}: {e}")))?;
        let sock = unix_socket()?;
        sock.connect(&addr)?;
        Self::selected(sock)
    }

    /// Returns `sock`, selected for its stream events on an event of its own.
    fn selected(sock: Socket) -> io::Result<Self> {
        let event = Event::manual()?;
        select(&sock, &event, FD_READ | FD_WRITE | FD_CLOSE)?;
        Ok(Self { sock, event })
    }

    /// Puts the socket in nonblocking mode.
    ///
    /// The selection of its network events already did, and Winsock does not
    /// take a socket back to blocking mode while they are selected.
    ///
    /// # Errors
    ///
    /// Errors with `InvalidInput` when asked for blocking mode.
    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        if nonblocking {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a socket with selected network events stays nonblocking",
            ))
        }
    }

    /// Shuts down the read half, the write half or both.
    ///
    /// # Errors
    ///
    /// Errors as `shutdown` does, for instance on a socket whose peer already
    /// closed.
    pub(crate) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.sock.shutdown(how)
    }

    /// Receives what the socket holds into `buf` without taking it off the
    /// socket and without blocking, and 0 at the end of the stream.
    ///
    /// # Errors
    ///
    /// Errors with `WouldBlock` when nothing is queued, and otherwise as
    /// `recv` does.
    pub(crate) fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: an initialized buffer is a valid uninitialized one, and
        // the receive writes only bytes into it.
        let buf = unsafe { &mut *(std::ptr::from_mut(buf) as *mut [MaybeUninit<u8>]) };
        self.sock.peek(buf)
    }

    /// Returns whether `WSAPoll`, asked whether the socket takes a write,
    /// reports a hangup or an error, without waiting.
    ///
    /// After a read of the end of the stream that means the peer closed both
    /// halves of its end. A failed poll reads as `false`.
    pub(crate) fn hung_up(&self) -> bool {
        let mut fd = [WSAPOLLFD {
            fd: self.sock.as_raw_socket() as SOCKET,
            events: POLLWRNORM,
            revents: 0,
        }];
        wsa_poll(&mut fd).is_ok() && fd[0].revents & (POLLHUP | POLLERR | POLLNVAL) != 0
    }
}

impl AsRawSocket for UnixStream {
    fn as_raw_socket(&self) -> RawSocket {
        self.sock.as_raw_socket()
    }
}

impl AsSource for UnixStream {
    fn as_source(&self) -> Source<'_> {
        Source::Socket {
            socket: self.sock.as_raw_socket() as SOCKET,
            event: &self.event,
        }
    }
}

impl Read for &UnixStream {
    /// Receives what the socket holds without blocking, and 0 at the end of
    /// the stream.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.sock).read(buf)
    }
}

impl Read for UnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &UnixStream {
    /// Sends what the socket takes of `buf` without blocking.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&self.sock).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for UnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The agent socket's listener on Windows: an AF_UNIX socket selected for
/// `FD_ACCEPT` on an event of its own, which makes it nonblocking.
pub(crate) struct UnixListener {
    /// The listening socket.
    sock: Socket,
    /// The event set when a connection waits to be accepted.
    _event: Event,
}

impl UnixListener {
    /// Binds a nonblocking listener at `path`.
    ///
    /// A stale socket file at `path` is removed first. A previous run leaves
    /// one, and it would make the bind fail. Any other file at `path` stays,
    /// and the bind fails on it.
    ///
    /// # Errors
    ///
    /// Errors if the socket cannot be bound, or its socket file cannot be
    /// restricted to the user and SYSTEM.
    pub(crate) fn bind(path: &str) -> io::Result<Self> {
        Self::selected(bind_listening(path)?)
    }

    /// Takes the listening socket `raw` an outer hvi bound and this process
    /// inherited, see [`InheritedListener`].
    ///
    /// # Errors
    ///
    /// Errors if Winsock cannot start or the socket cannot be selected for
    /// `FD_ACCEPT`.
    pub(crate) fn from_inherited(raw: usize) -> io::Result<Self> {
        winsock_init()?;
        // SAFETY: an inherited socket that nothing else in this process owns.
        Self::selected(unsafe { Socket::from_raw_socket(raw as RawSocket) })
    }

    /// Returns `sock`, selected for `FD_ACCEPT` on an event of its own.
    fn selected(sock: Socket) -> io::Result<Self> {
        let event = Event::manual()?;
        select(&sock, &event, FD_ACCEPT)?;
        Ok(Self {
            sock,
            _event: event,
        })
    }

    /// Accepts one waiting connection without blocking.
    ///
    /// The accepted socket inherits the listener's selection, so it is
    /// selected again for `FD_READ | FD_WRITE | FD_CLOSE` on an event of its
    /// own. The address the standard library's accept returns beside the
    /// stream is `()`, since no caller reads it.
    ///
    /// # Errors
    ///
    /// Errors with `WouldBlock` when no connection waits, and otherwise as
    /// `accept` does.
    pub(crate) fn accept(&self) -> io::Result<(UnixStream, ())> {
        let (sock, _) = self.sock.accept()?;
        Ok((UnixStream::selected(sock)?, ()))
    }
}

impl AsRawSocket for UnixListener {
    fn as_raw_socket(&self) -> RawSocket {
        self.sock.as_raw_socket()
    }
}

/// A listening socket the outer hvi binds for the copy it starts in an
/// AppContainer, which inherits it (`sandbox::appcontainer`).
///
/// The copy may not create files in the socket's directory, so the outer
/// binds the socket, restricts its file and listens, with the user's own
/// rights, and the copy only accepts on it.
pub struct InheritedListener(Socket);

impl InheritedListener {
    /// Binds and listens on `path`, and marks the socket inheritable.
    ///
    /// # Errors
    ///
    /// Errors as [`UnixListener::bind`] does, naming the path, or if the
    /// socket cannot be made inheritable.
    pub fn bind(path: &str) -> io::Result<Self> {
        let sock = bind_listening(path).map_err(|e| {
            io::Error::new(e.kind(), format!("binding the agent socket {path}: {e}"))
        })?;
        // SAFETY: a live socket, whose value is a kernel handle for the base
        // provider that serves AF_UNIX.
        if unsafe {
            SetHandleInformation(
                sock.as_raw_socket() as _,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sock))
    }

    /// Returns the socket's value, which the copy inherits as is.
    #[must_use]
    pub fn raw(&self) -> usize {
        self.0.as_raw_socket() as usize
    }
}

/// Binds an AF_UNIX socket at `path`, restricts the socket file to the user
/// and SYSTEM, and listens.
///
/// A stale socket file at `path` is removed first. A previous run leaves one,
/// and it would make the bind fail. Any other file at `path` stays, and the
/// bind fails on it.
///
/// # Errors
///
/// Errors if the socket cannot be bound, restricted or listened on.
fn bind_listening(path: &str) -> io::Result<Socket> {
    let addr = SockAddr::unix(path)?;
    remove_stale_socket_file(path);
    let sock = unix_socket()?;
    sock.bind(&addr)?;
    // Before the listen, so no connection is accepted under the DACL the
    // directory passed down.
    restrict_socket_file(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot restrict Unix socket {path} to this user: {e}"),
        )
    })?;
    sock.listen(16)?;
    Ok(sock)
}

/// Returns whether a file with these attributes and this reparse tag is the
/// file an AF_UNIX socket was bound to.
///
/// Such a file is a reparse point with the tag `IO_REPARSE_TAG_AF_UNIX`, and is
/// not a directory. Only such a file is removed before a bind, the way a Unix
/// bind removes only a socket.
fn stale_socket_file(attributes: u32, reparse_tag: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        && reparse_tag == IO_REPARSE_TAG_AF_UNIX
}

/// Opens the file at `path` for `access` as the reparse point itself, so that
/// an AF_UNIX socket file is opened and a link is not followed.
///
/// # Errors
///
/// Errors as `CreateFileW` does.
fn open_reparse_point(path: &str, access: u32) -> io::Result<OwnedHandle> {
    crate::win32::open_existing(path, access, FILE_FLAG_OPEN_REPARSE_POINT)
}

/// Returns whether the file behind `file` is an AF_UNIX socket file, see
/// [`stale_socket_file`].
///
/// # Errors
///
/// Errors if the attributes cannot be read.
fn is_socket_file(file: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: plain data, for which all zeroes is valid.
    let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is writable and its size is passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stale_socket_file(info.FileAttributes, info.ReparseTag))
}

/// Removes the file at `path` if it is a stale AF_UNIX socket file, see
/// [`stale_socket_file`].
///
/// The file is opened as the reparse point itself, so its tag is read and not
/// followed, and it is deleted through the same handle, so a directory swapped
/// in between cannot point the delete at another file. A path that cannot be
/// opened is left to the bind.
fn remove_stale_socket_file(path: &str) {
    let Ok(file) = open_reparse_point(path, FILE_READ_ATTRIBUTES | DELETE) else {
        return;
    };
    if !is_socket_file(&file).unwrap_or(false) {
        return;
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `file` is open with DELETE; `disposition` is the structure the
    // class names, by size. The file goes when the handle closes.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}

/// Gives the socket file hvi bound at `path` a protected DACL that admits the
/// user and SYSTEM and nobody else.
///
/// Winsock's `bind` takes no security descriptor, so the file it creates gets
/// the ACEs its directory passes down. A directory made directly under `C:\`
/// passes down Modify to Authenticated Users, which would let every local user
/// connect, since an AF_UNIX connect on Windows is checked against the socket
/// file's DACL. The DACL goes on after the bind and before the `listen`, and
/// a connect before the `listen` is refused, so no connection is accepted
/// under the inherited DACL.
///
/// # Errors
///
/// Errors if the file cannot be opened for `WRITE_DAC`, is not an AF_UNIX
/// socket file, or refuses the DACL.
fn restrict_socket_file(path: &str) -> io::Result<()> {
    // SetSecurityInfo reads the descriptor it replaces, so a handle with
    // WRITE_DAC alone is refused.
    let file = open_reparse_point(path, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)?;
    if !is_socket_file(&file)? {
        return Err(io::Error::other(
            "the file at the path is no longer an AF_UNIX socket file",
        ));
    }
    let acl = dacl::socket_file(&Sid::current_user()?)?;
    dacl::set(file.as_handle(), SE_FILE_OBJECT, &acl)
}

/// Checks the socket file at `path` before a connect: it must be an AF_UNIX
/// socket file, owned by the user, Administrators or SYSTEM (see
/// `dacl::trusted_owner`).
///
/// A path with nothing at it passes, so the connect reports the missing
/// socket as it would anyway.
///
/// # Errors
///
/// Errors with `PermissionDenied`, naming the owner, when another principal
/// owns the file, and otherwise when the file is not a socket file or its
/// owner cannot be read.
fn check_socket_owner(path: &str) -> io::Result<()> {
    let file = match open_reparse_point(path, FILE_READ_ATTRIBUTES | READ_CONTROL) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !is_socket_file(&file)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an AF_UNIX socket file",
        ));
    }
    let owner = dacl::owner(file.as_handle(), SE_FILE_OBJECT)?;
    let user = Sid::current_user()?;
    if !dacl::trusted_owner(&owner, &user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the socket file is owned by {owner}, which is neither this user ({user}), \
                 Administrators nor SYSTEM; put the socket in a directory only this user can \
                 write, such as one under %LOCALAPPDATA%"
            ),
        ));
    }
    Ok(())
}

/// How far apart a [`Watch`] looks again for the close of a peer that shut
/// down its write half.
///
/// Winsock records `FD_CLOSE` once, for the half-close, so the close that
/// follows sets nothing.
pub(crate) const HALF_CLOSE_POLL: Duration = Duration::from_millis(100);

/// What a [`Watch`] found on one socket since it last looked: edges, as mio
/// reports them on Unix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Readiness {
    /// Bytes arrived, or the socket is new to the watch.
    pub(crate) readable: bool,
    /// The socket has room again after a send that would block.
    pub(crate) writable: bool,
    /// The peer shut down its write half or closed.
    pub(crate) read_closed: bool,
    /// The peer closed its end, after a half-close.
    pub(crate) write_closed: bool,
    /// The connection was reset, or Winsock no longer takes the socket.
    pub(crate) error: bool,
}

/// One event the network events of many sockets set, read as edges.
///
/// A wait on more sockets than `WaitForMultipleObjects` takes waits on the
/// event instead, and [`take`](Self::take) then reads what Winsock recorded on
/// each socket. Two rules make the edges the ones mio reports for a Unix
/// socket, and both are kept here rather than in the worker:
///
/// - A socket added to the watch is reported readable at the next look, since
///   bytes or a close may have come before the selection, which Winsock need
///   not record again. mio reports a socket that is ready when it is
///   registered. Until that look, [`timeout`](Self::timeout) is zero.
/// - Winsock records `FD_CLOSE` once, for the first of a half-close and a
///   close, so a socket whose peer closed gracefully is looked at again, every
///   [`HALF_CLOSE_POLL`] at most, until it hangs up, and its close is then
///   reported as `write_closed`, which mio reports from the poll's hangup.
///   `WSAPoll` reports the hangup of an AF_UNIX socket for a half-close as for
///   a close, so on the Windows releases hvi has run on the close comes with
///   the half-close, at the same look, and a host that shut down its write half
///   reads no more of the guest's bytes.
pub(crate) struct Watch {
    /// The event every watched socket's network events set.
    event: Event,
    /// Whether the listener is watched for `FD_ACCEPT`.
    listening: bool,
    /// The sockets added since the last look, by token.
    fresh: Vec<usize>,
    /// The sockets whose peer shut down its write half, by token.
    half_closed: Vec<usize>,
}

impl Watch {
    /// Returns a watch of no socket.
    ///
    /// # Errors
    ///
    /// Errors if the event cannot be made.
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            event: Event::manual()?,
            listening: false,
            fresh: Vec::new(),
            half_closed: Vec::new(),
        })
    }

    /// Returns how long a wait on the watch may last, or `None` for no limit.
    pub(crate) fn timeout(&self) -> Option<Duration> {
        if !self.fresh.is_empty() {
            Some(Duration::ZERO)
        } else if !self.half_closed.is_empty() {
            Some(HALF_CLOSE_POLL)
        } else {
            None
        }
    }

    /// Watches `listener` for a connection to accept.
    ///
    /// # Errors
    ///
    /// Errors if Winsock refuses the selection.
    pub(crate) fn listen(&mut self, listener: &UnixListener) -> io::Result<()> {
        select(listener, &self.event, FD_ACCEPT)?;
        self.listening = true;
        Ok(())
    }

    /// Stops watching `listener`.
    pub(crate) fn unlisten(&mut self, listener: &UnixListener) {
        if std::mem::take(&mut self.listening) {
            let _ = select(listener, &self.event, 0);
        }
    }

    /// Watches `stream` under `token`.
    ///
    /// # Errors
    ///
    /// Errors if Winsock refuses the selection.
    pub(crate) fn add(&mut self, stream: &UnixStream, token: usize) -> io::Result<()> {
        select(stream, &self.event, FD_READ | FD_WRITE | FD_CLOSE)?;
        self.fresh.push(token);
        Ok(())
    }

    /// Forgets the sockets added and the half-closes noted, as when every
    /// connection is dropped. The listener stays as it is.
    pub(crate) fn clear(&mut self) {
        self.fresh.clear();
        self.half_closed.clear();
    }

    /// Reads what happened on `listener` and on `streams`, the watched
    /// sockets by token, since the last look, and returns whether a
    /// connection waits to be accepted and what each socket reported.
    ///
    /// A token that is not among `streams` is forgotten.
    pub(crate) fn take<'a>(
        &mut self,
        listener: &UnixListener,
        streams: impl IntoIterator<Item = (usize, &'a UnixStream)>,
    ) -> (bool, Vec<(usize, Readiness)>) {
        let streams: Vec<_> = streams.into_iter().collect();
        let mut found: Vec<(usize, Readiness)> = Vec::new();
        let mut accepting = false;
        // The event is reset before the records are read, so one recorded
        // after that sets it again.
        if self.event.is_set() {
            self.event.reset();
            accepting = self.listening
                && network_events(listener)
                    .is_some_and(|e| e.lNetworkEvents as u32 & FD_ACCEPT != 0);
            for &(token, stream) in &streams {
                let readiness = match network_events(stream) {
                    // A socket Winsock no longer takes is one the next read or
                    // send fails on.
                    None => Readiness {
                        error: true,
                        ..Readiness::default()
                    },
                    Some(recorded) => {
                        let events = recorded.lNetworkEvents as u32;
                        let closed = events & FD_CLOSE != 0;
                        let reset = closed && recorded.iErrorCode[FD_CLOSE_BIT as usize] != 0;
                        if closed && !reset && !self.half_closed.contains(&token) {
                            self.half_closed.push(token);
                        }
                        Readiness {
                            readable: events & FD_READ != 0,
                            writable: events & FD_WRITE != 0,
                            read_closed: closed,
                            write_closed: false,
                            error: reset,
                        }
                    }
                };
                found.push((token, readiness));
            }
        }
        let open = |token: usize| streams.iter().find(|&&(t, _)| t == token).map(|&(_, s)| s);
        for token in std::mem::take(&mut self.fresh) {
            if open(token).is_some() {
                entry(&mut found, token).readable = true;
            }
        }
        self.half_closed.retain(|&token| match open(token) {
            None => false,
            Some(stream) if stream.hung_up() => {
                entry(&mut found, token).write_closed = true;
                false
            }
            Some(_) => true,
        });
        (accepting, found)
    }
}

/// Returns what `found` holds for `token`, after adding nothing for it if it
/// held nothing.
fn entry(found: &mut Vec<(usize, Readiness)>, token: usize) -> &mut Readiness {
    let i = found
        .iter()
        .position(|&(t, _)| t == token)
        .unwrap_or_else(|| {
            found.push((token, Readiness::default()));
            found.len() - 1
        });
    &mut found[i].1
}

impl AsHandle for Watch {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.event.as_handle()
    }
}

/// Returns the network events recorded on `socket` since the last call, and
/// clears the record, or `None` when Winsock refuses the socket.
fn network_events(socket: &impl AsRawSocket) -> Option<WSANETWORKEVENTS> {
    // SAFETY: plain data, for which all zeroes is valid.
    let mut recorded: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
    // SAFETY: the socket is open and `recorded` is writable. No event is
    // passed, so the call resets none: the watch reset its own already.
    let taken = unsafe { WSAEnumNetworkEvents(socket.as_raw_socket() as SOCKET, 0, &mut recorded) };
    (taken != SOCKET_ERROR).then_some(recorded)
}

/// Sockets for the tests of the modules that wait on them.
#[cfg(test)]
pub(crate) mod testing {
    use super::{UnixListener, UnixStream};

    /// Returns a listener on a fresh path named after `name`, and the path.
    // The test makes and removes a socket file of its own; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn listener(name: &str) -> (UnixListener, String) {
        let path = std::env::temp_dir().join(format!("hvi-{name}-{}", std::process::id()));
        let path = path.to_str().expect("a UTF-8 temporary path").to_owned();
        let _ = std::fs::remove_file(&path);
        (UnixListener::bind(&path).expect("a bind"), path)
    }

    /// Accepts on `listener`, which a client has connected to.
    pub(crate) fn accept(listener: &UnixListener) -> UnixStream {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, ())) => return stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline, "no connection");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    }

    /// Returns a connected pair: the client's end, then the accepted one.
    // The test removes the socket file it bound; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn connected_pair(name: &str) -> (UnixStream, UnixStream) {
        let (listener, path) = listener(name);
        let client = UnixStream::connect(&path).expect("a connect");
        let accepted = accept(&listener);
        let _ = std::fs::remove_file(&path);
        (client, accepted)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::Instant;

    use super::testing::{accept, connected_pair, listener};
    use super::*;

    #[test]
    fn stale_socket_file_is_only_an_af_unix_reparse_file() {
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_ARCHIVE;
        use windows_sys::Win32::System::SystemServices::{
            IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
        };
        let reparse = FILE_ATTRIBUTE_REPARSE_POINT;
        assert!(stale_socket_file(reparse, IO_REPARSE_TAG_AF_UNIX));
        assert!(
            stale_socket_file(reparse | FILE_ATTRIBUTE_ARCHIVE, IO_REPARSE_TAG_AF_UNIX),
            "another attribute bit does not matter"
        );
        assert!(
            !stale_socket_file(FILE_ATTRIBUTE_ARCHIVE, IO_REPARSE_TAG_AF_UNIX),
            "a file that is not a reparse point stays"
        );
        assert!(
            !stale_socket_file(reparse, IO_REPARSE_TAG_SYMLINK),
            "a symlink stays"
        );
        assert!(
            !stale_socket_file(reparse, IO_REPARSE_TAG_MOUNT_POINT),
            "a junction stays"
        );
        assert!(
            !stale_socket_file(reparse | FILE_ATTRIBUTE_DIRECTORY, IO_REPARSE_TAG_AF_UNIX),
            "a directory stays"
        );
    }

    #[test]
    fn a_path_too_long_for_sun_path_is_refused() {
        let err = UnixStream::connect(&"a".repeat(108))
            .err()
            .expect("too long");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    #[test]
    fn connect_to_a_missing_path_fails_with_an_os_error() {
        let err = UnixStream::connect("C:/hvi-no-such-dir/gateway.sock")
            .err()
            .expect("nothing listens there");
        assert!(err.raw_os_error().is_some(), "an OS error: {err}");
    }

    // The test makes and removes a file of its own; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn bind_replaces_a_stale_af_unix_file() {
        let (first, path) = listener("stale");
        // Dropping the listener leaves its socket file behind, as a crash does.
        drop(first);
        let second = UnixListener::bind(&path);
        let _ = std::fs::remove_file(&path);
        second.expect("the stale file is replaced");
    }

    // A host that writes and closes before the accept still has every byte
    // read, then the end of the stream, from the accepted socket.
    // The test removes the socket it bound; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn accepted_stream_reads_what_was_sent_then_the_end() {
        let (listener, path) = listener("eof");
        let mut host = UnixStream::connect(&path).expect("a connect");
        let sent = vec![7u8; 20_000];
        host.write_all(&sent).expect("the host writes");
        drop(host);
        let mut accepted = accept(&listener);
        let _ = std::fs::remove_file(&path);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match accepted.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no end of stream");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("read: {e}"),
            }
        }
        assert_eq!(got, sent);
        assert!(accepted.hung_up(), "the host closed both halves");
    }

    // The bound file's DACL is the protected one for the user and SYSTEM, with
    // nothing inherited from the temporary directory.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn bind_leaves_a_protected_dacl_for_the_user_and_system() {
        use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        use crate::win32::Local;

        let (bound, path) = listener("dacl");
        let file = open_reparse_point(&path, FILE_READ_ATTRIBUTES | READ_CONTROL).expect("open");
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `file` is open with READ_CONTROL; Windows allocates the
        // descriptor for LocalFree.
        let r = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(r, 0, "GetSecurityInfo");
        // SAFETY: allocated by GetSecurityInfo for LocalFree.
        let descriptor = unsafe { Local::new(descriptor) };
        let got = dacl::testing::descriptor_sddl(descriptor.as_ptr());
        drop(file);
        drop(bound);
        let _ = std::fs::remove_file(&path);

        let (flags, aces) = got.strip_prefix("D:").unwrap().split_once('(').unwrap();
        assert!(flags.contains('P'), "the DACL inherits nothing: {got}");
        let user = Sid::current_user().unwrap();
        let want = dacl::testing::sddl(&dacl::socket_file(&user).unwrap());
        assert_eq!(format!("D:({aces}"), want, "the user and SYSTEM alone");
    }

    // A path that holds a plain file is refused before the connect.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn connect_refuses_a_file_that_is_not_a_socket() {
        let path = std::env::temp_dir().join(format!("hvi-not-a-socket-{}", std::process::id()));
        std::fs::write(&path, b"x").expect("a plain file");
        let path = path.to_str().expect("a UTF-8 temporary path");
        let err = UnixStream::connect(path)
            .err()
            .expect("a plain file is no socket");
        let _ = std::fs::remove_file(path);
        assert!(
            err.to_string().contains("not an AF_UNIX socket file"),
            "{err}"
        );
    }

    /// Waits on `watch`, as a worker does, for at most `limit`, and returns
    /// what it found on `listener` and `streams`.
    fn look(
        watch: &mut Watch,
        listener: &UnixListener,
        streams: &[(usize, &UnixStream)],
        limit: Duration,
    ) -> (bool, Vec<(usize, Readiness)>) {
        let timeout = watch.timeout().map_or(limit, |t| t.min(limit));
        crate::win32::wait_any(&[watch.as_handle()], Some(timeout)).unwrap();
        watch.take(listener, streams.iter().copied())
    }

    // A socket added to the watch is read at the next look, without a new
    // network event: here the peer wrote 20,000 bytes and closed before the
    // socket was added, which Winsock records once. The bytes and the end of
    // the stream are both read.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn a_socket_added_after_its_bytes_and_close_is_read_to_the_end() {
        let (listener, path) = listener("watch-fresh");
        let mut host = UnixStream::connect(&path).unwrap();
        let sent: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        host.write_all(&sent).unwrap();
        drop(host);
        let accepted = accept(&listener);
        let _ = std::fs::remove_file(&path);

        let mut watch = Watch::new().unwrap();
        watch.add(&accepted, 7).unwrap();
        assert_eq!(watch.timeout(), Some(Duration::ZERO), "a look is due");
        let (_, found) = look(&mut watch, &listener, &[(7, &accepted)], Duration::ZERO);
        let readiness = found.iter().find(|&&(t, _)| t == 7).map(|&(_, r)| r);
        assert!(readiness.is_some_and(|r| r.readable), "{found:?}");

        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match (&accepted).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no end of stream");
                    look(
                        &mut watch,
                        &listener,
                        &[(7, &accepted)],
                        Duration::from_millis(10),
                    );
                }
                Err(e) => panic!("read: {e}"),
            }
        }
        assert!(got == sent, "every byte, in order");
    }

    // Winsock records FD_CLOSE once, for the first of a half-close and a
    // close, and the watch then looks at the socket for the close. On
    // Windows, AF_UNIX reports a half-close as it reports a close: WSAPoll
    // sets POLLHUP for both, SO_ERROR is clear for both, and a read gives 0 for
    // both. So the close is reported with the half-close, which is what the
    // rebased worker did, and the watch has nothing left to look for.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn a_half_close_reads_as_a_close() {
        let (listener, path) = listener("watch-half");
        let host = UnixStream::connect(&path).unwrap();
        let guest = accept(&listener);
        let _ = std::fs::remove_file(&path);
        let mut watch = Watch::new().unwrap();
        watch.add(&guest, 3).unwrap();
        let streams = [(3, &guest)];
        let _ = look(&mut watch, &listener, &streams, Duration::ZERO);
        assert_eq!(watch.timeout(), None, "nothing is due");

        host.shutdown(Shutdown::Write).unwrap();
        let (_, found) = look(&mut watch, &listener, &streams, Duration::from_secs(5));
        let readiness = found.iter().find(|&&(t, _)| t == 3).map(|&(_, r)| r);
        assert!(
            readiness.is_some_and(|r| r.read_closed && r.write_closed && !r.error),
            "{found:?}"
        );
        assert_eq!(watch.timeout(), None, "the close is reported once");
        drop(host);
        let (_, found) = look(&mut watch, &listener, &streams, Duration::from_millis(50));
        assert!(
            found
                .iter()
                .all(|&(_, r)| !r.write_closed && !r.read_closed),
            "{found:?}"
        );
    }

    // The listener's waiting connection is reported once it is watched, and a
    // socket the watch is no longer given is forgotten.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn a_waiting_connection_is_reported_and_a_dropped_socket_forgotten() {
        let (listener, path) = listener("watch-accept");
        let mut watch = Watch::new().unwrap();
        watch.listen(&listener).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (accepting, _) = look(&mut watch, &listener, &[], Duration::from_secs(5));
        assert!(accepting);
        let guest = accept(&listener);
        watch.add(&guest, 9).unwrap();
        let (_, found) = look(&mut watch, &listener, &[], Duration::ZERO);
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(watch.timeout(), None);
        watch.unlisten(&listener);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_connected_pair_carries_bytes_both_ways() {
        let (mut a, mut b) = connected_pair("pair");
        a.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = b.read_exact(&mut buf) {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(&buf, b"ping");
        assert_eq!(
            b.peek(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        b.write_all(b"pong").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = a.read_exact(&mut buf) {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(&buf, b"pong");
    }
}
