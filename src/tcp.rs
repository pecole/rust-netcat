use std::io::{self, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::Duration;

/// Build a "host:port" string that also works for bare IPv6 literals.
fn format_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn run_client(
    host: &str,
    port: u16,
    timeout: Option<u64>,
    exec: Option<&str>,
    verbose: u8,
) -> io::Result<()> {
    let addr_str = format_addr(host, port);
    let stream = if let Some(secs) = timeout {
        let sockaddr = addr_str
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "could not resolve address"))?;
        TcpStream::connect_timeout(&sockaddr, Duration::from_secs(secs))?
    } else {
        TcpStream::connect(&addr_str)?
    };

    if verbose > 0 {
        eprintln!(
            "Connected to {} ({})",
            addr_str,
            stream.peer_addr().map(|a| a.to_string()).unwrap_or_default()
        );
    }

    if let Some(secs) = timeout {
        stream.set_read_timeout(Some(Duration::from_secs(secs)))?;
    }

    match exec {
        Some(cmd) => exec_over_stream(stream, cmd, verbose),
        None => relay(stream, &mut Input::stdin(), 0, io::stdout()),
    }
}

pub fn run_server(
    bind_addr: &str,
    port: u16,
    keep_open: bool,
    exec: Option<&str>,
    verbose: u8,
) -> io::Result<()> {
    let listener = TcpListener::bind((bind_addr, port))?;
    if verbose > 0 {
        eprintln!("Listening on {bind_addr}:{port}");
    }

    let mut input = None;
    for connection in 0.. {
        let (stream, peer) = listener.accept()?;
        if verbose > 0 {
            eprintln!("Connection received from {peer}");
        }

        let result = match exec {
            Some(cmd) => exec_over_stream(stream, cmd, verbose),
            None => {
                let input = input.get_or_insert_with(Input::stdin);
                relay(stream, input, connection, io::stdout())
            }
        };
        if let Err(e) = result {
            eprintln!("connection error: {e}");
        }

        if verbose > 0 {
            eprintln!("Connection from {peer} closed");
        }

        if !keep_open {
            break;
        }
    }

    Ok(())
}

/// Stdin, read by a single thread for the whole run, so that with `-k` a read
/// left over from one connection doesn't swallow input meant for the next.
struct Input {
    events: Receiver<Event>,
    sender: SyncSender<Event>,
    /// Typed input never ends by itself, so it doesn't keep a connection open.
    interactive: bool,
    ended: bool,
}

enum Event {
    Data(Vec<u8>),
    InputEnded,
    /// The peer of this connection (counted from 0) stopped sending.
    PeerEnded(usize),
}

impl Input {
    fn new(mut source: impl Read + Send + 'static, interactive: bool) -> Self {
        let (sender, events) = mpsc::sync_channel(16);
        let from_source = sender.clone();
        thread::spawn(move || {
            let mut buf = [0; 8192];
            loop {
                let event = match source.read(&mut buf) {
                    Ok(0) => Event::InputEnded,
                    Ok(n) => Event::Data(buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => Event::InputEnded,
                };
                let ended = matches!(event, Event::InputEnded);
                if from_source.send(event).is_err() || ended {
                    return;
                }
            }
        });
        Input {
            events,
            sender,
            interactive,
            ended: false,
        }
    }

    fn stdin() -> Self {
        Self::new(io::stdin(), io::stdin().is_terminal())
    }
}

/// Relay data between the input, the socket and `output`, in both directions
/// at once. Returns when both directions are done, or as soon as the peer is
/// done if the input is interactive.
fn relay(
    mut stream: TcpStream,
    input: &mut Input,
    connection: usize,
    mut output: impl Write + Send + 'static,
) -> io::Result<()> {
    let mut sock_in = stream.try_clone()?;
    let peer_ended = input.sender.clone();
    let reader = thread::spawn(move || {
        let _ = io::copy(&mut sock_in, &mut output);
        let _ = output.flush();
        let _ = peer_ended.send(Event::PeerEnded(connection));
    });

    while !input.ended {
        match input.events.recv() {
            Ok(Event::Data(data)) => {
                if stream.write_all(&data).is_err() {
                    break;
                }
            }
            Ok(Event::PeerEnded(c)) if c == connection && input.interactive => break,
            Ok(Event::PeerEnded(_)) => {}
            Ok(Event::InputEnded) | Err(_) => input.ended = true,
        }
    }

    let _ = stream.shutdown(Shutdown::Write);
    let _ = reader.join();
    Ok(())
}

/// Spawn `cmd` in a shell and wire its stdin/stdout/stderr to the socket.
///
/// This is netcat's classic `-e` behavior. It hands a shell to whoever is on
/// the other end of the connection, so only use it against systems and
/// networks you're authorized to test (CTF boxes, your own lab, an
/// authorized pentest engagement).
fn exec_over_stream(stream: TcpStream, cmd: &str, verbose: u8) -> io::Result<()> {
    if verbose > 0 {
        eprintln!("Executing `{cmd}` and wiring it to the connection");
    }

    let mut child = if cfg!(target_os = "windows") {
        Command::new("cmd")
            .args(["/C", cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?
    } else {
        Command::new("sh")
            .args(["-c", cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?
    };

    let mut child_stdin = child.stdin.take().expect("child stdin was piped");
    let mut child_stdout = child.stdout.take().expect("child stdout was piped");
    let mut child_stderr = child.stderr.take().expect("child stderr was piped");

    let mut sock_in = stream.try_clone()?;
    let mut sock_out = stream.try_clone()?;
    let mut sock_err = stream.try_clone()?;

    let t_in = thread::spawn(move || {
        let _ = io::copy(&mut sock_in, &mut child_stdin);
    });
    let t_out = thread::spawn(move || {
        let _ = io::copy(&mut child_stdout, &mut sock_out);
    });
    let t_err = thread::spawn(move || {
        let _ = io::copy(&mut child_stderr, &mut sock_err);
    });

    let _ = child.wait();
    let _ = t_out.join();
    let _ = t_err.join();
    // the command is done and its output sent: hang up, which also ends the
    // read in t_in
    let _ = stream.shutdown(Shutdown::Both);
    let _ = t_in.join();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Input that stays open, like a terminal nobody is typing in, and yields
    /// whatever is sent to it.
    struct Typed(Receiver<Vec<u8>>);

    impl Read for Typed {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let data = self.0.recv().unwrap_or_default();
            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
    }

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (listener.accept().unwrap().0, peer)
    }

    #[test]
    fn typed_input_does_not_hold_up_the_next_connection() {
        let (typing, typed) = mpsc::channel();
        let mut input = Input::new(Typed(typed), true);
        let output = Output::default();

        for (i, msg) in ["first", "second"].into_iter().enumerate() {
            let (stream, mut peer) = connected_pair();
            let reply = format!("reply to {msg}");
            typing.send(reply.clone().into_bytes()).unwrap();
            let talk = thread::spawn(move || {
                let mut got = vec![0; reply.len()];
                peer.read_exact(&mut got).unwrap();
                peer.write_all(msg.as_bytes()).unwrap();
                assert_eq!(got, reply.as_bytes());
            });
            relay(stream, &mut input, i, output.clone()).unwrap();
            talk.join().unwrap();
        }

        assert_eq!(*output.0.lock().unwrap(), b"firstsecond");
    }

    #[test]
    fn piped_input_is_sent_in_full_after_the_peer_stops_sending() {
        let (stream, mut peer) = connected_pair();
        peer.shutdown(Shutdown::Write).unwrap();
        let data = vec![7; 1_000_000];
        let mut input = Input::new(io::Cursor::new(data.clone()), false);
        let received = thread::spawn(move || {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            got
        });
        relay(stream, &mut input, 0, Output::default()).unwrap();
        assert!(received.join().unwrap() == data);
    }
}
