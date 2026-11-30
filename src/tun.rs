pub trait IpDevice: Send {
    fn read_packet<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>;
    fn write_packet<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>>;
}

pub struct TunOptions {
    pub name: String,
    pub mtu: usize,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub configure: bool,
    pub persist: bool,
}

#[cfg(unix)]
mod platform {
    use super::{IpDevice, TunOptions};
    use crate::Result;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::pin::Pin;
    use tokio::io::unix::AsyncFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: i16 = 0x0001;
    const IFF_NO_PI: i16 = 0x1000;

    pub struct TunDevice {
        fd: AsyncFd<OwnedFd>,
        pub name: String,
    }

    impl TunDevice {
        pub fn create(options: &TunOptions) -> Result<Self> {
            let raw = unsafe {
                libc::open(
                    c"/dev/net/tun".as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(format!(
                    "failed to open /dev/net/tun: {} (are you root?)",
                    io::Error::last_os_error()
                )
                .into());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut request = [0u8; 40];
            let name_bytes = options.name.as_bytes();
            if name_bytes.len() >= 16 {
                return Err("interface name must be shorter than 16 bytes".into());
            }
            request[..name_bytes.len()].copy_from_slice(name_bytes);
            let mut flags = IFF_TUN | IFF_NO_PI;
            if options.persist {
                flags |= 0x0800; // IFF_PERSIST
            }
            request[16..18].copy_from_slice(&flags.to_ne_bytes());
            let ret = unsafe { libc::ioctl(raw, TUNSETIFF as _, request.as_mut_ptr()) };
            if ret < 0 {
                return Err(format!("TUNSETIFF failed: {}", io::Error::last_os_error()).into());
            }
            let end = request[..16]
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(16);
            let name = String::from_utf8_lossy(&request[..end]).into_owned();
            let fd = unsafe { AsyncFd::register(owned) }.map_err(|err| err.to_string())?;
            let device = Self { fd, name };
            if options.configure {
                device.configure(options)?;
            }
            Ok(device)
        }

        fn configure(&self, options: &TunOptions) -> Result<()> {
            run_ip(&[
                "link",
                "set",
                "dev",
                &self.name,
                "mtu",
                &options.mtu.to_string(),
            ])?;
            if let Some(ipv4) = &options.ipv4 {
                run_ip(&["addr", "add", &format!("{ipv4}/32"), "dev", &self.name])?;
            }
            if let Some(ipv6) = &options.ipv6 {
                run_ip(&["addr", "add", &format!("{ipv6}/128"), "dev", &self.name])?;
            }
            run_ip(&["link", "set", "dev", &self.name, "up"])?;
            Ok(())
        }
    }

    fn run_ip(args: &[&str]) -> Result<()> {
        let output = std::process::Command::new("ip").args(args).output()?;
        if !output.status.success() {
            return Err(format!(
                "ip {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        Ok(())
    }

    impl IpDevice for TunDevice {
        fn read_packet<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                loop {
                    let mut guard = self.fd.readable().await?;
                    let result = guard.try_io(|async_fd| {
                        let fd = async_fd.get_ref().as_raw_fd();
                        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    });
                    match result {
                        Ok(Ok(n)) => return Ok(n),
                        Ok(Err(err)) => return Err(err),
                        Err(_) => continue,
                    }
                }
            })
        }

        fn write_packet<'a>(
            &'a mut self,
            packet: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                loop {
                    let mut guard = self.fd.writable().await?;
                    let result = guard.try_io(|async_fd| {
                        let fd = async_fd.get_ref().as_raw_fd();
                        let n = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
                        if n < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    });
                    match result {
                        Ok(Ok(n)) if n == packet.len() => return Ok(()),
                        Ok(Ok(_)) => {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN write"))
                        }
                        Ok(Err(err)) => return Err(err),
                        Err(_) => continue,
                    }
                }
            })
        }
    }

    pub fn create(options: &TunOptions) -> Result<TunDevice> {
        TunDevice::create(options)
    }
}

#[cfg(windows)]
mod platform {
    use super::{IpDevice, TunOptions};
    use crate::Result;
    use std::ffi::c_void;
    use std::io;
    use std::pin::Pin;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use tokio::sync::mpsc;

    type Handle = *mut c_void;
    type Adapter = *mut c_void;
    type Session = *mut c_void;
    type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Adapter;
    type OpenAdapter = unsafe extern "system" fn(*const u16) -> Adapter;
    type CloseAdapter = unsafe extern "system" fn(Adapter);
    type StartSession = unsafe extern "system" fn(Adapter, u32) -> Session;
    type EndSession = unsafe extern "system" fn(Session);
    type GetReadWaitEvent = unsafe extern "system" fn(Session) -> Handle;
    type ReceivePacket = unsafe extern "system" fn(Session, *mut u32) -> *mut u8;
    type ReleaseReceivePacket = unsafe extern "system" fn(Session, *const u8);
    type AllocateSendPacket = unsafe extern "system" fn(Session, u32) -> *mut u8;
    type SendPacket = unsafe extern "system" fn(Session, *const u8);

    const SESSION_CAPACITY: u32 = 0x40_0000;
    const INFINITE: u32 = u32::MAX;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const ADAPTER_GUID: Guid = Guid {
        data1: 0x8f4c_5d21,
        data2: 0x7a83,
        data3: 0x4c9e,
        data4: [0x9b, 0x11, 0x5e, 0x2a, 0x6c, 0x44, 0x0d, 0x73],
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: Handle) -> i32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn SetEvent(handle: Handle) -> i32;
    }

    struct WintunApi {
        module: Handle,
        create_adapter: CreateAdapter,
        open_adapter: OpenAdapter,
        close_adapter: CloseAdapter,
        start_session: StartSession,
        end_session: EndSession,
        get_read_wait_event: GetReadWaitEvent,
        receive_packet: ReceivePacket,
        release_receive_packet: ReleaseReceivePacket,
        allocate_send_packet: AllocateSendPacket,
        send_packet: SendPacket,
    }

    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    impl WintunApi {
        fn load() -> Result<Self> {
            let library = wide("wintun.dll");
            let module = unsafe { LoadLibraryW(library.as_ptr()) };
            if module.is_null() {
                return Err(format!(
                    "failed to load wintun.dll: {}. Place wintun.dll next to the executable.",
                    io::Error::last_os_error()
                )
                .into());
            }
            let api = Self {
                module,
                create_adapter: unsafe { symbol(module, "WintunCreateAdapter")? },
                open_adapter: unsafe { symbol(module, "WintunOpenAdapter")? },
                close_adapter: unsafe { symbol(module, "WintunCloseAdapter")? },
                start_session: unsafe { symbol(module, "WintunStartSession")? },
                end_session: unsafe { symbol(module, "WintunEndSession")? },
                get_read_wait_event: unsafe { symbol(module, "WintunGetReadWaitEvent")? },
                receive_packet: unsafe { symbol(module, "WintunReceivePacket")? },
                release_receive_packet: unsafe { symbol(module, "WintunReleaseReceivePacket")? },
                allocate_send_packet: unsafe { symbol(module, "WintunAllocateSendPacket")? },
                send_packet: unsafe { symbol(module, "WintunSendPacket")? },
            };
            Ok(api)
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn symbol<T: Copy>(module: Handle, name: &str) -> Result<T> {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        let address = GetProcAddress(module, bytes.as_ptr());
        if address.is_null() {
            FreeLibrary(module);
            return Err(format!("wintun.dll does not export {name}").into());
        }
        Ok(std::mem::transmute_copy(&address))
    }

    fn run_netsh(args: &[&str]) -> Result<()> {
        let output = std::process::Command::new("netsh").args(args).output()?;
        if !output.status.success() {
            return Err(format!(
                "netsh {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        Ok(())
    }

    fn configure(name: &str, options: &TunOptions) -> Result<()> {
        if let Some(ipv4) = &options.ipv4 {
            run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name=\"{name}\""),
                "static",
                ipv4,
                "255.255.255.255",
            ])?;
            run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &format!("\"{name}\""),
                &format!("mtu={}", options.mtu),
            ])?;
        }
        if let Some(ipv6) = &options.ipv6 {
            run_netsh(&[
                "interface",
                "ipv6",
                "set",
                "address",
                &format!("interface=\"{name}\""),
                &format!("{ipv6}/128"),
            ])?;
            run_netsh(&[
                "interface",
                "ipv6",
                "set",
                "subinterface",
                &format!("\"{name}\""),
                &format!("mtu={}", options.mtu),
            ])?;
        }
        Ok(())
    }

    pub struct TunDevice {
        pub name: String,
        adapter: Adapter,
        session: Session,
        read_event: Handle,
        inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        outbound: Option<mpsc::Sender<Vec<u8>>>,
        stop: Arc<AtomicBool>,
        api: Arc<WintunApi>,
        threads: Vec<JoinHandle<()>>,
    }

    impl TunDevice {
        pub fn create(options: &TunOptions) -> Result<Self> {
            let name = if options.name.is_empty() {
                "carp"
            } else {
                &options.name
            };
            if name.len() > 128 {
                return Err("interface name is too long".into());
            }
            let api = Arc::new(WintunApi::load()?);
            let name_wide = wide(name);
            let tunnel_type = wide("Carp");
            let mut adapter = unsafe {
                (api.create_adapter)(name_wide.as_ptr(), tunnel_type.as_ptr(), &ADAPTER_GUID)
            };
            if adapter.is_null() {
                adapter = unsafe { (api.open_adapter)(name_wide.as_ptr()) };
            }
            if adapter.is_null() {
                let message = io::Error::last_os_error();
                unsafe {
                    FreeLibrary(api.module);
                }
                return Err(format!("failed to create Wintun adapter: {message}").into());
            }

            if options.configure {
                if let Err(err) = configure(name, options) {
                    unsafe {
                        (api.close_adapter)(adapter);
                        FreeLibrary(api.module);
                    }
                    return Err(err);
                }
            }

            let session = unsafe { (api.start_session)(adapter, SESSION_CAPACITY) };
            if session.is_null() {
                let message = io::Error::last_os_error();
                unsafe {
                    (api.close_adapter)(adapter);
                    FreeLibrary(api.module);
                }
                return Err(format!("failed to start Wintun session: {message}").into());
            }
            let read_event = unsafe { (api.get_read_wait_event)(session) };
            if read_event.is_null() {
                unsafe {
                    (api.end_session)(session);
                    (api.close_adapter)(adapter);
                    FreeLibrary(api.module);
                }
                return Err("failed to get the Wintun read event".into());
            }

            let stop = Arc::new(AtomicBool::new(false));
            let (inbound_tx, inbound) = mpsc::unbounded_channel();
            let (outbound, outbound_rx) = mpsc::channel(256);
            let reader = {
                let api = api.clone();
                let stop = stop.clone();
                let session = session as usize;
                let read_event = read_event as usize;
                std::thread::spawn(move || {
                    receive_loop(
                        api,
                        session as Session,
                        read_event as Handle,
                        stop,
                        inbound_tx,
                    )
                })
            };
            let writer = {
                let api = api.clone();
                let stop = stop.clone();
                let session = session as usize;
                std::thread::spawn(move || send_loop(api, session as Session, stop, outbound_rx))
            };

            Ok(Self {
                name: name.to_string(),
                adapter,
                session,
                read_event,
                inbound,
                outbound: Some(outbound),
                stop,
                api,
                threads: vec![reader, writer],
            })
        }
    }

    fn receive_loop(
        api: Arc<WintunApi>,
        session: Session,
        read_event: Handle,
        stop: Arc<AtomicBool>,
        packets: mpsc::UnboundedSender<Vec<u8>>,
    ) {
        while !stop.load(Ordering::Relaxed) {
            let mut size = 0u32;
            let packet = unsafe { (api.receive_packet)(session, &mut size) };
            if !packet.is_null() {
                let data = unsafe { std::slice::from_raw_parts(packet, size as usize) }.to_vec();
                unsafe {
                    (api.release_receive_packet)(session, packet);
                }
                if packets.send(data).is_err() {
                    break;
                }
                continue;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS) {
                let result = unsafe { WaitForSingleObject(read_event, INFINITE) };
                if result == u32::MAX {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    fn send_loop(
        api: Arc<WintunApi>,
        session: Session,
        stop: Arc<AtomicBool>,
        mut packets: mpsc::Receiver<Vec<u8>>,
    ) {
        while let Some(packet) = packets.blocking_recv() {
            while !stop.load(Ordering::Relaxed) {
                let destination =
                    unsafe { (api.allocate_send_packet)(session, packet.len() as u32) };
                if destination.is_null() {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                unsafe {
                    ptr::copy_nonoverlapping(packet.as_ptr(), destination, packet.len());
                    (api.send_packet)(session, destination);
                }
                break;
            }
        }
    }

    impl Drop for TunDevice {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.outbound.take();
            unsafe {
                SetEvent(self.read_event);
            }
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
            unsafe {
                (self.api.end_session)(self.session);
                (self.api.close_adapter)(self.adapter);
                FreeLibrary(self.api.module);
            }
        }
    }

    unsafe impl Send for TunDevice {}

    impl IpDevice for TunDevice {
        fn read_packet<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                let packet = self
                    .inbound
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("Wintun session closed"))?;
                if packet.len() > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Wintun packet exceeds the MTU",
                    ));
                }
                buf[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            })
        }

        fn write_packet<'a>(
            &'a mut self,
            packet: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                let sender = self
                    .outbound
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Wintun session closed"))?;
                sender
                    .send(packet.to_vec())
                    .await
                    .map_err(|_| io::Error::other("Wintun send queue closed"))
            })
        }
    }

    pub fn create(options: &TunOptions) -> Result<TunDevice> {
        TunDevice::create(options)
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::{IpDevice, TunOptions};
    use crate::Result;
    use std::io;
    use std::pin::Pin;

    pub struct TunDevice {
        pub name: String,
    }

    impl IpDevice for TunDevice {
        fn read_packet<'a>(
            &'a mut self,
            _buf: &'a mut [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async {
                Err(io::Error::other(
                    "TUN is only implemented on Linux and Windows",
                ))
            })
        }

        fn write_packet<'a>(
            &'a mut self,
            _packet: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async {
                Err(io::Error::other(
                    "TUN is only implemented on Linux and Windows",
                ))
            })
        }
    }

    pub fn create(_options: &TunOptions) -> Result<TunDevice> {
        Err("nativetun is only supported on Linux and Windows".into())
    }
}

pub use platform::{create, TunDevice};
