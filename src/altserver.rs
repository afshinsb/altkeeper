//! Funzione AltServer: AltStore Classic, sul telefono, ci trova via Bonjour e ci manda le sue
//! richieste, così il tasto *Refresh All* e l'installazione delle app funzionano senza AltServer
//! su un computer e senza VPN.
//!
//! Il protocollo è quello di `Shared/Server Protocol/ServerProtocol.swift` di AltStore: TCP
//! semplice, ogni messaggio è un intero a 32 bit (little-endian) con la lunghezza e poi un JSON.
//! AltStore apre una connessione nuova per ogni operazione. Il servizio Bonjour è
//! `_altserver._tcp` e DEVE avere il record TXT `serverID`, altrimenti AltStore lo ignora.
//!
//! Cosa fa per ogni richiesta:
//! - `AnisetteDataRequest`: dati anisette (stessa identità del login), per il login di AltStore.
//! - `InstallProvisioningProfilesRequest`: installa i profili che AltStore ha scaricato da Apple
//!   (è il rinnovo). Non toglie mai profili dal telefono, nemmeno se `activeProfiles` lo chiede.
//! - `RemoveProvisioningProfilesRequest`: toglie i profili di quei bundle.
//! - `PrepareAppRequest` + byte dell'IPA + `BeginInstallationRequest`: installa l'app già firmata
//!   da AltStore, con risposte di avanzamento fino a 1.0.
//! - `RemoveAppRequest`: disinstalla un'app.
//! - `EnableUnsignedCodeExecutionRequest`: abilita JIT collegando brevemente il debugger al processo.
//!
//! Ogni connessione gira in un thread con un runtime suo (il collegamento al telefono non è
//! `Send`) e una richiesta alla volta.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::rc::Rc;
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;

use crate::{apple, phone, profile};
use crate::altserver_routes::{self, Routes, Target, canonical_udid};

const SERVICE_TYPE: &str = "_altserver._tcp.local.";
const MAX_JSON: usize = 4 * 1024 * 1024;
/// L'IPA si tiene in memoria: oltre questa soglia si rifiuta.
const MAX_IPA: u64 = 1024 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(120);
const IPA_TIMEOUT: Duration = Duration::from_secs(600);

// Codici di `ALTServerError` (Shared/Categories/NSError+ALTServerError.h).
const ERR_DEVICE_NOT_FOUND: i32 = 3;
const ERR_INVALID_REQUEST: i32 = 5;
const ERR_INVALID_APP: i32 = 7;
const ERR_INSTALLATION_FAILED: i32 = 8;
const ERR_UNSUPPORTED_IOS: i32 = 10;
const ERR_UNKNOWN_REQUEST: i32 = 11;
const ERR_INVALID_ANISETTE: i32 = 13;
const ERR_APP_DELETION_FAILED: i32 = 16;

/// Nome completo del servizio annunciato, per toglierlo alla chiusura.
static SERVICE_FULLNAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[derive(Clone)]
struct Ctx {
    phone: Option<SocketAddr>,
    root: PathBuf,
    #[cfg(test)]
    installs: Option<Arc<InstallProbe>>,
}

#[cfg(test)]
struct InstallProbe {
    started: tokio::sync::mpsc::UnboundedSender<(String, PathBuf)>,
    finish: tokio::sync::Semaphore,
}

impl Target {
    fn log(&self, message: &str) {
        crate::log::device_line(&self.dir, &format!("[altserver] {message}"));
    }
}

fn log(msg: &str) {
    crate::log::line(&format!("[altserver] {msg}"));
}

// ---------------------------------------------------------------------------------------------
// Avvio: ascolto e annuncio Bonjour
// ---------------------------------------------------------------------------------------------

/// Si mette in ascolto sulla porta indicata (0 = una a caso), annuncia il servizio e torna:
/// le connessioni le gestiscono thread propri. Restituisce la porta.
pub fn start(port: u16, phone: Option<SocketAddr>) -> Result<u16, String> {
    let root = std::env::current_dir().map_err(phone::dbg)?;
    let ctx = Ctx { phone, root, #[cfg(test)] installs: None };
    phone::start_auto_pair_monitor();
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| {
        crate::tr!(
            format!("AltServer: non riesco ad ascoltare sulla porta {port}: {e}"),
            format!("AltServer: cannot listen on port {port}: {e}")
        )
    })?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let id = server_id()?;
    crate::devices::load(&ctx.root)?;
    altserver_routes::start_discovery(ctx.root.clone(), phone)?;
    register_bonjour(port, &id)?;
    log(&crate::tr!(
        format!("in ascolto sulla porta {port}, serverID {}...", &id[..8]),
        format!("listening on port {port}, serverID {}...", &id[..8])
    ));

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let ctx = ctx.clone();
            let _ = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let peer = stream
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        return;
                    };
                    rt.block_on(async move {
                        if stream.set_nonblocking(true).is_err() {
                            return;
                        }
                        let Ok(stream) = TcpStream::from_std(stream) else {
                            return;
                        };
                        handle_connection(stream, ctx, &peer).await;
                    });
                });
        }
    });
    Ok(port)
}

/// Identificativo stabile del server (32 caratteri esadecimali casuali), in `state/altserver-id`.
fn server_id() -> Result<String, String> {
    let path = std::path::Path::new("state").join("altserver-id");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = s.trim().to_string();
        if s.len() >= 8 {
            return Ok(s);
        }
    }
    let mut bytes = [0u8; 16];
    // Generatore del sistema operativo, uguale su Linux, macOS e Windows (rustls è già una
    // dipendenza: nessun crate in più).
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| {
            crate::tr!(
                "non riesco a generare il serverID: numeri casuali non disponibili",
                "cannot generate serverID: secure randomness unavailable"
            )
            .to_string()
        })?;
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let _ = std::fs::create_dir_all("state");
    std::fs::write(&path, &id).map_err(|e| {
        crate::tr!(
            format!("non riesco a salvare il serverID: {e}"),
            format!("cannot save serverID: {e}")
        )
    })?;
    Ok(id)
}

fn hostname() -> String {
    let mut command = std::process::Command::new("hostname");
    crate::process::suppress_console(&mut command);
    command
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        // Su Windows, se `hostname` non risponde, c'è sempre COMPUTERNAME.
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().split('.').next().unwrap_or("").to_string())
        // Un nome fatto solo di cifre (a volte è un pezzo di IP) non dice niente.
        .filter(|s| !s.is_empty() && !s.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| "altkeeper".into())
}

/// Il nome con cui questo server si presenta, lo stesso usato nell'annuncio Bonjour.
pub fn instance_name() -> String {
    format!("altkeeper-{}", hostname())
}

/// Il serverID: AltStore riconosce il server da questo, non dall'indirizzo.
pub fn id() -> Result<String, String> {
    server_id()
}

fn register_bonjour(port: u16, id: &str) -> Result<(), String> {
    let daemon =
        phone::mdns().ok_or(crate::tr!("Bonjour non disponibile", "Bonjour unavailable"))?;
    let host = hostname();
    let props = [("serverID", id)];
    let info = mdns_sd::ServiceInfo::new(
        SERVICE_TYPE,
        &format!("altkeeper-{host}"),
        // Nome host Bonjour stabile e unico, che non dipende dal nome del computer.
        &format!("altkeeper-{}.local.", &id[..8]),
        "",
        port,
        &props[..],
    )
    .map_err(|e| format!("Bonjour: {e}"))?
    .enable_addr_auto();
    let _ = SERVICE_FULLNAME.set(info.get_fullname().to_string());
    daemon.register(info).map_err(|e| format!("Bonjour: {e}"))?;
    Ok(())
}

/// Toglie l'annuncio Bonjour mandando il "commiato": AltStore e gli altri telefoni non tengono
/// in memoria un server che non c'è più.
pub fn stop() {
    if let (Some(daemon), Some(name)) = (phone::mdns(), SERVICE_FULLNAME.get()) {
        if let Ok(done) = daemon.unregister(name) {
            let _ = done.recv_timeout(Duration::from_secs(2));
        }
        log(crate::tr!(
            "annuncio Bonjour tolto",
            "Bonjour announcement removed"
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Messaggi
// ---------------------------------------------------------------------------------------------

/// Legge un messaggio: `None` se l'altro ha chiuso tra un messaggio e l'altro.
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0u8; 4];
    match tokio::time::timeout(IO_TIMEOUT, r.read_exact(&mut len)).await {
        Err(_) => {
            return Err(crate::tr!(
                "nessuna richiesta entro il tempo limite",
                "no request received before timeout"
            )
            .into())
        }
        Ok(Err(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Ok(Err(e)) => return Err(e.to_string()),
        Ok(Ok(_)) => {}
    }
    let n = i32::from_le_bytes(len);
    if n <= 0 || n as usize > MAX_JSON {
        return Err(crate::tr!(
            format!("lunghezza del messaggio non valida: {n}"),
            format!("invalid message length: {n}")
        ));
    }
    let mut body = vec![0u8; n as usize];
    tokio::time::timeout(IO_TIMEOUT, r.read_exact(&mut body))
        .await
        .map_err(|_| {
            crate::tr!(
                "messaggio incompleto: tempo scaduto",
                "incomplete message: timed out"
            )
            .to_string()
        })?
        .map_err(|e| e.to_string())?;
    Ok(Some(body))
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let mut out = (body.len() as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&body);
    w.write_all(&out).await.map_err(|e| e.to_string())
}

fn simple(identifier: &str) -> Value {
    json!({ "version": 1, "identifier": identifier })
}

fn progress(p: f64) -> Value {
    json!({ "version": 1, "identifier": "InstallationProgressResponse", "progress": p })
}

/// `ErrorResponse` v3 con il solo codice (`errorCode`, il campo storico).
fn error(code: i32) -> Value {
    json!({ "version": 3, "identifier": "ErrorResponse", "errorCode": code })
}

// ---------------------------------------------------------------------------------------------
// Una connessione
// ---------------------------------------------------------------------------------------------

fn device_request(identifier: &str) -> bool {
    matches!(
        identifier,
        "InstallProvisioningProfilesRequest"
            | "RemoveProvisioningProfilesRequest"
            | "RemoveAppRequest"
            | "EnableUnsignedCodeExecutionRequest"
            | "PrepareAppRequest"
    )
}

fn route_request(
    root: &std::path::Path,
    bound: &mut Option<Target>,
    req: &Value,
) -> Result<Target, i32> {
    let udid = req["udid"].as_str().and_then(canonical_udid).ok_or(ERR_INVALID_REQUEST)?;
    if let Some(target) = bound {
        return (target.udid == udid).then(|| target.clone()).ok_or(ERR_INVALID_REQUEST);
    }
    let routes = Routes::load(root).map_err(|_| ERR_DEVICE_NOT_FOUND)?;
    let target = routes.lookup(&udid).cloned().ok_or(ERR_DEVICE_NOT_FOUND)?;
    *bound = Some(target.clone());
    Ok(target)
}

async fn handle_connection(stream: TcpStream, ctx: Ctx, peer: &str) {
    let (mut rd, wr) = stream.into_split();
    let wr = Rc::new(tokio::sync::Mutex::new(wr));
    let mut bound = None;

    loop {
        let frame = match read_frame(&mut rd).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                log(&format!("{peer}: {e}"));
                break;
            }
        };
        let req: Value = match serde_json::from_slice(&frame) {
            Ok(v) => v,
            Err(_) => {
                let _ = send(&wr, &error(ERR_INVALID_REQUEST)).await;
                break;
            }
        };
        let id = req["identifier"].as_str().unwrap_or("");
        let target = if device_request(id) {
            match route_request(&ctx.root, &mut bound, &req) {
                Ok(target) => Some(target),
                Err(code) => {
                    log(&format!("{peer}: rejected device routing ({code})"));
                    let _ = send(&wr, &error(code)).await;
                    break;
                }
            }
        } else {
            None
        };

        let reply = if let Some(target) = target {
            target.log(id);
            // Keep large device futures off the connection thread's stack.
            let reply = match id {
                "InstallProvisioningProfilesRequest" => Box::pin(install_profiles(&ctx, &target, &req)).await,
                "RemoveProvisioningProfilesRequest" => Box::pin(remove_profiles(&ctx, &target, &req)).await,
                "RemoveAppRequest" => Box::pin(remove_app(&ctx, &target, &req)).await,
                "EnableUnsignedCodeExecutionRequest" => Box::pin(enable_unsigned_code_execution(&ctx, &target, &req)).await,
                "PrepareAppRequest" => {
                    match Box::pin(receive_and_install(&mut rd, &wr, &ctx, &target, &req)).await {
                        Ok(()) => progress(1.0),
                        Err(code) => error(code),
                    }
                }
                _ => unreachable!(),
            };
            let outcome = reply["errorCode"].as_i64().map_or_else(
                || reply["identifier"].as_str().unwrap_or("?").to_owned(),
                |code| format!("error {code}"),
            );
            target.log(&format!("{id}: {outcome}"));
            log(&format!("profile {}: {id} -> {outcome}", target.id));
            reply
        } else if id == "AnisetteDataRequest" {
            Box::pin(anisette(&ctx)).await
        } else {
            error(ERR_UNKNOWN_REQUEST)
        };
        let incomplete_upload = id == "PrepareAppRequest" && reply["errorCode"].is_number();
        if send(&wr, &reply).await.is_err() || incomplete_upload {
            break;
        }
    }
}

fn requested_jit_pid(req: &Value) -> Result<Option<u32>, String> {
    if let Some(pid) = req.get("processID") {
        let pid = pid
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .ok_or_else(|| "JIT request contains an invalid process ID.".to_string())?;
        return Ok(Some(pid));
    }
    if req
        .get("processName")
        .and_then(Value::as_str)
        .is_some_and(|name| !name.trim().is_empty())
    {
        return Ok(None);
    }
    Err("JIT request must contain a process ID or process name.".into())
}

async fn enable_unsigned_code_execution(ctx: &Ctx, target: &Target, req: &Value) -> Value {
    let process_id = match requested_jit_pid(req) {
        Ok(pid) => pid,
        Err(message) => {
            target.log(&message);
            return error(ERR_INVALID_REQUEST);
        }
    };
    let process_name = req.get("processName").and_then(Value::as_str);

    let _work = altserver_routes::lock(&target.dir).await;
    let mut link = match phone_link(ctx, target).await {
        Ok(link) => link,
        Err(code) => return error(code),
    };
    let pid = match process_id {
        Some(pid) => pid,
        None => {
            let processes = match phone::with_timeout(
                "Listing running apps for JIT",
                Duration::from_secs(30),
                link.running_apps(),
            )
            .await
            {
                Ok(processes) => processes,
                Err(_) => {
                    target.log("JIT failed while listing running apps.");
                    return error(ERR_UNSUPPORTED_IOS);
                }
            };
            match phone::resolve_running_app_name(&processes, process_name.unwrap_or_default()) {
                Some(pid) => pid,
                None => {
                    target.log(&format!(
                        "JIT failed: process {:?} is not running or is ambiguous",
                        process_name.unwrap_or_default()
                    ));
                    return error(ERR_INVALID_APP);
                }
            }
        }
    };

    match phone::with_timeout(
        "Enabling JIT",
        Duration::from_secs(30),
        link.enable_jit(pid),
    )
    .await
    {
        Ok(()) => {
            target.log(&format!("enabled JIT for process {pid}"));
            simple("EnableUnsignedCodeExecutionResponse")
        }
        Err(_) => {
            target.log("JIT operation failed.");
            error(ERR_UNSUPPORTED_IOS)
        }
    }
}

async fn send(wr: &Rc<tokio::sync::Mutex<OwnedWriteHalf>>, v: &Value) -> Result<(), String> {
    let mut g = wr.lock().await;
    write_frame(&mut *g, v).await
}

async fn phone_link(ctx: &Ctx, target: &Target) -> Result<phone::PhoneLink, i32> {
    let preferred = if target.id == "default" { ctx.phone } else { None };
    let (_, link) = altserver_routes::connect_target(target, preferred).await.map_err(|_| {
        target.log("Cannot establish a verified connection to the registered iPhone.");
        ERR_DEVICE_NOT_FOUND
    })?;
    target.log("Verified registered iPhone.");
    Ok(link)
}

/// Gli ultimi dati anisette: AltStore li chiede a ogni operazione, e generarli richiede
/// un paio di secondi e due richieste di rete. Richieste in parallelo condividono il risultato.
static ANISETTE_CACHE: tokio::sync::Mutex<Option<(std::time::Instant, String, Value)>> =
    tokio::sync::Mutex::const_new(None);
const ANISETTE_TTL: Duration = Duration::from_secs(20);

pub async fn clear_anisette_cache() {
    *ANISETTE_CACHE.lock().await = None;
}

async fn anisette(ctx: &Ctx) -> Value {
    let dir = &ctx.root;
    let choice = match apple::anisette_choice(dir) {
        Ok(choice) => choice,
        Err(_) => {
            log("Anisette request failed.");
            return error(ERR_INVALID_ANISETTE);
        }
    };
    let mut cache = ANISETTE_CACHE.lock().await;
    let cache_key = format!("{}:{}", dir.display(), choice.url);
    if let Some((at, url, v)) = cache.as_ref() {
        if url == &cache_key && at.elapsed() < ANISETTE_TTL {
            return json!({ "version": 1, "identifier": "AnisetteDataResponse", "anisetteData": v });
        }
    }
    let started = std::time::Instant::now();
    match apple::anisette_for_altstore(dir).await {
        Ok(v) => {
            log(&crate::tr!(
                format!(
                    "dati anisette pronti in {:.1} s",
                    started.elapsed().as_secs_f32()
                ),
                format!(
                    "anisette data ready in {:.1} s",
                    started.elapsed().as_secs_f32()
                )
            ));
            *cache = Some((std::time::Instant::now(), cache_key, v.clone()));
            json!({ "version": 1, "identifier": "AnisetteDataResponse", "anisetteData": v })
        }
        Err(_) => {
            log("Anisette request failed.");
            error(ERR_INVALID_ANISETTE)
        }
    }
}

/// I profili arrivano come stringhe base64 (`[Data]` di Swift).
fn decode_profiles(req: &Value) -> Option<Vec<Vec<u8>>> {
    req["provisioningProfiles"]
        .as_array()?
        .iter()
        .map(|v| v.as_str().and_then(crate::web::b64_decode))
        .collect()
}

async fn install_profiles(ctx: &Ctx, target: &Target, req: &Value) -> Value {
    let Some(blobs) = decode_profiles(req) else {
        return error(ERR_INVALID_REQUEST);
    };
    if !blobs.is_empty() {
        let _work = altserver_routes::lock(&target.dir).await;
        #[cfg(test)]
        if let Some(probe) = &ctx.installs {
            probe.started.send((target.id.clone(), target.dir.clone())).unwrap();
            probe.finish.acquire().await.unwrap().forget();
            return simple("InstallProvisioningProfilesResponse");
        }
        let mut link = match phone_link(ctx, target).await {
            Ok(l) => l,
            Err(code) => return error(code),
        };
        for blob in blobs {
            if link.install_profile(blob).await.is_err() {
                target.log("Provisioning profile installation failed.");
                return error(ERR_INSTALLATION_FAILED);
            }
            target.log("Provisioning profile installed.");
        }
    }
    if let Some(active) = req["activeProfiles"].as_array() {
        target.log(&crate::tr!(
            format!(
                "activeProfiles ({} bundle) ricevuto: non tolgo profili dal telefono",
                active.len()
            ),
            format!(
                "activeProfiles ({} bundles) received: leaving existing phone profiles untouched",
                active.len()
            )
        ));
    }
    simple("InstallProvisioningProfilesResponse")
}

async fn remove_profiles(ctx: &Ctx, target: &Target, req: &Value) -> Value {
    let wanted: Vec<String> = req["bundleIdentifiers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_lowercase))
                .collect()
        })
        .unwrap_or_default();
    if !wanted.is_empty() {
        let _work = altserver_routes::lock(&target.dir).await;
        let mut link = match phone_link(ctx, target).await {
            Ok(l) => l,
            Err(code) => return error(code),
        };
        let raw = match link.profiles().await {
            Ok(r) => r,
            Err(_) => {
                target.log("Cannot read provisioning profiles.");
                return error(ERR_INSTALLATION_FAILED);
            }
        };
        for p in raw.iter().filter_map(|r| profile::parse(r)) {
            let matches = p
                .bundle_id
                .as_ref()
                .is_some_and(|b| wanted.contains(&b.to_lowercase()));
            if matches {
                match link.remove_profile(&p.uuid).await {
                    Ok(()) => target.log("Provisioning profile removed."),
                    Err(_) => target.log("Provisioning profile removal failed."),
                }
            }
        }
    }
    simple("RemoveProvisioningProfilesResponse")
}

async fn remove_app(ctx: &Ctx, target: &Target, req: &Value) -> Value {
    let Some(bundle) = req["bundleIdentifier"].as_str().filter(|b| !b.is_empty()) else {
        return error(ERR_INVALID_REQUEST);
    };
    let _work = altserver_routes::lock(&target.dir).await;
    let mut link = match phone_link(ctx, target).await {
        Ok(l) => l,
        Err(code) => return error(code),
    };
    match link.uninstall_app(bundle).await {
        Ok(()) => {
            target.log("App uninstalled.");
            simple("RemoveAppResponse")
        }
        Err(_) => {
            target.log("App uninstall failed.");
            error(ERR_APP_DELETION_FAILED)
        }
    }
}

/// `PrepareAppRequest`: dopo il JSON arrivano `contentSize` byte dell'IPA, poi un
/// `BeginInstallationRequest`; l'installazione manda risposte di avanzamento.
async fn receive_and_install(
    rd: &mut tokio::net::tcp::OwnedReadHalf,
    wr: &Rc<tokio::sync::Mutex<OwnedWriteHalf>>,
    ctx: &Ctx,
    target: &Target,
    req: &Value,
) -> Result<(), i32> {
    let size = req["contentSize"].as_u64().unwrap_or(0);
    if size == 0 || size > MAX_IPA {
        target.log(&crate::tr!(
            format!("dimensione dell'app non valida: {size}"),
            format!("invalid app size: {size}")
        ));
        return Err(ERR_INVALID_REQUEST);
    }
    target.log(&crate::tr!(
        format!("attendo l'app da AltStore: {size} byte"),
        format!("waiting for app from AltStore: {size} bytes")
    ));
    let mut ipa = vec![0u8; size as usize];
    let mut got = 0usize;
    let mut last_log = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + IPA_TIMEOUT;
    while got < ipa.len() {
        match tokio::time::timeout_at(deadline, rd.read(&mut ipa[got..])).await {
            Ok(Ok(0)) => {
                target.log(&crate::tr!(
                    format!("AltStore ha chiuso la connessione dopo {got} di {size} byte"),
                    format!("AltStore disconnected after {got} of {size} bytes")
                ));
                return Err(ERR_INVALID_REQUEST);
            }
            Ok(Ok(n)) => {
                got += n;
                if last_log.elapsed() >= Duration::from_secs(5) {
                    target.log(&crate::tr!(
                        format!("app in arrivo: {got} di {size} byte"),
                        format!("receiving app: {got} of {size} bytes")
                    ));
                    last_log = std::time::Instant::now();
                }
            }
            Ok(Err(e)) => {
                target.log(&crate::tr!(
                    format!("errore leggendo l'app dopo {got} di {size} byte: {e}"),
                    format!("error receiving app after {got} of {size} bytes: {e}")
                ));
                return Err(ERR_INVALID_REQUEST);
            }
            Err(_) => {
                target.log(&crate::tr!(
                    format!("app non ricevuta per intero: {got} di {size} byte"),
                    format!("app not fully received: {got} of {size} bytes")
                ));
                return Err(ERR_INVALID_REQUEST);
            }
        }
    }
    target.log(&crate::tr!(
        format!("app ricevuta: {} MB", size / 1_048_576),
        format!("app received: {} MB", size / 1_048_576)
    ));

    // Il messaggio successivo deve essere BeginInstallationRequest.
    let next = match read_frame(rd).await {
        Ok(Some(f)) => serde_json::from_slice::<Value>(&f).unwrap_or(Value::Null),
        _ => return Err(ERR_INVALID_REQUEST),
    };
    if next["identifier"] != "BeginInstallationRequest" {
        return Err(ERR_UNKNOWN_REQUEST);
    }
    if let Some(udid) = next.get("udid") {
        if udid.as_str().and_then(canonical_udid).as_deref() != Some(target.udid.as_str()) {
            return Err(ERR_INVALID_REQUEST);
        }
    }
    if let Some(active) = next["activeProfiles"].as_array() {
        target.log(&crate::tr!(
            format!(
                "activeProfiles ({} bundle) ricevuto: non tolgo profili dal telefono",
                active.len()
            ),
            format!(
                "activeProfiles ({} bundles) received: leaving existing phone profiles untouched",
                active.len()
            )
        ));
    }
    // Un IPA è uno zip.
    if !ipa.starts_with(b"PK") {
        target.log(crate::tr!(
            "il file ricevuto non è un IPA",
            "received file is not an IPA"
        ));
        return Err(ERR_INVALID_APP);
    }

    let _work = altserver_routes::lock(&target.dir).await;
    let mut link = phone_link(ctx, target).await?;
    let for_cb = wr.clone();

    let callback = move |(pct, ()): (u64, ())| {
        let wr = for_cb.clone();

        async move {
            // Il 100% viene inviato soltanto quando l'installazione è terminata.
            let _ = send(&wr, &progress(pct.min(99) as f64 / 100.0)).await;
        }
    };
    Box::pin(link.install_ipa_bytes_with_callback(ipa, callback))
        .await
        .map_err(|_| {
            target.log("App installation failed.");
            ERR_INSTALLATION_FAILED
        })?;
    target.log(crate::tr!("app installata", "app installed"));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    use crate::altserver_routes::tests::{FIRST, SECOND, fixture};

    fn test_ctx(root: &std::path::Path) -> Ctx {
        fixture(root);
        Ctx { phone: None, root: root.to_path_buf(), installs: None }
    }

    async fn client_install(addr: SocketAddr, udid: &str) -> Value {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&frame(json!({
            "version": 1, "identifier": "InstallProvisioningProfilesRequest",
            "udid": udid, "provisioningProfiles": ["YQ=="]
        }))).await.unwrap();
        serde_json::from_slice(&read_frame(&mut stream).await.unwrap().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn separate_phone_requests_run_concurrently_and_same_phone_waits() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = test_ctx(root.path());
        let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
        let probe = Arc::new(InstallProbe {
            started: started_tx,
            finish: tokio::sync::Semaphore::new(0),
        });
        ctx.installs = Some(probe.clone());
        let routes = Routes::load(root.path()).unwrap();
        let first_dir = routes.lookup(FIRST).unwrap().dir.clone();
        let second_dir = routes.lookup(SECOND).unwrap().dir.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::LocalSet::new().run_until(async {
            let server = tokio::task::spawn_local(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    tokio::task::spawn_local(handle_connection(stream, ctx.clone(), "test"));
                }
            });
            let a = tokio::task::spawn_local(client_install(addr, FIRST));
            let timeout = Duration::from_secs(2);
            assert_eq!(tokio::time::timeout(timeout, started.recv()).await.unwrap().unwrap().1, first_dir);
            let duplicate = tokio::task::spawn_local(client_install(addr, FIRST));
            let b = tokio::task::spawn_local(client_install(addr, SECOND));
            assert_eq!(tokio::time::timeout(timeout, started.recv()).await.unwrap().unwrap().1, second_dir);
            assert!(started.try_recv().is_err());
            probe.finish.add_permits(2);
            for reply in [a.await.unwrap(), b.await.unwrap()] {
                assert_eq!(reply["identifier"], "InstallProvisioningProfilesResponse");
            }
            assert_eq!(tokio::time::timeout(timeout, started.recv()).await.unwrap().unwrap().1, first_dir);
            probe.finish.add_permits(1);
            assert_eq!(duplicate.await.unwrap()["identifier"], "InstallProvisioningProfilesResponse");
            server.abort();
        }).await;
    }

    #[tokio::test]
    async fn missing_unknown_and_cross_device_requests_are_rejected() {
        let requests = [
            json!({"identifier":"InstallProvisioningProfilesRequest","provisioningProfiles":["YQ=="]}),
            json!({"identifier":"RemoveProvisioningProfilesRequest","udid":"cccccccc-0123456789abcdef"}),
            json!({"identifier":"RemoveAppRequest","udid":"cccccccc-0123456789abcdef"}),
            json!({"identifier":"EnableUnsignedCodeExecutionRequest","udid":"cccccccc-0123456789abcdef"}),
            json!({"identifier":"PrepareAppRequest","udid":"cccccccc-0123456789abcdef","contentSize":2}),
        ];
        for (index, request) in requests.into_iter().enumerate() {
            let result = dialogo(vec![frame(request)], 1).await;
            assert_eq!(result[0]["errorCode"], if index == 0 { ERR_INVALID_REQUEST } else { ERR_DEVICE_NOT_FOUND });
        }
        let result = dialogo(vec![
            frame(json!({"identifier":"InstallProvisioningProfilesRequest","udid":FIRST,"provisioningProfiles":[]})),
            frame(json!({"identifier":"RemoveAppRequest","udid":SECOND,"bundleIdentifier":"com.example.app"})),
        ], 2).await;
        assert_eq!(result[0]["identifier"], "InstallProvisioningProfilesResponse");
        assert_eq!(result[1]["errorCode"], ERR_INVALID_REQUEST);
    }

    #[tokio::test]
    async fn existing_single_device_refresh_works_without_dashboard_selection() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let profiles = crate::devices::load(path).unwrap();
        let registry = path.join("state/altserver-devices.json");
        std::fs::write(&registry, serde_json::to_vec(&json!([
            {"profile_id":"default","udid":FIRST}
        ])).unwrap()).unwrap();
        assert_eq!(crate::devices::active_id(path, &profiles).unwrap(), "default");
        let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
        let probe = Arc::new(InstallProbe {
            started: started_tx, finish: tokio::sync::Semaphore::new(1),
        });
        let ctx = Ctx { phone: None, root: path.to_path_buf(), installs: Some(probe) };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, ctx, "test").await;
        };
        let ((), result) = tokio::join!(server, client_install(addr, FIRST));
        assert_eq!(result["identifier"], "InstallProvisioningProfilesResponse");
        assert_eq!(started.try_recv().unwrap().1, path);
        let log = std::fs::read_to_string(path.join("altserver-device.log")).unwrap();
        assert!(log.contains("InstallProvisioningProfilesResponse"));
        assert!(!log.contains(FIRST));
        assert!(!log.contains("YQ=="));
    }

    #[tokio::test]
    async fn begin_installation_cannot_change_the_prepare_target() {
        let responses = dialogo(vec![
            frame(json!({"identifier":"PrepareAppRequest","udid":FIRST,"contentSize":2})),
            b"PK".to_vec(),
            frame(json!({"identifier":"BeginInstallationRequest","udid":SECOND})),
        ], 1).await;
        assert_eq!(responses[0]["errorCode"], ERR_INVALID_REQUEST);
    }


    #[test]
    fn valida_target_jit() {
        assert_eq!(
            requested_jit_pid(&json!({"processID": 42})).unwrap(),
            Some(42)
        );
        assert_eq!(
            requested_jit_pid(&json!({"processName": "Example"})).unwrap(),
            None
        );
        assert!(requested_jit_pid(&json!({"processID": 0})).is_err());
        assert!(requested_jit_pid(&json!({})).is_err());
    }

    #[tokio::test]
    async fn messaggi_con_la_lunghezza_davanti_in_little_endian() {
        let (mut a, mut b) = duplex(1024);
        write_frame(&mut a, &json!({"identifier": "X", "version": 1}))
            .await
            .unwrap();
        // 4 byte di lunghezza + JSON
        let mut raw = [0u8; 4];
        b.read_exact(&mut raw).await.unwrap();
        let n = i32::from_le_bytes(raw) as usize;
        let mut body = vec![0u8; n];
        b.read_exact(&mut body).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["identifier"], "X");

        // e il giro inverso con read_frame
        write_frame(&mut b, &json!({"a": 1})).await.unwrap();
        let got = read_frame(&mut a).await.unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&got).unwrap()["a"], 1);
    }

    #[tokio::test]
    async fn lunghezze_assurde_e_chiusura() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&(-5i32).to_le_bytes()).await.unwrap();
        assert!(read_frame(&mut b).await.is_err());
        let (mut a, mut b) = duplex(64);
        a.write_all(&((MAX_JSON as i32) + 1).to_le_bytes())
            .await
            .unwrap();
        assert!(read_frame(&mut b).await.is_err());
        let (a, mut b) = duplex(64);
        drop(a);
        assert!(read_frame(&mut b).await.unwrap().is_none()); // chiusura pulita
    }

    #[test]
    fn forme_delle_risposte_come_le_decodifica_altstore() {
        assert_eq!(
            error(11),
            json!({"version": 3, "identifier": "ErrorResponse", "errorCode": 11})
        );
        assert_eq!(
            simple("RemoveAppResponse"),
            json!({"version": 1, "identifier": "RemoveAppResponse"})
        );
        assert_eq!(progress(0.5)["progress"], 0.5);
        assert_eq!(progress(0.5)["identifier"], "InstallationProgressResponse");
    }

    #[test]
    fn profili_base64_dalla_richiesta() {
        // "abc" e "hello" in base64
        let req = json!({"provisioningProfiles": ["YWJj", "aGVsbG8="]});
        assert_eq!(
            decode_profiles(&req).unwrap(),
            vec![b"abc".to_vec(), b"hello".to_vec()]
        );
        assert_eq!(
            decode_profiles(&json!({"provisioningProfiles": []}))
                .unwrap()
                .len(),
            0
        );
        assert!(decode_profiles(&json!({"provisioningProfiles": ["a$b"]})).is_none());
        assert!(decode_profiles(&json!({})).is_none());
    }

    /// Fa girare `handle_connection` contro un client finto su TCP locale e restituisce le
    /// risposte alle richieste date (frame già pronti).
    async fn dialogo(frames: Vec<Vec<u8>>, risposte: usize) -> Vec<Value> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let root = tempfile::tempdir().unwrap();
        let server = async {
            let (s, _) = listener.accept().await.unwrap();
            handle_connection(s, test_ctx(root.path()), "test").await;
        };
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            for f in frames {
                s.write_all(&f).await.unwrap();
            }
            let mut out = Vec::new();
            for _ in 0..risposte {
                let f = read_frame(&mut s).await.unwrap().unwrap();
                out.push(serde_json::from_slice::<Value>(&f).unwrap());
            }
            drop(s); // chiude: il server esce dal ciclo
            out
        };
        let ((), out) = tokio::join!(server, client);
        out
    }

    fn frame(v: Value) -> Vec<u8> {
        let body = serde_json::to_vec(&v).unwrap();
        let mut out = (body.len() as i32).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    #[tokio::test]
    async fn richieste_senza_telefono_ne_apple() {
        let out = dialogo(
            vec![
                frame(json!({"version": 1, "identifier": "QualcosaDiNuovo"})),
                frame(
                    json!({"version": 1, "identifier": "EnableUnsignedCodeExecutionRequest",
                             "udid": FIRST, "processID": 0}),
                ),
                frame(
                    json!({"version": 1, "identifier": "InstallProvisioningProfilesRequest",
                             "udid": FIRST, "provisioningProfiles": []}),
                ),
                frame(
                    json!({"version": 1, "identifier": "RemoveProvisioningProfilesRequest",
                             "udid": FIRST, "bundleIdentifiers": []}),
                ),
                frame(
                    json!({"version": 1, "identifier": "InstallProvisioningProfilesRequest",
                             "udid": FIRST, "provisioningProfiles": ["a$b"]}),
                ),
            ],
            5,
        )
        .await;
        assert_eq!(out[0]["identifier"], "ErrorResponse");
        assert_eq!(out[0]["errorCode"], ERR_UNKNOWN_REQUEST);
        assert_eq!(out[1]["errorCode"], ERR_INVALID_REQUEST);
        assert_eq!(out[2]["identifier"], "InstallProvisioningProfilesResponse");
        assert_eq!(out[3]["identifier"], "RemoveProvisioningProfilesResponse");
        assert_eq!(out[4]["errorCode"], ERR_INVALID_REQUEST);
    }

    #[tokio::test]
    async fn installazione_rifiuta_dimensioni_e_file_non_validi() {
        // dimensione zero
        let out = dialogo(
            vec![frame(json!({"version": 1, "identifier": "PrepareAppRequest", "udid": FIRST, "contentSize": 0}))],
            1,
        )
        .await;
        assert_eq!(out[0]["errorCode"], ERR_INVALID_REQUEST);

        // 4 byte che non sono uno zip, poi BeginInstallationRequest
        let mut frames = vec![frame(
            json!({"version": 1, "identifier": "PrepareAppRequest", "udid": FIRST, "contentSize": 4}),
        )];
        frames.push(b"abcd".to_vec());
        frames.push(frame(json!({"version": 3, "identifier": "BeginInstallationRequest", "bundleIdentifier": "a.b"})));
        let out = dialogo(frames, 1).await;
        assert_eq!(out[0]["errorCode"], ERR_INVALID_APP);

        // dopo l'IPA arriva la cosa sbagliata
        let mut frames = vec![frame(
            json!({"version": 1, "identifier": "PrepareAppRequest", "udid": FIRST, "contentSize": 2}),
        )];
        frames.push(b"PK".to_vec());
        frames.push(frame(
            json!({"version": 1, "identifier": "AnisetteDataRequest"}),
        ));
        let out = dialogo(frames, 1).await;
        assert_eq!(out[0]["errorCode"], ERR_UNKNOWN_REQUEST);
    }

    #[tokio::test]
    async fn una_connessione_aperta_non_blocca_le_altre() {
        // AltStore lascia aperta una connessione mentre ne apre un'altra.
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                // Il server serve ogni connessione per conto suo, come nel programma vero.
                let root = tempfile::tempdir().unwrap();
                let ctx = test_ctx(root.path());
                let server = tokio::task::spawn_local(async move {
                    loop {
                        let (s, _) = listener.accept().await.unwrap();
                        tokio::task::spawn_local(handle_connection(s, ctx.clone(), "t"));
                    }
                });

                let mut a = TcpStream::connect(addr).await.unwrap();
                a.write_all(&frame(json!({"version": 1, "identifier": "Boh"})))
                    .await
                    .unwrap();
                let r = read_frame(&mut a).await.unwrap().unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&r).unwrap()["errorCode"],
                    ERR_UNKNOWN_REQUEST
                );
                // `a` resta aperta: `b` deve avere risposta lo stesso.
                let mut b = TcpStream::connect(addr).await.unwrap();
                b.write_all(&frame(json!({"version": 1, "identifier": "Boh"})))
                    .await
                    .unwrap();
                let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut b))
                    .await
                    .expect("la seconda connessione non deve aspettare la prima")
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&r).unwrap()["errorCode"],
                    ERR_UNKNOWN_REQUEST
                );
                drop(a);
                drop(b);
                server.abort();
            })
            .await;
    }

    #[tokio::test]
    async fn json_rotto_chiude_con_errore() {
        let mut bad = (4i32).to_le_bytes().to_vec();
        bad.extend(b"nope");
        let out = dialogo(vec![bad], 1).await;
        assert_eq!(out[0]["errorCode"], ERR_INVALID_REQUEST);
    }
}
