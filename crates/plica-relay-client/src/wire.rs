use plica_pow::Prices;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const OP_PARAMS: u8 = 0x01;
pub const OP_APPEND: u8 = 0x02;
pub const OP_READ: u8 = 0x03;
pub const OP_WAIT: u8 = 0x04;

pub const RESP_PRICES: u8 = 0x81;
pub const RESP_READY: u8 = 0x82;
pub const RESP_STORED: u8 = 0x83;
pub const RESP_READ_RESULT: u8 = 0x84;
pub const RESP_INSUFFICIENT_WORK: u8 = 0x85;
pub const RESP_ERROR: u8 = 0x86;
pub const RESP_WAIT_RESULT: u8 = 0x87;

pub const DIR_FORWARD: u8 = 0;
pub const DIR_BACKWARD: u8 = 1;

pub const READ_STATUS_BOUNDARY: u8 = 0;
pub const READ_STATUS_MORE: u8 = 1;
pub const READ_STATUS_NEED_BUDGET: u8 = 2;

pub const WAIT_STATUS_TIMEOUT: u8 = 0;
pub const WAIT_STATUS_WAKE: u8 = 1;

pub const ERR_INVALID: u8 = 1;
pub const ERR_LIMIT: u8 = 2;
pub const ERR_BUSY: u8 = 3;
pub const ERR_INTERNAL: u8 = 4;

pub const RECORD_HEADER_BYTES: usize = 20;
/// Fixed framing header bytes for a `READ_RESULT` response (`BOUNDARY` / `MORE`: type(1) + status(1) + next_cursor(8) + required_bytes(4) + records_bytes(4)).
pub const READ_RESULT_HEADER_BYTES: usize = 18;
/// Fixed framing header bytes for a `READ_RESULT(NEED_BUDGET)` response (`READ_RESULT_HEADER_BYTES` + blocked_sequence(8)).
pub const READ_NEED_BUDGET_HEADER_BYTES: usize = 26;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed cleanly")]
    Eof,
    #[error("unknown wire message type: 0x{0:02x}")]
    UnknownType(u8),
    #[error("invalid wire field encoding: {0}")]
    InvalidEncoding(&'static str),
    #[error("records_bytes ({0}) exceeds allowed maximum ({1})")]
    RecordsTooLarge(u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendReq {
    pub locator: [u8; 32],
    pub length: u32,
    pub ttl: u64,
    pub nonce: u64,
}

impl AppendReq {
    pub fn parameters_bytes(&self) -> [u8; 44] {
        let mut out = [0u8; 44];
        out[0..32].copy_from_slice(&self.locator);
        out[32..36].copy_from_slice(&self.length.to_be_bytes());
        out[36..44].copy_from_slice(&self.ttl.to_be_bytes());
        out
    }

    pub fn encode(&self) -> [u8; 53] {
        let mut out = [0u8; 53];
        out[0] = OP_APPEND;
        out[1..45].copy_from_slice(&self.parameters_bytes());
        out[45..53].copy_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReq {
    pub locator: [u8; 32],
    pub cursor: u64,
    pub direction: u8,
    pub budget: u32,
    pub nonce: u64,
}

impl ReadReq {
    pub fn parameters_bytes(&self) -> [u8; 45] {
        let mut out = [0u8; 45];
        out[0..32].copy_from_slice(&self.locator);
        out[32..40].copy_from_slice(&self.cursor.to_be_bytes());
        out[40] = self.direction;
        out[41..45].copy_from_slice(&self.budget.to_be_bytes());
        out
    }

    pub fn encode(&self) -> [u8; 54] {
        let mut out = [0u8; 54];
        out[0] = OP_READ;
        out[1..46].copy_from_slice(&self.parameters_bytes());
        out[46..54].copy_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitReq {
    pub locator: [u8; 32],
    pub cursor: u64,
    pub duration: u32,
    pub nonce: u64,
}

impl WaitReq {
    pub fn parameters_bytes(&self) -> [u8; 44] {
        let mut out = [0u8; 44];
        out[0..32].copy_from_slice(&self.locator);
        out[32..40].copy_from_slice(&self.cursor.to_be_bytes());
        out[40..44].copy_from_slice(&self.duration.to_be_bytes());
        out
    }

    pub fn encode(&self) -> [u8; 53] {
        let mut out = [0u8; 53];
        out[0] = OP_WAIT;
        out[1..45].copy_from_slice(&self.parameters_bytes());
        out[45..53].copy_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRequest {
    Params,
    Append(AppendReq),
    Read(ReadReq),
    Wait(WaitReq),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRecord {
    pub sequence: u64,
    pub expires_at: u64,
    pub payload: Vec<u8>,
    /// True wire payload length in bytes (preserved even when `payload_discarded == true`).
    pub payload_len: u32,
    /// `true` when the client decoder stream-discarded an oversized payload (`> discard_payload_over`)
    /// so callers can reliably distinguish a discarded record from a valid 0-byte record.
    pub payload_discarded: bool,
}

impl WireRecord {
    pub fn new(sequence: u64, expires_at: u64, payload: Vec<u8>) -> Self {
        let payload_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        Self {
            sequence,
            expires_at,
            payload,
            payload_len,
            payload_discarded: false,
        }
    }

    pub fn discarded(sequence: u64, expires_at: u64, payload_len: u32) -> Self {
        Self {
            sequence,
            expires_at,
            payload: Vec::new(),
            payload_len,
            payload_discarded: true,
        }
    }

    pub fn wire_payload_len(&self) -> u32 {
        if self.payload_discarded {
            self.payload_len
        } else {
            u32::try_from(self.payload.len()).unwrap_or(u32::MAX)
        }
    }

    pub fn encoded_len(&self) -> usize {
        RECORD_HEADER_BYTES + (self.wire_payload_len() as usize)
    }

    pub fn encode_into(&self, dst: &mut Vec<u8>) -> Result<(), WireError> {
        if self.payload_discarded {
            return Err(WireError::InvalidEncoding(
                "cannot encode WireRecord whose payload was stream-discarded",
            ));
        }
        let payload_len: u32 = self
            .payload
            .len()
            .try_into()
            .map_err(|_| WireError::InvalidEncoding("record payload length overflow"))?;
        dst.extend_from_slice(&self.sequence.to_be_bytes());
        dst.extend_from_slice(&self.expires_at.to_be_bytes());
        dst.extend_from_slice(&payload_len.to_be_bytes());
        dst.extend_from_slice(&self.payload);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResultResp {
    pub status: u8,
    pub next_cursor: u64,
    pub required_bytes: u32,
    pub blocked_sequence: Option<u64>,
    pub records: Vec<WireRecord>,
}

/// Server hard capability limits published alongside `PRICES` (20 bytes on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    pub max_record_len: u32,
    pub max_read_budget: u32,
    pub max_wait_duration: u32,
    pub max_ttl: u64,
}

impl ServerLimits {
    pub const WIRE_LEN: usize = 20;

    pub fn validate(&self) -> Result<(), WireError> {
        if self.max_record_len > u32::MAX - (RECORD_HEADER_BYTES as u32) {
            return Err(WireError::InvalidEncoding(
                "max_record_len exceeds u32 - 20",
            ));
        }
        let min_budget = self
            .max_record_len
            .checked_add(RECORD_HEADER_BYTES as u32)
            .ok_or(WireError::InvalidEncoding("max_record_len + 20 overflow"))?;
        if self.max_read_budget == 0 || self.max_read_budget < min_budget {
            return Err(WireError::InvalidEncoding(
                "max_read_budget must be >= max_record_len + 20",
            ));
        }
        if self.max_wait_duration == 0 {
            return Err(WireError::InvalidEncoding("max_wait_duration must be > 0"));
        }
        if self.max_ttl == 0 {
            return Err(WireError::InvalidEncoding("max_ttl must be > 0"));
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0..4].copy_from_slice(&self.max_record_len.to_be_bytes());
        buf[4..8].copy_from_slice(&self.max_read_budget.to_be_bytes());
        buf[8..12].copy_from_slice(&self.max_wait_duration.to_be_bytes());
        buf[12..20].copy_from_slice(&self.max_ttl.to_be_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; Self::WIRE_LEN]) -> Self {
        Self {
            max_record_len: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            max_read_budget: u32::from_be_bytes(buf[4..8].try_into().unwrap()),
            max_wait_duration: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
            max_ttl: u64::from_be_bytes(buf[12..20].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponse {
    Prices {
        prices: Prices,
        limits: ServerLimits,
    },
    Ready,
    Stored {
        sequence: u64,
        expires_at: u64,
    },
    ReadResult(ReadResultResp),
    InsufficientWork(Prices),
    Error {
        code: u8,
        consumed: bool,
    },
    WaitResult {
        status: u8,
        latest_sequence: u64,
    },
}

/// Strictly validate `WAIT_RESULT` semantics against request `cursor` per RELAY.md Section 7.6.
pub fn validate_wait_result(
    cursor: u64,
    status: u8,
    latest_sequence: u64,
) -> Result<(), WireError> {
    match status {
        WAIT_STATUS_TIMEOUT => {
            if latest_sequence != 0 {
                return Err(WireError::InvalidEncoding(
                    "WAIT TIMEOUT must have latest_sequence == 0",
                ));
            }
            Ok(())
        }
        WAIT_STATUS_WAKE => {
            if latest_sequence == 0 || (cursor != 0 && latest_sequence <= cursor) {
                return Err(WireError::InvalidEncoding(
                    "WAIT WAKE latest_sequence must be non-zero and > cursor",
                ));
            }
            Ok(())
        }
        _ => Err(WireError::InvalidEncoding("invalid WAIT_RESULT status")),
    }
}

/// Strictly validate `READ_RESULT` cursor/sequence/budget semantics per RELAY.md Section 7.5.
pub fn validate_read_result(
    cursor: u64,
    direction: u8,
    budget: u32,
    resp: &ReadResultResp,
) -> Result<(), WireError> {
    validate_read_result_with_limits(cursor, direction, budget, None, resp)
}

/// Validate `READ_RESULT` invariants including optional Relay-advertised `ServerLimits`
/// (`max_record_len`, `max_read_budget`) so contradictory responses are rejected before trusting Cursor.
pub fn validate_read_result_with_limits(
    cursor: u64,
    direction: u8,
    budget: u32,
    limits: Option<&ServerLimits>,
    resp: &ReadResultResp,
) -> Result<(), WireError> {
    if direction != DIR_FORWARD && direction != DIR_BACKWARD {
        return Err(WireError::InvalidEncoding("invalid direction"));
    }
    let mut prev_seq: Option<u64> = None;
    let mut total_bytes: usize = 0;

    for rec in &resp.records {
        if rec.sequence == 0 {
            return Err(WireError::InvalidEncoding(
                "record sequence must be non-zero",
            ));
        }
        if let Some(lim) = limits
            && rec.wire_payload_len() > lim.max_record_len
        {
            return Err(WireError::InvalidEncoding(
                "returned record payload exceeds relay max_record_len",
            ));
        }
        total_bytes = total_bytes
            .checked_add(rec.encoded_len())
            .ok_or(WireError::InvalidEncoding("record bytes overflow"))?;
        if total_bytes > budget as usize {
            return Err(WireError::InvalidEncoding("records exceed declared budget"));
        }
        match direction {
            DIR_FORWARD => {
                if cursor != 0 && rec.sequence <= cursor {
                    return Err(WireError::InvalidEncoding(
                        "forward record sequence <= cursor",
                    ));
                }
                if let Some(p) = prev_seq
                    && rec.sequence <= p
                {
                    return Err(WireError::InvalidEncoding(
                        "forward records not strictly increasing",
                    ));
                }
            }
            DIR_BACKWARD => {
                if cursor != 0 && rec.sequence >= cursor {
                    return Err(WireError::InvalidEncoding(
                        "backward record sequence >= cursor",
                    ));
                }
                if let Some(p) = prev_seq
                    && rec.sequence >= p
                {
                    return Err(WireError::InvalidEncoding(
                        "backward records not strictly decreasing",
                    ));
                }
            }
            _ => unreachable!(),
        }
        prev_seq = Some(rec.sequence);
    }

    // Check next_cursor direction monotonicity relative to cursor and returned records
    if cursor != 0 {
        match direction {
            DIR_FORWARD => {
                if resp.next_cursor < cursor {
                    return Err(WireError::InvalidEncoding("forward next_cursor regressed"));
                }
            }
            DIR_BACKWARD => {
                if resp.next_cursor == 0 || resp.next_cursor > cursor {
                    return Err(WireError::InvalidEncoding("backward next_cursor regressed"));
                }
            }
            _ => unreachable!(),
        }
    }
    if let Some(last) = prev_seq {
        match direction {
            DIR_FORWARD if resp.next_cursor < last => {
                return Err(WireError::InvalidEncoding(
                    "forward next_cursor behind last returned record",
                ));
            }
            DIR_BACKWARD if resp.next_cursor == 0 || resp.next_cursor > last => {
                return Err(WireError::InvalidEncoding(
                    "backward next_cursor behind last returned record",
                ));
            }
            _ => {}
        }
    }

    match resp.status {
        READ_STATUS_BOUNDARY => {
            if resp.required_bytes != 0 || resp.blocked_sequence.is_some() {
                return Err(WireError::InvalidEncoding(
                    "unexpected NEED_BUDGET fields in BOUNDARY",
                ));
            }
        }
        READ_STATUS_MORE => {
            if resp.required_bytes != 0 || resp.blocked_sequence.is_some() {
                return Err(WireError::InvalidEncoding(
                    "unexpected NEED_BUDGET fields in MORE",
                ));
            }
            // MORE must guarantee cursor progress
            let progressed = match (direction, cursor) {
                (_, 0) => resp.next_cursor != 0,
                (DIR_FORWARD, c) => resp.next_cursor > c,
                (DIR_BACKWARD, c) => resp.next_cursor > 0 && resp.next_cursor < c,
                _ => false,
            };
            if !progressed {
                return Err(WireError::InvalidEncoding(
                    "MORE response made no cursor progress",
                ));
            }
        }
        READ_STATUS_NEED_BUDGET => {
            if !resp.records.is_empty() {
                return Err(WireError::InvalidEncoding(
                    "NEED_BUDGET must return zero records",
                ));
            }
            if resp.required_bytes < RECORD_HEADER_BYTES as u32 || resp.required_bytes <= budget {
                return Err(WireError::InvalidEncoding(
                    "NEED_BUDGET required_bytes must be >= 20 and > budget",
                ));
            }
            if let Some(lim) = limits {
                let max_possible = lim
                    .max_record_len
                    .saturating_add(RECORD_HEADER_BYTES as u32);
                if resp.required_bytes > lim.max_read_budget || resp.required_bytes > max_possible {
                    return Err(WireError::InvalidEncoding(
                        "NEED_BUDGET required_bytes contradicts relay declared limits",
                    ));
                }
            }
            let Some(bseq) = resp.blocked_sequence else {
                return Err(WireError::InvalidEncoding(
                    "NEED_BUDGET missing blocked_sequence",
                ));
            };
            if bseq == 0 {
                return Err(WireError::InvalidEncoding(
                    "blocked_sequence must be non-zero",
                ));
            }
            // blocked_sequence must lie strictly beyond next_cursor (and cursor) in query direction
            let effective_boundary = if resp.next_cursor != 0 {
                resp.next_cursor
            } else {
                cursor
            };
            if effective_boundary != 0 {
                match direction {
                    DIR_FORWARD if bseq <= effective_boundary => {
                        return Err(WireError::InvalidEncoding(
                            "forward blocked_sequence <= next_cursor",
                        ));
                    }
                    DIR_BACKWARD if bseq >= effective_boundary => {
                        return Err(WireError::InvalidEncoding(
                            "backward blocked_sequence >= next_cursor",
                        ));
                    }
                    _ => {}
                }
            }
        }
        _ => return Err(WireError::InvalidEncoding("invalid READ_RESULT status")),
    }

    Ok(())
}

pub async fn read_client_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ClientRequest, WireError> {
    let mut op = [0u8; 1];
    match reader.read_exact(&mut op).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(WireError::Eof),
        Err(e) => return Err(WireError::Io(e)),
    }

    match op[0] {
        OP_PARAMS => Ok(ClientRequest::Params),
        OP_APPEND => {
            let mut body = [0u8; 52];
            reader.read_exact(&mut body).await?;
            Ok(ClientRequest::Append(AppendReq {
                locator: body[0..32].try_into().unwrap(),
                length: u32::from_be_bytes(body[32..36].try_into().unwrap()),
                ttl: u64::from_be_bytes(body[36..44].try_into().unwrap()),
                nonce: u64::from_be_bytes(body[44..52].try_into().unwrap()),
            }))
        }
        OP_READ => {
            let mut body = [0u8; 53];
            reader.read_exact(&mut body).await?;
            Ok(ClientRequest::Read(ReadReq {
                locator: body[0..32].try_into().unwrap(),
                cursor: u64::from_be_bytes(body[32..40].try_into().unwrap()),
                direction: body[40],
                budget: u32::from_be_bytes(body[41..45].try_into().unwrap()),
                nonce: u64::from_be_bytes(body[45..53].try_into().unwrap()),
            }))
        }
        OP_WAIT => {
            let mut body = [0u8; 52];
            reader.read_exact(&mut body).await?;
            Ok(ClientRequest::Wait(WaitReq {
                locator: body[0..32].try_into().unwrap(),
                cursor: u64::from_be_bytes(body[32..40].try_into().unwrap()),
                duration: u32::from_be_bytes(body[40..44].try_into().unwrap()),
                nonce: u64::from_be_bytes(body[44..52].try_into().unwrap()),
            }))
        }
        other => Err(WireError::UnknownType(other)),
    }
}

pub async fn write_client_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &ClientRequest,
) -> Result<(), WireError> {
    match req {
        ClientRequest::Params => writer.write_all(&[OP_PARAMS]).await?,
        ClientRequest::Append(r) => writer.write_all(&r.encode()).await?,
        ClientRequest::Read(r) => writer.write_all(&r.encode()).await?,
        ClientRequest::Wait(r) => writer.write_all(&r.encode()).await?,
    }
    writer.flush().await?;
    Ok(())
}

pub async fn write_server_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &ServerResponse,
) -> Result<(), WireError> {
    match resp {
        ServerResponse::Prices { prices, limits } => {
            let mut buf = [0u8; 61];
            buf[0] = RESP_PRICES;
            buf[1..41].copy_from_slice(&prices.to_bytes());
            buf[41..61].copy_from_slice(&limits.to_bytes());
            writer.write_all(&buf).await?;
        }
        ServerResponse::Ready => {
            writer.write_all(&[RESP_READY]).await?;
        }
        ServerResponse::Stored {
            sequence,
            expires_at,
        } => {
            let mut buf = [0u8; 17];
            buf[0] = RESP_STORED;
            buf[1..9].copy_from_slice(&sequence.to_be_bytes());
            buf[9..17].copy_from_slice(&expires_at.to_be_bytes());
            writer.write_all(&buf).await?;
        }
        ServerResponse::ReadResult(r) => {
            // Reject stream-discarded records BEFORE writing any header bytes so we never emit
            // a corrupt frame whose declared `records_bytes` exceeds the transmitted payload!
            if r.records.iter().any(|rec| rec.payload_discarded) {
                return Err(WireError::InvalidEncoding(
                    "cannot encode ReadResult containing stream-discarded payload record",
                ));
            }
            let total_records_bytes: usize = r
                .records
                .iter()
                .try_fold(0usize, |acc, rec| acc.checked_add(rec.encoded_len()))
                .ok_or(WireError::InvalidEncoding("records_bytes overflow"))?;
            let records_bytes: u32 = total_records_bytes
                .try_into()
                .map_err(|_| WireError::InvalidEncoding("records_bytes overflow"))?;
            let mut hdr = Vec::with_capacity(26);
            hdr.push(RESP_READ_RESULT);
            hdr.push(r.status);
            hdr.extend_from_slice(&r.next_cursor.to_be_bytes());
            hdr.extend_from_slice(&r.required_bytes.to_be_bytes());
            hdr.extend_from_slice(&records_bytes.to_be_bytes());
            if r.status == READ_STATUS_NEED_BUDGET {
                let bseq = r
                    .blocked_sequence
                    .ok_or(WireError::InvalidEncoding("missing blocked_sequence"))?;
                hdr.extend_from_slice(&bseq.to_be_bytes());
            }
            writer.write_all(&hdr).await?;
            for rec in &r.records {
                let mut rec_hdr = [0u8; RECORD_HEADER_BYTES];
                rec_hdr[0..8].copy_from_slice(&rec.sequence.to_be_bytes());
                rec_hdr[8..16].copy_from_slice(&rec.expires_at.to_be_bytes());
                let plen: u32 =
                    rec.payload.len().try_into().map_err(|_| {
                        WireError::InvalidEncoding("record payload length overflow")
                    })?;
                rec_hdr[16..20].copy_from_slice(&plen.to_be_bytes());
                writer.write_all(&rec_hdr).await?;
                if !rec.payload.is_empty() {
                    writer.write_all(&rec.payload).await?;
                }
            }
        }
        ServerResponse::InsufficientWork(p) => {
            let mut buf = [0u8; 41];
            buf[0] = RESP_INSUFFICIENT_WORK;
            buf[1..41].copy_from_slice(&p.to_bytes());
            writer.write_all(&buf).await?;
        }
        ServerResponse::Error { code, consumed } => {
            writer
                .write_all(&[RESP_ERROR, *code, u8::from(*consumed)])
                .await?;
        }
        ServerResponse::WaitResult {
            status,
            latest_sequence,
        } => {
            let mut buf = [0u8; 10];
            buf[0] = RESP_WAIT_RESULT;
            buf[1] = *status;
            buf[2..10].copy_from_slice(&latest_sequence.to_be_bytes());
            writer.write_all(&buf).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_server_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_records_bytes: u32,
) -> Result<ServerResponse, WireError> {
    read_server_response_with_limits(reader, max_records_bytes, None, None).await
}

/// Stream-decode a server response enforcing:
/// - Total page budget `max_records_bytes`
/// - Relay-advertised protocol cap `server_max_record_len` (violation => `InvalidEncoding` / disconnect)
/// - Optional application ceiling `discard_payload_over`: any record whose payload exceeds this
///   application cap (while still <= `server_max_record_len` and within page budget) has its body
///   stream-discarded in 8 KiB chunks with ZERO heap allocation while preserving `(sequence, expires_at)`
///   so higher layers (e.g. Capsa) can validate sequence monotonicity and skip foreign large records!
pub async fn read_server_response_with_limits<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_records_bytes: u32,
    server_max_record_len: Option<u32>,
    discard_payload_over: Option<u32>,
) -> Result<ServerResponse, WireError> {
    let mut ty = [0u8; 1];
    match reader.read_exact(&mut ty).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(WireError::Eof),
        Err(e) => return Err(WireError::Io(e)),
    }

    match ty[0] {
        RESP_PRICES => {
            let mut buf = [0u8; 60];
            reader.read_exact(&mut buf).await?;
            let p_arr: [u8; 40] = buf[0..40].try_into().unwrap();
            let l_arr: [u8; 20] = buf[40..60].try_into().unwrap();
            Ok(ServerResponse::Prices {
                prices: Prices::from_bytes(&p_arr),
                limits: ServerLimits::from_bytes(&l_arr),
            })
        }
        RESP_READY => Ok(ServerResponse::Ready),
        RESP_STORED => {
            let mut buf = [0u8; 16];
            reader.read_exact(&mut buf).await?;
            Ok(ServerResponse::Stored {
                sequence: u64::from_be_bytes(buf[0..8].try_into().unwrap()),
                expires_at: u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            })
        }
        RESP_READ_RESULT => {
            let mut hdr = [0u8; 17];
            reader.read_exact(&mut hdr).await?;
            let status = hdr[0];
            if status > READ_STATUS_NEED_BUDGET {
                return Err(WireError::InvalidEncoding("invalid READ_RESULT status"));
            }
            let next_cursor = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let required_bytes = u32::from_be_bytes(hdr[9..13].try_into().unwrap());
            let records_bytes = u32::from_be_bytes(hdr[13..17].try_into().unwrap());

            if status != READ_STATUS_NEED_BUDGET && required_bytes != 0 {
                return Err(WireError::InvalidEncoding(
                    "required_bytes must be 0 unless NEED_BUDGET",
                ));
            }
            if status == READ_STATUS_NEED_BUDGET && records_bytes != 0 {
                return Err(WireError::InvalidEncoding(
                    "records_bytes must be 0 for NEED_BUDGET",
                ));
            }
            if records_bytes > max_records_bytes {
                return Err(WireError::RecordsTooLarge(records_bytes, max_records_bytes));
            }

            let blocked_sequence = if status == READ_STATUS_NEED_BUDGET {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).await?;
                let seq = u64::from_be_bytes(b);
                if seq == 0 {
                    return Err(WireError::InvalidEncoding(
                        "blocked_sequence must be non-zero",
                    ));
                }
                Some(seq)
            } else {
                None
            };

            // Stream-decode each WireRecord directly from `reader` without allocating a giant
            // intermediate `records_bytes` buffer and copying every payload twice!
            let mut records = Vec::new();
            let mut remaining = records_bytes as usize;
            while remaining > 0 {
                if remaining < RECORD_HEADER_BYTES {
                    return Err(WireError::InvalidEncoding("truncated record header"));
                }
                let mut hdr = [0u8; RECORD_HEADER_BYTES];
                reader.read_exact(&mut hdr).await?;
                remaining -= RECORD_HEADER_BYTES;
                let sequence = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
                let expires_at = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                let len_u32 = u32::from_be_bytes(hdr[16..20].try_into().unwrap());
                if let Some(max_rec) = server_max_record_len
                    && len_u32 > max_rec
                {
                    return Err(WireError::InvalidEncoding(
                        "record payload exceeds max_record_len",
                    ));
                }
                let len = len_u32 as usize;
                if remaining < len {
                    return Err(WireError::InvalidEncoding("truncated record payload"));
                }
                let should_discard = discard_payload_over.is_some_and(|cap| len_u32 > cap);
                let rec = if should_discard {
                    let mut left = len;
                    let mut scratch = [0u8; 8192];
                    while left > 0 {
                        let chunk = left.min(scratch.len());
                        reader.read_exact(&mut scratch[..chunk]).await?;
                        left -= chunk;
                    }
                    remaining -= len;
                    WireRecord::discarded(sequence, expires_at, len_u32)
                } else {
                    let mut buf = vec![0u8; len];
                    if len > 0 {
                        reader.read_exact(&mut buf).await?;
                        remaining -= len;
                    }
                    WireRecord::new(sequence, expires_at, buf)
                };
                records.push(rec);
            }

            Ok(ServerResponse::ReadResult(ReadResultResp {
                status,
                next_cursor,
                required_bytes,
                blocked_sequence,
                records,
            }))
        }
        RESP_INSUFFICIENT_WORK => {
            let mut buf = [0u8; 40];
            reader.read_exact(&mut buf).await?;
            Ok(ServerResponse::InsufficientWork(Prices::from_bytes(&buf)))
        }
        RESP_ERROR => {
            let mut buf = [0u8; 2];
            reader.read_exact(&mut buf).await?;
            let consumed = match buf[1] {
                0 => false,
                1 => true,
                _ => return Err(WireError::InvalidEncoding("invalid ERROR consumed flag")),
            };
            Ok(ServerResponse::Error {
                code: buf[0],
                consumed,
            })
        }
        RESP_WAIT_RESULT => {
            let mut buf = [0u8; 9];
            reader.read_exact(&mut buf).await?;
            let status = buf[0];
            if status > WAIT_STATUS_WAKE {
                return Err(WireError::InvalidEncoding("invalid WAIT_RESULT status"));
            }
            let latest_sequence = u64::from_be_bytes(buf[1..9].try_into().unwrap());
            Ok(ServerResponse::WaitResult {
                status,
                latest_sequence,
            })
        }
        other => Err(WireError::UnknownType(other)),
    }
}
