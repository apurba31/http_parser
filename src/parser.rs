use crate::types::{Header, Request};

/// Result of feeding bytes into the parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Need more bytes from the wire.
    NeedsMore,
    /// Full request received; parser is reset for the next message (buffer retains any unconsumed pipelined bytes).
    Complete(Request),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    InvalidRequestLine,
    InvalidMethod,
    InvalidTarget,
    InvalidVersion,
    InvalidHeader,
    HeaderTooLarge,
    TooManyHeaders,
    InvalidContentLength,
    BodyTooLarge,
    InvalidChunk,
}

const MAX_METHOD: usize = 32;
const MAX_TARGET: usize = 8192;
const MAX_HEADER_NAME: usize = 256;
const MAX_HEADER_VALUE: usize = 8192;
const MAX_HEADERS: usize = 128;
const MAX_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Method,
    Target,
    VersionH,
    VersionT1,
    VersionT2,
    VersionP,
    VersionSlash,
    VersionMajor,
    VersionDot,
    VersionMinor,
    CrAfterRequestLine,
    LfAfterRequestLine,
    HeaderName,
    HeaderColon,
    HeaderOws,
    HeaderValue,
    HeaderLineCr,
    /// Blank line: `\r` then `\n`, then body mode.
    HeadersEndCr,
    HeadersEndLf,
    BodyFixed,
    /// Chunk extension line: hex digits + optional `;`… up to `\r`.
    ChunkSizeLine,
    ChunkSizeLineCr,
    ChunkData,
    ChunkDataCr,
    ChunkDataLf,
    /// After zero-sized chunk: `\r\n` ends chunked body.
    ChunkZeroCr,
    ChunkZeroLf,
}

/// Incremental HTTP/1.1 request parser (state machine + buffer).
pub struct Parser {
    state: State,
    buf: Vec<u8>,
    pos: usize,
    method: String,
    target: String,
    version: (u8, u8),
    header_name: String,
    header_value: String,
    headers: Vec<Header>,
    content_length: Option<usize>,
    transfer_chunked: bool,
    body: Vec<u8>,
    body_remaining: usize,
    chunk_remaining: usize,
    chunk_size_line: Vec<u8>,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    pub fn new() -> Self {
        Self {
            state: State::Method,
            buf: Vec::new(),
            pos: 0,
            method: String::new(),
            target: String::new(),
            version: (1, 1),
            header_name: String::new(),
            header_value: String::new(),
            headers: Vec::new(),
            content_length: None,
            transfer_chunked: false,
            body: Vec::new(),
            body_remaining: 0,
            chunk_remaining: 0,
            chunk_size_line: Vec::new(),
        }
    }

    /// Append bytes and advance the machine until `NeedsMore`, `Complete`, or `Err`.
    pub fn feed(&mut self, input: &[u8]) -> Result<ParseOutcome, ParseError> {
        self.buf.extend_from_slice(input);
        self.run()
    }

    fn compact_if_needed(&mut self) {
        const KEEP: usize = 4096;
        if self.pos > KEEP && self.pos > self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        if self.pos >= self.buf.len() {
            return None;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn run(&mut self) -> Result<ParseOutcome, ParseError> {
        loop {
            self.compact_if_needed();
            let step = match self.state {
                State::Method => self.state_method()?,
                State::Target => self.state_target()?,
                State::VersionH => {
                    self.expect_byte(b'H', State::VersionT1, ParseError::InvalidVersion)?
                }
                State::VersionT1 => {
                    self.expect_byte(b'T', State::VersionT2, ParseError::InvalidVersion)?
                }
                State::VersionT2 => {
                    self.expect_byte(b'T', State::VersionP, ParseError::InvalidVersion)?
                }
                State::VersionP => {
                    self.expect_byte(b'P', State::VersionSlash, ParseError::InvalidVersion)?
                }
                State::VersionSlash => {
                    self.expect_byte(b'/', State::VersionMajor, ParseError::InvalidVersion)?
                }
                State::VersionMajor => self.state_version_major()?,
                State::VersionDot => {
                    self.expect_byte(b'.', State::VersionMinor, ParseError::InvalidVersion)?
                }
                State::VersionMinor => self.state_version_minor()?,
                State::CrAfterRequestLine => self.state_cr_after_request_line()?,
                State::LfAfterRequestLine => self.state_lf_after_request_line()?,
                State::HeaderName => self.state_header_name()?,
                State::HeaderColon => self.state_header_colon()?,
                State::HeaderOws => self.state_header_ows()?,
                State::HeaderValue => self.state_header_value()?,
                State::HeaderLineCr => self.state_header_line_cr()?,
                State::HeadersEndCr => self.state_headers_end_cr()?,
                State::HeadersEndLf => self.state_headers_end_lf()?,
                State::BodyFixed => self.state_body_fixed()?,
                State::ChunkSizeLine => self.state_chunk_size_line()?,
                State::ChunkSizeLineCr => self.state_chunk_size_line_cr()?,
                State::ChunkData => self.state_chunk_data()?,
                State::ChunkDataCr => self.state_chunk_data_cr()?,
                State::ChunkDataLf => self.state_chunk_data_lf()?,
                State::ChunkZeroCr => self.state_chunk_zero_cr()?,
                State::ChunkZeroLf => self.state_chunk_zero_lf()?,
            };
            match step {
                Step::Continue => {}
                Step::Complete(req) => return Ok(ParseOutcome::Complete(req)),
                Step::NeedInput => return Ok(ParseOutcome::NeedsMore),
            }
        }
    }

    fn expect_byte(
        &mut self,
        expected: u8,
        next: State,
        err: ParseError,
    ) -> Result<Step, ParseError> {
        match self.next_byte() {
            Some(b) if b == expected => {
                self.state = next;
                Ok(Step::Continue)
            }
            Some(_) => Err(err),
            None => Ok(Step::NeedInput),
        }
    }

    fn state_method(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.next_byte() {
                None => return Ok(Step::NeedInput),
                Some(b' ') if !self.method.is_empty() => {
                    if !is_token(&self.method) {
                        return Err(ParseError::InvalidMethod);
                    }
                    self.state = State::Target;
                    return Ok(Step::Continue);
                }
                Some(b) if is_tchar(b) => {
                    if self.method.len() >= MAX_METHOD {
                        return Err(ParseError::InvalidMethod);
                    }
                    self.method.push(b as char);
                }
                Some(_) => return Err(ParseError::InvalidMethod),
            }
        }
    }

    fn state_target(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.next_byte() {
                None => return Ok(Step::NeedInput),
                Some(b' ') if !self.target.is_empty() => {
                    if self.target.len() > MAX_TARGET {
                        return Err(ParseError::InvalidTarget);
                    }
                    self.state = State::VersionH;
                    return Ok(Step::Continue);
                }
                Some(b) if !matches!(b, b'\r' | b'\n') => {
                    if self.target.len() >= MAX_TARGET {
                        return Err(ParseError::InvalidTarget);
                    }
                    self.target.push(b as char);
                }
                Some(_) => return Err(ParseError::InvalidTarget),
            }
        }
    }

    fn state_version_major(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b) if b.is_ascii_digit() => {
                self.version.0 = b - b'0';
                self.state = State::VersionDot;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidVersion),
        }
    }

    fn state_version_minor(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b) if b.is_ascii_digit() => {
                self.version.1 = b - b'0';
                self.state = State::CrAfterRequestLine;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidVersion),
        }
    }

    fn state_cr_after_request_line(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\r') => {
                self.state = State::LfAfterRequestLine;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidRequestLine),
        }
    }

    fn state_lf_after_request_line(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => {
                self.state = State::HeaderName;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidRequestLine),
        }
    }

    fn state_header_name(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.next_byte() {
                None => return Ok(Step::NeedInput),
                Some(b'\r') => {
                    if !self.header_name.is_empty() {
                        return Err(ParseError::InvalidHeader);
                    }
                    self.state = State::HeadersEndCr;
                    return Ok(Step::Continue);
                }
                Some(b':') => {
                    if self.header_name.is_empty() {
                        return Err(ParseError::InvalidHeader);
                    }
                    self.state = State::HeaderColon;
                    return Ok(Step::Continue);
                }
                Some(b) if is_tchar(b) => {
                    if self.header_name.len() >= MAX_HEADER_NAME {
                        return Err(ParseError::HeaderTooLarge);
                    }
                    self.header_name.push(b.to_ascii_lowercase() as char);
                }
                Some(_) => return Err(ParseError::InvalidHeader),
            }
        }
    }

    fn state_header_colon(&mut self) -> Result<Step, ParseError> {
        self.state = State::HeaderOws;
        Ok(Step::Continue)
    }

    fn state_header_ows(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.peek_byte() {
                None => return Ok(Step::NeedInput),
                Some(b' ' | b'\t') => {
                    self.next_byte();
                }
                _ => {
                    self.state = State::HeaderValue;
                    return Ok(Step::Continue);
                }
            }
        }
    }

    fn state_header_value(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.next_byte() {
                None => return Ok(Step::NeedInput),
                Some(b'\r') => {
                    self.state = State::HeaderLineCr;
                    return Ok(Step::Continue);
                }
                Some(b) => {
                    if self.header_value.len() >= MAX_HEADER_VALUE {
                        return Err(ParseError::HeaderTooLarge);
                    }
                    self.header_value.push(b as char);
                }
            }
        }
    }

    fn state_header_line_cr(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => {
                self.finish_header_line()?;
                self.state = State::HeaderName;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidHeader),
        }
    }

    fn finish_header_line(&mut self) -> Result<(), ParseError> {
        let v = trim_ows(&self.header_value);
        if self.headers.len() >= MAX_HEADERS {
            return Err(ParseError::TooManyHeaders);
        }
        let name = std::mem::take(&mut self.header_name);
        let value = v.to_string();
        if name == "content-length" {
            let n: usize = value
                .parse()
                .map_err(|_| ParseError::InvalidContentLength)?;
            self.content_length = Some(n);
        }
        if name == "transfer-encoding" {
            for part in value.split(',') {
                let t = part.trim();
                if t.eq_ignore_ascii_case("chunked") {
                    self.transfer_chunked = true;
                }
            }
        }
        self.headers.push(Header { name, value });
        self.header_value.clear();
        Ok(())
    }

    fn state_headers_end_cr(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => {
                self.state = State::HeadersEndLf;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidHeader),
        }
    }

    fn state_headers_end_lf(&mut self) -> Result<Step, ParseError> {
        self.decide_body_mode()
    }

    fn decide_body_mode(&mut self) -> Result<Step, ParseError> {
        if self.transfer_chunked {
            self.body.clear();
            self.chunk_size_line.clear();
            self.state = State::ChunkSizeLine;
            return Ok(Step::Continue);
        }
        if let Some(len) = self.content_length {
            if len > MAX_BODY {
                return Err(ParseError::BodyTooLarge);
            }
            self.body_remaining = len;
            self.body.clear();
            if len == 0 {
                return self.complete_request();
            }
            self.state = State::BodyFixed;
            return Ok(Step::Continue);
        }
        self.body.clear();
        self.complete_request()
    }

    fn complete_request(&mut self) -> Result<Step, ParseError> {
        let req = Request {
            method: std::mem::take(&mut self.method),
            target: std::mem::take(&mut self.target),
            version: self.version,
            headers: std::mem::take(&mut self.headers),
            body: std::mem::take(&mut self.body),
        };
        self.drain_consumed_and_reset_fields();
        Ok(Step::Complete(req))
    }

    /// Drop parsed bytes from `buf` and reset parse state for pipelining.
    fn drain_consumed_and_reset_fields(&mut self) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.version = (1, 1);
        self.header_name.clear();
        self.header_value.clear();
        self.content_length = None;
        self.transfer_chunked = false;
        self.body_remaining = 0;
        self.chunk_remaining = 0;
        self.chunk_size_line.clear();
        self.state = State::Method;
    }

    fn state_body_fixed(&mut self) -> Result<Step, ParseError> {
        while self.body_remaining > 0 {
            let available = self.buf.len().saturating_sub(self.pos);
            if available == 0 {
                return Ok(Step::NeedInput);
            }
            let take = available.min(self.body_remaining);
            let start = self.pos;
            self.body.extend_from_slice(&self.buf[start..start + take]);
            self.pos += take;
            self.body_remaining -= take;
        }
        self.complete_request()
    }

    fn state_chunk_size_line(&mut self) -> Result<Step, ParseError> {
        loop {
            match self.next_byte() {
                None => return Ok(Step::NeedInput),
                Some(b'\r') => {
                    self.state = State::ChunkSizeLineCr;
                    return Ok(Step::Continue);
                }
                Some(b) => {
                    if self.chunk_size_line.len() >= 32 {
                        return Err(ParseError::InvalidChunk);
                    }
                    self.chunk_size_line.push(b);
                }
            }
        }
    }

    fn state_chunk_size_line_cr(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => {
                self.parse_chunk_size_line()?;
                if self.chunk_remaining == 0 {
                    self.state = State::ChunkZeroCr;
                } else {
                    self.state = State::ChunkData;
                }
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidChunk),
        }
    }

    fn parse_chunk_size_line(&mut self) -> Result<(), ParseError> {
        let line = std::mem::take(&mut self.chunk_size_line);
        let s = core::str::from_utf8(&line).map_err(|_| ParseError::InvalidChunk)?;
        let hex_part = s.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            return Err(ParseError::InvalidChunk);
        }
        let size = usize::from_str_radix(hex_part, 16).map_err(|_| ParseError::InvalidChunk)?;
        if self.body.len().saturating_add(size) > MAX_BODY {
            return Err(ParseError::BodyTooLarge);
        }
        self.chunk_remaining = size;
        Ok(())
    }

    fn state_chunk_data(&mut self) -> Result<Step, ParseError> {
        while self.chunk_remaining > 0 {
            let available = self.buf.len().saturating_sub(self.pos);
            if available == 0 {
                return Ok(Step::NeedInput);
            }
            let take = available.min(self.chunk_remaining);
            let start = self.pos;
            self.body.extend_from_slice(&self.buf[start..start + take]);
            self.pos += take;
            self.chunk_remaining -= take;
        }
        self.state = State::ChunkDataCr;
        Ok(Step::Continue)
    }

    fn state_chunk_data_cr(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\r') => {
                self.state = State::ChunkDataLf;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidChunk),
        }
    }

    fn state_chunk_data_lf(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => {
                self.chunk_size_line.clear();
                self.state = State::ChunkSizeLine;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidChunk),
        }
    }

    fn state_chunk_zero_cr(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\r') => {
                self.state = State::ChunkZeroLf;
                Ok(Step::Continue)
            }
            Some(_) => Err(ParseError::InvalidChunk),
        }
    }

    fn state_chunk_zero_lf(&mut self) -> Result<Step, ParseError> {
        match self.next_byte() {
            None => Ok(Step::NeedInput),
            Some(b'\n') => self.complete_request(),
            Some(_) => Err(ParseError::InvalidChunk),
        }
    }
}

enum Step {
    Continue,
    NeedInput,
    Complete(Request),
}

fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            | b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
    )
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(s: &str) -> Result<Request, ParseError> {
        let mut p = Parser::new();
        match p.feed(s.as_bytes())? {
            ParseOutcome::Complete(r) => Ok(r),
            ParseOutcome::NeedsMore => panic!("unexpected NeedsMore"),
        }
    }

    #[test]
    fn get_no_body() {
        let r = parse_all("GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, "/");
        assert_eq!(r.version, (1, 1));
        assert!(r.body.is_empty());
    }

    #[test]
    fn post_content_length() {
        let r = parse_all(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.body, b"hello");
    }

    #[test]
    fn headers_normalized_names() {
        let r = parse_all("GET /x HTTP/1.1\r\nX-Test:  a  \r\n\r\n").unwrap();
        assert_eq!(r.headers.len(), 1);
        assert_eq!(r.headers[0].name, "x-test");
        assert_eq!(r.headers[0].value, "a");
    }

    #[test]
    fn chunked_body() {
        let msg = "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let r = parse_all(msg).unwrap();
        assert_eq!(r.body, b"hello");
    }

    #[test]
    fn incremental_feed() {
        let mut p = Parser::new();
        assert!(matches!(p.feed(b"GET ").unwrap(), ParseOutcome::NeedsMore));
        assert!(matches!(p.feed(b"/ ").unwrap(), ParseOutcome::NeedsMore));
        let r = match p.feed(b"HTTP/1.1\r\n\r\n").unwrap() {
            ParseOutcome::Complete(r) => r,
            _ => panic!(),
        };
        assert_eq!(r.method, "GET");
    }
}
