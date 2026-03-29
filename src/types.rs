/// One HTTP header field (name is lowercased for lookup; original casing not preserved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// Parsed HTTP/1.1 request (request line + headers + optional body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub version: (u8, u8),
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}
