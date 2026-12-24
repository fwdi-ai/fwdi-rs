use crate::error::ClientError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Incremental delta payload inside a streamed chat completion choice.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatDeltaMessage {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub tool_calls: Option<Vec<serde_json::Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// One choice entry in a streamed OpenAI-compatible chat completion chunk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatCompletionChoiceDelta {
    #[serde(default)]
    pub index: u32,
    #[serde(default)]
    pub delta: ChatDeltaMessage,
    #[serde(default)]
    pub finish_reason: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// A parsed `data: {...}` SSE chunk from `POST /v1/chat/completions` (`"stream": true`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChunk {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub object: String,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub choices: Vec<ChatCompletionChoiceDelta>,
    #[serde(default)]
    pub usage: Option<serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ChatCompletionChunk {
    /// Return the text delta from the first choice, if present.
    pub fn content_delta(&self) -> Option<&str> {
        self.choices
            .first()
            .and_then(|choice| choice.delta.content.as_deref())
    }
}

/// Raw Server-Sent Event frame emitted by [`SseParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseEvent {
    Data(String),
    Done,
}

/// Incremental byte-level Server-Sent Events parser safe across arbitrary TCP chunk boundaries.
#[derive(Debug, Default)]
pub struct SseParser {
    line_buf: Vec<u8>,
    data_lines: Vec<String>,
    saw_first_byte: bool,
    done: bool,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Feed a chunk of raw bytes and return all complete SSE events parsed so far.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if self.done || chunk.is_empty() {
            return events;
        }

        let mut slice = chunk;
        if !self.saw_first_byte {
            self.saw_first_byte = true;
            if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                slice = &slice[3..];
            }
        }

        for &b in slice {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                if let Some(ev) = self.process_line(&line) {
                    let is_done = matches!(ev, SseEvent::Done);
                    events.push(ev);
                    if is_done {
                        self.done = true;
                        break;
                    }
                }
            } else {
                self.line_buf.push(b);
            }
        }
        events
    }

    /// Flush any remaining buffered line/event when the HTTP body reaches EOF.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if self.done {
            return events;
        }
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            if let Some(ev) = self.process_line(&line) {
                let is_done = matches!(ev, SseEvent::Done);
                events.push(ev);
                if is_done {
                    self.done = true;
                    return events;
                }
            }
        }
        if let Some(ev) = self.dispatch_event() {
            if matches!(ev, SseEvent::Done) {
                self.done = true;
            }
            events.push(ev);
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch_event();
        }
        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            self.data_lines.push(value.to_string());
        }
        None
    }

    fn dispatch_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            return None;
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed == "[DONE]" {
            return Some(SseEvent::Done);
        }
        Some(SseEvent::Data(trimmed.to_string()))
    }
}

/// Async Server-Sent Events stream for `POST /v1/chat/completions` (`"stream": true`).
pub struct ChatCompletionStream {
    response: reqwest::Response,
    parser: SseParser,
    pending: VecDeque<SseEvent>,
    eof: bool,
}

impl ChatCompletionStream {
    pub(crate) fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            parser: SseParser::new(),
            pending: VecDeque::new(),
            eof: false,
        }
    }

    /// Yield the next parsed [`ChatCompletionChunk`], or `None` once `[DONE]` or EOF is reached.
    pub async fn next(&mut self) -> Option<Result<ChatCompletionChunk, ClientError>> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                match event {
                    SseEvent::Done => {
                        self.eof = true;
                        return None;
                    }
                    SseEvent::Data(json_str) => {
                        return Some(
                            serde_json::from_str::<ChatCompletionChunk>(&json_str)
                                .map_err(ClientError::Json),
                        );
                    }
                }
            }

            if self.eof || self.parser.is_done() {
                return None;
            }

            match self.response.chunk().await {
                Ok(Some(bytes)) => {
                    for ev in self.parser.push_bytes(&bytes) {
                        self.pending.push_back(ev);
                    }
                }
                Ok(None) => {
                    self.eof = true;
                    for ev in self.parser.finish() {
                        self.pending.push_back(ev);
                    }
                }
                Err(err) => {
                    self.eof = true;
                    return Some(Err(ClientError::Transport(err)));
                }
            }
        }
    }

    /// Drain all remaining chunks into a `Vec`.
    pub async fn collect_chunks(mut self) -> Result<Vec<ChatCompletionChunk>, ClientError> {
        let mut chunks = Vec::new();
        while let Some(item) = self.next().await {
            chunks.push(item?);
        }
        Ok(chunks)
    }

    /// Drain the stream and concatenate all `choices[0].delta.content` tokens.
    pub async fn collect_text(mut self) -> Result<String, ClientError> {
        let mut out = String::new();
        while let Some(item) = self.next().await {
            let chunk = item?;
            if let Some(delta) = chunk.content_delta() {
                out.push_str(delta);
            }
        }
        Ok(out)
    }
}
