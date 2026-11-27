use std::{borrow::Cow, ops::Range};

use imap_codec::{
    decode::Decoder,
    fragmentizer::{
        DecodeMessageError, FragmentInfo, Fragmentizer, LineEnding, LiteralAnnouncement,
    },
    imap_types::{
        command::{Command, CommandBody},
        core::{Literal, LiteralMode, Tag},
        extensions::binary::{Literal8, LiteralOrLiteral8},
        secret::Secret,
        IntoStatic,
    },
    CommandCodec,
};

use crate::{fragment::read_fragment, Interrupt, Io};

pub struct ReceiveState {
    crlf_relaxed: bool,
    fragmentizer: Fragmentizer,
    message_has_invalid_line_ending: bool,
}

impl ReceiveState {
    pub fn new(crlf_relaxed: bool, max_message_size: Option<u32>) -> Self {
        let fragmentizer = match max_message_size {
            Some(max_message_size) => Fragmentizer::new(max_message_size),
            None => Fragmentizer::without_max_message_size(),
        };

        Self {
            crlf_relaxed,
            fragmentizer,
            message_has_invalid_line_ending: false,
        }
    }

    /// Changes the maximum message size for the bytes parsed from now on.
    pub fn set_max_message_size(&mut self, max_message_size: Option<u32>) {
        self.fragmentizer.set_max_message_size(max_message_size);
    }

    pub fn enqueue_input(&mut self, bytes: &[u8]) {
        self.fragmentizer.enqueue_bytes(bytes);
    }

    /// Discard the current message immediately without receiving it completely.
    ///
    /// This operation is dangerous because the next message might start in untrusted bytes.
    /// You should only use it if you can reasonably assume that you won't receive the remaining
    /// bytes of the message, e.g. the server rejected the literal of message.
    pub fn discard_message(&mut self) -> Secret<Vec<u8>> {
        let discarded_bytes = Secret::new(self.fragmentizer.take_message_bytes());
        self.fragmentizer.skip_message();
        discarded_bytes
    }

    /// Discard the current message once it will be received completely.
    ///
    /// This operation is safe because it ensures that next message will start at a sane point.
    /// To achieve this the fragments of the current message will be parsed until the end of the
    /// message. Then the message will be discarded without being decoded.
    pub fn poison_message(&mut self) {
        self.fragmentizer.poison_message();
    }

    /// Tries to decode the tag of the current message before it was received completely.
    pub fn message_tag(&self) -> Option<Tag<'static>> {
        let tag = self.fragmentizer.decode_tag()?;
        Some(tag.into_static())
    }

    pub fn next<C>(&mut self, codec: &C) -> Result<ReceiveEvent<C>, Interrupt<ReceiveError>>
    where
        C: Decoder,
        for<'a> C::Message<'a>: IntoStatic<Static = C::Message<'static>>,
    {
        self.next_with(|fragmentizer| {
            fragmentizer
                .decode_message(codec)
                .map(IntoStatic::into_static)
                .map_err(DecodeFailure::from)
        })
    }

    /// [`Self::next`] with the decoding of a complete message left to `decode`, which may take
    /// the message bytes out of the fragmentizer once it has decoded them (MailSite #2896).
    pub fn next_with<C>(
        &mut self,
        mut decode: impl FnMut(&mut Fragmentizer) -> Result<C::Message<'static>, DecodeFailure>,
    ) -> Result<ReceiveEvent<C>, Interrupt<ReceiveError>>
    where
        C: Decoder,
    {
        loop {
            // Parse the next fragment
            let fragment_info = read_fragment(&mut self.fragmentizer);

            // We only need to handle line fragments
            match fragment_info {
                Some(FragmentInfo::Line {
                    announcement,
                    ending,
                    ..
                }) => {
                    // Check for line ending compatibility
                    if !self.crlf_relaxed && ending == LineEnding::Lf {
                        self.fragmentizer.poison_message();
                        self.message_has_invalid_line_ending = true;
                    }

                    match announcement {
                        Some(LiteralAnnouncement { mode, length }) => {
                            // The line announces a literal, allow the caller to handle it
                            return Ok(ReceiveEvent::LiteralAnnouncement { mode, length });
                        }
                        None => {
                            // The message is now complete and can be decoded
                            let result = match decode(&mut self.fragmentizer) {
                                Ok(message) => Ok(ReceiveEvent::DecodingSuccess(message)),
                                Err(failure) => {
                                    // The refused bytes move into the error, not a copy, and
                                    // stay a `Vec`: boxing them would shrink the buffer to fit,
                                    // which may reallocate and copy it.
                                    let discarded_bytes =
                                        Secret::new(self.fragmentizer.take_message_bytes());
                                    Err(Interrupt::Error(match failure {
                                        DecodeFailure::Decoding => {
                                            ReceiveError::DecodingFailure { discarded_bytes }
                                        }
                                        DecodeFailure::TooLong => {
                                            ReceiveError::MessageTooLong { discarded_bytes }
                                        }
                                        DecodeFailure::Poisoned
                                            if self.message_has_invalid_line_ending =>
                                        {
                                            ReceiveError::ExpectedCrlfGotLf { discarded_bytes }
                                        }
                                        DecodeFailure::Poisoned => {
                                            ReceiveError::MessageIsPoisoned { discarded_bytes }
                                        }
                                    }))
                                }
                            };

                            self.message_has_invalid_line_ending = false;
                            return result;
                        }
                    }
                }
                Some(FragmentInfo::Literal { .. }) => {
                    // We don't need to handle literal fragments
                    continue;
                }
                None => {
                    // Not enough bytes for decoding the message, request more bytes
                    return Err(Interrupt::Io(Io::NeedMoreInput));
                }
            }
        }
    }
}

/// Why a complete message was not decoded. Its bytes are still in the fragmentizer.
pub enum DecodeFailure {
    /// The bytes are no valid message, or more than one.
    Decoding,
    /// The message exceeded the size limit and was cut short.
    TooLong,
    /// The message was poisoned, for example by a bad line ending or a refused literal.
    Poisoned,
}

impl<C: Decoder> From<DecodeMessageError<'_, C>> for DecodeFailure {
    fn from(error: DecodeMessageError<'_, C>) -> Self {
        match error {
            DecodeMessageError::DecodingFailure(_)
            | DecodeMessageError::DecodingRemainder { .. } => Self::Decoding,
            DecodeMessageError::MessageTooLong { .. } => Self::TooLong,
            DecodeMessageError::MessagePoisoned { .. } => Self::Poisoned,
        }
    }
}

/// Decodes a complete command (MailSite #2896). An APPEND's message is not copied out of the
/// fragmentizer's buffer as other literals are: the buffer is cut down to the message in place
/// and the command owns it, so a large message is held once, not twice, while it is received
/// and handed on.
pub fn decode_command(
    fragmentizer: &mut Fragmentizer,
    codec: &CommandCodec,
) -> Result<Command<'static>, DecodeFailure> {
    let (mut command, message_range) = {
        let command = fragmentizer
            .decode_message(codec)
            .map_err(DecodeFailure::from)?;
        detach_append_message(command, fragmentizer.message_bytes())
    };
    if let Some(range) = message_range {
        let mut bytes = fragmentizer.take_message_bytes();
        bytes.truncate(range.end);
        bytes.drain(..range.start);
        if let CommandBody::Append { message, .. } = &mut command.body {
            match message {
                LiteralOrLiteral8::Literal(literal) => {
                    let mode = literal.mode();
                    // The parser validated these bytes as a literal.
                    *literal = Literal::unvalidated(bytes);
                    literal.set_mode(mode);
                }
                LiteralOrLiteral8::Literal8(literal8) => literal8.data = Cow::Owned(bytes),
            }
        }
    }
    Ok(command)
}

/// Makes `command` static. An APPEND gets an empty message, and the range of its message in
/// `message_bytes` is returned for [`decode_command`] to fill it in without a copy.
fn detach_append_message<'a>(
    command: Command<'a>,
    message_bytes: &'a [u8],
) -> (Command<'static>, Option<Range<usize>>) {
    let Command { tag, body } = command;
    let tag = tag.into_static();
    let CommandBody::Append {
        mailbox,
        flags,
        date,
        message,
    } = body
    else {
        return (
            Command {
                tag,
                body: body.into_static(),
            },
            None,
        );
    };
    let data = match &message {
        LiteralOrLiteral8::Literal(literal) => literal.data(),
        LiteralOrLiteral8::Literal8(literal8) => literal8.data.as_ref(),
    };
    let range = range_within(message_bytes, data);
    // The hand-over relies on imap-codec decoding a literal as a slice of the bytes it was given.
    // Should it ever decode literals as owned data, `into_static` below would copy every APPEND
    // message again without a word (MailSite #3145): fail loudly in debug builds and tests.
    debug_assert!(
        data.is_empty() || range.is_some(),
        "imap-codec no longer decodes an APPEND literal as a slice of its input"
    );
    let message = match (range.is_some(), message) {
        (false, message) => message.into_static(),
        (true, LiteralOrLiteral8::Literal(literal)) => {
            let mut empty = Literal::unvalidated(Vec::new());
            empty.set_mode(literal.mode());
            LiteralOrLiteral8::Literal(empty)
        }
        (true, LiteralOrLiteral8::Literal8(literal8)) => LiteralOrLiteral8::Literal8(Literal8 {
            data: Cow::Owned(Vec::new()),
            mode: literal8.mode,
        }),
    };
    let body = CommandBody::Append {
        mailbox: mailbox.into_static(),
        flags: flags.into_static(),
        date: date.into_static(),
        message,
    };
    (Command { tag, body }, range)
}

/// Where `part` lies within `whole`, when it is a non-empty slice of it.
fn range_within(whole: &[u8], part: &[u8]) -> Option<Range<usize>> {
    if part.is_empty() {
        return None;
    }
    let start = (part.as_ptr() as usize).checked_sub(whole.as_ptr() as usize)?;
    let end = start.checked_add(part.len())?;
    (end <= whole.len()).then_some(start..end)
}

#[cfg(test)]
mod tests {
    use imap_codec::{
        fragmentizer::Fragmentizer,
        imap_types::{command::CommandBody, extensions::binary::LiteralOrLiteral8},
        CommandCodec,
    };

    use super::decode_command;

    /// Feeds `wire` to a fragmentizer until its first message is complete.
    fn complete_message(wire: &[u8]) -> Fragmentizer {
        let mut fragmentizer = Fragmentizer::without_max_message_size();
        fragmentizer.enqueue_bytes(wire);
        while !fragmentizer.is_message_complete() {
            fragmentizer.progress().expect("the message is in the input");
        }
        fragmentizer
    }

    fn message_data<'a>(body: &'a CommandBody<'_>) -> (&'a [u8], *const u8) {
        let CommandBody::Append { message, .. } = body else {
            panic!("not an APPEND: {body:?}");
        };
        let data = match message {
            LiteralOrLiteral8::Literal(literal) => literal.data(),
            LiteralOrLiteral8::Literal8(literal8) => literal8.data.as_ref(),
        };
        (data, data.as_ptr())
    }

    /// MailSite #3145: an APPEND's message stays in the buffer it was received in. If imap-codec
    /// stopped decoding literals as slices of their input, the message would be copied again.
    #[test]
    fn append_message_is_handed_over_in_the_received_buffer() {
        for wire in [
            &b"A1 APPEND INBOX (\\Seen) {11}\r\nHello world\r\n"[..],
            &b"A1 APPEND INBOX {11+}\r\nHello world\r\n"[..],
            &b"A1 APPEND INBOX ~{11}\r\nHello\0world\r\n"[..],
        ] {
            let mut fragmentizer = complete_message(wire);
            let buffer = fragmentizer.message_bytes().as_ptr();
            let command = decode_command(&mut fragmentizer, &CommandCodec::default())
                .unwrap_or_else(|_| panic!("decodes {:?}", String::from_utf8_lossy(wire)));
            let (data, pointer) = message_data(&command.body);
            assert_eq!(data.len(), 11);
            assert_eq!(&data[..5], b"Hello");
            assert_eq!(pointer, buffer, "the message was copied out of its buffer");
            assert!(fragmentizer.message_bytes().is_empty());
        }
    }

    /// An empty literal has no bytes to hand over, and decodes as an empty message.
    #[test]
    fn empty_append_message_decodes() {
        let mut fragmentizer = complete_message(b"A1 APPEND INBOX {0}\r\n\r\n");
        let command = decode_command(&mut fragmentizer, &CommandCodec::default())
            .unwrap_or_else(|_| panic!("decodes"));
        assert!(message_data(&command.body).0.is_empty());
    }

    /// Other commands decode as before, literals copied.
    #[test]
    fn other_commands_decode_as_before() {
        let mut fragmentizer = complete_message(b"A1 LOGIN {4}\r\nuser pass\r\n");
        let command = decode_command(&mut fragmentizer, &CommandCodec::default())
            .unwrap_or_else(|_| panic!("decodes"));
        assert!(matches!(command.body, CommandBody::Login { .. }));
        assert_eq!(fragmentizer.message_bytes(), b"A1 LOGIN {4}\r\nuser pass\r\n");
    }
}

pub enum ReceiveEvent<C: Decoder> {
    DecodingSuccess(C::Message<'static>),
    LiteralAnnouncement { mode: LiteralMode, length: u32 },
}

pub enum ReceiveError {
    DecodingFailure { discarded_bytes: Secret<Vec<u8>> },
    ExpectedCrlfGotLf { discarded_bytes: Secret<Vec<u8>> },
    MessageIsPoisoned { discarded_bytes: Secret<Vec<u8>> },
    MessageTooLong { discarded_bytes: Secret<Vec<u8>> },
}
