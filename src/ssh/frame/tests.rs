use super::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

fn sample_request() -> Request {
    Request {
        argv: vec![b"/usr/bin/docker".to_vec(), b"ps".to_vec(), b"-a".to_vec()],
        cwd: Some(b"/srv/app".to_vec()),
        env: vec![
            EnvVar::new("API_KEY", "s3cret-value"),
            EnvVar::new("EMPTY", ""),
        ],
        stdin: Zeroizing::new(b"hello\0binary\xff".to_vec()),
        timeout_ms: 120_000,
        kind: TargetKind::Write,
        protected: Vec::new(),
        reads: Vec::new(),
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
        install: None,
        compose: None,
        root_read: None,
    }
}

fn end_frame() -> ResponseFrame {
    ResponseFrame::End {
        exit: ExitStatus::Code(0),
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
        definition_sha384: None,
        failed_prepare: None,
    }
}

/// A complete response stream holding the given frames.
fn stream(frames: &[ResponseFrame]) -> Vec<u8> {
    let mut w = ResponseWriter::new(Vec::new());
    for f in frames {
        w.send(f).unwrap();
    }
    w.inner
}

fn decode_all(bytes: &[u8], ceiling: u64) -> Result<Vec<ResponseFrame>, FrameError> {
    let mut r = ResponseReader::new(bytes, ceiling);
    let mut out = Vec::new();
    while let Some(f) = r.next_frame()? {
        out.push(f);
    }
    Ok(out)
}

/// Hand-builds a request with the given body.
fn raw_request(body: &[u8]) -> Vec<u8> {
    let mut v = header(REQUEST_MAGIC).to_vec();
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&(value.len() as u32).to_be_bytes());
    v.extend_from_slice(value);
    v
}

fn raw_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    field(kind, payload)
}

fn resp_header() -> Vec<u8> {
    header(RESPONSE_MAGIC).to_vec()
}

fn decode_req(bytes: &[u8]) -> Result<Request, FrameError> {
    Request::decode(bytes, &RequestLimits::default())
}

#[test]
fn request_round_trips() {
    let req = sample_request();
    let bytes = req.encode().unwrap();
    assert_eq!(decode_req(&bytes).unwrap(), req);

    // Through the blocking reader and writer too, with nothing read past it.
    let mut wire = Vec::new();
    write_request(&mut wire, &req).unwrap();
    wire.extend_from_slice(b"after");
    let mut cursor = &wire[..];
    assert_eq!(
        read_request(&mut cursor, &RequestLimits::default()).unwrap(),
        req
    );
    assert_eq!(cursor, b"after");
}

#[test]
fn minimal_request_round_trips() {
    let req = Request {
        argv: vec![b"/bin/true".to_vec()],
        cwd: None,
        env: vec![],
        stdin: Zeroizing::new(vec![]),
        timeout_ms: 1,
        kind: TargetKind::Write,
        protected: Vec::new(),
        reads: Vec::new(),
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
        install: None,
        compose: None,
        root_read: None,
    };
    assert_eq!(decode_req(&req.encode().unwrap()).unwrap(), req);
}

#[test]
fn every_response_frame_round_trips() {
    let frames = vec![
        ResponseFrame::stdout(b"out"),
        ResponseFrame::stderr(b"err"),
        ResponseFrame::stdout(&[0, 1, 2, 255]),
        ResponseFrame::End {
            exit: ExitStatus::Signal(9),
            timed_out: true,
            ended_cleanly: false,
            bind_file_sha384: Some([7u8; SHA384_LEN]),
            definition_sha384: None,
            failed_prepare: None,
        },
    ];
    assert_eq!(decode_all(&stream(&frames), 1000).unwrap(), frames);

    for code in [0u8, 1, 127, 255] {
        let f = ResponseFrame::End {
            exit: ExitStatus::Code(code),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: None,
            definition_sha384: None,
            failed_prepare: None,
        };
        assert_eq!(
            decode_all(&stream(std::slice::from_ref(&f)), 10).unwrap(),
            vec![f]
        );
    }

    let reasons = [
        ReasonCode::Unsettled,
        ReasonCode::TargetBusy,
        ReasonCode::ProtectedContainer,
        ReasonCode::Uid0,
        ReasonCode::BadRequest,
        ReasonCode::HostNotPrepared,
        ReasonCode::ProgramNotFound,
        ReasonCode::ExecFailed,
        ReasonCode::CwdUnavailable,
        ReasonCode::UnsupportedOs,
        ReasonCode::ConfinementUnavailable,
        ReasonCode::ReadsChangeable,
        ReasonCode::Other("something new".into()),
    ];
    for reason in reasons {
        let f = ResponseFrame::Refused {
            reason,
            message: "why, in words".into(),
        };
        assert_eq!(
            decode_all(&stream(std::slice::from_ref(&f)), 10).unwrap(),
            vec![f]
        );
    }
}

#[test]
fn bad_magic_and_version_are_refused() {
    let mut req = sample_request().encode().unwrap().to_vec();
    req[0] = b'X';
    assert!(matches!(decode_req(&req), Err(FrameError::BadMagic)));

    let mut req = sample_request().encode().unwrap().to_vec();
    req[5] = 2;
    assert!(matches!(
        decode_req(&req),
        Err(FrameError::UnsupportedVersion { found: 2 })
    ));

    // A response read as a request, and the reverse, is the wrong magic.
    let resp = stream(&[end_frame()]);
    assert!(matches!(decode_req(&resp), Err(FrameError::BadMagic)));
    let req = sample_request().encode().unwrap();
    assert!(matches!(decode_all(&req, 10), Err(FrameError::BadMagic)));

    let mut resp = stream(&[end_frame()]);
    resp[4] = 1; // version 0x0101
    assert!(matches!(
        decode_all(&resp, 10),
        Err(FrameError::UnsupportedVersion { found: 0x0101 })
    ));
}

#[test]
fn request_unknown_tags_follow_the_top_bit_rule() {
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(0x10, b"reserved for a later field"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::UnknownRequiredTag { tag: 0x10 })
    ));

    // The same field with the optional bit is ignored.
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    body.extend(field(tag::KIND, &[1]));
    body.extend(field(0x85, b"advice"));
    let req = decode_req(&raw_request(&body)).unwrap();
    assert_eq!(req.argv, vec![b"/bin/true".to_vec()]);
}

#[test]
fn request_content_rules() {
    // Empty argv.
    assert!(matches!(
        decode_req(&raw_request(&field(tag::STDIN, b""))),
        Err(FrameError::EmptyArgv)
    ));
    let mut req = sample_request();
    req.argv.clear();
    assert!(matches!(req.encode(), Err(FrameError::EmptyArgv)));

    // Empty program.
    assert!(matches!(
        decode_req(&raw_request(&field(tag::ARGV, b""))),
        Err(FrameError::Malformed { .. })
    ));

    // NUL in argv, on the wire and on encode.
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::ARGV, b"a\0b"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Nul { .. })
    ));
    let mut req = sample_request();
    req.argv.push(b"x\0y".to_vec());
    assert!(matches!(req.encode(), Err(FrameError::Nul { .. })));

    // NUL in cwd.
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::CWD, b"/a\0b"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Nul { what: "cwd" })
    ));

    // Environment names and values.
    for bad in [&b"A=B"[..], b"", b"A\0B"] {
        let mut req = sample_request();
        req.env = vec![EnvVar::new(bad, "v")];
        assert!(
            matches!(req.encode(), Err(FrameError::BadEnvName { index: 0 })),
            "{bad:?}"
        );
        let mut entry = (bad.len() as u32).to_be_bytes().to_vec();
        entry.extend_from_slice(bad);
        entry.extend_from_slice(b"v");
        let mut body = field(tag::ARGV, b"/bin/true");
        body.extend(field(tag::ENV, &entry));
        assert!(matches!(
            decode_req(&raw_request(&body)),
            Err(FrameError::BadEnvName { index: 0 })
        ));
    }
    let mut req = sample_request();
    req.env = vec![EnvVar::new("A", b"v\0".to_vec())];
    assert!(matches!(req.encode(), Err(FrameError::Nul { .. })));

    // Duplicate singletons.
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::STDIN, b"a"));
    body.extend(field(tag::STDIN, b"b"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::DuplicateField { tag: tag::STDIN })
    ));

    // A field that runs past the body, and a short env entry.
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend_from_slice(&[tag::STDIN, 0, 0, 0, 9, 1]);
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Malformed { .. })
    ));
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::ENV, b"ab"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Malformed { .. })
    ));

    // Bytes after the body.
    let mut bytes = sample_request().encode().unwrap().to_vec();
    bytes.push(0);
    assert!(matches!(
        decode_req(&bytes),
        Err(FrameError::Malformed { .. })
    ));
}

#[test]
fn request_limits_apply_before_allocation() {
    // A header that claims a body far past the limit, with no body at all:
    // refused on the length, not on running out of input.
    let mut v = header(REQUEST_MAGIC).to_vec();
    v.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        decode_req(&v),
        Err(FrameError::TooLarge {
            what: "the request body",
            ..
        })
    ));

    let tight = RequestLimits {
        max_body: 1024,
        max_argv: 2,
        max_env: 1,
    };
    let mut body = field(tag::ARGV, b"a");
    body.extend(field(tag::ARGV, b"b"));
    body.extend(field(tag::ARGV, b"c"));
    assert!(matches!(
        Request::decode(&raw_request(&body), &tight),
        Err(FrameError::TooMany {
            what: "argv elements",
            ..
        })
    ));
    let mut req = sample_request();
    req.env.push(EnvVar::new("B", "2"));
    assert!(matches!(
        req.encode_with(&tight),
        Err(FrameError::TooMany { .. })
    ));

    let mut req = sample_request();
    req.argv.truncate(1);
    req.env.clear();
    req.stdin = Zeroizing::new(vec![0u8; 2048]);
    assert!(matches!(
        req.encode_with(&tight),
        Err(FrameError::TooLarge { .. })
    ));
}

#[test]
fn truncated_request_says_how_much_is_missing() {
    let bytes = sample_request().encode().unwrap();
    let cut = &bytes[..bytes.len() - 7];
    match decode_req(cut) {
        Err(FrameError::Truncated { missing, .. }) => assert_eq!(missing, 7),
        other => panic!("{other:?}"),
    }
    match decode_req(&bytes[..3]) {
        Err(FrameError::Truncated { missing, .. }) => assert_eq!(missing, HEADER_LEN + 4 - 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn response_over_limit_lengths_are_refused_from_the_header() {
    // Each of these has a header and nothing else: the length alone is refused.
    let big = (MAX_CHUNK as u32 + 1).to_be_bytes();
    for kind in [ftype::STDOUT, ftype::STDERR, 0x81] {
        let mut v = resp_header();
        v.push(kind);
        v.extend_from_slice(&big);
        assert!(
            matches!(decode_all(&v, u64::MAX), Err(FrameError::TooLarge { .. })),
            "{kind}"
        );
    }
    for kind in [ftype::END, ftype::REFUSED] {
        let mut v = resp_header();
        v.push(kind);
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_all(&v, u64::MAX),
            Err(FrameError::TooLarge { .. })
        ));
    }
    let mut v = resp_header();
    v.extend(raw_frame(ftype::REFUSED, &{
        let mut p = field(tag::REASON, &vec![b'a'; MAX_REASON + 1]);
        p.extend(field(tag::MESSAGE, b""));
        p
    }));
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::TooLarge { .. })
    ));
}

#[test]
fn response_frame_rules() {
    // Unknown required frame type, unknown optional one skipped.
    let mut v = resp_header();
    v.extend(raw_frame(0x09, b"x"));
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::UnknownFrameType { kind: 9 })
    ));
    let mut v = resp_header();
    v.extend(raw_frame(0x89, b"advice"));
    v.extend(&stream(&[end_frame()])[HEADER_LEN..]);
    assert_eq!(decode_all(&v, 10).unwrap(), vec![end_frame()]);

    // Empty output frame.
    let mut v = resp_header();
    v.extend(raw_frame(ftype::STDOUT, b""));
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::EmptyOutputFrame)
    ));

    // End without a required field, with a bad flag, with a bad signal.
    for payload in [
        field(tag::EXIT, &[0, 0]),
        {
            let mut p = field(tag::EXIT, &[0, 0]);
            p.extend(field(tag::TIMED_OUT, &[2]));
            p.extend(field(tag::ENDED_CLEANLY, &[1]));
            p
        },
        {
            let mut p = field(tag::EXIT, &[1, 0]);
            p.extend(field(tag::TIMED_OUT, &[0]));
            p.extend(field(tag::ENDED_CLEANLY, &[1]));
            p
        },
        {
            let mut p = field(tag::EXIT, &[0, 0]);
            p.extend(field(tag::TIMED_OUT, &[0]));
            p.extend(field(tag::ENDED_CLEANLY, &[1]));
            p.extend(field(tag::BIND_SHA384, &[0; 47]));
            p
        },
        {
            let mut p = field(tag::EXIT, &[0, 0]);
            p.extend(field(tag::TIMED_OUT, &[0]));
            p.extend(field(tag::ENDED_CLEANLY, &[1]));
            p.extend(field(0x20, b""));
            p
        },
    ] {
        let mut v = resp_header();
        v.extend(raw_frame(ftype::END, &payload));
        assert!(decode_all(&v, 10).is_err(), "{payload:?}");
    }

    // Refusal that is not UTF-8.
    let mut p = field(tag::REASON, &[0xff, 0xfe]);
    p.extend(field(tag::MESSAGE, b"m"));
    let mut v = resp_header();
    v.extend(raw_frame(ftype::REFUSED, &p));
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::NotUtf8 { .. })
    ));
}

#[test]
fn nothing_may_follow_a_final_frame() {
    let mut v = stream(&[ResponseFrame::stdout(b"a"), end_frame()]);
    v.push(0);
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::DataAfterFinal)
    ));

    // A second final frame, in the same bytes and in a later push.
    let mut v = stream(&[end_frame()]);
    v.extend(&stream(&[end_frame()])[HEADER_LEN..]);
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::DataAfterFinal)
    ));
    let mut d = ResponseDecoder::new(10);
    assert_eq!(d.push(&stream(&[end_frame()])).unwrap().len(), 1);
    assert!(d.is_done());
    assert!(matches!(d.push(b"x"), Err(FrameError::DataAfterFinal)));
    assert!(matches!(d.push(b""), Err(FrameError::DecoderFailed)));

    // The writer refuses to send either.
    let mut w = ResponseWriter::new(Vec::new());
    w.send(&end_frame()).unwrap();
    assert!(matches!(w.send(&end_frame()), Err(FrameError::SecondFinal)));
    assert!(matches!(
        w.send(&ResponseFrame::stdout(b"x")),
        Err(FrameError::SecondFinal)
    ));
}

#[test]
fn a_failed_finish_is_final_like_a_failed_push() {
    let mut d = ResponseDecoder::new(DEFAULT_OUTPUT_CEILING);
    d.push(&stream(&[ResponseFrame::stdout(b"abc")])).unwrap();
    assert!(matches!(d.finish(), Err(FrameError::MissingFinal)));
    // The refused end of stream cannot be followed by a final frame that
    // makes the stream pass.
    let mut end = ResponseWriter::new(Vec::new());
    end.send(&end_frame()).unwrap();
    let end = end.inner[HEADER_LEN..].to_vec();
    assert!(matches!(d.push(&end), Err(FrameError::DecoderFailed)));
    assert!(matches!(d.finish(), Err(FrameError::DecoderFailed)));

    // A complete stream still finishes, as often as it is asked.
    let mut d = ResponseDecoder::new(DEFAULT_OUTPUT_CEILING);
    d.push(&stream(&[ResponseFrame::stdout(b"abc"), end_frame()]))
        .unwrap();
    d.finish().unwrap();
    d.finish().unwrap();
}

#[test]
fn a_bad_header_does_not_show_the_bytes_that_were_found() {
    let mut d = ResponseDecoder::new(DEFAULT_OUTPUT_CEILING);
    let e = d.push(b"hunter2-not-a-header").unwrap_err();
    assert!(matches!(e, FrameError::BadMagic));
    let text = e.to_string();
    assert!(!text.contains("68") && !text.contains("hunt"), "{text}");
}

#[test]
fn a_request_over_the_body_limit_is_refused_by_its_size_alone() {
    let limits = RequestLimits {
        max_body: 1024,
        ..RequestLimits::default()
    };
    // The body: an argv field (6), a stdin field (5 and the value), the
    // timeout field (13) and the kind field (6).
    let at_limit = Request {
        argv: vec![b"x".to_vec()],
        cwd: None,
        env: Vec::new(),
        stdin: Zeroizing::new(vec![b'a'; 1024 - 6 - 5 - 13 - 6]),
        timeout_ms: 1000,
        kind: TargetKind::Write,
        protected: Vec::new(),
        reads: Vec::new(),
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
        install: None,
        compose: None,
        root_read: None,
    };
    assert_eq!(
        at_limit.encode_with(&limits).unwrap().len(),
        HEADER_LEN + 4 + 1024
    );
    let over = Request {
        stdin: Zeroizing::new(vec![b'a'; 1024 - 6 - 5 - 13 - 6 + 1]),
        ..at_limit
    };
    assert!(matches!(
        over.encode_with(&limits),
        Err(FrameError::TooLarge {
            what: "the request body",
            len: 1025,
            max: 1024
        })
    ));
}

#[test]
fn a_stream_without_a_final_frame_is_an_error() {
    let v = stream(&[ResponseFrame::stdout(b"abc")]);
    assert!(matches!(decode_all(&v, 10), Err(FrameError::MissingFinal)));
    assert!(matches!(
        decode_all(&resp_header(), 10),
        Err(FrameError::MissingFinal)
    ));
    // Empty stream: not even a header.
    match decode_all(b"", 10) {
        Err(FrameError::Truncated { missing, .. }) => assert_eq!(missing, HEADER_LEN),
        other => panic!("{other:?}"),
    }
    // Cut inside a frame: says how many bytes it lacked.
    let full = stream(&[ResponseFrame::stdout(b"abcdef"), end_frame()]);
    let cut = &full[..HEADER_LEN + 5 + 2];
    match decode_all(cut, 100) {
        Err(FrameError::Truncated { missing, .. }) => assert_eq!(missing, 4),
        other => panic!("{other:?}"),
    }
    // Cut inside a frame header.
    let cut = &full[..HEADER_LEN + 2];
    match decode_all(cut, 100) {
        Err(FrameError::Truncated { missing, .. }) => assert_eq!(missing, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_output_ceiling_is_its_own_outcome() {
    let frames = [
        ResponseFrame::stdout(&[b'a'; 60]),
        ResponseFrame::stderr(&[b'b'; 40]),
        end_frame(),
    ];
    // Exactly at the ceiling is allowed.
    assert_eq!(decode_all(&stream(&frames), 100).unwrap().len(), 3);
    // One byte over is not, and is named as such, not as truncation.
    match decode_all(&stream(&frames), 99) {
        Err(e) => {
            assert!(e.is_over_ceiling(), "{e}");
            assert!(matches!(e, FrameError::OutputOverCeiling { ceiling: 99 }));
        }
        Ok(f) => panic!("{f:?}"),
    }
    // Refused from the header: a frame that declares more than remains is
    // stopped before its payload arrives.
    let mut d = ResponseDecoder::new(10);
    let mut v = resp_header();
    v.push(ftype::STDOUT);
    v.extend_from_slice(&11u32.to_be_bytes());
    assert!(d.push(&v).unwrap_err().is_over_ceiling());
    // One decode error is not an over-ceiling one.
    assert!(!FrameError::EmptyArgv.is_over_ceiling());
}

#[test]
fn incremental_decoder_matches_whole_buffer_decode() {
    let frames = vec![
        ResponseFrame::stdout(b"first"),
        ResponseFrame::stderr(b"second"),
        ResponseFrame::stdout(&vec![9u8; 5000]),
        ResponseFrame::End {
            exit: ExitStatus::Code(3),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: Some([1u8; SHA384_LEN]),
            definition_sha384: None,
            failed_prepare: None,
        },
    ];
    let bytes = stream(&frames);

    let mut d = ResponseDecoder::new(DEFAULT_OUTPUT_CEILING);
    let mut got = Vec::new();
    for b in &bytes {
        got.extend(d.push(std::slice::from_ref(b)).unwrap());
    }
    d.finish().unwrap();
    assert_eq!(got, frames);
    assert_eq!(got, decode_all(&bytes, DEFAULT_OUTPUT_CEILING).unwrap());
    assert_eq!(d.output_total(), 5 + 6 + 5000);

    // Odd split sizes agree too.
    for size in [2usize, 3, 7, 100] {
        let mut d = ResponseDecoder::new(DEFAULT_OUTPUT_CEILING);
        let mut got = Vec::new();
        for c in bytes.chunks(size) {
            got.extend(d.push(c).unwrap());
        }
        assert_eq!(got, frames, "chunk size {size}");
    }

    // After an error the decoder stays failed.
    let mut d = ResponseDecoder::new(10);
    assert!(d.push(b"XXXXXXXX").is_err());
    assert!(matches!(d.push(b""), Err(FrameError::DecoderFailed)));
    assert!(matches!(d.finish(), Err(FrameError::DecoderFailed)));
}

#[test]
fn large_output_is_split_into_chunks_and_reassembled() {
    let data = vec![b'z'; MAX_CHUNK * 2 + 10];
    let mut w = ResponseWriter::new(Vec::new());
    w.send_output(false, &data).unwrap();
    w.send(&end_frame()).unwrap();
    let frames = decode_all(&w.inner, DEFAULT_OUTPUT_CEILING).unwrap();
    assert_eq!(frames.len(), 4);
    let mut joined = Vec::new();
    for f in &frames {
        if let ResponseFrame::Stdout(b) = f {
            joined.extend_from_slice(b);
        }
    }
    assert_eq!(joined, data);
    // A single oversized frame cannot be encoded.
    let mut out = Vec::new();
    assert!(matches!(
        encode_frame(&ResponseFrame::stdout(&data), &mut out),
        Err(FrameError::TooLarge { .. })
    ));
}

#[test]
fn debug_output_redacts_secrets() {
    let req = sample_request();
    let shown = format!("{req:?}");
    assert!(!shown.contains("s3cret-value"), "{shown}");
    assert!(!shown.contains("hello"), "{shown}");
    assert!(shown.contains("API_KEY"));
    assert!(shown.contains("12 bytes redacted"), "{shown}");
    assert!(shown.contains("stdin_len"));
    assert!(shown.contains("/usr/bin/docker"));

    let out = format!("{:?}", ResponseFrame::stdout(b"token=abc123"));
    assert!(!out.contains("abc123"), "{out}");
    assert!(out.contains("12 bytes"));
}

/// Runs the decoders on bytes and checks only that they return, never panic,
/// and that an error is one of the typed variants.
fn must_not_panic(bytes: &[u8]) {
    let _ = Request::decode(bytes, &RequestLimits::default());
    let _ = decode_all(bytes, 4096);
    let mut d = ResponseDecoder::new(4096);
    let _ = d.push(bytes);
    let _ = d.finish();
}

#[test]
fn random_and_mutated_input_never_panics() {
    let mut rng = StdRng::seed_from_u64(0x00FE_AA17);
    let valid_req = sample_request().encode().unwrap().to_vec();
    let valid_resp = stream(&[
        ResponseFrame::stdout(b"hello"),
        ResponseFrame::stderr(b"warn"),
        ResponseFrame::End {
            exit: ExitStatus::Signal(15),
            timed_out: true,
            ended_cleanly: true,
            bind_file_sha384: Some([5u8; SHA384_LEN]),
            definition_sha384: None,
            failed_prepare: None,
        },
    ]);
    let valid_refused = stream(&[ResponseFrame::Refused {
        reason: ReasonCode::TargetBusy,
        message: "busy".into(),
    }]);
    let seeds: [&[u8]; 3] = [&valid_req, &valid_resp, &valid_refused];

    // Sanity: the unmutated seeds are valid.
    assert!(decode_req(&valid_req).is_ok());
    assert!(decode_all(&valid_resp, 4096).is_ok());
    assert!(decode_all(&valid_refused, 4096).is_ok());

    for _ in 0..3000 {
        // Pure noise, with and without a valid header in front.
        let len = rng.random_range(0..200usize);
        let mut noise: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        must_not_panic(&noise);
        let mut with_head = header(RESPONSE_MAGIC).to_vec();
        with_head.append(&mut noise);
        must_not_panic(&with_head);

        // A valid message with a few bytes flipped, inserted, removed or cut.
        let mut m = seeds[rng.random_range(0..seeds.len())].to_vec();
        for _ in 0..rng.random_range(1..4) {
            if m.is_empty() {
                break;
            }
            let i = rng.random_range(0..m.len());
            match rng.random_range(0..4) {
                0 => m[i] = rng.random(),
                1 => m.insert(i, rng.random()),
                2 => {
                    m.remove(i);
                }
                _ => m.truncate(i),
            }
        }
        must_not_panic(&m);

        // The mutant fed to the push decoder in random pieces equals the
        // whole-buffer outcome.
        let whole = decode_all(&m, 4096);
        let mut d = ResponseDecoder::new(4096);
        let mut frames = Vec::new();
        let mut err = false;
        let mut rest = &m[..];
        while !rest.is_empty() && !err {
            let n = rng.random_range(1..=rest.len().min(9));
            match d.push(&rest[..n]) {
                Ok(f) => frames.extend(f),
                Err(_) => err = true,
            }
            rest = &rest[n..];
        }
        if !err && d.finish().is_err() {
            err = true;
        }
        assert_eq!(whole.is_err(), err, "{m:?}");
        if let Ok(expected) = whole {
            assert_eq!(frames, expected);
        }
    }
}

/// The body of a valid request with only the required fields: argv, this
/// timeout and the kind.
fn body_with_timeout(value: &[u8]) -> Vec<u8> {
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::TIMEOUT_MS, value));
    body.extend(field(tag::KIND, &[1]));
    body
}

#[test]
fn the_kind_is_a_required_field_of_one_known_byte() {
    let mut body = field(tag::ARGV, b"/bin/true");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    // Absent: refused, so an older sender's request never runs without it.
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::MissingField {
            what: "request kind"
        })
    ));
    for (byte, kind) in [(0u8, TargetKind::Read), (1, TargetKind::Write)] {
        let mut b = body.clone();
        b.extend(field(tag::KIND, &[byte]));
        let mut req = sample_request();
        req.kind = kind;
        // A read target's request lists what it reads; a write target's does not.
        if kind == TargetKind::Read {
            b.extend(field(tag::READS, b"/srv/app"));
            req.reads = vec![b"/srv/app".to_vec()];
        }
        assert_eq!(decode_req(&raw_request(&b)).unwrap().kind, kind);
        assert_eq!(decode_req(&req.encode().unwrap()).unwrap().kind, kind);
    }
    // Another value, another width, or twice.
    for value in [&[2u8][..], &[255], &[], &[0, 0]] {
        let mut b = body.clone();
        b.extend(field(tag::KIND, value));
        assert!(
            matches!(
                decode_req(&raw_request(&b)),
                Err(FrameError::Malformed { what: "kind" })
            ),
            "{value:?}"
        );
    }
    let mut b = body.clone();
    b.extend(field(tag::KIND, &[0]));
    b.extend(field(tag::KIND, &[1]));
    assert!(matches!(
        decode_req(&raw_request(&b)),
        Err(FrameError::DuplicateField { tag: 0x06 })
    ));
}

#[test]
fn protected_patterns_round_trip_within_their_limits() {
    let mut req = sample_request();
    req.protected = vec![b"/opt/stacks/*/.env".to_vec(), b"/srv/**/secrets".to_vec()];
    let back = decode_req(&req.encode().unwrap()).unwrap();
    assert_eq!(back.protected, req.protected);
    assert!(sample_request().protected.is_empty());

    // As many as the limit, each as long as a path.
    req.protected = vec![vec![b'/'; MAX_PROTECTED_LEN]; MAX_PROTECTED];
    assert_eq!(
        decode_req(&req.encode().unwrap()).unwrap().protected.len(),
        MAX_PROTECTED
    );

    // One more, on encode and on the wire.
    req.protected.push(b"/x".to_vec());
    assert!(matches!(req.encode(), Err(FrameError::TooMany { .. })));
    let mut body = body_with_timeout(&1000u64.to_be_bytes());
    for _ in 0..=MAX_PROTECTED {
        body.extend(field(tag::PROTECTED, b"/x"));
    }
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::TooMany { .. })
    ));

    // Relative, empty, too long, or with a NUL.
    let long = vec![b'/'; MAX_PROTECTED_LEN + 1];
    for bad in [&b"etc/x"[..], b"", &long, b"/a\0b".as_slice()] {
        let mut req = sample_request();
        req.protected = vec![bad.to_vec()];
        assert!(req.encode().is_err(), "{bad:?}");
        let mut body = body_with_timeout(&1000u64.to_be_bytes());
        body.extend(field(tag::PROTECTED, bad));
        assert!(decode_req(&raw_request(&body)).is_err(), "{bad:?}");
    }
}

#[test]
fn the_timeout_is_a_required_field_in_range() {
    // Present and in range.
    let req = decode_req(&raw_request(&body_with_timeout(
        &3_600_000u64.to_be_bytes(),
    )))
    .unwrap();
    assert_eq!(req.timeout_ms, MAX_TIMEOUT_MS);
    let req = decode_req(&raw_request(&body_with_timeout(&1u64.to_be_bytes()))).unwrap();
    assert_eq!(req.timeout_ms, 1);

    // Absent: refused, as the wrapper must not run a request without a limit.
    assert!(matches!(
        decode_req(&raw_request(&field(tag::ARGV, b"/bin/true"))),
        Err(FrameError::MissingField { .. })
    ));
    // Out of range, on the wire and on encode.
    for ms in [0u64, MAX_TIMEOUT_MS + 1, u64::MAX] {
        assert!(
            matches!(
                decode_req(&raw_request(&body_with_timeout(&ms.to_be_bytes()))),
                Err(FrameError::BadTimeout { .. })
            ),
            "{ms}"
        );
        let mut req = sample_request();
        req.timeout_ms = ms;
        assert!(matches!(req.encode(), Err(FrameError::BadTimeout { .. })));
    }
    // The wrong width.
    for len in [0usize, 4, 7, 9] {
        assert!(
            matches!(
                decode_req(&raw_request(&body_with_timeout(&vec![1u8; len]))),
                Err(FrameError::Malformed { .. })
            ),
            "{len}"
        );
    }
    // Twice.
    let mut body = body_with_timeout(&5u64.to_be_bytes());
    body.extend(field(tag::TIMEOUT_MS, &6u64.to_be_bytes()));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::DuplicateField {
            tag: tag::TIMEOUT_MS
        })
    ));
}

/// xorshift64*: a few lines instead of a dependency, for the test below.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A reader that counts how much was asked of it, to show that the request
/// reader never reads past what the header declared.
struct Counting<'a> {
    data: &'a [u8],
    read: usize,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        self.read += n;
        Ok(n)
    }
}

/// 100,000 mutations of valid encoded requests (bit flips, truncations, huge
/// length fields, swapped tags, inserted and removed bytes) go through
/// `read_request` with the default limits: none panics, and none reads more
/// than the header and the declared body. The reader checks every length
/// against its limit before it allocates, so memory is bounded by
/// construction; the counting reader shows the read side of that.
#[test]
fn mutated_requests_never_panic_the_reader() {
    let limits = RequestLimits::default();
    let mut with_env = sample_request();
    with_env.env.push(EnvVar::new("TOKEN", "x".repeat(300)));
    let seeds = [
        sample_request().encode().unwrap().to_vec(),
        with_env.encode().unwrap().to_vec(),
        Request {
            argv: vec![b"/bin/true".to_vec()],
            cwd: None,
            env: vec![],
            stdin: Zeroizing::new(vec![]),
            timeout_ms: 1,
            kind: TargetKind::Write,
            protected: Vec::new(),
            reads: Vec::new(),
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
            install: None,
            compose: None,
            root_read: None,
        }
        .encode()
        .unwrap()
        .to_vec(),
    ];
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let (mut accepted, mut refused) = (0u32, 0u32);
    for round in 0..100_000u32 {
        let mut m = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(3) {
            if m.is_empty() {
                break;
            }
            let i = rng.below(m.len());
            match rng.below(7) {
                // A bit flip.
                0 => m[i] ^= 1 << rng.below(8),
                // A random byte.
                1 => m[i] = rng.next() as u8,
                // A truncation.
                2 => m.truncate(i),
                // The body length, or any four bytes, set huge.
                3 => {
                    let at = if rng.below(2) == 0 { 6 } else { i };
                    if at + 4 <= m.len() {
                        m[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
                    }
                }
                // The tag of the field starting at the body (or anywhere).
                4 => {
                    let at = if rng.below(2) == 0 { 10 } else { i };
                    if at < m.len() {
                        m[at] = rng.below(0x10) as u8;
                    }
                }
                5 => m.insert(i, rng.next() as u8),
                _ => {
                    m.remove(i);
                }
            }
        }
        let mut reader = Counting { data: &m, read: 0 };
        match read_request(&mut reader, &limits) {
            Ok(_) => accepted += 1,
            Err(_) => refused += 1,
        }
        // Never past the 10-byte head and a body the limit allows.
        assert!(
            reader.read <= HEADER_LEN + 4 + limits.max_body,
            "round {round}"
        );
    }
    // Both outcomes happen, so the mutations are neither all harmless nor all fatal.
    assert!(accepted > 0 && refused > 0, "{accepted} {refused}");
}

// ── reads, prepare and failed_prepare (#98 part 2b) ───────────────────────────

fn a_read_request() -> Request {
    Request {
        kind: TargetKind::Read,
        reads: vec![b"/srv/app".to_vec(), b"/opt/x/y.tf".to_vec()],
        ..sample_request()
    }
}

fn prepare(argv: &[&str], may_connect: bool) -> Prepare {
    Prepare {
        argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
        may_connect,
    }
}

/// The value of a `prepare` field.
fn prepare_value(flags: u8, args: &[&[u8]]) -> Vec<u8> {
    let mut v = vec![flags];
    v.extend_from_slice(&(args.len() as u32).to_be_bytes());
    for a in args {
        v.extend_from_slice(&(a.len() as u32).to_be_bytes());
        v.extend_from_slice(a);
    }
    v
}

/// A valid write request body with one more field.
fn write_body_with(extra: Vec<u8>) -> Vec<u8> {
    let mut body = body_with_timeout(&1000u64.to_be_bytes());
    body.extend(extra);
    body
}

#[test]
fn reads_round_trip_in_order() {
    let req = a_read_request();
    let back = decode_req(&req.encode().unwrap()).unwrap();
    assert_eq!(back, req);
    assert_eq!(
        back.reads,
        vec![b"/srv/app".to_vec(), b"/opt/x/y.tf".to_vec()]
    );
    // Through the blocking reader too.
    let bytes = req.encode().unwrap();
    let mut cursor = &bytes[..];
    assert_eq!(
        read_request(&mut cursor, &RequestLimits::default()).unwrap(),
        req
    );
}

#[test]
fn a_read_request_has_at_least_one_reads_path_and_a_write_request_none() {
    // Read with none: refused by both ends.
    let mut req = a_read_request();
    req.reads.clear();
    assert!(matches!(req.encode(), Err(FrameError::Malformed { .. })));
    let mut body = body_with_timeout(&1000u64.to_be_bytes());
    body.truncate(body.len() - 6);
    body.extend(field(tag::KIND, &[0]));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Malformed { .. })
    ));
    // Write with some: refused by both ends.
    let mut req = sample_request();
    req.reads = vec![b"/srv".to_vec()];
    assert!(matches!(req.encode(), Err(FrameError::Malformed { .. })));
    let body = write_body_with(field(tag::READS, b"/srv"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Malformed { .. })
    ));
    // The pair that fits each.
    a_read_request().encode().unwrap();
    sample_request().encode().unwrap();
    // The absent kind is still reported as absent, with or without reads.
    for reads in [false, true] {
        let mut body = field(tag::ARGV, b"/bin/true");
        body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
        if reads {
            body.extend(field(tag::READS, b"/srv"));
        }
        assert!(matches!(
            decode_req(&raw_request(&body)),
            Err(FrameError::MissingField {
                what: "request kind"
            })
        ));
    }
}

#[test]
fn each_reads_path_is_checked_by_the_encoder_and_the_decoder() {
    let long = {
        let mut p = vec![b'/'];
        p.extend(vec![b'a'; MAX_PROTECTED_LEN]);
        p
    };
    let bad: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"srv".to_vec(),
        b"./srv".to_vec(),
        b"/".to_vec(),
        b"//".to_vec(),
        b"/srv/".to_vec(),
        b"/srv//x".to_vec(),
        b"//srv".to_vec(),
        b"/srv/./x".to_vec(),
        b"/srv/.".to_vec(),
        b"/srv/..".to_vec(),
        b"/../srv".to_vec(),
        b"/srv/a\0b".to_vec(),
        long,
    ];
    for p in &bad {
        let mut req = a_read_request();
        req.reads = vec![b"/ok".to_vec(), p.clone()];
        assert!(req.encode().is_err(), "{p:?}");
        let mut body = write_body_with(field(tag::READS, b"/ok"));
        body.extend(field(tag::READS, p));
        // The body is for a write request; the read check is first anyway.
        assert!(decode_req(&raw_request(&body)).is_err(), "{p:?}");
        let mut body = body_with_timeout(&1000u64.to_be_bytes());
        body.truncate(body.len() - 6);
        body.extend(field(tag::KIND, &[0]));
        body.extend(field(tag::READS, b"/ok"));
        body.extend(field(tag::READS, p));
        assert!(
            matches!(
                decode_req(&raw_request(&body)),
                Err(FrameError::Malformed { .. } | FrameError::Nul { .. })
            ),
            "{p:?}"
        );
    }
    // Dots inside a name are fine, and so is the longest path.
    let mut longest = vec![b'/'];
    longest.extend(vec![b'a'; MAX_PROTECTED_LEN - 1]);
    let mut req = a_read_request();
    req.reads = vec![b"/a/..b/c../.d".to_vec(), longest];
    assert_eq!(decode_req(&req.encode().unwrap()).unwrap(), req);
    // NUL is its own error.
    assert!(matches!(
        validate_read_path(b"/a\0"),
        Err(FrameError::Nul { .. })
    ));
}

#[test]
fn reads_has_at_most_256_paths() {
    let mut req = a_read_request();
    req.reads = (0..MAX_READS)
        .map(|i| format!("/d/{i}").into_bytes())
        .collect();
    assert_eq!(MAX_READS, 256);
    assert_eq!(decode_req(&req.encode().unwrap()).unwrap(), req);
    req.reads.push(b"/one/more".to_vec());
    assert!(matches!(
        req.encode(),
        Err(FrameError::TooMany {
            what: "reads paths",
            ..
        })
    ));
    // The decoder stops at the limit while reading, before the rest is kept.
    let mut body = body_with_timeout(&1000u64.to_be_bytes());
    body.truncate(body.len() - 6);
    body.extend(field(tag::KIND, &[0]));
    for _ in 0..=MAX_READS {
        body.extend(field(tag::READS, b"/a"));
    }
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::TooMany {
            what: "reads paths",
            ..
        })
    ));
}

#[test]
fn prepare_commands_round_trip_in_order_with_their_flag() {
    let mut req = sample_request();
    req.prepare = vec![
        prepare(&["terraform", "init", "-get=false"], true),
        prepare(&["make", "", "caf\u{e9}"], false),
        prepare(&["/bin/true"], false),
    ];
    let back = decode_req(&req.encode().unwrap()).unwrap();
    assert_eq!(back, req);
    // Allowed on a read request too.
    let mut read = a_read_request();
    read.prepare = req.prepare.clone();
    assert_eq!(decode_req(&read.encode().unwrap()).unwrap(), read);
    // The flag byte on the wire: bit 0 only.
    let bytes = req.encode().unwrap();
    let needle = [tag::PREPARE, 0, 0, 0, 0x28, 1];
    assert!(bytes.windows(needle.len()).any(|w| w == needle));
}

#[test]
fn prepare_has_at_most_eight_commands() {
    assert_eq!(MAX_PREPARE, 8);
    let mut req = sample_request();
    req.prepare = vec![prepare(&["true"], false); MAX_PREPARE];
    assert_eq!(decode_req(&req.encode().unwrap()).unwrap(), req);
    req.prepare.push(prepare(&["true"], false));
    assert!(matches!(
        req.encode(),
        Err(FrameError::TooMany {
            what: "prepare commands",
            ..
        })
    ));
    let mut extra = Vec::new();
    for _ in 0..=MAX_PREPARE {
        extra.extend(field(tag::PREPARE, &prepare_value(0, &[b"true"])));
    }
    assert!(matches!(
        decode_req(&raw_request(&write_body_with(extra))),
        Err(FrameError::TooMany {
            what: "prepare commands",
            ..
        })
    ));
}

#[test]
fn a_prepare_command_is_checked_by_the_encoder_and_the_decoder() {
    let refused = |value: Vec<u8>, what: &str| {
        let r = decode_req(&raw_request(&write_body_with(field(tag::PREPARE, &value))));
        assert!(r.is_err(), "{what}");
        r.unwrap_err()
    };
    // No argument.
    assert!(matches!(
        refused(prepare_value(0, &[]), "count 0"),
        FrameError::EmptyArgv
    ));
    // An empty program.
    assert!(matches!(
        refused(prepare_value(0, &[b"", b"x"]), "empty program"),
        FrameError::Malformed { .. }
    ));
    // A NUL in any argument.
    assert!(matches!(
        refused(prepare_value(0, &[b"ok", b"a\0b"]), "nul"),
        FrameError::Nul { .. }
    ));
    // Any flag bit but bit 0.
    for flags in [0x02u8, 0x04, 0x80, 0xff, 0x03] {
        assert!(matches!(
            refused(prepare_value(flags, &[b"true"]), "flags"),
            FrameError::Malformed { .. }
        ));
    }
    // More arguments than the request's argv limit: from the count alone.
    let limits = RequestLimits {
        max_argv: 3,
        ..RequestLimits::default()
    };
    let four = prepare_value(0, &[b"a", b"b", b"c", b"d"]);
    let body = write_body_with(field(tag::PREPARE, &four));
    assert!(matches!(
        Request::decode(&raw_request(&body), &limits),
        Err(FrameError::TooMany {
            what: "prepare argv elements",
            ..
        })
    ));
    let mut req = sample_request();
    req.prepare = vec![prepare(&["a", "b", "c", "d"], false)];
    assert!(matches!(
        req.encode_with(&limits),
        Err(FrameError::TooMany { .. })
    ));
    let three = prepare_value(0, &[b"a", b"b", b"c"]);
    Request::decode(
        &raw_request(&write_body_with(field(tag::PREPARE, &three))),
        &limits,
    )
    .unwrap();
    // The encoder refuses the same shapes.
    for argv in [
        vec![],
        vec![b"".to_vec()],
        vec![b"a".to_vec(), b"b\0".to_vec()],
    ] {
        let mut req = sample_request();
        req.prepare = vec![Prepare {
            argv,
            may_connect: false,
        }];
        assert!(req.encode().is_err());
    }
}

#[test]
fn a_prepare_length_is_checked_against_the_bytes_left_before_anything_is_made() {
    // A count the value cannot hold, with the biggest count the limit allows.
    let mut v = vec![0u8];
    v.extend_from_slice(&(DEFAULT_MAX_ARGV as u32).to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    // A count above the limit.
    let mut huge = vec![0u8];
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    // An argument longer than what is left, and a length of u32::MAX.
    let mut long = prepare_value(0, &[b"abc"]);
    long[5..9].copy_from_slice(&4u32.to_be_bytes());
    let mut max_len = prepare_value(0, &[b"abc"]);
    max_len[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
    // Bytes after the last argument, a missing length, a short header.
    let mut trailing = prepare_value(0, &[b"abc"]);
    trailing.push(0);
    let mut cut = prepare_value(0, &[b"abc", b"def"]);
    cut.truncate(cut.len() - 5);
    for (value, what) in [
        (v, "count the bytes cannot hold"),
        (huge, "count over the limit"),
        (long, "length past the end"),
        (max_len, "length u32::MAX"),
        (trailing, "bytes after"),
        (cut, "missing length"),
        (vec![], "empty"),
        (vec![0, 0, 0, 0], "short header"),
    ] {
        let body = write_body_with(field(tag::PREPARE, &value));
        assert!(decode_req(&raw_request(&body)).is_err(), "{what}");
    }
}

#[test]
fn the_debug_of_a_request_shows_counts_and_prepare_argv_but_no_secret() {
    let mut req = a_read_request();
    req.prepare = vec![prepare(&["terraform", "init"], true)];
    let shown = format!("{req:?}");
    assert!(shown.contains("reads_len: 2"), "{shown}");
    assert!(shown.contains("prepare_len: 1"), "{shown}");
    assert!(shown.contains("terraform"), "{shown}");
    assert!(shown.contains("may_connect: true"), "{shown}");
    assert!(!shown.contains("s3cret-value"), "{shown}");
    assert!(!shown.contains("/opt/x/y.tf"), "the paths are only counted");
}

#[test]
fn failed_prepare_is_an_optional_end_field_that_comes_once() {
    for i in [0u8, 1, 7, 255] {
        let f = ResponseFrame::End {
            exit: ExitStatus::Code(1),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: Some([3u8; SHA384_LEN]),
            definition_sha384: None,
            failed_prepare: Some(i),
        };
        assert_eq!(
            decode_all(&stream(std::slice::from_ref(&f)), 10).unwrap(),
            vec![f]
        );
    }
    // Written only when there is one, and with the top bit set.
    let none = stream(&[end_frame()]);
    assert!(!none.windows(2).any(|w| w == [0x85, 0]));
    let mut with = Vec::new();
    encode_frame(
        &ResponseFrame::End {
            exit: ExitStatus::Code(0),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: None,
            definition_sha384: None,
            failed_prepare: Some(2),
        },
        &mut with,
    )
    .unwrap();
    assert_eq!(&with[with.len() - 6..], [0x85, 0, 0, 0, 1, 2]);

    let base = || {
        let mut p = field(tag::EXIT, &[0, 0]);
        p.extend(field(tag::TIMED_OUT, &[0]));
        p.extend(field(tag::ENDED_CLEANLY, &[1]));
        p
    };
    let decode = |payload: Vec<u8>| {
        let mut v = resp_header();
        v.extend(raw_frame(ftype::END, &payload));
        decode_all(&v, 10)
    };
    // Twice, and the wrong width.
    let mut p = base();
    p.extend(field(tag::FAILED_PREPARE, &[1]));
    p.extend(field(tag::FAILED_PREPARE, &[1]));
    assert!(matches!(
        decode(p),
        Err(FrameError::DuplicateField { tag: 0x85 })
    ));
    for value in [&[][..], &[1, 2]] {
        let mut p = base();
        p.extend(field(tag::FAILED_PREPARE, value));
        assert!(matches!(decode(p), Err(FrameError::Malformed { .. })));
    }
    // An end frame without it: none.
    assert_eq!(decode(base()).unwrap(), vec![end_frame()]);
}

#[test]
fn an_unknown_optional_end_field_is_still_skipped() {
    let mut p = field(tag::EXIT, &[0, 3]);
    p.extend(field(tag::TIMED_OUT, &[0]));
    p.extend(field(tag::ENDED_CLEANLY, &[1]));
    p.extend(field(0x86, b"a newer wrapper's advice"));
    p.extend(field(tag::FAILED_PREPARE, &[4]));
    p.extend(field(0xff, b""));
    let mut v = resp_header();
    v.extend(raw_frame(ftype::END, &p));
    let frames = decode_all(&v, 10).unwrap();
    assert_eq!(
        frames,
        vec![ResponseFrame::End {
            exit: ExitStatus::Code(3),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: None,
            definition_sha384: None,
            failed_prepare: Some(4),
        }]
    );
    // An unknown required end field is still refused.
    let mut p = field(tag::EXIT, &[0, 3]);
    p.extend(field(0x06, b"x"));
    let mut v = resp_header();
    v.extend(raw_frame(ftype::END, &p));
    assert!(matches!(
        decode_all(&v, 10),
        Err(FrameError::UnknownRequiredTag { tag: 0x06 })
    ));
}

#[test]
fn the_new_reasons_have_their_wire_names() {
    assert_eq!(
        ReasonCode::ConfinementUnavailable.as_str(),
        "confinement_unavailable"
    );
    assert_eq!(ReasonCode::ReadsChangeable.as_str(), "reads_changeable");
    for reason in [
        ReasonCode::ConfinementUnavailable,
        ReasonCode::ReadsChangeable,
    ] {
        assert_eq!(ReasonCode::from_wire(reason.as_str()), reason);
    }
}

#[test]
fn the_reserved_request_tag_is_0x10() {
    let body = write_body_with(field(0x10, b"x"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::UnknownRequiredTag { tag: 0x10 })
    ));
}

fn a_bind_file() -> BindFile {
    BindFile {
        path: b"/srv/tf/plan.bin".to_vec(),
        sha384: [0xab; SHA384_LEN],
    }
}

/// A key-shaped text made in the test; it is not a key of anything.
fn fake_key() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"-----BEGIN FAKE-----\nnot-a-real-key\n-----END FAKE-----\n".to_vec())
}

fn with_bind_fields(mut req: Request) -> Request {
    req.bind_file = Some(a_bind_file());
    req.git_key = Some(fake_key());
    req
}

#[test]
fn bind_file_and_git_key_round_trip() {
    let req = with_bind_fields(sample_request());
    let back = decode_req(&req.encode().unwrap()).unwrap();
    assert_eq!(back, req);

    let mut makes = sample_request();
    makes.makes_bind_file = Some(b"/srv/tf/plan.bin".to_vec());
    let back = decode_req(&makes.encode().unwrap()).unwrap();
    assert_eq!(back, makes);
}

#[test]
fn bind_file_and_makes_bind_file_together_are_refused() {
    let mut req = with_bind_fields(sample_request());
    req.makes_bind_file = Some(b"/srv/tf/other.bin".to_vec());
    assert!(matches!(req.encode(), Err(FrameError::Malformed { .. })));

    let mut body = write_body_with(Vec::new());
    let mut value = (a_bind_file().path.len() as u32).to_be_bytes().to_vec();
    value.extend_from_slice(&a_bind_file().path);
    value.extend_from_slice(&[0u8; SHA384_LEN]);
    body.extend(field(tag::BIND_FILE, &value));
    body.extend(field(tag::MAKES_BIND_FILE, b"/srv/tf/other.bin"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::Malformed { .. })
    ));
}

#[test]
fn duplicate_bind_and_key_fields_are_refused() {
    let mut value = (4u32).to_be_bytes().to_vec();
    value.extend_from_slice(b"/a/b");
    value.extend_from_slice(&[0u8; SHA384_LEN]);
    for (t, v) in [
        (tag::BIND_FILE, value),
        (tag::MAKES_BIND_FILE, b"/a/b".to_vec()),
        (tag::GIT_KEY, b"key text".to_vec()),
    ] {
        let mut body = write_body_with(field(t, &v));
        body.extend(field(t, &v));
        assert!(
            matches!(
                decode_req(&raw_request(&body)),
                Err(FrameError::DuplicateField { tag }) if tag == t
            ),
            "{t:#04x}"
        );
    }
}

#[test]
fn a_bad_bind_path_is_refused() {
    for path in [
        &b"relative/x"[..],
        b"/",
        b"/a//b",
        b"/a/./b",
        b"/a/../b",
        b"/a/b/",
        b"/a\0b",
    ] {
        let mut req = sample_request();
        req.bind_file = Some(BindFile {
            path: path.to_vec(),
            sha384: [1; SHA384_LEN],
        });
        assert!(req.encode().is_err(), "{path:?}");
        let mut req = sample_request();
        req.makes_bind_file = Some(path.to_vec());
        assert!(req.encode().is_err(), "{path:?}");
    }
    let mut req = sample_request();
    req.makes_bind_file = Some([b"/".as_slice(), &vec![b'a'; MAX_PROTECTED_LEN]].concat());
    assert!(req.encode().is_err());
}

#[test]
fn a_bind_file_hash_of_the_wrong_length_is_refused() {
    for hash_len in [0usize, 47, 49] {
        let mut value = (4u32).to_be_bytes().to_vec();
        value.extend_from_slice(b"/a/b");
        value.extend(vec![0u8; hash_len]);
        let body = write_body_with(field(tag::BIND_FILE, &value));
        assert!(
            matches!(
                decode_req(&raw_request(&body)),
                Err(FrameError::Malformed { .. })
            ),
            "{hash_len}"
        );
    }
    // A path length that does not fit the value is refused too.
    let mut value = (9u32).to_be_bytes().to_vec();
    value.extend_from_slice(b"/a/b");
    value.extend_from_slice(&[0u8; SHA384_LEN]);
    let body = write_body_with(field(tag::BIND_FILE, &value));
    assert!(decode_req(&raw_request(&body)).is_err());
    let body = write_body_with(field(tag::BIND_FILE, b"\x00\x00"));
    assert!(decode_req(&raw_request(&body)).is_err());
}

#[test]
fn a_bad_git_key_is_refused() {
    let mut req = sample_request();
    req.git_key = Some(Zeroizing::new(Vec::new()));
    assert!(matches!(req.encode(), Err(FrameError::Malformed { .. })));

    req.git_key = Some(Zeroizing::new(vec![b'k'; MAX_GIT_KEY + 1]));
    assert!(matches!(req.encode(), Err(FrameError::Malformed { .. })));
    req.git_key = Some(Zeroizing::new(vec![b'k'; MAX_GIT_KEY]));
    assert!(req.encode().is_ok());

    req.git_key = Some(Zeroizing::new(b"a\0b".to_vec()));
    assert!(matches!(req.encode(), Err(FrameError::Nul { .. })));

    // On the wire: empty, NUL, and over the limit.
    for v in [Vec::new(), b"a\0b".to_vec(), vec![b'k'; MAX_GIT_KEY + 1]] {
        let body = write_body_with(field(tag::GIT_KEY, &v));
        assert!(decode_req(&raw_request(&body)).is_err());
    }
}

#[test]
fn debug_of_a_request_hides_the_git_key() {
    let req = with_bind_fields(sample_request());
    let shown = format!("{req:?}");
    assert!(!shown.contains("not-a-real-key"), "{shown}");
    assert!(!shown.contains("FAKE"), "{shown}");
    assert!(shown.contains(&format!(
        "git_key_len: Some({})",
        req.git_key.as_ref().unwrap().len()
    )));
    assert!(shown.contains("/srv/tf/plan.bin"));
    assert!(shown.contains(&"ab".repeat(SHA384_LEN)));
}

#[test]
fn the_bind_and_key_reasons_have_their_wire_names() {
    assert_eq!(ReasonCode::BindFileChanged.as_str(), "bind_file_changed");
    assert_eq!(ReasonCode::GitKeyUnusable.as_str(), "git_key_unusable");
    for reason in [ReasonCode::BindFileChanged, ReasonCode::GitKeyUnusable] {
        assert_eq!(ReasonCode::from_wire(reason.as_str()), reason);
    }
}

#[test]
fn the_end_frame_carries_the_bind_file_hash() {
    let frame = ResponseFrame::End {
        exit: ExitStatus::Code(0),
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: Some([7; SHA384_LEN]),
        definition_sha384: None,
        failed_prepare: None,
    };
    let v = stream(std::slice::from_ref(&frame));
    assert_eq!(decode_all(&v, 10).unwrap(), vec![frame]);
}

// ----------------------------------------------------------------------
// install
// ----------------------------------------------------------------------

/// An install request as Ferrowarden builds it: no program, the write kind.
fn an_install_request() -> Request {
    Request {
        argv: Vec::new(),
        cwd: None,
        env: Vec::new(),
        stdin: Zeroizing::new(Vec::new()),
        timeout_ms: 30_000,
        kind: TargetKind::Write,
        protected: vec![b"/srv/secrets/*".to_vec()],
        reads: Vec::new(),
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
        install: Some(Install {
            ticket: vec![7u8; 100],
            content: Zeroizing::new(b"line one\nline two\0\xff".to_vec()),
        }),
        compose: None,
        root_read: None,
    }
}

fn install_value(ticket_len: u32, rest: &[u8]) -> Vec<u8> {
    let mut v = ticket_len.to_be_bytes().to_vec();
    v.extend_from_slice(rest);
    v
}

/// The body of an install request with a given `install` value.
fn install_body(value: &[u8]) -> Vec<u8> {
    let mut body = field(tag::STDIN, b"");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    body.extend(field(tag::KIND, &[1]));
    body.extend(field(0x0d, value));
    body
}

#[test]
fn an_install_request_round_trips() {
    let req = an_install_request();
    let back = decode_req(&req.encode().unwrap()).unwrap();
    assert_eq!(back, req);
    let install = back.install.unwrap();
    assert_eq!(install.ticket, vec![7u8; 100]);
    assert_eq!(&install.content[..], b"line one\nline two\0\xff");
    assert!(back.argv.is_empty());
}

#[test]
fn an_install_request_has_the_documented_wire_form() {
    let req = an_install_request();
    let bytes = req.encode().unwrap();
    let mut value = 100u32.to_be_bytes().to_vec();
    value.extend_from_slice(&[7u8; 100]);
    value.extend_from_slice(b"line one\nline two\0\xff");
    let want = field(0x0d, &value);
    assert!(
        bytes.windows(want.len()).any(|w| w == &want[..]),
        "the install field is not in the message"
    );
}

#[test]
fn an_install_content_and_ticket_have_their_limits() {
    let mut req = an_install_request();
    let install = req.install.as_mut().unwrap();
    install.content = Zeroizing::new(vec![b'x'; MAX_INSTALL_CONTENT]);
    install.ticket = vec![1u8; MAX_INSTALL_TICKET];
    assert_eq!(decode_req(&req.encode().unwrap()).unwrap(), req);

    for (ticket, content) in [
        (0, 10),
        (MAX_INSTALL_TICKET + 1, 10),
        (10, 0),
        (10, MAX_INSTALL_CONTENT + 1),
    ] {
        let mut req = an_install_request();
        req.install = Some(Install {
            ticket: vec![1u8; ticket],
            content: Zeroizing::new(vec![b'x'; content]),
        });
        assert!(
            matches!(req.encode(), Err(FrameError::Malformed { .. })),
            "ticket {ticket}, content {content}"
        );
    }
}

#[test]
fn a_decoded_install_value_is_checked() {
    // Too short for a length.
    assert!(matches!(
        decode_req(&raw_request(&install_body(&[0, 0, 1]))),
        Err(FrameError::Malformed { .. })
    ));
    // The ticket length passes the bytes there are.
    assert!(matches!(
        decode_req(&raw_request(&install_body(&install_value(50, b"short")))),
        Err(FrameError::Malformed { .. })
    ));
    // The ticket length passes the limit: refused before anything is copied.
    let over = install_value(
        MAX_INSTALL_TICKET as u32 + 1,
        &vec![0u8; MAX_INSTALL_TICKET + 10],
    );
    assert!(matches!(
        decode_req(&raw_request(&install_body(&over))),
        Err(FrameError::TooLarge { .. })
    ));
    // No ticket, and no content.
    assert!(matches!(
        decode_req(&raw_request(&install_body(&install_value(0, b"abc")))),
        Err(FrameError::Malformed { .. })
    ));
    assert!(matches!(
        decode_req(&raw_request(&install_body(&install_value(3, b"abc")))),
        Err(FrameError::Malformed { .. })
    ));
    // Content over the limit.
    let big = install_value(
        3,
        &[&b"abc"[..], &vec![b'x'; MAX_INSTALL_CONTENT + 1]].concat(),
    );
    assert!(matches!(
        decode_req(&raw_request(&install_body(&big))),
        Err(FrameError::TooLarge { .. })
    ));
    // The smallest one that is valid.
    let ok = install_value(1, b"tc");
    let req = decode_req(&raw_request(&install_body(&ok))).unwrap();
    assert_eq!(req.install.unwrap().content.as_slice(), b"c");
}

#[test]
fn a_second_install_field_is_refused() {
    let mut body = install_body(&install_value(1, b"tc"));
    body.extend(field(0x0d, &install_value(1, b"tc")));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::DuplicateField { tag: 0x0d })
    ));
}

#[test]
fn an_install_request_may_carry_nothing_a_program_needs() {
    type Change = Box<dyn Fn(&mut Request)>;
    let cases: Vec<(&str, Change)> = vec![
        ("argv", Box::new(|r| r.argv = vec![b"/bin/true".to_vec()])),
        ("cwd", Box::new(|r| r.cwd = Some(b"/srv".to_vec()))),
        ("env", Box::new(|r| r.env = vec![EnvVar::new("A", "b")])),
        (
            "stdin",
            Box::new(|r| r.stdin = Zeroizing::new(b"x".to_vec())),
        ),
        (
            "prepare",
            Box::new(|r| {
                r.prepare = vec![Prepare {
                    argv: vec![b"/bin/true".to_vec()],
                    may_connect: false,
                }]
            }),
        ),
        ("reads", Box::new(|r| r.reads = vec![b"/srv".to_vec()])),
        ("bind_file", Box::new(|r| r.bind_file = Some(a_bind_file()))),
        (
            "makes_bind_file",
            Box::new(|r| r.makes_bind_file = Some(b"/srv/plan".to_vec())),
        ),
        ("git_key", Box::new(|r| r.git_key = Some(fake_key()))),
        ("read kind", Box::new(|r| r.kind = TargetKind::Read)),
    ];
    for (name, change) in cases {
        let mut req = an_install_request();
        change(&mut req);
        assert!(
            matches!(req.encode(), Err(FrameError::Malformed { .. })),
            "encoded with {name}"
        );
    }
}

#[test]
fn a_decoded_install_request_with_a_program_field_is_refused() {
    let value = install_value(1, b"tc");
    let extras: Vec<(&str, Vec<u8>)> = vec![
        ("argv", field(tag::ARGV, b"/bin/true")),
        ("cwd", field(tag::CWD, b"/srv")),
        ("env", {
            let mut v = 1u32.to_be_bytes().to_vec();
            v.extend_from_slice(b"Ab");
            field(tag::ENV, &v)
        }),
        ("reads", field(tag::READS, b"/srv")),
        ("makes_bind_file", field(tag::MAKES_BIND_FILE, b"/srv/p")),
        ("git_key", field(tag::GIT_KEY, b"k")),
        ("prepare", {
            let mut v = vec![0u8];
            v.extend_from_slice(&1u32.to_be_bytes());
            v.extend_from_slice(&1u32.to_be_bytes());
            v.push(b'x');
            field(tag::PREPARE, &v)
        }),
    ];
    for (name, extra) in extras {
        let mut body = install_body(&value);
        body.extend(extra);
        assert!(
            decode_req(&raw_request(&body)).is_err(),
            "decoded with {name}"
        );
    }
    // Stdin with bytes in it.
    let mut body = field(tag::STDIN, b"x");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    body.extend(field(tag::KIND, &[1]));
    body.extend(field(0x0d, &value));
    assert!(decode_req(&raw_request(&body)).is_err());
    // The read kind.
    let mut body = field(tag::STDIN, b"");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    body.extend(field(tag::KIND, &[0]));
    body.extend(field(0x0d, &value));
    assert!(decode_req(&raw_request(&body)).is_err());
}

#[test]
fn a_request_without_install_still_needs_an_argv() {
    let mut req = sample_request();
    req.argv.clear();
    assert!(matches!(req.encode(), Err(FrameError::EmptyArgv)));
    let mut body = field(tag::STDIN, b"");
    body.extend(field(tag::TIMEOUT_MS, &1000u64.to_be_bytes()));
    body.extend(field(tag::KIND, &[1]));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::EmptyArgv)
    ));
}

#[test]
fn debug_of_an_install_request_shows_lengths_only() {
    let mut req = an_install_request();
    req.install = Some(Install {
        ticket: b"ticket-bytes".to_vec(),
        content: Zeroizing::new(b"hush-hush-content".to_vec()),
    });
    let shown = format!("{req:?}");
    assert!(!shown.contains("hush"), "{shown}");
    assert!(!shown.contains("ticket-bytes"), "{shown}");
    assert!(shown.contains("ticket_len: 12"), "{shown}");
    assert!(shown.contains("content_len: 17"), "{shown}");
}

#[test]
fn the_install_reasons_have_their_wire_names() {
    assert_eq!(ReasonCode::InstallRefused.as_str(), "install_refused");
    assert_eq!(
        ReasonCode::InstallUnavailable.as_str(),
        "install_unavailable"
    );
    for reason in [ReasonCode::InstallRefused, ReasonCode::InstallUnavailable] {
        assert_eq!(ReasonCode::from_wire(reason.as_str()), reason);
    }
}

// ----------------------------------------------------------------------
// compose
// ----------------------------------------------------------------------

/// A call of the host's compose helper as Ferrowarden builds it.
fn a_compose_request() -> Request {
    Request {
        install: None,
        compose: Some(Compose {
            action: "up".into(),
            project: Some("app".into()),
            ticket: vec![7u8; 100],
            list: br#"{"protected":[]}"#.to_vec(),
        }),
        ..an_install_request()
    }
}

/// The message with `change` made to the call.
fn compose_with(change: impl FnOnce(&mut Compose)) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut req = a_compose_request();
    change(req.compose.as_mut().unwrap());
    req.encode()
}

#[test]
fn a_compose_request_round_trips() {
    for (action, project, kind) in [
        ("up", Some("app"), TargetKind::Write),
        ("down", Some("a"), TargetKind::Write),
        ("pull", Some("app-2"), TargetKind::Write),
        ("start", Some("0"), TargetKind::Write),
        ("stop", Some("app"), TargetKind::Write),
        ("restart", Some("app"), TargetKind::Write),
        ("recheck", None, TargetKind::Write),
        ("status", Some("app"), TargetKind::Write),
        ("status", Some("app"), TargetKind::Read),
    ] {
        let mut req = a_compose_request();
        req.kind = kind;
        let call = req.compose.as_mut().unwrap();
        call.action = action.into();
        call.project = project.map(Into::into);
        let bytes = req.encode().unwrap();
        assert!(decode_req(&bytes).unwrap() == req, "{action}");
    }
}

#[test]
fn a_compose_request_has_the_documented_wire_form() {
    let bytes = a_compose_request().encode().unwrap();
    let mut field = vec![0x0e];
    let mut value = Vec::new();
    for part in [&b"up"[..], b"app", &[7u8; 100]] {
        value.extend_from_slice(&(part.len() as u32).to_be_bytes());
        value.extend_from_slice(part);
    }
    value.extend_from_slice(br#"{"protected":[]}"#);
    field.extend_from_slice(&(value.len() as u32).to_be_bytes());
    field.extend_from_slice(&value);
    assert!(bytes.ends_with(&field));
}

#[test]
fn a_compose_call_is_one_the_helper_has() {
    assert!(compose_with(|_| {}).is_ok());
    for action in ["", "UP", "logs", "--recheck", "up "] {
        assert!(
            compose_with(|c| c.action = action.into()).is_err(),
            "{action}"
        );
    }
    let long = "a".repeat(MAX_COMPOSE_PROJECT + 1);
    for project in [
        "",
        "-a",
        "a-",
        "A",
        "a_b",
        "a b",
        "--recheck",
        "../a",
        &long,
    ] {
        let project = Some(project.to_string());
        assert!(compose_with(|c| c.project = project).is_err());
    }
    assert!(compose_with(|c| c.project = None).is_err());
    assert!(compose_with(|c| c.action = "recheck".into()).is_err());
    // A ticket and a list, for every action, `status` included.
    assert!(compose_with(|c| c.action = "status".into()).is_ok());
    for action in ["up", "status"] {
        let action = action.to_string();
        assert!(compose_with(|c| {
            c.action = action.clone();
            c.ticket.clear();
        })
        .is_err());
        assert!(compose_with(|c| {
            c.action = action.clone();
            c.list.clear();
        })
        .is_err());
    }
    assert!(compose_with(|c| c.ticket = vec![1; MAX_COMPOSE_TICKET]).is_ok());
    assert!(compose_with(|c| c.ticket = vec![1; MAX_COMPOSE_TICKET + 1]).is_err());
    assert!(compose_with(|c| c.list = vec![1; MAX_COMPOSE_LIST]).is_ok());
    assert!(compose_with(|c| c.list = vec![1; MAX_COMPOSE_LIST + 1]).is_err());
}

#[test]
fn a_compose_request_carries_nothing_else() {
    let refused = |change: &dyn Fn(&mut Request)| {
        let mut req = a_compose_request();
        change(&mut req);
        assert!(req.encode().is_err());
    };
    refused(&|r| r.argv = vec![b"true".to_vec()]);
    refused(&|r| r.cwd = Some(b"/".to_vec()));
    refused(&|r| r.env = vec![EnvVar::new(b"A", b"b")]);
    refused(&|r| r.stdin = Zeroizing::new(b"x".to_vec()));
    refused(&|r| r.makes_bind_file = Some(b"/x".to_vec()));
    refused(&|r| r.git_key = Some(Zeroizing::new(b"x".to_vec())));
    refused(&|r| r.kind = TargetKind::Read);
    refused(&|r| r.install = an_install_request().install);
}

#[test]
fn a_decoded_compose_value_is_checked() {
    let decode = |value: &[u8]| {
        let mut body = install_body(&install_value(1, b"tc"));
        // The same message with a compose field in place of the install one.
        let at = body.len() - 5 - install_value(1, b"tc").len();
        body.truncate(at);
        body.push(0x0e);
        body.extend_from_slice(&(value.len() as u32).to_be_bytes());
        body.extend_from_slice(value);
        decode_req(&raw_request(&body))
    };
    let good = b"\0\0\0\x02up\0\0\0\x01a\0\0\0\x01tlist";
    let call = decode(good).unwrap().compose.unwrap();
    assert_eq!(
        (&call.ticket[..], &call.list[..]),
        (&b"t"[..], &b"list"[..])
    );
    for cut in 0..good.len() - 3 {
        assert!(decode(&good[..cut]).is_err(), "{cut}");
    }
    assert!(decode(b"\0\0\0\x02up\0\0\0\x01a\xff\xff\xff\xfftlist").is_err());
    assert!(decode(b"\0\0\0\x02u\xff\0\0\0\x01a\0\0\0\x01tlist").is_err());
}

// ----------------------------------------------------------------------
// root_read
// ----------------------------------------------------------------------

/// A root read as Ferrowarden builds it.
fn a_root_read_request() -> Request {
    Request {
        install: None,
        root_read: Some(RootRead {
            ticket: vec![7u8; 100],
            list: br#"{"protected":[]}"#.to_vec(),
        }),
        ..an_install_request()
    }
}

#[test]
fn a_root_read_request_round_trips_for_both_kinds() {
    for kind in [TargetKind::Read, TargetKind::Write] {
        let mut req = a_root_read_request();
        req.kind = kind;
        let bytes = req.encode().unwrap();
        assert!(decode_req(&bytes).unwrap() == req);
    }
}

#[test]
fn a_root_read_request_has_the_documented_wire_form() {
    let bytes = a_root_read_request().encode().unwrap();
    let mut value = 100u32.to_be_bytes().to_vec();
    value.extend_from_slice(&[7u8; 100]);
    value.extend_from_slice(br#"{"protected":[]}"#);
    let mut field = vec![0x0f];
    field.extend_from_slice(&(value.len() as u32).to_be_bytes());
    field.extend_from_slice(&value);
    assert!(bytes.ends_with(&field));
}

#[test]
fn a_root_read_request_carries_nothing_else_and_both_its_parts() {
    let refused = |change: &dyn Fn(&mut Request)| {
        let mut req = a_root_read_request();
        change(&mut req);
        assert!(req.encode().is_err());
    };
    refused(&|r| r.argv = vec![b"true".to_vec()]);
    refused(&|r| r.cwd = Some(b"/".to_vec()));
    refused(&|r| r.env = vec![EnvVar::new(b"A", b"b")]);
    refused(&|r| r.stdin = Zeroizing::new(b"x".to_vec()));
    refused(&|r| r.makes_bind_file = Some(b"/x".to_vec()));
    refused(&|r| r.git_key = Some(Zeroizing::new(b"x".to_vec())));
    refused(&|r| r.install = an_install_request().install);
    refused(&|r| r.compose = a_compose_request().compose);
    refused(&|r| {
        r.kind = TargetKind::Read;
        r.reads = vec![b"/srv".to_vec()];
    });
    let part = |change: &dyn Fn(&mut RootRead)| {
        let mut req = a_root_read_request();
        change(req.root_read.as_mut().unwrap());
        req.encode().is_ok()
    };
    assert!(!part(&|r| r.ticket.clear()));
    assert!(!part(&|r| r.list.clear()));
    assert!(part(&|r| r.ticket = vec![1; MAX_READ_TICKET]));
    assert!(!part(&|r| r.ticket = vec![1; MAX_READ_TICKET + 1]));
    assert!(part(&|r| r.list = vec![1; MAX_READ_LIST]));
    assert!(!part(&|r| r.list = vec![1; MAX_READ_LIST + 1]));
}

#[test]
fn a_decoded_root_read_value_is_checked() {
    let decode = |values: &[&[u8]]| {
        let mut body = install_body(&install_value(1, b"tc"));
        // The same message with root_read fields in place of the install one.
        body.truncate(body.len() - 5 - install_value(1, b"tc").len());
        for value in values {
            body.push(0x0f);
            body.extend_from_slice(&(value.len() as u32).to_be_bytes());
            body.extend_from_slice(value);
        }
        decode_req(&raw_request(&body))
    };
    let good = &b"\0\0\0\x01tlist"[..];
    let read = decode(&[good]).unwrap().root_read.unwrap();
    assert_eq!(
        (&read.ticket[..], &read.list[..]),
        (&b"t"[..], &b"list"[..])
    );
    for bad in [
        &b""[..],
        b"\0\0\0",
        b"\0\0\0\0list",
        b"\0\0\0\x01t",
        b"\0\0\0\x09tlist",
        b"\xff\xff\xff\xfftlist",
    ] {
        assert!(decode(&[bad]).is_err(), "{bad:?}");
    }
    assert!(decode(&[good, good]).is_err());
}

#[test]
fn a_root_read_is_not_shown_by_debug() {
    let mut req = a_root_read_request();
    let read = req.root_read.as_mut().unwrap();
    read.ticket = b"ticket-bytes".to_vec();
    read.list = b"list-bytes".to_vec();
    let shown = format!("{req:?}");
    assert!(shown.contains("ticket_len: 12"), "{shown}");
    assert!(!shown.contains("-bytes"), "{shown}");
    assert!(
        !shown.contains(&format!("{:?}", b"ticket-bytes")),
        "{shown}"
    );
}

#[test]
fn the_definition_hash_comes_back_in_the_end_frame() {
    for hash in [None, Some([9u8; SHA384_LEN])] {
        let sent = ResponseFrame::End {
            exit: ExitStatus::Code(0),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: None,
            definition_sha384: hash,
            failed_prepare: None,
        };
        let mut bytes = Vec::new();
        ResponseWriter::new(&mut bytes).send(&sent).unwrap();
        let got = ResponseDecoder::new(10).push(&bytes).unwrap();
        assert!(got == [sent]);
    }
    for reason in [ReasonCode::ReadRefused, ReasonCode::ReadUnavailable] {
        assert_eq!(ReasonCode::from_wire(reason.as_str()), reason);
    }
}
