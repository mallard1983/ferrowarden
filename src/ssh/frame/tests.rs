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
    }
}

fn end_frame() -> ResponseFrame {
    ResponseFrame::End {
        exit: ExitStatus::Code(0),
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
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
        },
    ];
    assert_eq!(decode_all(&stream(&frames), 1000).unwrap(), frames);

    for code in [0u8, 1, 127, 255] {
        let f = ResponseFrame::End {
            exit: ExitStatus::Code(code),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: None,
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
    body.extend(field(0x05, b"reserved for a ticket"));
    assert!(matches!(
        decode_req(&raw_request(&body)),
        Err(FrameError::UnknownRequiredTag { tag: 0x05 })
    ));

    // The same field with the optional bit is ignored.
    let mut body = field(tag::ARGV, b"/bin/true");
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
    // The empty argv-less request is one stdin field: 5 bytes and the value.
    let at_limit = Request {
        argv: vec![b"x".to_vec()],
        cwd: None,
        env: Vec::new(),
        stdin: Zeroizing::new(vec![b'a'; 1024 - 6 - 5]),
    };
    assert_eq!(
        at_limit.encode_with(&limits).unwrap().len(),
        HEADER_LEN + 4 + 1024
    );
    let over = Request {
        stdin: Zeroizing::new(vec![b'a'; 1024 - 6 - 5 + 1]),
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
