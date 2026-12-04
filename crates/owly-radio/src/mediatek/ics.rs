//! Decode the gen4m ICS byte stream. Only complete, FCS-free RX frames escape.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcsEvent {
    Frame {
        bytes: Vec<u8>,
        rssi: Option<i8>,
    },
    Visit {
        /// 1 = arrived, 2 = returned, 3 = cancelled, 4 = requested, 5 = disabled.
        event: u8,
        channel: u8,
        reason: u8,
    },
}

#[derive(Default)]
pub struct IcsStream {
    tail: Vec<u8>,
}

impl IcsStream {
    #[cfg(test)]
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<(Vec<u8>, i8)> {
        self.feed_events(bytes)
            .into_iter()
            .filter_map(|ev| match ev {
                IcsEvent::Frame { bytes, rssi, .. } => Some((bytes, rssi.unwrap_or(i8::MIN))),
                IcsEvent::Visit { .. } => None,
            })
            .collect()
    }

    pub fn feed_events(&mut self, bytes: &[u8]) -> Vec<IcsEvent> {
        self.tail.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut offset = 0;
        while self.tail.len() - offset >= 16 {
            let record = &self.tail[offset..];
            if record[..4] != [0x9a, 0xc9, 0xd9, 0x44] || record[4] != 1 {
                offset += 1;
                continue;
            }
            let length = u16::from_le_bytes([record[14], record[15]]) as usize;
            if record.len() < 16 + length {
                break;
            }
            let payload = &record[16..16 + length];
            match u16::from_le_bytes([record[12], record[13]]) {
                12 => {
                    for (frame, signal) in parse_payload(payload) {
                        out.push(IcsEvent::Frame {
                            bytes: frame,
                            rssi: Some(signal),
                        });
                    }
                }
                0xa001
                    if (28..=2052).contains(&payload.len())
                        && payload[0] == 1
                        && payload[1] == 0
                        && payload[3] == 0 =>
                {
                    let rssi = payload[2] as i8;
                    out.push(IcsEvent::Frame {
                        bytes: payload[4..].to_vec(),
                        rssi: (rssi != i8::MIN).then_some(rssi),
                    });
                }
                0xa004
                    if (44..=2068).contains(&payload.len())
                        && payload[0] == 2
                        && payload[1] & !3 == 0
                        && payload[4] <= 3
                        && payload[6..8] == [0, 0]
                        && (payload[1] & 1 != 0 || payload[16..20] == [0, 0, 0, 0]) =>
                {
                    out.push(IcsEvent::Frame {
                        bytes: payload[20..].to_vec(),
                        rssi: (payload[1] & 2 != 0).then_some(payload[2] as i8),
                    });
                }
                0xa005
                    if payload.len() == 16
                        && payload[0] == 1
                        && (1..=5).contains(&payload[1])
                        && payload[7] == 0 =>
                {
                    let event = payload[1];
                    let channel = payload[2];
                    let band = payload[3];
                    let dwell_ms = u16::from_le_bytes([payload[4], payload[5]]);
                    let reason = payload[6];
                    let reason_ok = if event == 5 {
                        (1..=5).contains(&reason)
                    } else {
                        reason == 0
                    };
                    if reason_ok
                        && matches!(channel, 6 | 44 | 149)
                        && band == if channel == 6 { 1 } else { 2 }
                        && (20..=5000).contains(&dwell_ms)
                    {
                        out.push(IcsEvent::Visit {
                            event,
                            channel,
                            reason,
                        });
                    }
                }
                _ => {}
            }
            offset += 16 + length;
        }
        self.tail.drain(..offset);
        out
    }
}

fn parse_payload(record: &[u8]) -> Vec<(Vec<u8>, i8)> {
    let mut frames = Vec::new();
    if record.len() < 8 || u16::from_le_bytes([record[0], record[1]]) as usize != record.len() {
        return frames;
    }
    let mut offset = 8;
    let mut rssi = None;
    while offset + 4 <= record.len() {
        let kind = record[offset + 3];
        let size = match kind {
            0x08 => 40,
            0x20 => 80,
            0x28 => 96,
            0x10 | 0x38 => 120,
            _ => break,
        };
        let Some(block) = record.get(offset..offset + size) else {
            break;
        };
        offset += size;
        match kind {
            0x20 => rssi = Some(block[36] as i8),
            0x28 => {
                let length = u16::from_le_bytes([block[13], block[14]]) as usize;
                // Snapshots longer than 64 bytes cannot supply AWDL TLVs safely.
                if block[21] & 0x20 == 0
                    && (14..=68).contains(&length)
                    && let Some(signal) = rssi
                {
                    frames.push((block[32..32 + length - 4].to_vec(), signal));
                }
                rssi = None;
            }
            _ => {}
        }
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(length: u16, bad: bool) -> Vec<u8> {
        let mut bytes = vec![0; 16 + 8 + 80 + 96];
        bytes[..5].copy_from_slice(&[0x9a, 0xc9, 0xd9, 0x44, 1]);
        bytes[12] = 12;
        bytes[14..16].copy_from_slice(&184u16.to_le_bytes());
        bytes[16..18].copy_from_slice(&184u16.to_le_bytes());
        bytes[27] = 0x20;
        bytes[60] = (-42i8) as u8;
        bytes[107] = 0x28;
        bytes[117..119].copy_from_slice(&length.to_le_bytes());
        bytes[125] = if bad { 0x20 } else { 0 };
        bytes[136..160].fill(0xd0);
        bytes
    }

    #[test]
    fn every_split_reassembles_and_multiple_records_survive() {
        let good = record(28, false);
        for split in 0..good.len() {
            let mut stream = IcsStream::default();
            assert!(stream.feed(&good[..split]).is_empty());
            assert_eq!(stream.feed(&good[split..]), vec![(vec![0xd0; 24], -42)]);
        }
        let mut stream = IcsStream::default();
        let mut bytes = vec![1, 2, 3];
        bytes.extend_from_slice(&good);
        bytes.extend_from_slice(&good);
        assert_eq!(stream.feed(&bytes).len(), 2);
        assert!(stream.tail.is_empty());
    }

    #[test]
    fn full_host_frame_survives_every_split_and_invalid_version_is_rejected() {
        let mut record = vec![0; 16 + 4 + 1124];
        record[..5].copy_from_slice(&[0x9a, 0xc9, 0xd9, 0x44, 1]);
        record[12..14].copy_from_slice(&0xa001u16.to_le_bytes());
        record[14..16].copy_from_slice(&1128u16.to_le_bytes());
        record[16] = 1;
        record[18] = 0x80;
        record[20..].fill(0x55);
        for split in 0..record.len() {
            let mut stream = IcsStream::default();
            assert!(stream.feed(&record[..split]).is_empty());
            assert_eq!(
                stream.feed(&record[split..]),
                vec![(vec![0x55; 1124], -128)]
            );
        }
        record[16] = 2;
        assert!(IcsStream::default().feed(&record).is_empty());
        record[16] = 1;
        record[17] = 1;
        assert!(IcsStream::default().feed(&record).is_empty());
    }

    #[test]
    fn rejects_errors_truncation_and_malformed_blocks() {
        for bytes in [record(200, false), record(28, true), record(0, false)] {
            assert!(IcsStream::default().feed(&bytes).is_empty());
        }
        let mut bytes = record(28, false);
        bytes[27] = 0xff;
        assert!(IcsStream::default().feed(&bytes).is_empty());
        let mut bytes = record(28, false);
        bytes[12] = 0x10;
        assert!(IcsStream::default().feed(&bytes).is_empty());
    }

    #[test]
    fn parses_format2_rx_and_visit_events_across_splits() {
        let mut rx4 = vec![0u8; 16 + 20 + 32];
        rx4[..5].copy_from_slice(&[0x9a, 0xc9, 0xd9, 0x44, 1]);
        rx4[12..14].copy_from_slice(&0xa004u16.to_le_bytes());
        rx4[14..16].copy_from_slice(&52u16.to_le_bytes());
        rx4[16] = 2;
        rx4[17] = 2; // RSSI valid, hw timestamp 0
        rx4[18] = (-51i8) as u8;
        rx4[19] = 44;
        rx4[20] = 2;
        rx4[36..].fill(0xaa);

        let mut ev = vec![0u8; 16 + 16];
        ev[..5].copy_from_slice(&[0x9a, 0xc9, 0xd9, 0x44, 1]);
        ev[12..14].copy_from_slice(&0xa005u16.to_le_bytes());
        ev[14..16].copy_from_slice(&16u16.to_le_bytes());
        ev[16] = 1;
        ev[17] = 1; // arrived
        ev[18] = 44;
        ev[19] = 2;
        ev[20..22].copy_from_slice(&80u16.to_le_bytes());

        let mut stream_bytes = rx4;
        stream_bytes.extend_from_slice(&ev);
        ev[17] = 5; // disabled
        ev[22] = 3; // reason = late return
        stream_bytes.extend_from_slice(&ev);

        for split in 0..stream_bytes.len() {
            let mut s = IcsStream::default();
            let mut got = s.feed_events(&stream_bytes[..split]);
            got.extend(s.feed_events(&stream_bytes[split..]));
            assert_eq!(
                got,
                vec![
                    IcsEvent::Frame {
                        bytes: vec![0xaa; 32],
                        rssi: Some(-51),
                    },
                    IcsEvent::Visit {
                        event: 1,
                        channel: 44,
                        reason: 0,
                    },
                    IcsEvent::Visit {
                        event: 5,
                        channel: 44,
                        reason: 3,
                    },
                ]
            );
        }
    }
}
