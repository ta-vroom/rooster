use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;

pub const AB_STATE_SIZE: usize = 512;
pub const AB_STATE_MAGIC: &[u8; 8] = b"RSTRAB01";
pub const AB_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "a" | "_a" | "slot_a" | "0" => Some(Slot::A),
            "b" | "_b" | "slot_b" | "1" => Some(Slot::B),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    pub fn other(&self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    pub fn index(&self) -> usize {
        match self {
            Slot::A => 0,
            Slot::B => 1,
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotMeta {
    pub priority: u8,
    pub tries_remaining: u8,
    pub successful: bool,
}

impl SlotMeta {
    pub fn is_bootable(&self) -> bool {
        self.priority > 0 && (self.successful || self.tries_remaining > 0)
    }
}

impl Default for SlotMeta {
    fn default() -> Self {
        Self {
            priority: 15,
            tries_remaining: 3,
            successful: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbState {
    pub active_slot: Slot,
    pub flags: u8,
    pub slots: [SlotMeta; 2],
}

impl Default for AbState {
    fn default() -> Self {
        Self {
            active_slot: Slot::A,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 15,
                    tries_remaining: 0,
                    successful: true,
                },
                SlotMeta {
                    priority: 14,
                    tries_remaining: 0,
                    successful: true,
                },
            ],
        }
    }
}

/// Computes standard IEEE 802.3 CRC-32 (polynomial `0xEDB8_8320`, reflected).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

impl AbState {
    pub fn to_bytes(&self) -> [u8; AB_STATE_SIZE] {
        let mut buf = [0u8; AB_STATE_SIZE];
        buf[0..8].copy_from_slice(AB_STATE_MAGIC);
        buf[8..12].copy_from_slice(&AB_STATE_VERSION.to_le_bytes());
        buf[12] = self.active_slot.index() as u8;
        buf[13] = self.flags;

        for (idx, meta) in self.slots.iter().enumerate() {
            let off = 16 + idx * 16;
            buf[off] = meta.priority;
            buf[off + 1] = meta.tries_remaining;
            buf[off + 2] = u8::from(meta.successful);
        }

        let crc = crc32_ieee(&buf[..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < AB_STATE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "A/B state buffer too short: {} bytes (need {AB_STATE_SIZE})",
                    buf.len()
                ),
            ));
        }
        let block = &buf[..AB_STATE_SIZE];

        if &block[0..8] != AB_STATE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid A/B state magic",
            ));
        }

        let version = u32::from_le_bytes(block[8..12].try_into().unwrap());
        if version != AB_STATE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported A/B state version {version}"),
            ));
        }

        let expected_crc = u32::from_le_bytes(block[508..512].try_into().unwrap());
        let actual_crc = crc32_ieee(&block[..508]);
        if expected_crc != actual_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "A/B state CRC-32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
                ),
            ));
        }

        let active_slot = match block[12] {
            0 => Slot::A,
            1 => Slot::B,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid active slot index {other}"),
                ));
            }
        };
        let flags = block[13];

        let parse_slot = |off: usize| SlotMeta {
            priority: block[off],
            tries_remaining: block[off + 1],
            successful: block[off + 2] != 0,
        };

        Ok(Self {
            active_slot,
            flags,
            slots: [parse_slot(16), parse_slot(32)],
        })
    }

    pub fn slot_meta(&self, slot: Slot) -> SlotMeta {
        self.slots[slot.index()]
    }

    pub fn slot_meta_mut(&mut self, slot: Slot) -> &mut SlotMeta {
        &mut self.slots[slot.index()]
    }

    pub fn candidate_order(&self, fallback: bool) -> Vec<Slot> {
        let mut bootable: Vec<Slot> = [Slot::A, Slot::B]
            .into_iter()
            .filter(|s| self.slot_meta(*s).is_bootable())
            .collect();

        bootable.sort_by(|&lhs, &rhs| {
            let lp = self.slot_meta(lhs).priority;
            let rp = self.slot_meta(rhs).priority;
            rp.cmp(&lp)
                .then_with(|| (rhs == self.active_slot).cmp(&(lhs == self.active_slot)))
                .then_with(|| lhs.index().cmp(&rhs.index()))
        });

        if !fallback && bootable.len() > 1 {
            bootable.truncate(1);
        }
        bootable
    }

    pub fn consume_try(&mut self, slot: Slot) -> bool {
        self.active_slot = slot;
        let meta = self.slot_meta_mut(slot);
        if !meta.successful && meta.tries_remaining > 0 {
            meta.tries_remaining -= 1;
            true
        } else {
            false
        }
    }

    pub fn mark_successful(&mut self, slot: Slot) {
        self.active_slot = slot;
        let meta = self.slot_meta_mut(slot);
        meta.successful = true;
        meta.tries_remaining = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_parse_variants() {
        for s in ["a", "A", "_a", "slot_a", "0", " A "] {
            assert_eq!(Slot::parse(s), Some(Slot::A));
        }
        for s in ["b", "B", "_b", "slot_b", "1", " _b "] {
            assert_eq!(Slot::parse(s), Some(Slot::B));
        }
        for s in ["", "c", "2", "slot_c"] {
            assert_eq!(Slot::parse(s), None);
        }
        assert_eq!(Slot::A.other(), Slot::B);
        assert_eq!(Slot::B.other(), Slot::A);
        assert_eq!(Slot::A.as_str(), "a");
        assert_eq!(Slot::B.as_str(), "b");
    }

    #[test]
    fn crc32_ieee_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn ab_state_roundtrip_and_corruption_checks() {
        let state = AbState {
            active_slot: Slot::B,
            flags: 0x2A,
            slots: [
                SlotMeta {
                    priority: 10,
                    tries_remaining: 0,
                    successful: true,
                },
                SlotMeta {
                    priority: 15,
                    tries_remaining: 2,
                    successful: false,
                },
            ],
        };
        let bytes = state.to_bytes();
        assert_eq!(bytes.len(), AB_STATE_SIZE);
        let parsed = AbState::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, state);

        // Short buffer rejected
        assert!(AbState::from_bytes(&bytes[..511]).is_err());

        // Corrupt magic rejected
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert!(AbState::from_bytes(&bad_magic).is_err());

        // Corrupt version rejected
        let mut bad_ver = bytes;
        bad_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        let crc = crc32_ieee(&bad_ver[..508]);
        bad_ver[508..512].copy_from_slice(&crc.to_le_bytes());
        assert!(AbState::from_bytes(&bad_ver).is_err());

        // Corrupt CRC rejected
        let mut bad_crc = bytes;
        bad_crc[16] ^= 0x01;
        assert!(AbState::from_bytes(&bad_crc).is_err());

        // Invalid active slot rejected (even with valid CRC)
        let mut bad_slot = bytes;
        bad_slot[12] = 2;
        let crc = crc32_ieee(&bad_slot[..508]);
        bad_slot[508..512].copy_from_slice(&crc.to_le_bytes());
        assert!(AbState::from_bytes(&bad_slot).is_err());
    }

    #[test]
    fn candidate_order_priorities_ties_and_unbootable() {
        // Higher priority wins regardless of active_slot
        let s1 = AbState {
            active_slot: Slot::A,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 10,
                    tries_remaining: 0,
                    successful: true,
                },
                SlotMeta {
                    priority: 15,
                    tries_remaining: 2,
                    successful: false,
                },
            ],
        };
        assert_eq!(s1.candidate_order(true), vec![Slot::B, Slot::A]);
        assert_eq!(s1.candidate_order(false), vec![Slot::B]);

        // Equal priority ties break by active_slot
        let s2 = AbState {
            active_slot: Slot::B,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 12,
                    tries_remaining: 1,
                    successful: false,
                },
                SlotMeta {
                    priority: 12,
                    tries_remaining: 0,
                    successful: true,
                },
            ],
        };
        assert_eq!(s2.candidate_order(true), vec![Slot::B, Slot::A]);

        // Unbootable slot (priority == 0 or !successful && tries == 0) is excluded
        let s3 = AbState {
            active_slot: Slot::B,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 10,
                    tries_remaining: 0,
                    successful: true,
                },
                SlotMeta {
                    priority: 15,
                    tries_remaining: 0,
                    successful: false,
                },
            ],
        };
        assert_eq!(s3.candidate_order(true), vec![Slot::A]);

        let s4 = AbState {
            active_slot: Slot::A,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 0,
                    tries_remaining: 3,
                    successful: true,
                },
                SlotMeta {
                    priority: 0,
                    tries_remaining: 0,
                    successful: false,
                },
            ],
        };
        assert!(s4.candidate_order(true).is_empty());
    }

    #[test]
    fn consume_try_and_mark_successful() {
        let mut state = AbState {
            active_slot: Slot::A,
            flags: 0,
            slots: [
                SlotMeta {
                    priority: 10,
                    tries_remaining: 0,
                    successful: true,
                },
                SlotMeta {
                    priority: 15,
                    tries_remaining: 2,
                    successful: false,
                },
            ],
        };

        assert!(state.consume_try(Slot::B));
        assert_eq!(state.active_slot, Slot::B);
        assert_eq!(state.slot_meta(Slot::B).tries_remaining, 1);

        assert!(state.consume_try(Slot::B));
        assert_eq!(state.slot_meta(Slot::B).tries_remaining, 0);

        // No more tries left
        assert!(!state.consume_try(Slot::B));
        assert!(!state.slot_meta(Slot::B).is_bootable());

        // Successful slot does not consume tries
        assert!(!state.consume_try(Slot::A));
        assert_eq!(state.active_slot, Slot::A);

        // Mark B successful
        state.mark_successful(Slot::B);
        assert_eq!(state.active_slot, Slot::B);
        assert!(state.slot_meta(Slot::B).successful);
        assert_eq!(state.slot_meta(Slot::B).tries_remaining, 0);
        assert!(state.slot_meta(Slot::B).is_bootable());
    }
}
