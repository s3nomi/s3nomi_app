#![allow(dead_code, non_local_definitions)]
#![deny(missing_docs)]
#![allow(unknown_lints, bare_trait_objects, deprecated)]

//! Bincode is a crate for encoding and decoding using a tiny binary
//! serialization strategy.  Using it, you can easily go from having
//! an object in memory, quickly serialize it to bytes, and then
//! deserialize it back just as fast!
//!
//! ### Using Basic Functions
//!
//! ```edition2018
//! fn main() {
//!     // The object that we will serialize.
//!     let target: Option<String>  = Some("hello world".to_string());
//!
//!     let encoded: Vec<u8> = bincode::serialize(&target).unwrap();
//!     let decoded: Option<String> = bincode::deserialize(&encoded[..]).unwrap();
//!     assert_eq!(target, decoded);
//! }
//! ```
//!
//! ### 128bit numbers
//!
//! Support for `i128` and `u128` is automatically enabled on Rust toolchains
//! greater than or equal to `1.26.0` and disabled for targets which do not support it

#![doc(html_root_url = "https://docs.rs/bincode/1.3.3")]
#![crate_name = "bincode"]
#![crate_type = "rlib"]
#![crate_type = "dylib"]

#[macro_use]
extern crate serde;

pub mod config;
/// Deserialize bincode data to a Rust data structure.
pub mod de;

mod byteorder;
mod error;
mod internal;
mod ser;

pub use config::{Config, DefaultOptions, Options};
pub use de::read::BincodeRead;
pub use de::Deserializer;
pub use error::{Error, ErrorKind, Result};
pub use ser::Serializer;

/// Get a default configuration object.
///
/// ### Default Configuration:
///
/// | Byte limit | Endianness |
/// |------------|------------|
/// | Unlimited  | Little     |
#[inline(always)]
#[deprecated(since = "1.3.0", note = "please use `options()` instead")]
pub fn config() -> Config {
    Config::new()
}

/// Get a default configuration object.
///
/// **Warning:** the default configuration returned by this function
/// is not the same as that used by the other functions in this
/// module. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
///
/// ### Default Configuration:
///
/// | Byte limit | Endianness | Int Encoding | Trailing Behavior |
/// |------------|------------|--------------|-------------------|
/// | Unlimited  | Little     | Varint       | Reject            |
#[inline(always)]
pub fn options() -> DefaultOptions {
    DefaultOptions::new()
}

/// Serializes an object directly into a `Writer` using the default configuration.
///
/// If the serialization would take more bytes than allowed by the size limit, an error
/// is returned and *no bytes* will be written into the `Writer`.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn serialize_into<W, T: ?Sized>(writer: W, value: &T) -> Result<()>
where
    W: std::io::Write,
    T: serde::Serialize,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .serialize_into(writer, value)
}

/// Serializes a serializable object into a `Vec` of bytes using the default configuration.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn serialize<T: ?Sized>(value: &T) -> Result<Vec<u8>>
where
    T: serde::Serialize,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .serialize(value)
}

/// Deserializes an object directly from a `Read`er using the default configuration.
///
/// If this returns an `Error`, `reader` may be in an invalid state.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn deserialize_from<R, T>(reader: R) -> Result<T>
where
    R: std::io::Read,
    T: serde::de::DeserializeOwned,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .deserialize_from(reader)
}

/// Deserializes an object from a custom `BincodeRead`er using the default configuration.
/// It is highly recommended to use `deserialize_from` unless you need to implement
/// `BincodeRead` for performance reasons.
///
/// If this returns an `Error`, `reader` may be in an invalid state.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn deserialize_from_custom<'a, R, T>(reader: R) -> Result<T>
where
    R: de::read::BincodeRead<'a>,
    T: serde::de::DeserializeOwned,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .deserialize_from_custom(reader)
}

/// Only use this if you know what you're doing.
///
/// This is part of the public API.
#[doc(hidden)]
pub fn deserialize_in_place<'a, R, T>(reader: R, place: &mut T) -> Result<()>
where
    T: serde::de::Deserialize<'a>,
    R: BincodeRead<'a>,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .deserialize_in_place(reader, place)
}

/// Deserializes a slice of bytes into an instance of `T` using the default configuration.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn deserialize<'a, T>(bytes: &'a [u8]) -> Result<T>
where
    T: serde::de::Deserialize<'a>,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .deserialize(bytes)
}

/// Returns the size that an object would be if serialized using Bincode with the default configuration.
///
/// **Warning:** the default configuration used by this function is not
/// the same as that used by the `DefaultOptions` struct. See the
/// [config](config/index.html#options-struct-vs-bincode-functions)
/// module for more details
pub fn serialized_size<T: ?Sized>(value: &T) -> Result<u64>
where
    T: serde::Serialize,
{
    DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .serialized_size(value)
}


#[cfg(test)]
mod tests {
    use super::*;
    use config::Options;

    #[test]
    fn test_todo_5_14_slice_size_limit_char_zst_and_ioreader_chunked() {
        // 1. Slice deserialization must enforce with_limit(N)
        let payload: Vec<u8> = vec![0x42; 256];
        let encoded = options().serialize(&payload).unwrap();
        let err = options()
            .with_limit(64)
            .deserialize::<Vec<u8>>(&encoded)
            .expect_err("Slice deserialize must enforce with_limit(64)");
        assert!(
            matches!(*err, ErrorKind::SizeLimit),
            "Expected ErrorKind::SizeLimit on slice deserialize, got: {:?}",
            err
        );

        let ok_decoded: Vec<u8> = options()
            .with_limit(512)
            .deserialize(&encoded)
            .expect("Slice deserialize within limit must succeed");
        assert_eq!(ok_decoded, payload);

        // 2. deserialize_char must charge read_bytes against SizeLimit
        let char_encoded = options().serialize(&'€').unwrap();
        assert_eq!(char_encoded.len(), 3);
        let char_err = options()
            .with_limit(2)
            .deserialize::<char>(&char_encoded)
            .expect_err("3-byte UTF-8 char must fail with_limit(2)");
        assert!(matches!(*char_err, ErrorKind::SizeLimit));
        let char_ok: char = options().with_limit(3).deserialize(&char_encoded).unwrap();
        assert_eq!(char_ok, '€');

        // 3. ZST sequences (Vec<()>) and maps (BTreeMap<(), ()>) must enforce Bounded(N) in O(1)
        let mut crafted_zst_seq = Vec::new();
        crafted_zst_seq.extend_from_slice(&10_000_000u64.to_le_bytes());
        let zst_err = options()
            .with_fixint_encoding()
            .with_limit(128)
            .deserialize::<Vec<()>>(&crafted_zst_seq)
            .expect_err("Crafted Vec<()> with 10M length must fail with_limit(128)");
        assert!(matches!(*zst_err, ErrorKind::SizeLimit));

        let zst_map_err = options()
            .with_fixint_encoding()
            .with_limit(128)
            .deserialize::<std::collections::BTreeMap<(), ()>>(&crafted_zst_seq)
            .expect_err("Crafted BTreeMap<(), ()> with 10M length must fail with_limit(128)");
        assert!(matches!(*zst_map_err, ErrorKind::SizeLimit));

        // Tuple containing () / PhantomData must still serialize and deserialize within exact serialized_size
        let val: (u32, (), std::marker::PhantomData<u64>, u32) =
            (10, (), std::marker::PhantomData, 20);
        let exact_sz = options().serialized_size(&val).unwrap();
        let val_bytes = options().with_limit(exact_sz).serialize(&val).unwrap();
        let val_roundtrip: (u32, (), std::marker::PhantomData<u64>, u32) = options()
            .with_limit(exact_sz)
            .deserialize(&val_bytes)
            .expect("Tuple with ZST fields must deserialize under exact serialized_size limit");
        assert_eq!(val_roundtrip, val);

        // 4. IoReader::fill_buffer chunked read on truncated stream claiming 4 MiB
        //    and full roundtrip for > 64 KiB buffer (150 KiB)
        let mut truncated_stream = Vec::new();
        truncated_stream.extend_from_slice(&(4usize * 1024 * 1024).to_le_bytes());
        truncated_stream.extend_from_slice(&[0xAA; 32]);
        let io_err = options()
            .with_fixint_encoding()
            .with_limit(8 * 1024 * 1024)
            .deserialize_from::<_, Vec<u8>>(std::io::Cursor::new(truncated_stream))
            .expect_err("Truncated stream claiming 4 MiB must return Io UnexpectedEof");
        assert!(matches!(*io_err, ErrorKind::Io(_)));

        let large_payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        let large_encoded = options().serialize(&large_payload).unwrap();
        let large_decoded: Vec<u8> = options()
            .with_limit(200_000)
            .deserialize_from(std::io::Cursor::new(large_encoded))
            .expect("Multi-chunk (> 64 KiB) IoReader::fill_buffer must roundtrip accurately");
        assert_eq!(large_decoded, large_payload);
    }

    #[test]
    fn test_todo_5_17_zst_roundtrip_infinite_limit_and_size_checker_overflow() {
        // 1. Vec<()> and BTreeMap<(), ()> must roundtrip under options().with_limit(serialized_size(&v))
        let zst_vec = vec![(); 16];
        let vec_sz = options().serialized_size(&zst_vec).unwrap();
        let vec_bytes = options().with_limit(vec_sz).serialize(&zst_vec).unwrap();
        let vec_rt: Vec<()> = options()
            .with_limit(vec_sz)
            .deserialize(&vec_bytes)
            .expect("Vec<()> must deserialize under exact serialized_size limit");
        assert_eq!(vec_rt.len(), 16);

        let mut zst_map = std::collections::BTreeMap::new();
        zst_map.insert((), ());
        let map_sz = options().serialized_size(&zst_map).unwrap();
        let map_bytes = options().with_limit(map_sz).serialize(&zst_map).unwrap();
        let map_rt: std::collections::BTreeMap<(), ()> = options()
            .with_limit(map_sz)
            .deserialize(&map_bytes)
            .expect("BTreeMap<(), ()> must deserialize under exact serialized_size limit");
        assert_eq!(map_rt.len(), 1);

        // 2. Crafted huge ZST sequences and maps must fail in O(1) even under Infinite limit (bincode::deserialize)
        let huge_zst = u64::MAX.to_le_bytes();
        let inf_vec_err = deserialize::<Vec<()>>(&huge_zst)
            .expect_err("deserialize::<Vec<()>> with u64::MAX length must fail under Infinite limit");
        assert!(matches!(*inf_vec_err, ErrorKind::SizeLimit));

        let inf_map_err = deserialize::<std::collections::BTreeMap<(), ()>>(&huge_zst)
            .expect_err("deserialize::<BTreeMap<(), ()>> with u64::MAX length must fail under Infinite limit");
        assert!(matches!(*inf_map_err, ErrorKind::SizeLimit));

        // 3. SizeChecker::add_raw must use checked_add and return ErrorKind::SizeLimit on u64 overflow
        struct HugeSeq;
        impl serde::Serialize for HugeSeq {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(usize::MAX))?;
                seq.serialize_element(&[0u8; 32])?;
                seq.end()
            }
        }
        let mut checker = ser::SizeChecker {
            options: options().with_no_limit(),
            total: u64::MAX - 4,
        };
        let ovf_err = serde::Serialize::serialize(&HugeSeq, &mut checker)
            .expect_err("SizeChecker::add_raw must reject u64::MAX overflow with ErrorKind::SizeLimit");
        assert!(matches!(*ovf_err, ErrorKind::SizeLimit));

        // 4. IoReader::fill_buffer <= 64 KiB clears and shrinks temp_buffer on UnexpectedEof
        let mut short_stream = Vec::new();
        short_stream.extend_from_slice(&4096u64.to_le_bytes());
        short_stream.extend_from_slice(&[0xBB; 8]);
        let io_reader = de::read::IoReader::new(std::io::Cursor::new(short_stream));
        let eof_err = deserialize_from_custom(io_reader)
            .map(|_: Vec<u8>| ())
            .expect_err("Truncated <= 64 KiB stream must fail with UnexpectedEof");
        assert!(matches!(*eof_err, ErrorKind::Io(_)));
    }

    #[test]
    fn test_todo_5_21_nested_zst_collections_and_checked_serialize_capacity() {
        // 1. Nested Vec<Vec<()>> exceeding cumulative MAX_ZST_COLLECTION_LEN (65_536) must fail in O(1)
        let mut nested_vec_bytes = Vec::new();
        nested_vec_bytes.extend_from_slice(&2u64.to_le_bytes());
        nested_vec_bytes.extend_from_slice(&40_000u64.to_le_bytes());
        nested_vec_bytes.extend_from_slice(&40_000u64.to_le_bytes());
        let nested_err = options()
            .with_fixint_encoding()
            .with_limit(1024)
            .deserialize::<Vec<Vec<()>>>(&nested_vec_bytes)
            .expect_err("Nested Vec<Vec<()>> exceeding 65_536 cumulative ZST elements must fail with SizeLimit");
        assert!(matches!(*nested_err, ErrorKind::SizeLimit));

        let nested_inf_err = deserialize::<Vec<Vec<()>>>(&nested_vec_bytes)
            .expect_err("Nested Vec<Vec<()>> exceeding 65_536 cumulative ZST elements must fail under Infinite limit");
        assert!(matches!(*nested_inf_err, ErrorKind::SizeLimit));

        // 2. Small nested Vec<Vec<()>> within MAX_ZST_COLLECTION_LEN must roundtrip under exact serialized_size
        let small_nested: Vec<Vec<()>> = vec![vec![(); 8], vec![(); 4]];
        let exact_sz = options().serialized_size(&small_nested).unwrap();
        let small_bytes = options().with_limit(exact_sz).serialize(&small_nested).unwrap();
        let small_rt: Vec<Vec<()>> = options()
            .with_limit(exact_sz)
            .deserialize(&small_bytes)
            .expect("Small nested Vec<Vec<()>> must roundtrip under exact serialized_size");
        assert_eq!(small_rt, small_nested);

        // 3. Nested Vec<[[(); 32]; 32]> exceeding cumulative MAX_ZST_COLLECTION_LEN must fail
        let mut nested_arr_bytes = Vec::new();
        nested_arr_bytes.extend_from_slice(&100u64.to_le_bytes());
        let arr_err = deserialize::<Vec<[[(); 32]; 32]>>(&nested_arr_bytes)
            .expect_err("Vec<[[(); 32]; 32]> of length 100 (102,400 ZST visits) must fail with SizeLimit");
        assert!(matches!(*arr_err, ErrorKind::SizeLimit));
    }

    #[test]
    fn test_todo_5_23_clamped_size_hint_and_non_zst_zero_wire_byte_bounds() {
        // 1. SeqAccess::size_hint and MapAccess::size_hint must clamp untrusted wire lengths to <= 4096
        //    so custom visitors that call Vec::with_capacity(access.size_hint().unwrap_or(0)) never OOM
        struct UnclampedSeqProbe(Option<usize>);
        impl<'de> serde::Deserialize<'de> for UnclampedSeqProbe {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = UnclampedSeqProbe;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("seq")
                    }
                    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        let hint = seq.size_hint();
                        // Attempt to read first u64 element (which will hit EOF on 8-byte input)
                        let _ = seq.next_element::<u64>()?;
                        Ok(UnclampedSeqProbe(hint))
                    }
                }
                deserializer.deserialize_seq(V)
            }
        }

        // Crafted 16-byte input: len = u64::MAX, followed by 1 real u64 element (42)
        let mut huge_len_seq = Vec::new();
        huge_len_seq.extend_from_slice(&u64::MAX.to_le_bytes());
        huge_len_seq.extend_from_slice(&42u64.to_le_bytes());
        let probe: UnclampedSeqProbe = deserialize(&huge_len_seq).unwrap();
        assert_eq!(
            probe.0,
            Some(4096),
            "SeqAccess::size_hint must clamp u64::MAX wire length to 4096"
        );

        struct UnclampedMapProbe(Option<usize>);
        impl<'de> serde::Deserialize<'de> for UnclampedMapProbe {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = UnclampedMapProbe;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("map")
                    }
                    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
                    where
                        A: serde::de::MapAccess<'de>,
                    {
                        let hint = map.size_hint();
                        let _ = map.next_entry::<u64, u64>()?;
                        Ok(UnclampedMapProbe(hint))
                    }
                }
                deserializer.deserialize_map(V)
            }
        }

        let mut huge_len_map = Vec::new();
        huge_len_map.extend_from_slice(&u64::MAX.to_le_bytes());
        huge_len_map.extend_from_slice(&1u64.to_le_bytes());
        huge_len_map.extend_from_slice(&2u64.to_le_bytes());
        let map_probe: UnclampedMapProbe = deserialize(&huge_len_map).unwrap();
        assert_eq!(
            map_probe.0,
            Some(4096),
            "MapAccess::size_hint must clamp u64::MAX wire length to 4096"
        );

        // 2. Non-ZST struct consuming 0 wire bytes (matching `#[serde(skip)]` fields, size_of > 0)
        //    must fail in O(1) when length exceeds MAX_ZST_COLLECTION_LEN (65_536)
        #[derive(Debug, Clone, PartialEq, Eq, Ord, PartialOrd)]
        struct SkippedNonZst {
            a: u64,
            b: [u8; 32],
        }
        impl serde::Serialize for SkippedNonZst {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                use serde::ser::SerializeStruct;
                let state = serializer.serialize_struct("SkippedNonZst", 0)?;
                state.end()
            }
        }
        impl<'de> serde::Deserialize<'de> for SkippedNonZst {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = SkippedNonZst;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("struct SkippedNonZst")
                    }
                    fn visit_seq<A>(self, _seq: A) -> std::result::Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        Ok(SkippedNonZst {
                            a: 0,
                            b: [0u8; 32],
                        })
                    }
                }
                deserializer.deserialize_struct("SkippedNonZst", &[], V)
            }
        }
        assert!(std::mem::size_of::<SkippedNonZst>() > 0);

        let huge_wire_len = u64::MAX.to_le_bytes();
        let skip_vec_err = options()
            .with_fixint_encoding()
            .with_limit(64)
            .deserialize::<Vec<SkippedNonZst>>(&huge_wire_len)
            .expect_err("Vec<SkippedNonZst> with u64::MAX length must fail in O(1) under Bounded limit");
        assert!(matches!(*skip_vec_err, ErrorKind::SizeLimit));

        let skip_vec_inf_err = deserialize::<Vec<SkippedNonZst>>(&huge_wire_len)
            .expect_err("Vec<SkippedNonZst> with u64::MAX length must fail in O(1) under Infinite limit");
        assert!(matches!(*skip_vec_inf_err, ErrorKind::SizeLimit));

        let skip_map_err = deserialize::<std::collections::BTreeMap<SkippedNonZst, SkippedNonZst>>(&huge_wire_len)
            .expect_err("BTreeMap<SkippedNonZst, SkippedNonZst> with u64::MAX length must fail in O(1)");
        assert!(matches!(*skip_map_err, ErrorKind::SizeLimit));

        let mut nested_skip_arr = Vec::new();
        nested_skip_arr.extend_from_slice(&100u64.to_le_bytes());
        let skip_arr_err = deserialize::<Vec<[[SkippedNonZst; 32]; 32]>>(&nested_skip_arr)
            .expect_err("Vec<[[SkippedNonZst; 32]; 32]> of length 100 must fail in O(1)");
        assert!(matches!(*skip_arr_err, ErrorKind::SizeLimit));

        // Small Vec<SkippedNonZst> must still roundtrip under exact serialized_size
        let small_skip = vec![
            SkippedNonZst {
                a: 0,
                b: [0u8; 32],
            };
            16
        ];
        let skip_sz = options().serialized_size(&small_skip).unwrap();
        let skip_bytes = options().with_limit(skip_sz).serialize(&small_skip).unwrap();
        let skip_rt: Vec<SkippedNonZst> = options()
            .with_limit(skip_sz)
            .deserialize(&skip_bytes)
            .expect("Small Vec<SkippedNonZst> must roundtrip under exact serialized_size");
        assert_eq!(skip_rt.len(), 16);

        // 3. Mixed struct with a 0-wire-byte ZST field AND a real wire field (> 0 wire bytes per element)
        //    must NOT accumulate false-positive ZST counts across > 65_536 valid elements
        #[derive(Debug, Clone, PartialEq, Eq)]
        struct MixedWireStruct {
            cached_zst: (),
            cached_flag: u64,
            wire_byte: u8,
        }
        impl serde::Serialize for MixedWireStruct {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                use serde::ser::SerializeStruct;
                let mut state = serializer.serialize_struct("MixedWireStruct", 2)?;
                state.serialize_field("cached_zst", &self.cached_zst)?;
                state.serialize_field("wire_byte", &self.wire_byte)?;
                state.end()
            }
        }
        impl<'de> serde::Deserialize<'de> for MixedWireStruct {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = MixedWireStruct;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("struct MixedWireStruct")
                    }
                    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        let cached_zst: () = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                        let wire_byte: u8 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                        Ok(MixedWireStruct {
                            cached_zst,
                            cached_flag: 0,
                            wire_byte,
                        })
                    }
                }
                deserializer.deserialize_struct("MixedWireStruct", &["cached_zst", "wire_byte"], V)
            }
        }
        let valid_large_mixed: Vec<MixedWireStruct> = (0..70_000)
            .map(|i| MixedWireStruct {
                cached_zst: (),
                cached_flag: 0,
                wire_byte: (i & 0xFF) as u8,
            })
            .collect();
        let mixed_bytes = serialize(&valid_large_mixed).unwrap();
        let mixed_rt: Vec<MixedWireStruct> = deserialize(&mixed_bytes)
            .expect("Valid 70,000-element Vec<MixedWireStruct> consuming real wire bytes must succeed");
        assert_eq!(mixed_rt.len(), 70_000);
    }
}
