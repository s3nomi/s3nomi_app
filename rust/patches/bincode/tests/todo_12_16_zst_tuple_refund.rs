extern crate bincode;
extern crate serde;
#[macro_use]
extern crate serde_derive;

use bincode::config::Options;
use bincode::ErrorKind;
use std::marker::PhantomData;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StructWithPhantom {
    id: u64,
    marker: PhantomData<u8>,
    unit_tag: (),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StructWithNestedZstArray {
    tag: u8,
    nested: [(); 1000],
}

impl serde::Serialize for StructWithNestedZstArray {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("StructWithNestedZstArray", 2)?;
        s.serialize_field("tag", &self.tag)?;
        s.serialize_field("nested", &(&self.nested as &[()]))?;
        s.end()
    }
}

struct ZstArray1000Visitor;

impl<'de> serde::de::Visitor<'de> for ZstArray1000Visitor {
    type Value = [(); 1000];

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an array of 1000 unit elements")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        for i in 0..1000 {
            if seq.next_element::<()>()?.is_none() {
                return Err(serde::de::Error::invalid_length(i, &self));
            }
        }
        Ok([(); 1000])
    }
}

#[derive(Debug)]
struct ZstArray1000Wrapper([(); 1000]);

impl<'de> serde::Deserialize<'de> for ZstArray1000Wrapper {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_tuple(1000, ZstArray1000Visitor)
            .map(ZstArray1000Wrapper)
    }
}

impl serde::Serialize for ZstArray1000Wrapper {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeTuple;
        let mut tup = serializer.serialize_tuple(1000)?;
        for _ in 0..1000 {
            tup.serialize_element(&())?;
        }
        tup.end()
    }
}

impl<'de> serde::Deserialize<'de> for StructWithNestedZstArray {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = StructWithNestedZstArray;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("struct StructWithNestedZstArray")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let tag: u8 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let nested: ZstArray1000Wrapper = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                Ok(StructWithNestedZstArray {
                    tag,
                    nested: nested.0,
                })
            }
        }

        deserializer.deserialize_struct("StructWithNestedZstArray", &["tag", "nested"], V)
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum VariantWithNestedZst {
    TupleVariant(u8, Vec<()>),
    StructVariant {
        tag: u8,
        items: ZstArray1000Wrapper,
    },
}

#[test]
fn test_todo_12_16_positive_phantom_data_tuples_and_structs_above_65536() {
    // 100,000 items of (u64, PhantomData<u8>) (~800 KiB wire payload) must succeed under with_limit(1 MiB)
    let items: Vec<(u64, PhantomData<u8>)> = (0..100_000u64).map(|i| (i, PhantomData)).collect();
    let encoded = bincode::options()
        .with_fixint_encoding()
        .with_limit(1_048_576)
        .serialize(&items)
        .expect("serialize 100k (u64, PhantomData<u8>)");
    assert_eq!(encoded.len(), 8 + 100_000 * 8);

    let decoded: Vec<(u64, PhantomData<u8>)> = bincode::options()
        .with_fixint_encoding()
        .with_limit(1_048_576)
        .deserialize(&encoded)
        .expect("100k (u64, PhantomData<u8>) must deserialize cleanly under 1 MiB limit");
    assert_eq!(decoded.len(), 100_000);
    assert_eq!(decoded[0].0, 0);
    assert_eq!(decoded[99_999].0, 99_999);

    // Struct with multiple direct ZST fields (PhantomData + ()) and a wire field must also succeed
    let structs: Vec<StructWithPhantom> = (0..100_000u64)
        .map(|id| StructWithPhantom {
            id,
            marker: PhantomData,
            unit_tag: (),
        })
        .collect();
    let struct_bytes = bincode::options()
        .with_fixint_encoding()
        .with_limit(1_048_576)
        .serialize(&structs)
        .unwrap();
    let decoded_structs: Vec<StructWithPhantom> = bincode::options()
        .with_fixint_encoding()
        .with_limit(1_048_576)
        .deserialize(&struct_bytes)
        .expect("100k StructWithPhantom must deserialize cleanly under 1 MiB limit");
    assert_eq!(decoded_structs.len(), 100_000);
}

#[test]
fn test_todo_12_16_negative_nested_zst_inside_wire_tuples_structs_and_enums_fail_closed() {
    // 1. Vec<(u8, Vec<()>)>: 100 outer items x 1,000 () inner items = 100,000 > 65,536
    //    Wire payload is < 1 KiB, well under with_limit(4096), yet must fail closed with SizeLimit!
    let tuple_vec_attack: Vec<(u8, Vec<()>)> =
        (0..100u8).map(|i| (i, vec![(); 1_000])).collect();
    let tuple_vec_wire = bincode::options()
        .with_fixint_encoding()
        .serialize(&tuple_vec_attack)
        .unwrap();
    assert!(tuple_vec_wire.len() < 4096);

    let err = bincode::options()
        .with_fixint_encoding()
        .with_limit(4096)
        .deserialize::<Vec<(u8, Vec<()>)>>(&tuple_vec_wire)
        .expect_err("Vec<(u8, Vec<()>)> with 100x1000 ZSTs must fail closed with SizeLimit");
    assert!(
        matches!(*err, ErrorKind::SizeLimit),
        "expected ErrorKind::SizeLimit, got {:?}",
        err
    );

    // Must also fail closed under default Infinite limit (bincode::deserialize)
    let inf_err = bincode::deserialize::<Vec<(u8, Vec<()>)>>(&tuple_vec_wire)
        .expect_err("Vec<(u8, Vec<()>)> with 100x1000 ZSTs must fail under Infinite limit");
    assert!(matches!(*inf_err, ErrorKind::SizeLimit));

    // 2. Vec<StructWithNestedZstArray>: 100 outer items x [(); 1000] = 100,000 > 65,536
    //    Wire payload is 8 + 100 = 108 bytes!
    let mut struct_arr_wire = Vec::with_capacity(108);
    struct_arr_wire.extend_from_slice(&100u64.to_le_bytes());
    struct_arr_wire.extend(0..100u8);
    assert_eq!(struct_arr_wire.len(), 108);

    let struct_err = bincode::options()
        .with_fixint_encoding()
        .with_limit(4096)
        .deserialize::<Vec<StructWithNestedZstArray>>(&struct_arr_wire)
        .expect_err("Vec<StructWithNestedZstArray> with 100x1000 ZSTs must fail closed");
    assert!(matches!(*struct_err, ErrorKind::SizeLimit));

    // 3. Nested 1-element array wrapper [[(); 1]; 1000] inside a wire tuple (u8, [[(); 1]; 1000])
    //    ensuring multi-level zero-wire subtrees cannot masquerade as scalar zero-wire fields.
    let nested_deep_err = bincode::options()
        .with_fixint_encoding()
        .with_limit(4096)
        .deserialize::<Vec<(u8, [[(); 32]; 32])>>(&struct_arr_wire)
        .expect_err("Vec<(u8, [[(); 32]; 32])> of length 100 (102,400 ZSTs) must fail closed");
    assert!(matches!(*nested_deep_err, ErrorKind::SizeLimit));

    // 4. Tuple and struct enum variants containing nested ZST sequences/arrays
    let enum_tuple_attack: Vec<VariantWithNestedZst> = (0..100u8)
        .map(|i| VariantWithNestedZst::TupleVariant(i, vec![(); 1_000]))
        .collect();
    let enum_tuple_wire = bincode::options()
        .with_fixint_encoding()
        .serialize(&enum_tuple_attack)
        .unwrap();
    assert!(enum_tuple_wire.len() < 4096);
    let enum_tuple_err = bincode::options()
        .with_fixint_encoding()
        .with_limit(4096)
        .deserialize::<Vec<VariantWithNestedZst>>(&enum_tuple_wire)
        .expect_err("Enum TupleVariant(u8, Vec<()>) with 100x1000 ZSTs must fail closed");
    assert!(matches!(*enum_tuple_err, ErrorKind::SizeLimit));

    let enum_struct_attack: Vec<VariantWithNestedZst> = (0..100u8)
        .map(|i| VariantWithNestedZst::StructVariant {
            tag: i,
            items: ZstArray1000Wrapper([(); 1000]),
        })
        .collect();
    let enum_struct_wire = bincode::options()
        .with_fixint_encoding()
        .serialize(&enum_struct_attack)
        .unwrap();
    assert!(enum_struct_wire.len() < 4096);
    let enum_struct_err = bincode::options()
        .with_fixint_encoding()
        .with_limit(4096)
        .deserialize::<Vec<VariantWithNestedZst>>(&enum_struct_wire)
        .expect_err("Enum StructVariant with 100x1000 ZST array must fail closed");
    assert!(matches!(*enum_struct_err, ErrorKind::SizeLimit));
}
