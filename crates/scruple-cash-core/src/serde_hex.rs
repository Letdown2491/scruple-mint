//! Serde helpers for lowercase hex encoding of fixed-size byte arrays and byte vectors.
//!
//! Uses stack buffers for fixed-size arrays to avoid per-element heap allocations (e.g. when
//! encoding/decoding 1,024-leaf Merkle subtrees) and trims surrounding whitespace on deserialize.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serializer};

use crate::sqisign::{PK_LEN, SIG_LEN};

#[inline]
fn ser_arr<const N: usize, const HEX_LEN: usize, S: Serializer>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    const { assert!(HEX_LEN == N * 2) };
    let mut buf = [0u8; HEX_LEN];
    hex::encode_to_slice(bytes, &mut buf).expect("stack hex buffer length matches 2 * N");
    let s = std::str::from_utf8(&buf).expect("hex encoding is valid ASCII");
    serializer.serialize_str(s)
}

#[inline]
fn decode_arr_str<const N: usize, E: de::Error>(s: &str, expected: &str) -> Result<[u8; N], E> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s.trim(), &mut out).map_err(|e| match e {
        hex::FromHexError::InvalidStringLength | hex::FromHexError::OddLength => {
            E::custom(expected)
        }
        other => E::custom(other),
    })?;
    Ok(out)
}

#[inline]
fn de_arr<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
    expected: &'static str,
) -> Result<[u8; N], D::Error> {
    struct HexArrVisitor<const N: usize>(&'static str);

    impl<const N: usize> Visitor<'_> for HexArrVisitor<N> {
        type Value = [u8; N];

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            decode_arr_str::<N, E>(v, self.0)
        }
    }

    deserializer.deserialize_str(HexArrVisitor::<N>(expected))
}

#[inline]
fn ser_arr_vec<const N: usize, const HEX_LEN: usize, S: Serializer>(
    items: &[[u8; N]],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    const { assert!(HEX_LEN == N * 2) };
    let mut seq = serializer.serialize_seq(Some(items.len()))?;
    let mut buf = [0u8; HEX_LEN];
    for item in items {
        hex::encode_to_slice(item, &mut buf).expect("stack hex buffer length matches 2 * N");
        let s = std::str::from_utf8(&buf).expect("hex encoding is valid ASCII");
        seq.serialize_element(s)?;
    }
    seq.end()
}

#[inline]
fn de_arr_vec<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
    expected: &'static str,
) -> Result<Vec<[u8; N]>, D::Error> {
    struct HexArrSeed<const N: usize>(&'static str);

    impl<'de, const N: usize> de::DeserializeSeed<'de> for HexArrSeed<N> {
        type Value = [u8; N];

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<[u8; N], D::Error> {
            de_arr::<N, D>(deserializer, self.0)
        }
    }

    struct HexArrVecVisitor<const N: usize>(&'static str);

    impl<'de, const N: usize> Visitor<'de> for HexArrVecVisitor<N> {
        type Value = Vec<[u8; N]>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a sequence of {}", self.0)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            while let Some(item) = seq.next_element_seed(HexArrSeed::<N>(self.0))? {
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(HexArrVecVisitor::<N>(expected))
}

macro_rules! define_hex_arr_mod {
    ($mod_name:ident, $n:expr, $hex_len:expr, $expected:expr) => {
        pub mod $mod_name {
            use super::*;

            pub fn serialize<S: Serializer>(
                bytes: &[u8; $n],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                ser_arr::<{ $n }, { $hex_len }, S>(bytes, serializer)
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<[u8; $n], D::Error> {
                de_arr::<{ $n }, D>(deserializer, $expected)
            }
        }
    };
}

macro_rules! define_hex_arr_vec_mod {
    ($mod_name:ident, $n:expr, $hex_len:expr, $expected:expr) => {
        pub mod $mod_name {
            use super::*;

            pub fn serialize<S: Serializer>(
                items: &[[u8; $n]],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                ser_arr_vec::<{ $n }, { $hex_len }, S>(items, serializer)
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Vec<[u8; $n]>, D::Error> {
                de_arr_vec::<{ $n }, D>(deserializer, $expected)
            }
        }
    };
}

define_hex_arr_mod!(hex32, 32, 64, "expected 32-byte (64-hex) value");
define_hex_arr_vec_mod!(hex32_vec, 32, 64, "expected 32-byte (64-hex) value");
define_hex_arr_mod!(hex16, 16, 32, "expected 16-byte (32-hex) value");
define_hex_arr_vec_mod!(hex16_vec, 16, 32, "expected 16-byte (32-hex) value");
define_hex_arr_mod!(
    hex83,
    PK_LEN,
    PK_LEN * 2,
    "expected 83-byte SQIsign pubkey hex"
);
define_hex_arr_vec_mod!(
    hex83_vec,
    PK_LEN,
    PK_LEN * 2,
    "expected 83-byte SQIsign pubkey hex"
);
define_hex_arr_mod!(
    hex176,
    SIG_LEN,
    SIG_LEN * 2,
    "expected 176-byte SQIsign signature hex"
);

macro_rules! define_opt_hex_arr_mod {
    ($mod_name:ident, $inner_mod:ident, $n:expr, $hex_len:expr, $expected:expr) => {
        pub mod $mod_name {
            use super::*;

            pub fn serialize<S: Serializer>(
                bytes: &Option<[u8; $n]>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match bytes {
                    Some(b) => {
                        const { assert!($hex_len == $n * 2) };
                        let mut buf = [0u8; $hex_len];
                        hex::encode_to_slice(b, &mut buf)
                            .expect("stack hex buffer length matches 2 * N");
                        let s = std::str::from_utf8(&buf).expect("hex encoding is valid ASCII");
                        serializer.serialize_some(s)
                    }
                    None => serializer.serialize_none(),
                }
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<[u8; $n]>, D::Error> {
                struct OptHexVisitor;

                impl<'de> Visitor<'de> for OptHexVisitor {
                    type Value = Option<[u8; $n]>;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str($expected)
                    }

                    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(None)
                    }

                    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(None)
                    }

                    fn visit_some<D: Deserializer<'de>>(
                        self,
                        d: D,
                    ) -> Result<Self::Value, D::Error> {
                        $inner_mod::deserialize(d).map(Some)
                    }
                }

                deserializer.deserialize_option(OptHexVisitor)
            }
        }
    };
}

define_opt_hex_arr_mod!(opt_hex32, hex32, 32, 64, "optional 32-byte (64-hex) value");

pub mod opt_hex32_vec {
    use super::*;

    struct OptHex32Ref<'a>(&'a Option<[u8; 32]>);

    impl serde::Serialize for OptHex32Ref<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            opt_hex32::serialize(self.0, serializer)
        }
    }

    pub fn serialize<S: Serializer>(
        items: &[Option<[u8; 32]>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(items.len()))?;
        for item in items {
            seq.serialize_element(&OptHex32Ref(item))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Option<[u8; 32]>>, D::Error> {
        struct OptHex32Seed;

        impl<'de> de::DeserializeSeed<'de> for OptHex32Seed {
            type Value = Option<[u8; 32]>;

            fn deserialize<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                opt_hex32::deserialize(deserializer)
            }
        }

        struct OptHex32VecVisitor;

        impl<'de> Visitor<'de> for OptHex32VecVisitor {
            type Value = Vec<Option<[u8; 32]>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of optional 32-byte (64-hex) values")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(item) = seq.next_element_seed(OptHex32Seed)? {
                    out.push(item);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(OptHex32VecVisitor)
    }
}

define_opt_hex_arr_mod!(
    opt_hex83,
    hex83,
    PK_LEN,
    PK_LEN * 2,
    "optional 83-byte SQIsign pubkey hex"
);
define_opt_hex_arr_mod!(
    opt_hex176,
    hex176,
    SIG_LEN,
    SIG_LEN * 2,
    "optional 176-byte SQIsign signature hex"
);

pub mod hex_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct HexBytesVisitor;

        impl Visitor<'_> for HexBytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("hex-encoded byte string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                hex::decode(v.trim()).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(HexBytesVisitor)
    }
}

pub mod opt_hex_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => serializer.serialize_some(&hex::encode(b)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(st) => hex::decode(st.trim()).map(Some).map_err(de::Error::custom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        #[serde(with = "hex32")]
        h32: [u8; 32],
        #[serde(default, with = "opt_hex32")]
        oh32: Option<[u8; 32]>,
        #[serde(default, with = "opt_hex32_vec")]
        ov32: Vec<Option<[u8; 32]>>,
        #[serde(with = "hex32_vec")]
        v32: Vec<[u8; 32]>,
        #[serde(with = "hex16")]
        h16: [u8; 16],
        #[serde(with = "hex16_vec")]
        v16: Vec<[u8; 16]>,
        #[serde(with = "hex83")]
        h83: [u8; PK_LEN],
        #[serde(with = "hex83_vec")]
        v83: Vec<[u8; PK_LEN]>,
        #[serde(with = "hex176")]
        h176: [u8; SIG_LEN],
        #[serde(with = "hex_bytes")]
        raw: Vec<u8>,
        #[serde(default, with = "opt_hex_bytes")]
        oraw: Option<Vec<u8>>,
    }

    #[test]
    fn roundtrip_trim_and_optional_semantics() {
        let s = Sample {
            h32: [0x11; 32],
            oh32: Some([0x22; 32]),
            ov32: vec![None, Some([0x2A; 32]), None],
            v32: vec![[0x33; 32], [0x44; 32]],
            h16: [0x55; 16],
            v16: vec![[0x66; 16]],
            h83: [0x77; PK_LEN],
            v83: vec![[0x88; PK_LEN], [0x99; PK_LEN]],
            h176: [0xAA; SIG_LEN],
            raw: vec![0xDE, 0xAD, 0xBE, 0xEF],
            oraw: Some(vec![0xCA, 0xFE]),
        };
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<Sample>(&json).unwrap(), s);

        // Missing and null optional fields + trimmed whitespace on deserialize.
        let s_none = Sample {
            oh32: None,
            oraw: None,
            ..s
        };
        let mut val: serde_json::Value = serde_json::to_value(&s_none).unwrap();
        val["h32"] = serde_json::Value::String(format!("  {} \n", hex::encode([0x11u8; 32])));
        val["raw"] = serde_json::Value::String(" deadbeef ".into());
        let parsed: Sample = serde_json::from_value(val).unwrap();
        assert_eq!(parsed, s_none);

        // Missing optional keys with #[serde(default)] deserialize to None.
        let mut obj = serde_json::to_value(&s_none)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        obj.remove("oh32");
        obj.remove("oraw");
        let parsed_missing: Sample =
            serde_json::from_value(serde_json::Value::Object(obj)).unwrap();
        assert_eq!(parsed_missing, s_none);
    }
}
