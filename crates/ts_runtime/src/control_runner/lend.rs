//! Let `ts_control_serde`'s borrowed fields hold any JSON string.
//!
//! Its wire types use `&str`, which `serde_json` can supply only when the text
//! needs no unescaping, and Go escapes `&`, `<` and `>` by default. Decoding
//! through [`from_slice`] keeps each unescaped string in an arena which lives
//! as long as the input, so it is borrowed like any other. Raw JSON values
//! pass through untouched.

use std::fmt;

use bumpalo::Bump;
use serde::de::{
    Deserialize, DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

/// [`serde_json::from_slice`], with every string borrowed from `json` or `arena`.
pub(super) fn from_slice<'de, T: Deserialize<'de>>(
    json: &'de [u8],
    arena: &'de Bump,
) -> serde_json::Result<T> {
    let mut json = serde_json::Deserializer::from_slice(json);
    let value = T::deserialize(Lend {
        inner: &mut json,
        arena,
    })?;
    json.end()?;
    Ok(value)
}

/// A deserializer, visitor, seed or accessor which only lends strings.
struct Lend<'de, T> {
    inner: T,
    arena: &'de Bump,
}

macro_rules! lend {
    ($self:ident, $inner:expr) => {
        Lend {
            inner: $inner,
            arena: $self.arena,
        }
    };
}

macro_rules! deserialize {
    ($($method:ident $(($($arg:ident: $ty:ty),*))?;)*) => {$(
        fn $method<V: Visitor<'de>>(
            self,
            $($($arg: $ty,)*)?
            visitor: V,
        ) -> Result<V::Value, D::Error> {
            let visitor = lend!(self, visitor);
            self.inner.$method($($($arg,)*)? visitor)
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Lend<'de, D> {
    type Error = D::Error;

    deserialize! {
        deserialize_any;
        deserialize_bool;
        deserialize_i8;
        deserialize_i16;
        deserialize_i32;
        deserialize_i64;
        deserialize_i128;
        deserialize_u8;
        deserialize_u16;
        deserialize_u32;
        deserialize_u64;
        deserialize_u128;
        deserialize_f32;
        deserialize_f64;
        deserialize_char;
        deserialize_str;
        deserialize_string;
        deserialize_bytes;
        deserialize_byte_buf;
        deserialize_option;
        deserialize_unit;
        deserialize_seq;
        deserialize_map;
        deserialize_identifier;
        deserialize_ignored_any;
        deserialize_unit_struct(name: &'static str);
        deserialize_newtype_struct(name: &'static str);
        deserialize_tuple(len: usize);
        deserialize_tuple_struct(name: &'static str, len: usize);
        deserialize_struct(name: &'static str, fields: &'static [&'static str]);
        deserialize_enum(name: &'static str, variants: &'static [&'static str]);
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

macro_rules! visit {
    ($($method:ident($ty:ty);)*) => {$(
        fn $method<E: Error>(self, value: $ty) -> Result<V::Value, E> {
            self.inner.$method(value)
        }
    )*};
}

// `visit_string` and `visit_byte_buf` keep their defaults, which lend too.
impl<'de, V: Visitor<'de>> Visitor<'de> for Lend<'de, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }

    visit! {
        visit_bool(bool);
        visit_i8(i8);
        visit_i16(i16);
        visit_i32(i32);
        visit_i64(i64);
        visit_i128(i128);
        visit_u8(u8);
        visit_u16(u16);
        visit_u32(u32);
        visit_u64(u64);
        visit_u128(u128);
        visit_f32(f32);
        visit_f64(f64);
        visit_char(char);
        visit_borrowed_str(&'de str);
        visit_borrowed_bytes(&'de [u8]);
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<V::Value, E> {
        self.inner.visit_borrowed_str(self.arena.alloc_str(value))
    }

    fn visit_bytes<E: Error>(self, value: &[u8]) -> Result<V::Value, E> {
        self.inner
            .visit_borrowed_bytes(self.arena.alloc_slice_copy(value))
    }

    fn visit_none<E: Error>(self) -> Result<V::Value, E> {
        self.inner.visit_none()
    }

    fn visit_unit<E: Error>(self) -> Result<V::Value, E> {
        self.inner.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, inner: D) -> Result<V::Value, D::Error> {
        let inner = lend!(self, inner);
        self.inner.visit_some(inner)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, inner: D) -> Result<V::Value, D::Error> {
        let inner = lend!(self, inner);
        self.inner.visit_newtype_struct(inner)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        let seq = lend!(self, seq);
        self.inner.visit_seq(seq)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        let map = lend!(self, map);
        self.inner.visit_map(map)
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        let data = lend!(self, data);
        self.inner.visit_enum(data)
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Lend<'de, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, inner: D) -> Result<S::Value, D::Error> {
        let inner = lend!(self, inner);
        self.inner.deserialize(inner)
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Lend<'de, A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, A::Error> {
        let seed = lend!(self, seed);
        self.inner.next_element_seed(seed)
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Lend<'de, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        let seed = lend!(self, seed);
        self.inner.next_key_seed(seed)
    }

    fn next_value_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<T::Value, A::Error> {
        let seed = lend!(self, seed);
        self.inner.next_value_seed(seed)
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Lend<'de, A> {
    type Error = A::Error;
    type Variant = Lend<'de, A::Variant>;

    fn variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<(T::Value, Self::Variant), A::Error> {
        let arena = self.arena;
        let (value, variant) = self.inner.variant_seed(lend!(self, seed))?;
        Ok((
            value,
            Lend {
                inner: variant,
                arena,
            },
        ))
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Lend<'de, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), A::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, A::Error> {
        let seed = lend!(self, seed);
        self.inner.newtype_variant_seed(seed)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        let visitor = lend!(self, visitor);
        self.inner.tuple_variant(len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        let visitor = lend!(self, visitor);
        self.inner.struct_variant(fields, visitor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::value::RawValue;

    use super::*;

    #[derive(Debug, serde::Deserialize, PartialEq)]
    #[serde(rename_all = "lowercase")]
    enum Choice<'a> {
        Unit,
        New(&'a str),
        Tuple(&'a str, u8),
        Struct { value: &'a str },
    }

    #[derive(serde::Deserialize)]
    struct Borrowed<'a> {
        text: &'a str,
        optional: Option<&'a str>,
        #[serde(borrow)]
        list: Vec<&'a str>,
        #[serde(borrow)]
        map: BTreeMap<&'a str, Vec<&'a RawValue>>,
        #[serde(borrow)]
        choices: Vec<Choice<'a>>,
        bytes: &'a [u8],
        owned: String,
    }

    #[test]
    fn borrows_every_escaped_string_and_leaves_raw_values_alone() {
        let json = br#"{
            "te\u0078t": "Tom \u0026 \"Jerry\"\\\n",
            "optional": "\u003c",
            "list": ["plain", "\u003e"],
            "map": {"a\u0026b": [{"k":"\u0026"}, "\u0026", 1]},
            "choices": ["unit", {"new":"\u0026"}, {"tuple":["\u0026",1]},
                        {"struct":{"value":"\u0026"}}],
            "bytes": "\u0026",
            "owned": "\u0026"
        }"#;
        // The escapes are what defeats serde_json on its own.
        assert!(serde_json::from_slice::<Borrowed>(json).is_err());

        let arena = Bump::new();
        let value: Borrowed = from_slice(json, &arena).unwrap();
        assert_eq!(value.text, "Tom & \"Jerry\"\\\n");
        assert_eq!(value.optional, Some("<"));
        assert_eq!(value.list, ["plain", ">"]);
        let raw: Vec<_> = value.map["a&b"].iter().map(|v| v.get()).collect();
        assert_eq!(raw, [r#"{"k":"\u0026"}"#, r#""\u0026""#, "1"]);
        assert_eq!(
            value.choices,
            [
                Choice::Unit,
                Choice::New("&"),
                Choice::Tuple("&", 1),
                Choice::Struct { value: "&" },
            ]
        );
        assert_eq!(value.bytes, b"&");
        assert_eq!(value.owned, "&");
    }

    #[test]
    fn rejects_what_serde_json_rejects() {
        let arena = Bump::new();
        for json in [
            r#""unterminated"#,
            r#""\q""#,
            r#""\ud800""#,
            "\"raw\ncontrol\"",
            r#""complete" "extra""#,
        ] {
            assert!(
                from_slice::<&str>(json.as_bytes(), &arena).is_err(),
                "{json}"
            );
        }
    }
}
