//! Reading packs: strict for packs the application ships, lenient for uploads.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
};

use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;

use crate::{
    Catalog, Direction, Pack, PackError, PackPolicy,
    checks::{checked_name, valid_language, valid_text},
    keys::{placeholders, valid_key},
};

/// Reads a pack the application ships, checked against the profile's policy.
///
/// # Errors
///
/// Refuses, in this order: a pack longer than `max_pack_bytes` ([`PackError::TooLarge`]);
/// text that is not JSON ([`PackError::NotJson`]); an unknown or missing top-level field,
/// or one of the wrong type ([`PackError::Shape`]); a key or field written twice anywhere
/// in the object ([`PackError::DuplicateKey`]); a bad language tag
/// ([`PackError::InvalidLanguage`]); a bad name ([`PackError::InvalidName`]); an invalid
/// key ([`PackError::InvalidKey`]); and a bad text ([`PackError::InvalidText`]).
pub fn parse_shipped(json: &str, policy: &PackPolicy) -> Result<Pack, PackError> {
    if json.len() > policy.max_pack_bytes {
        return Err(PackError::TooLarge {
            bytes: json.len(),
            max: policy.max_pack_bytes,
        });
    }
    parse_strict(json, Some(policy))
}

/// Reads a pack compiled into the program with the checks of [`parse_shipped`], but
/// without the size caps and without the bidirectional-control option.
///
/// Use it only for text compiled into the program, such as Trio's own pack, never for
/// input: it bounds neither the pack nor its texts.
///
/// # Errors
///
/// As [`parse_shipped`], except [`PackError::TooLarge`].
pub fn parse_trusted(json: &str) -> Result<Pack, PackError> {
    parse_strict(json, None)
}

fn parse_strict(json: &str, policy: Option<&PackPolicy>) -> Result<Pack, PackError> {
    serde_json::from_str::<IgnoredAny>(json).map_err(|error| PackError::NotJson {
        detail: error.to_string(),
    })?;
    let raw = serde_json::from_str::<StrictPack>(json).map_err(|error| PackError::Shape {
        detail: error.to_string(),
    })?;
    if !raw.unknown.is_empty() {
        return Err(PackError::Shape {
            detail: format!("unknown fields: {}", raw.unknown.join(", ")),
        });
    }
    let (Some(language), Some(name), Some(direction), Some(strings)) =
        (raw.language, raw.name, raw.direction, raw.strings)
    else {
        return Err(PackError::Shape {
            detail: "the fields language, name, direction, and strings are required".into(),
        });
    };
    if let Some(key) = raw.duplicate.or(strings.duplicate) {
        return Err(PackError::DuplicateKey { key });
    }
    if !valid_language(&language, policy) {
        return Err(PackError::InvalidLanguage { language });
    }
    let Some(name) = checked_name(&name, policy) else {
        return Err(PackError::InvalidName { language });
    };
    if let Some(key) = strings.map.keys().find(|key| !valid_key(key)) {
        return Err(PackError::InvalidKey { key: key.clone() });
    }
    if let Some(key) = strings
        .map
        .iter()
        .find_map(|(key, text)| (!valid_text(text, policy)).then_some(key))
    {
        return Err(PackError::InvalidText { key: key.clone() });
    }
    Ok(Pack {
        language,
        name,
        direction,
        strings: strings.map,
    })
}

/// A shipped pack as written, with what the strict checks need to know about it.
#[derive(Default)]
struct StrictPack {
    language: Option<String>,
    name: Option<String>,
    direction: Option<Direction>,
    strings: Option<StrictStrings>,
    unknown: Vec<String>,
    duplicate: Option<String>,
}

impl<'de> Deserialize<'de> for StrictPack {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PackVisitor;

        impl<'de> Visitor<'de> for PackVisitor {
            type Value = StrictPack;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a pack object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StrictPack, A::Error> {
                fn once<T>(
                    slot: &mut Option<T>,
                    value: T,
                    field: &str,
                    duplicate: &mut Option<String>,
                ) {
                    if slot.is_some() {
                        duplicate.get_or_insert_with(|| field.to_owned());
                    } else {
                        *slot = Some(value);
                    }
                }
                let mut pack = StrictPack::default();
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "language" => {
                            let value = map.next_value()?;
                            once(&mut pack.language, value, &field, &mut pack.duplicate);
                        }
                        "name" => {
                            let value = map.next_value()?;
                            once(&mut pack.name, value, &field, &mut pack.duplicate);
                        }
                        "direction" => {
                            let value = map.next_value()?;
                            once(&mut pack.direction, value, &field, &mut pack.duplicate);
                        }
                        "strings" => {
                            let value = map.next_value()?;
                            once(&mut pack.strings, value, &field, &mut pack.duplicate);
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            pack.unknown.push(field);
                        }
                    }
                }
                Ok(pack)
            }
        }

        deserializer.deserialize_map(PackVisitor)
    }
}

/// A shipped pack's strings. serde_json's own map would keep the last of two equal keys
/// silently, so this one notes the first key written twice.
struct StrictStrings {
    map: BTreeMap<String, String>,
    duplicate: Option<String>,
}

impl<'de> Deserialize<'de> for StrictStrings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StringsVisitor;

        impl<'de> Visitor<'de> for StringsVisitor {
            type Value = StrictStrings;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of texts by key")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StrictStrings, A::Error> {
                let mut strings = StrictStrings {
                    map: BTreeMap::new(),
                    duplicate: None,
                };
                while let Some((key, text)) = map.next_entry::<String, String>()? {
                    match strings.map.entry(key) {
                        Entry::Occupied(entry) => {
                            strings.duplicate.get_or_insert_with(|| entry.key().clone());
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(text);
                        }
                    }
                }
                Ok(strings)
            }
        }

        deserializer.deserialize_map(StringsVisitor)
    }
}

/// An uploaded pack: the pack it holds, and how much of it was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The pack, holding only the entries that were kept.
    pub pack: Pack,
    /// How many texts were kept and ignored.
    pub summary: PackSummary,
}

/// How much of an uploaded pack was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackSummary {
    /// The entries kept.
    pub translated: usize,
    /// The number of keys the catalog knows.
    pub total: usize,
    /// The entries ignored.
    pub ignored: usize,
}

/// Reads a pack a person uploads, leniently: it refuses only a pack whose identity is
/// wrong, and keeps whatever texts it can.
///
/// An entry of `strings` is kept when its value is a string, the catalog knows its key,
/// its text passes the text check, and its placeholders equal those of the base
/// language's text. Every other entry is ignored and counted, a key written twice
/// included, each time it appears. Unknown top-level fields are ignored.
///
/// # Errors
///
/// In this order: [`PackError::TooLarge`]; [`PackError::NotJson`];
/// [`PackError::InvalidLanguage`] when the language is missing, not a string, or not a
/// tag; [`PackError::ReplacesBase`] when it is the catalog's base language, ignoring ASCII
/// case; [`PackError::InvalidName`] when the name is missing or bad;
/// [`PackError::InvalidDirection`] when the direction is missing or is not `"ltr"` or
/// `"rtl"`, since nothing defaults it; and [`PackError::NoStrings`] when `strings` is
/// missing or is not an object. A top-level field written twice counts as invalid.
pub fn parse_upload(
    json: &str,
    policy: &PackPolicy,
    catalog: &Catalog,
) -> Result<Upload, PackError> {
    if json.len() > policy.max_pack_bytes {
        return Err(PackError::TooLarge {
            bytes: json.len(),
            max: policy.max_pack_bytes,
        });
    }
    serde_json::from_str::<IgnoredAny>(json).map_err(|error| PackError::NotJson {
        detail: error.to_string(),
    })?;
    // Valid JSON that is not an object has no language.
    let raw = serde_json::from_str::<LoosePack>(json).unwrap_or_default();

    let language = match single(raw.language) {
        Some(Value::String(language)) => language,
        _ => {
            return Err(PackError::InvalidLanguage {
                language: String::new(),
            });
        }
    };
    if !valid_language(&language, Some(policy)) {
        return Err(PackError::InvalidLanguage { language });
    }
    if language.eq_ignore_ascii_case(catalog.base_language()) {
        return Err(PackError::ReplacesBase { language });
    }
    let name = match single(raw.name) {
        Some(Value::String(name)) => checked_name(&name, Some(policy)),
        _ => None,
    };
    let Some(name) = name else {
        return Err(PackError::InvalidName { language });
    };
    let direction = match single(raw.direction) {
        Some(Value::String(direction)) if direction == "ltr" => Direction::Ltr,
        Some(Value::String(direction)) if direction == "rtl" => Direction::Rtl,
        _ => return Err(PackError::InvalidDirection { language }),
    };
    let Some(Loose::Entries(entries)) = single(raw.strings) else {
        return Err(PackError::NoStrings { language });
    };

    let mut appearances = BTreeMap::<&str, usize>::new();
    for (key, _) in &entries {
        *appearances.entry(key.as_str()).or_default() += 1;
    }
    let mut strings = BTreeMap::new();
    let mut ignored = 0;
    for (key, value) in &entries {
        let kept = match value {
            Value::String(text) if appearances[key.as_str()] == 1 => catalog
                .base_text(key)
                .is_some_and(|base| {
                    valid_text(text, Some(policy)) && placeholders(text) == placeholders(base)
                })
                .then(|| text.clone()),
            _ => None,
        };
        match kept {
            Some(text) => {
                strings.insert(key.clone(), text);
            }
            None => ignored += 1,
        }
    }
    let summary = PackSummary {
        translated: strings.len(),
        total: catalog.keys().count(),
        ignored,
    };
    Ok(Upload {
        pack: Pack {
            language,
            name,
            direction,
            strings,
        },
        summary,
    })
}

/// The value of a field written exactly once.
fn single<T>(mut values: Vec<T>) -> Option<T> {
    if values.len() == 1 {
        values.pop()
    } else {
        None
    }
}

/// An uploaded pack as written: every value of each field it reads.
#[derive(Default)]
struct LoosePack {
    language: Vec<Value>,
    name: Vec<Value>,
    direction: Vec<Value>,
    strings: Vec<Loose>,
}

impl<'de> Deserialize<'de> for LoosePack {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PackVisitor;

        impl<'de> Visitor<'de> for PackVisitor {
            type Value = LoosePack;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a pack object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LoosePack, A::Error> {
                let mut pack = LoosePack::default();
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "language" => pack.language.push(map.next_value()?),
                        "name" => pack.name.push(map.next_value()?),
                        "direction" => pack.direction.push(map.next_value()?),
                        "strings" => pack.strings.push(map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(pack)
            }
        }

        deserializer.deserialize_map(PackVisitor)
    }
}

/// An uploaded `strings` value: its entries in the order written, repeated keys kept,
/// when it is an object.
enum Loose {
    Entries(Vec<(String, Value)>),
    Other,
}

impl<'de> Deserialize<'de> for Loose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LooseVisitor;

        impl<'de> Visitor<'de> for LooseVisitor {
            type Value = Loose;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Loose, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, Value>()? {
                    entries.push(entry);
                }
                Ok(Loose::Entries(entries))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Loose, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Loose::Other)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Loose, E> {
                Ok(Loose::Other)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Loose, E> {
                Ok(Loose::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Loose, E> {
                Ok(Loose::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Loose, E> {
                Ok(Loose::Other)
            }

            fn visit_str<E>(self, _: &str) -> Result<Loose, E> {
                Ok(Loose::Other)
            }

            fn visit_unit<E>(self) -> Result<Loose, E> {
                Ok(Loose::Other)
            }
        }

        deserializer.deserialize_any(LooseVisitor)
    }
}
