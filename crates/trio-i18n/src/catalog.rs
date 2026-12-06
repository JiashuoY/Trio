//! Merging the packs of every owner into one catalog, and looking texts up in it.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde_json::{Map, Value};

use crate::{
    Direction, Pack, PackError, PackPolicy, PackSource, Upload,
    keys::{RESERVED_NAMESPACE, key_namespace, namespace, placeholders, render, render_map},
    parse::parse_shipped,
};

/// Who ships a set of packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Owner {
    /// The application's core. Its keys may start with any namespace but
    /// [`RESERVED_NAMESPACE`] and the namespaces of the modules in the merge.
    Core,
    /// A module, by its ID. Its keys must start with its [`namespace`] and a `.`.
    Module(&'static str),
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core => f.write_str("the core"),
            Self::Module(id) => write!(f, "the module {id}"),
        }
    }
}

/// The packs one owner ships, one per language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackSet {
    /// Who ships them.
    pub owner: Owner,
    /// The packs, one per language.
    pub packs: &'static [PackSource],
}

/// One language's identity and texts in the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Language {
    name: String,
    direction: Direction,
    strings: BTreeMap<String, String>,
}

/// The texts of every owner, merged and checked, with the languages people uploaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    base: String,
    languages: BTreeMap<String, Language>,
}

impl Catalog {
    /// Merges the pack sets of the core and the modules into one catalog.
    ///
    /// Every pack is read with [`parse_shipped`](crate::parse_shipped), and every problem
    /// is collected before the merge is refused.
    ///
    /// # Errors
    ///
    /// Every problem found: the policy's own ([`PackPolicy::check`], reported alone); a
    /// pack [`parse_shipped`](crate::parse_shipped) refuses; a pack whose language
    /// differs from its source's ([`PackError::LanguageMismatch`]); two modules sharing
    /// a namespace, or a module taking the reserved one ([`PackError::NamespaceTaken`]);
    /// a key outside its owner's namespace ([`PackError::OutsideNamespace`]); a key two
    /// sets ship ([`PackError::DuplicateKey`]); a set without the base language, with a
    /// language twice (tags that differ only in ASCII case count as one language), or with other languages than the first set
    /// ([`PackError::LanguagesDiffer`]); a language whose name or direction differs
    /// between sets ([`PackError::PackIdentityDiffers`]); a pack that lacks keys its
    /// owner's base pack has, or has keys it lacks ([`PackError::Incomplete`]); and a
    /// text whose placeholders differ from the base text's
    /// ([`PackError::PlaceholdersDiffer`]).
    pub fn merge(
        base_language: &str,
        sets: &[PackSet],
        policy: &PackPolicy,
    ) -> Result<Catalog, Vec<PackError>> {
        policy.check().map_err(|error| vec![error])?;
        let mut errors = Vec::new();

        let mut module_namespaces = BTreeSet::new();
        for set in sets {
            if let Owner::Module(id) = set.owner {
                let namespace = namespace(id);
                if namespace == RESERVED_NAMESPACE || !module_namespaces.insert(namespace.clone()) {
                    errors.push(PackError::NamespaceTaken { namespace });
                }
            }
        }

        let first_languages = sets.first().map(languages_of);
        let mut parsed = Vec::new();
        for set in sets {
            let languages = languages_of(set);
            if !languages.contains(base_language)
                || languages.len() != set.packs.len()
                || folded_languages(&languages) != languages.len()
                || first_languages.as_ref() != Some(&languages)
            {
                errors.push(PackError::LanguagesDiffer { owner: set.owner });
            }
            let mut packs = BTreeMap::new();
            for source in set.packs {
                match parse_shipped(source.json, policy) {
                    Ok(pack) if pack.language == source.language => {
                        packs.entry(pack.language.clone()).or_insert(pack);
                    }
                    Ok(pack) => errors.push(PackError::LanguageMismatch {
                        owner: set.owner,
                        expected: source.language.to_owned(),
                        found: pack.language,
                    }),
                    Err(error) => errors.push(error),
                }
            }
            parsed.push((set.owner, packs));
        }

        let mut key_owners = BTreeMap::<&str, Owner>::new();
        let mut reported = BTreeSet::new();
        for (owner, packs) in &parsed {
            let keys: BTreeSet<&str> = packs
                .values()
                .flat_map(|pack| pack.strings.keys().map(String::as_str))
                .collect();
            for key in keys {
                if !inside_namespace(*owner, key, &module_namespaces) {
                    errors.push(PackError::OutsideNamespace {
                        owner: *owner,
                        key: key.to_owned(),
                    });
                }
                if key_owners.insert(key, *owner).is_some() && reported.insert(key) {
                    errors.push(PackError::DuplicateKey {
                        key: key.to_owned(),
                    });
                }
            }
        }

        let mut identities = BTreeMap::<&str, (&str, Direction)>::new();
        let mut differing = BTreeSet::new();
        for (_, packs) in &parsed {
            for pack in packs.values() {
                let identity = (pack.name.as_str(), pack.direction);
                if *identities.entry(&pack.language).or_insert(identity) != identity
                    && differing.insert(pack.language.as_str())
                {
                    errors.push(PackError::PackIdentityDiffers {
                        language: pack.language.clone(),
                    });
                }
            }
        }

        for (owner, packs) in &parsed {
            let Some(base) = packs.get(base_language) else {
                continue;
            };
            for pack in packs.values().filter(|pack| pack.language != base_language) {
                let missing = difference(&base.strings, &pack.strings);
                let extra = difference(&pack.strings, &base.strings);
                if !missing.is_empty() || !extra.is_empty() {
                    errors.push(PackError::Incomplete {
                        owner: *owner,
                        language: pack.language.clone(),
                        missing,
                        extra,
                    });
                }
                for (key, text) in &pack.strings {
                    if let Some(base_text) = base.strings.get(key)
                        && placeholders(text) != placeholders(base_text)
                    {
                        errors.push(PackError::PlaceholdersDiffer {
                            language: pack.language.clone(),
                            key: key.clone(),
                        });
                    }
                }
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        let mut languages = BTreeMap::<String, Language>::new();
        for (_, packs) in parsed {
            for (tag, pack) in packs {
                languages
                    .entry(tag)
                    .or_insert_with(|| Language {
                        name: pack.name,
                        direction: pack.direction,
                        strings: BTreeMap::new(),
                    })
                    .strings
                    .extend(pack.strings);
            }
        }
        Ok(Catalog {
            base: base_language.to_owned(),
            languages,
        })
    }

    /// The base language: every key has a text in it, and every other language falls
    /// back to it.
    #[must_use]
    pub fn base_language(&self) -> &str {
        &self.base
    }

    /// Each language's tag, name, and direction: the base language first, then the
    /// others sorted by tag, uploaded languages included.
    #[must_use]
    pub fn languages(&self) -> Vec<(&str, &str, Direction)> {
        let base = self.languages.get_key_value(&self.base);
        let others = self.languages.iter().filter(|(tag, _)| **tag != self.base);
        base.into_iter()
            .chain(others)
            .map(|(tag, language)| (tag.as_str(), language.name.as_str(), language.direction))
            .collect()
    }

    /// Every key the catalog knows, sorted.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.base_strings().keys().map(String::as_str)
    }

    /// Whether the catalog knows `key`.
    #[must_use]
    pub fn knows(&self, key: &str) -> bool {
        self.base_strings().contains_key(key)
    }

    /// The text of `key` in `language`, falling back to the base language. A language
    /// matches ignoring ASCII case when no tag matches exactly.
    #[must_use]
    pub fn text(&self, language: &str, key: &str) -> Option<&str> {
        self.find(language)
            .and_then(|language| language.strings.get(key))
            .map(String::as_str)
            .or_else(|| self.base_text(key))
    }

    /// The text of `key` in `language`, rendered with the values of a JSON object as
    /// [`render_map`](crate::render_map) does; the key itself when no language knows it.
    #[must_use]
    pub fn render(&self, language: &str, key: &str, parameters: &Map<String, Value>) -> String {
        match self.text(language, key) {
            Some(text) => render_map(text, parameters),
            None => key.to_owned(),
        }
    }

    /// The text of `key` in `language`, rendered with `parameter` as
    /// [`render`](crate::render) does; the key itself when no language knows it.
    #[must_use]
    pub fn render_with(
        &self,
        language: &str,
        key: &str,
        parameter: &dyn Fn(&str) -> Option<String>,
    ) -> String {
        match self.text(language, key) {
            Some(text) => render(text, parameter),
            None => key.to_owned(),
        }
    }

    /// The base language's pack, as pretty JSON with its keys sorted, for translators to
    /// start from; `None` when the catalog holds no pack.
    #[must_use]
    pub fn template(&self) -> Option<String> {
        let base = self.languages.get(&self.base)?;
        let pack = Pack {
            language: self.base.clone(),
            name: base.name.clone(),
            direction: base.direction,
            strings: base.strings.clone(),
        };
        serde_json::to_string_pretty(&pack).ok()
    }

    /// Adds an uploaded language, or replaces the language of the same tag, ignoring
    /// ASCII case. Its texts come first for that language, then the base language's.
    /// Texts of keys the catalog does not know are dropped.
    ///
    /// # Errors
    ///
    /// [`PackError::ReplacesBase`] when the upload is for the base language.
    pub fn with_upload(&mut self, upload: Upload) -> Result<(), PackError> {
        let pack = upload.pack;
        if pack.language.eq_ignore_ascii_case(&self.base) {
            return Err(PackError::ReplacesBase {
                language: pack.language,
            });
        }
        let strings = pack
            .strings
            .into_iter()
            .filter(|(key, _)| self.knows(key))
            .collect();
        self.languages
            .retain(|tag, _| !tag.eq_ignore_ascii_case(&pack.language));
        self.languages.insert(
            pack.language,
            Language {
                name: pack.name,
                direction: pack.direction,
                strings,
            },
        );
        Ok(())
    }

    /// The base language's text of `key`.
    pub(crate) fn base_text(&self, key: &str) -> Option<&str> {
        self.base_strings().get(key).map(String::as_str)
    }

    fn base_strings(&self) -> &BTreeMap<String, String> {
        static EMPTY: BTreeMap<String, String> = BTreeMap::new();
        self.languages
            .get(&self.base)
            .map_or(&EMPTY, |language| &language.strings)
    }

    fn find(&self, tag: &str) -> Option<&Language> {
        self.languages.get(tag).or_else(|| {
            self.languages
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(tag))
                .map(|(_, language)| language)
        })
    }
}

fn languages_of(set: &PackSet) -> BTreeSet<&'static str> {
    set.packs.iter().map(|source| source.language).collect()
}

/// How many of `languages` stay distinct when ASCII case is ignored.
fn folded_languages(languages: &BTreeSet<&str>) -> usize {
    languages
        .iter()
        .map(|tag| tag.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .len()
}

fn inside_namespace(owner: Owner, key: &str, module_namespaces: &BTreeSet<String>) -> bool {
    let first = key_namespace(key);
    match owner {
        Owner::Core => first != RESERVED_NAMESPACE && !module_namespaces.contains(first),
        Owner::Module(id) => first == namespace(id),
    }
}

fn difference(from: &BTreeMap<String, String>, without: &BTreeMap<String, String>) -> Vec<String> {
    from.keys()
        .filter(|key| !without.contains_key(*key))
        .cloned()
        .collect()
}
