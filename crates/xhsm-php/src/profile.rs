//! Profile schema validation — thin PHP wrapper over `xhsm_core::profile`.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::array::ArrayKey;
use ext_php_rs::types::ZendHashTable;
use std::collections::BTreeMap;
use xhsm_core::profile::{self, ProfileValue};

use crate::exception::{guard, map_err};
use crate::options::require_assoc;

#[php_class]
#[php(name = "Xhsm\\Profile")]
#[derive(Default, Clone)]
pub struct Profile {
    alg: String,
    field_keys: Vec<String>,
    field_strs: Vec<Option<String>>,
    field_bools: Vec<Option<bool>>,
}

#[php_impl]
impl Profile {
    /// Validate a profile associative array; returns a Profile handle on success.
    ///
    /// Required: `alg` (or legacy alias `kind`) = `sm4` | `sm2_sign` | `sm2_pke`
    /// (plus `sm9_sign` / `sm9_enc` when feature `sm9` is on).
    /// Unknown keys → `ERR_INVALID_PARAM`. Does **not** read env.
    #[php(name = "fromArray")]
    pub fn from_array(options: &ZendHashTable) -> Result<Self, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let map = ht_to_map(options);
            let validated = profile::validate(&map).map_err(map_err)?;
            Ok(Self::from_core(validated))
        })
    }

    /// Normalized algorithm id (`sm4` / `sm2_sign` / …).
    pub fn alg(&self) -> String {
        self.alg.clone()
    }

    /// Accepted field names (includes normalized `alg`).
    pub fn keys(&self) -> Vec<String> {
        self.field_keys.clone()
    }

    /// String field value, or `null` if missing / not a string.
    pub fn get(&self, key: String) -> Option<String> {
        self.index_of(&key)
            .and_then(|i| self.field_strs[i].clone())
    }

    /// Bool field value, or `null` if missing / not a bool.
    #[php(name = "getBool")]
    pub fn get_bool(&self, key: String) -> Option<bool> {
        self.index_of(&key).and_then(|i| self.field_bools[i])
    }

    #[php(name = "__toString")]
    pub fn to_string_summary(&self) -> String {
        format!("xhsm-profile:{}", self.alg)
    }
}

impl Profile {
    fn index_of(&self, key: &str) -> Option<usize> {
        self.field_keys.iter().position(|k| k == key)
    }

    fn from_core(validated: xhsm_core::profile::Profile) -> Self {
        let mut field_keys = Vec::new();
        let mut field_strs = Vec::new();
        let mut field_bools = Vec::new();
        for (k, v) in validated.fields.iter() {
            field_keys.push(k.clone());
            match v {
                ProfileValue::Str(s) => {
                    field_strs.push(Some(s.clone()));
                    field_bools.push(None);
                }
                ProfileValue::Bool(b) => {
                    field_strs.push(None);
                    field_bools.push(Some(*b));
                }
                ProfileValue::Other => {
                    field_strs.push(None);
                    field_bools.push(None);
                }
            }
        }
        Self {
            alg: validated.alg,
            field_keys,
            field_strs,
            field_bools,
        }
    }
}

fn ht_to_map(ht: &ZendHashTable) -> BTreeMap<String, ProfileValue> {
    let mut map = BTreeMap::new();
    for (k, z) in ht.iter() {
        let key = match k {
            ArrayKey::String(s) => s.to_string(),
            ArrayKey::Str(s) => s.to_string(),
            ArrayKey::ZendString(zs) => match zs.as_str() {
                Ok(s) => s.to_string(),
                Err(_) => continue,
            },
            ArrayKey::Long(_) => continue,
        };
        let val = if let Some(b) = z.bool() {
            ProfileValue::Bool(b)
        } else if let Some(s) = z.str() {
            ProfileValue::Str(s.to_string())
        } else {
            ProfileValue::Other
        };
        map.insert(key, val);
    }
    map
}
