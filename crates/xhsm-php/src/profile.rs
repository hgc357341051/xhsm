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
    summary: String,
}

#[php_impl]
impl Profile {
    /// Validate a profile associative array; returns a Profile handle on success.
    ///
    /// Required: `alg` (or legacy alias `kind`) = `sm4` | `sm2_sign` | `sm2_pke`.
    /// Unknown keys → `ERR_INVALID_PARAM`. Does **not** read env.
    #[php(name = "fromArray")]
    pub fn from_array(options: &ZendHashTable) -> Result<Self, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let map = ht_to_map(options);
            let validated = profile::validate(&map).map_err(map_err)?;
            Ok(Self {
                summary: format!("xhsm-profile:{}", validated.alg),
            })
        })
    }

    #[php(name = "__toString")]
    pub fn to_string_summary(&self) -> String {
        self.summary.clone()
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
