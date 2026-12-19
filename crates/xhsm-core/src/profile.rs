//! Profile schema validation (pure data — no env I/O).

use crate::error::{Error, Result};
#[allow(deprecated)]
use crate::format::{Format, SigEncoding, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding};
use std::collections::BTreeMap;

/// Allowed keys per `alg` (plus shared advisory env keys).
const SM4_KEYS: &[&str] = &[
    "alg",
    "mode",
    "key_env",
    "aad",
    "allowInsecureEcb",
    "wire",
    "key_encoding",
];
const SM2_SIGN_KEYS: &[&str] = &[
    "alg",
    "sig",
    "wire",
    "policy",
    "sigPolicy",
    "fmt",
    "format",
    "user_id",
    "userId",
    "sk_env",
    "pk_env",
    "key_encoding",
];
const SM2_PKE_KEYS: &[&str] = &[
    "alg",
    "mode",
    "wire",
    "sk_env",
    "pk_env",
    "key_encoding",
    "c1Prefix",
    "c1_prefix",
];
#[cfg(feature = "sm9")]
const SM9_SIGN_KEYS: &[&str] = &[
    "alg",
    "wire",
    "id",
    "identity",
    "msk_env",
    "mpk_env",
    "usk_env",
    "key_encoding",
];
#[cfg(feature = "sm9")]
const SM9_ENC_KEYS: &[&str] = &[
    "alg",
    "wire",
    "id",
    "identity",
    "msk_env",
    "mpk_env",
    "usk_env",
    "key_encoding",
];

/// Validated profile snapshot (algorithm + accepted fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub alg: String,
    /// Normalized accepted fields (`kind` folded into `alg`; original values kept).
    pub fields: BTreeMap<String, ProfileValue>,
}

impl Profile {
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(|v| v.as_str())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.fields.get(key).and_then(|v| v.as_bool())
    }
}

/// Validate a string-key map. Rejects unknown keys and illegal combinations.
///
/// Accepts `alg` or legacy alias `kind` (normalized to `alg`).
/// With feature `sm9`: also `sm9_sign` / `sm9_enc`.
pub fn validate(map: &BTreeMap<String, ProfileValue>) -> Result<Profile> {
    let alg = map
        .get("alg")
        .or_else(|| map.get("kind"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::invalid_param("profile requires string key alg"))?
        .to_ascii_lowercase();

    let allowed = match alg.as_str() {
        "sm4" => SM4_KEYS,
        "sm2_sign" => SM2_SIGN_KEYS,
        "sm2_pke" => SM2_PKE_KEYS,
        #[cfg(feature = "sm9")]
        "sm9_sign" => SM9_SIGN_KEYS,
        #[cfg(feature = "sm9")]
        "sm9_enc" => SM9_ENC_KEYS,
        _ => {
            return Err(Error::invalid_param(alg_hint()));
        }
    };

    for (key, val) in map.iter() {
        let k = key.as_str();
        if k == "kind" {
            continue; // alias of alg
        }
        if !allowed.contains(&k) {
            return Err(Error::invalid_param("profile contains unknown key"));
        }
        // Known keys must be string or bool — reject ints/arrays/null that would be skipped.
        if matches!(val, ProfileValue::Other) {
            return Err(Error::invalid_param(
                "profile value must be string or bool for known keys",
            ));
        }
    }

    match alg.as_str() {
        "sm4" => validate_sm4(map)?,
        "sm2_sign" => validate_sm2_sign(map)?,
        "sm2_pke" => validate_sm2_pke(map)?,
        #[cfg(feature = "sm9")]
        "sm9_sign" => validate_sm9(map)?,
        #[cfg(feature = "sm9")]
        "sm9_enc" => validate_sm9(map)?,
        _ => {
            return Err(Error::invalid_param(alg_hint()));
        }
    }

    let mut fields = BTreeMap::new();
    fields.insert("alg".into(), ProfileValue::Str(alg.clone()));
    for (k, v) in map.iter() {
        if k == "alg" || k == "kind" {
            continue;
        }
        fields.insert(k.clone(), v.clone());
    }

    Ok(Profile { alg, fields })
}

fn alg_hint() -> &'static str {
    #[cfg(feature = "sm9")]
    {
        "alg must be sm4, sm2_sign, sm2_pke, sm9_sign, or sm9_enc"
    }
    #[cfg(not(feature = "sm9"))]
    {
        "alg must be sm4, sm2_sign, or sm2_pke"
    }
}

fn require_str_if_present(map: &BTreeMap<String, ProfileValue>, key: &str) -> Result<()> {
    match map.get(key) {
        None | Some(ProfileValue::Str(_)) => Ok(()),
        Some(ProfileValue::Bool(_)) => Err(Error::invalid_param(
            "profile string field must not be bool",
        )),
        Some(ProfileValue::Other) => Err(Error::invalid_param(
            "profile value must be string or bool for known keys",
        )),
    }
}

fn require_bool_if_present(map: &BTreeMap<String, ProfileValue>, key: &str) -> Result<()> {
    match map.get(key) {
        None | Some(ProfileValue::Bool(_)) => Ok(()),
        Some(ProfileValue::Str(_)) => Err(Error::invalid_param(
            "profile bool field must not be string",
        )),
        Some(ProfileValue::Other) => Err(Error::invalid_param(
            "profile value must be string or bool for known keys",
        )),
    }
}

fn validate_key_encoding(map: &BTreeMap<String, ProfileValue>) -> Result<()> {
    require_str_if_present(map, "key_encoding")?;
    if let Some(enc) = map.get("key_encoding").and_then(|v| v.as_str()) {
        match enc.to_ascii_uppercase().as_str() {
            "HEX" | "BASE64" | "BINARY" => Ok(()),
            _ => Err(Error::invalid_param(
                "key_encoding must be HEX, BASE64, or BINARY",
            )),
        }?
    }
    Ok(())
}

fn validate_sm4(map: &BTreeMap<String, ProfileValue>) -> Result<()> {
    require_str_if_present(map, "mode")?;
    require_str_if_present(map, "wire")?;
    require_str_if_present(map, "key_env")?;
    require_str_if_present(map, "aad")?;
    require_bool_if_present(map, "allowInsecureEcb")?;
    validate_key_encoding(map)?;
    if let Some(m) = map.get("mode").and_then(|v| v.as_str()) {
        let mode = Sm4Mode::parse(m)?;
        if mode == Sm4Mode::Ecb {
            let allow = map
                .get("allowInsecureEcb")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !allow {
                return Err(Error::invalid_param(
                    "sm4 ECB profile requires allowInsecureEcb=true",
                ));
            }
        }
    }
    if let Some(w) = map.get("wire").and_then(|v| v.as_str()) {
        WireEncoding::parse(w)?;
    }
    if let Some(k) = map.get("key_env").and_then(|v| v.as_str()) {
        if k.is_empty() {
            return Err(Error::invalid_param("key_env must be non-empty when set"));
        }
    }
    Ok(())
}

fn validate_sm2_sign(map: &BTreeMap<String, ProfileValue>) -> Result<()> {
    for k in [
        "sig",
        "wire",
        "policy",
        "sigPolicy",
        "fmt",
        "format",
        "user_id",
        "userId",
        "sk_env",
        "pk_env",
        "key_encoding",
    ] {
        require_str_if_present(map, k)?;
    }
    validate_key_encoding(map)?;
    if let Some(s) = map.get("sig").and_then(|v| v.as_str()) {
        SigEncoding::parse(s)?;
    }
    if let Some(w) = map.get("wire").and_then(|v| v.as_str()) {
        WireEncoding::parse(w)?;
    }
    if let Some(p) = map
        .get("policy")
        .or_else(|| map.get("sigPolicy"))
        .and_then(|v| v.as_str())
    {
        Sm2SigPolicy::parse(p)?;
    }
    let has_fmt = map.contains_key("fmt") || map.contains_key("format");
    let has_ortho = map.contains_key("sig") || map.contains_key("wire");
    if has_fmt && has_ortho {
        return Err(Error::invalid_param(
            "do not mix format/fmt with sig/wire; pick one vocabulary",
        ));
    }
    if let Some(fmt) = map
        .get("fmt")
        .or_else(|| map.get("format"))
        .and_then(|v| v.as_str())
    {
        Format::parse(fmt)?;
    }
    for k in ["user_id", "userId", "sk_env", "pk_env"] {
        if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
            if s.is_empty() {
                return Err(Error::invalid_param(
                    "profile string key must be non-empty when set",
                ));
            }
        }
    }
    Ok(())
}

fn validate_sm2_pke(map: &BTreeMap<String, ProfileValue>) -> Result<()> {
    for k in ["mode", "wire", "sk_env", "pk_env", "key_encoding"] {
        require_str_if_present(map, k)?;
    }
    require_bool_if_present(map, "c1Prefix")?;
    require_bool_if_present(map, "c1_prefix")?;
    if let (Some(a), Some(b)) = (
        map.get("c1Prefix").and_then(|v| v.as_bool()),
        map.get("c1_prefix").and_then(|v| v.as_bool()),
    ) {
        if a != b {
            return Err(Error::invalid_param(
                "c1Prefix and c1_prefix disagree; set only one",
            ));
        }
    }
    validate_key_encoding(map)?;
    if let Some(m) = map.get("mode").and_then(|v| v.as_str()) {
        Sm2CipherMode::parse(m)?;
    }
    if let Some(w) = map.get("wire").and_then(|v| v.as_str()) {
        WireEncoding::parse(w)?;
    }
    for k in ["sk_env", "pk_env"] {
        if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
            if s.is_empty() {
                return Err(Error::invalid_param(
                    "profile string key must be non-empty when set",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "sm9")]
fn validate_sm9(map: &BTreeMap<String, ProfileValue>) -> Result<()> {
    for k in [
        "wire",
        "id",
        "identity",
        "msk_env",
        "mpk_env",
        "usk_env",
        "key_encoding",
    ] {
        require_str_if_present(map, k)?;
    }
    validate_key_encoding(map)?;
    if let Some(w) = map.get("wire").and_then(|v| v.as_str()) {
        WireEncoding::parse(w)?;
    }
    if let (Some(a), Some(b)) = (
        map.get("id").and_then(|v| v.as_str()),
        map.get("identity").and_then(|v| v.as_str()),
    ) {
        if a != b {
            return Err(Error::invalid_param(
                "id and identity disagree; set only one",
            ));
        }
    }
    if let Some(id) = map
        .get("id")
        .or_else(|| map.get("identity"))
        .and_then(|v| v.as_str())
    {
        if id.is_empty() {
            return Err(Error::invalid_param("SM9 identity must be non-empty"));
        }
    }
    for k in ["msk_env", "mpk_env", "usk_env"] {
        if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
            if s.is_empty() {
                return Err(Error::invalid_param(
                    "profile string key must be non-empty when set",
                ));
            }
        }
    }
    Ok(())
}

/// Loose value for schema validation (strings / bools only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileValue {
    Str(String),
    Bool(bool),
    Other,
}

impl ProfileValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn str_map(pairs: &[(&str, &str)]) -> BTreeMap<String, ProfileValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), ProfileValue::Str(v.to_string())))
            .collect()
    }

    #[test]
    fn accepts_alg_and_kind_alias() {
        let m = str_map(&[("kind", "sm4"), ("mode", "GCM")]);
        assert_eq!(validate(&m).unwrap().alg, "sm4");
    }

    #[test]
    fn rejects_unknown_key() {
        let m = str_map(&[("alg", "sm4"), ("mode", "GCM"), ("nope", "x")]);
        assert_eq!(
            validate(&m).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidParam
        );
    }

    #[test]
    fn rejects_ecb_without_flag() {
        let m = str_map(&[("alg", "sm4"), ("mode", "ECB")]);
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_wrong_typed_known_key() {
        let mut m = BTreeMap::new();
        m.insert("alg".into(), ProfileValue::Str("sm4".into()));
        m.insert("mode".into(), ProfileValue::Other);
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_mixed_format_and_sig_wire() {
        let m = str_map(&[
            ("alg", "sm2_sign"),
            ("format", "DER_HEX"),
            ("sig", "DER"),
            ("wire", "HEX"),
        ]);
        assert_eq!(
            validate(&m).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidParam
        );
    }

    #[test]
    fn accepts_key_encoding_base64() {
        let m = str_map(&[
            ("alg", "sm4"),
            ("mode", "GCM"),
            ("key_env", "XHSM_KEY"),
            ("key_encoding", "BASE64"),
        ]);
        let p = validate(&m).unwrap();
        assert_eq!(p.alg, "sm4");
        assert_eq!(p.get_str("mode"), Some("GCM"));
        assert_eq!(p.get_str("key_encoding"), Some("BASE64"));
        assert!(!p.fields.contains_key("kind"));
    }

    #[test]
    fn rejects_bad_key_encoding() {
        let m = str_map(&[("alg", "sm4"), ("mode", "GCM"), ("key_encoding", "PEM")]);
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_empty_sk_env_and_conflicting_c1_prefix() {
        let m = str_map(&[("alg", "sm2_pke"), ("sk_env", "")]);
        assert!(validate(&m).is_err());
        let mut m = BTreeMap::new();
        m.insert("alg".into(), ProfileValue::Str("sm2_pke".into()));
        m.insert("c1Prefix".into(), ProfileValue::Bool(true));
        m.insert("c1_prefix".into(), ProfileValue::Bool(false));
        assert!(validate(&m).is_err());
    }

    #[cfg(feature = "sm9")]
    #[test]
    fn accepts_sm9_sign_profile() {
        let m = str_map(&[("alg", "sm9_sign"), ("wire", "HEX"), ("id", "alice")]);
        assert_eq!(validate(&m).unwrap().alg, "sm9_sign");
    }

    #[cfg(feature = "sm9")]
    #[test]
    fn rejects_empty_sm9_identity() {
        let m = str_map(&[("alg", "sm9_enc"), ("id", "")]);
        assert!(validate(&m).is_err());
    }

    #[cfg(feature = "sm9")]
    #[test]
    fn rejects_empty_sm9_env_and_disagreeing_id() {
        let m = str_map(&[("alg", "sm9_sign"), ("msk_env", "")]);
        assert!(validate(&m).is_err());
        let m = str_map(&[("alg", "sm9_enc"), ("id", "alice"), ("identity", "bob")]);
        assert!(validate(&m).is_err());
    }
}
