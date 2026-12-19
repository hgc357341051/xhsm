use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::sm3::Hasher as CoreHasher;

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};

#[php_class]
#[php(name = "Xhsm\\Sm3Hasher")]
pub struct Sm3Hasher {
    inner: Option<CoreHasher>,
}

impl Sm3Hasher {
    pub(crate) fn from_core(hasher: CoreHasher) -> Self {
        Self {
            inner: Some(hasher),
        }
    }
}

#[php_impl]
impl Sm3Hasher {
    /// Append binary `$data` to the running SM3 digest.
    pub fn update(&mut self, data: PhpBytes) -> Result<(), PhpException> {
        guard(|| {
            let h = self.inner.as_mut().ok_or_else(|| {
                map_err(xhsm_core::Error::invalid_param(
                    "SM3 hasher already finalized",
                ))
            })?;
            h.update(data.as_slice()).map_err(map_err)
        })
    }

    /// Finish hashing and return lowercase hex digest. The hasher cannot be updated afterward.
    pub fn digest(&mut self) -> Result<String, PhpException> {
        guard(|| {
            let h = self.inner.take().ok_or_else(|| {
                map_err(xhsm_core::Error::invalid_param(
                    "SM3 hasher already finalized",
                ))
            })?;
            h.finalize_hex().map_err(map_err)
        })
    }

    /// Finish hashing and return raw 32-byte digest.
    #[php(name = "digestBinary")]
    pub fn digest_binary(&mut self) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let h = self.inner.take().ok_or_else(|| {
                map_err(xhsm_core::Error::invalid_param(
                    "SM3 hasher already finalized",
                ))
            })?;
            Ok(PhpBytes(h.finalize().map_err(map_err)?.to_vec()))
        })
    }
}
