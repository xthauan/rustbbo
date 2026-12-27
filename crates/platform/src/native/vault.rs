pub const IS_PROTECTED: bool = cfg!(windows);

#[cfg(windows)]
pub fn seal(plain: &[u8]) -> Option<Vec<u8>> {
    dpapi::run(plain, dpapi::Way::Seal)
}

#[cfg(windows)]
pub fn open(sealed: &[u8]) -> Option<Vec<u8>> {
    dpapi::run(sealed, dpapi::Way::Open)
}

#[cfg(not(windows))]
pub fn seal(plain: &[u8]) -> Option<Vec<u8>> {
    Some(plain.to_vec())
}

#[cfg(not(windows))]
pub fn open(sealed: &[u8]) -> Option<Vec<u8>> {
    Some(sealed.to_vec())
}

#[cfg(windows)]
mod dpapi {
    #![expect(unsafe_code, reason = "only the system can seal a secret for the user of the computer")]

    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};
    use zeroize::Zeroize;

    const ENTROPY: &[u8] = b"plugin-secrets/1";

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Way {
        Seal,
        Open,
    }

    fn blob(data: &[u8]) -> Option<CRYPT_INTEGER_BLOB> {
        Some(CRYPT_INTEGER_BLOB { cbData: u32::try_from(data.len()).ok()?, pbData: data.as_ptr().cast_mut() })
    }

    pub fn run(data: &[u8], way: Way) -> Option<Vec<u8>> {
        let input = blob(data)?;
        let entropy = blob(ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        let done = unsafe {
            match way {
                Way::Seal => CryptProtectData(&input, null(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output),
                Way::Open => CryptUnprotectData(&input, null_mut(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output),
            }
        };
        if done == 0 || output.pbData.is_null() {
            return None;
        }
        let given = unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
        let bytes = given.to_vec();
        given.zeroize();
        unsafe { LocalFree(output.pbData as HLOCAL) };
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_secret_opens_again_and_cannot_be_read_while_sealed() {
        let sealed = seal(b"Bot MTA.abc").expect("a sealed secret");
        assert_eq!(open(&sealed).as_deref(), Some(b"Bot MTA.abc".as_slice()));
        if IS_PROTECTED {
            assert!(!sealed.windows(3).any(|part| part == b"MTA"));
            let mut broken = sealed.clone();
            let last = broken.len() - 1;
            broken[last] ^= 1;
            assert_eq!(open(&broken), None);
        }
    }
}
