pub const IS_PROTECTED: bool = false;

pub fn seal(_plain: &[u8]) -> Option<Vec<u8>> {
    None
}

pub fn open(_sealed: &[u8]) -> Option<Vec<u8>> {
    None
}
