// Field offsets and widths come from the headers for the compilation target.
// Integer access copies bytes, so packed and unaligned kernel records are valid.
#![allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) struct Field(pub usize, pub usize);
impl Field {
    pub fn bytes(self, buffer: &[u8]) -> &[u8] {
        &buffer[self.0..self.0 + self.1]
    }
    pub fn read(self, buffer: &[u8]) -> u64 {
        let b = self.bytes(buffer);
        match self.1 {
            1 => u64::from(b[0]),
            2 => u16::from_ne_bytes(b.try_into().unwrap()).into(),
            4 => u32::from_ne_bytes(b.try_into().unwrap()).into(),
            8 => u64::from_ne_bytes(b.try_into().unwrap()),
            _ => unreachable!("invalid SDK integer width"),
        }
    }
    pub fn write(self, buffer: &mut [u8], value: u64) {
        let dst = &mut buffer[self.0..self.0 + self.1];
        match self.1 {
            1 => dst[0] = value as u8,
            2 => dst.copy_from_slice(&(value as u16).to_ne_bytes()),
            4 => dst.copy_from_slice(&(value as u32).to_ne_bytes()),
            8 => dst.copy_from_slice(&value.to_ne_bytes()),
            _ => unreachable!("invalid SDK integer width"),
        }
    }
}
include!(concat!(env!("OUT_DIR"), "/bsd_layout.rs"));
