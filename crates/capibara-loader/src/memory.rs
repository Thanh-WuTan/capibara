//! Reads values from the memory image.
//!
//! Reads go through the mapped regions, the way the program sees its own
//! memory after loading: bytes that a region holds but the file doesn't
//! provide read as zero, and a read may continue into the next region when
//! the regions are adjacent.

use crate::Image;

impl Image {
    /// Copies the memory at `address` into `buffer`. Returns false, and
    /// leaves the rest of `buffer` unspecified, if part of the range isn't
    /// mapped.
    pub fn read(&self, address: u64, buffer: &mut [u8]) -> bool {
        let mut address = address;
        let mut done = 0;
        while done < buffer.len() {
            let Some(region) = self.region_containing(address) else {
                return false;
            };
            let offset = address - region.address;
            let available = region.size - offset;
            let count = (buffer.len() - done).min(usize::try_from(available).unwrap_or(usize::MAX));
            let target = &mut buffer[done..done + count];
            let data = usize::try_from(offset)
                .ok()
                .and_then(|offset| region.data.get(offset..))
                .unwrap_or(&[]);
            let copied = data.len().min(count);
            target[..copied].copy_from_slice(&data[..copied]);
            target[copied..].fill(0);
            done += count;
            match address.checked_add(count as u64) {
                Some(next) => address = next,
                None => return done == buffer.len(),
            }
        }
        true
    }

    /// Returns the number of bytes from `address` to the end of the data
    /// that the file provides for its region. Tables that a file claims to
    /// hold must fit in this many bytes: zero-filled memory can't hold a
    /// table, and limiting tables to it keeps hostile sizes from making
    /// loading slow.
    pub fn file_backed(&self, address: u64) -> u64 {
        self.region_containing(address).map_or(0, |region| {
            (region.data.len() as u64).saturating_sub(address - region.address)
        })
    }

    /// Reads a byte.
    pub fn read_u8(&self, address: u64) -> Option<u8> {
        let mut buffer = [0; 1];
        self.read(address, &mut buffer).then_some(buffer[0])
    }

    /// Reads a little-endian 16-bit value.
    pub fn read_u16(&self, address: u64) -> Option<u16> {
        let mut buffer = [0; 2];
        self.read(address, &mut buffer)
            .then(|| u16::from_le_bytes(buffer))
    }

    /// Reads a little-endian 32-bit value.
    pub fn read_u32(&self, address: u64) -> Option<u32> {
        let mut buffer = [0; 4];
        self.read(address, &mut buffer)
            .then(|| u32::from_le_bytes(buffer))
    }

    /// Reads a little-endian 64-bit value.
    pub fn read_u64(&self, address: u64) -> Option<u64> {
        let mut buffer = [0; 8];
        self.read(address, &mut buffer)
            .then(|| u64::from_le_bytes(buffer))
    }

    /// Reads a pointer of the architecture's size.
    pub fn read_pointer(&self, address: u64) -> Option<u64> {
        match self.arch.pointer_size() {
            4 => self.read_u32(address).map(u64::from),
            _ => self.read_u64(address),
        }
    }

    /// Reads a string that ends with a zero byte, without the zero. Stops
    /// after `max` bytes or at the end of mapped memory. Returns `None` if
    /// `address` isn't mapped.
    pub fn read_c_string(&self, address: u64, max: usize) -> Option<Vec<u8>> {
        self.region_containing(address)?;
        let mut bytes = Vec::new();
        let mut address = address;
        while bytes.len() < max {
            match self.read_u8(address) {
                Some(0) | None => break,
                Some(byte) => bytes.push(byte),
            }
            match address.checked_add(1) {
                Some(next) => address = next,
                None => break,
            }
        }
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use crate::tests::image_with_region;
    use crate::{Permissions, Region};

    #[test]
    fn reads_fill_with_zero_past_the_file_data() {
        let image = image_with_region(0x1000, 0x10, vec![1, 2, 3, 4]);
        assert_eq!(image.read_u32(0x1000), Some(0x0403_0201));
        assert_eq!(image.read_u32(0x1002), Some(0x0403));
        assert_eq!(image.read_u64(0x1008), Some(0));
        // The last byte of the region is readable; the next one isn't.
        assert_eq!(image.read_u8(0x100f), Some(0));
        assert_eq!(image.read_u16(0x100f), None);
        assert_eq!(image.read_u8(0x0fff), None);
    }

    #[test]
    fn reads_continue_into_adjacent_regions() {
        let mut image = image_with_region(0x1000, 2, vec![0xaa, 0xbb]);
        image.regions.push(Region {
            name: "next".into(),
            address: 0x1002,
            size: 2,
            data: vec![0xcc, 0xdd],
            permissions: Permissions::default(),
        });
        assert_eq!(image.read_u32(0x1000), Some(0xddcc_bbaa));
        assert_eq!(image.read_u32(0x1001), None);
    }

    #[test]
    fn reads_at_the_top_of_memory() {
        let image = image_with_region(u64::MAX - 3, 4, vec![1, 2, 3, 4]);
        assert_eq!(image.read_u32(u64::MAX - 3), Some(0x0403_0201));
        assert_eq!(image.read_u16(u64::MAX), None);
        assert_eq!(image.read_c_string(u64::MAX - 1, 16), Some(vec![3, 4]));
    }

    #[test]
    fn reads_strings() {
        let image = image_with_region(0x1000, 8, b"abc\0def".to_vec());
        assert_eq!(image.read_c_string(0x1000, 100), Some(b"abc".to_vec()));
        assert_eq!(image.read_c_string(0x1000, 2), Some(b"ab".to_vec()));
        // The string runs to the end of the region, whose last byte is zero.
        assert_eq!(image.read_c_string(0x1004, 100), Some(b"def".to_vec()));
        assert_eq!(image.read_c_string(0x2000, 100), None);
    }

    #[test]
    fn reads_pointers_of_the_architecture_size() {
        let mut image = image_with_region(0x1000, 8, vec![1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(image.read_pointer(0x1000), Some(0x2_0000_0001));
        image.arch = crate::Arch::X86;
        assert_eq!(image.read_pointer(0x1000), Some(1));
    }
}
