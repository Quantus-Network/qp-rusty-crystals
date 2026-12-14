//! Two ways to pass secret scratch. The free function is the shape the plan
//! ships. `Hasher` stores a mutable reference, which Aeneas may reject.

pub struct Scratch {
	pub block: [u8; 64],
	pub state: [u32; 8],
}

impl Scratch {
	pub fn new() -> Self {
		Self { block: [0; 64], state: [0; 8] }
	}
}

pub fn absorb16(buffer: &mut Scratch, data: &[u8; 16]) {
	let mut i = 0;
	while i < 16 {
		buffer.block[i] ^= data[i];
		i += 1;
	}
}

pub struct Hasher<'a> {
	pub scratch: &'a mut Scratch,
}

impl Hasher<'_> {
	pub fn absorb16(&mut self, data: &[u8; 16]) {
		let mut i = 0;
		while i < 16 {
			self.scratch.block[i] ^= data[i];
			i += 1;
		}
	}
}
