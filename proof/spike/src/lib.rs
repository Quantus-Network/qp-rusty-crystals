//! Phase 0 spike. Not the production signer.
//!
//! Index loops, fixed 16-byte nodes, and address updates in the shape of
//! `sphincs/src/slh.rs` `node`. Hash compression and the Keccak round sit
//! beside it so Charon has to translate those shapes too.

#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

mod keccak;
mod scratch;
mod sha256;

pub use keccak::{keccakf1600, keccakf1600_round, shake256_32};
pub use scratch::{absorb16, Hasher};
pub use sha256::{compress256, sha256_one_block};

pub const N: usize = 16;
pub const MAX_HEIGHT: usize = 14;

pub const WOTS_HASH: u32 = 0;
pub const TREE: u32 = 2;

/// Layer and tree are the stable prefix. `set_type_and_clear` zeroes the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adrs {
	pub layer: u32,
	pub tree: u64,
	pub kind: u32,
	pub keypair: u32,
	pub height: u32,
	pub index: u32,
}

impl Adrs {
	pub fn set_type_and_clear(&mut self, kind: u32) {
		self.kind = kind;
		self.keypair = 0;
		self.height = 0;
		self.index = 0;
	}

	pub fn set_keypair(&mut self, keypair: u32) {
		self.keypair = keypair;
	}

	pub fn set_tree_height(&mut self, height: u32) {
		self.height = height;
	}

	pub fn set_tree_index(&mut self, index: u32) {
		self.index = index;
	}

	pub fn set_hash(&mut self, hash: u32) {
		self.index = hash;
	}
}

fn secret_from_adrs(adrs: &Adrs) -> [u8; N] {
	let mut out = [0u8; N];
	let kind = adrs.kind.to_le_bytes();
	let keypair = adrs.keypair.to_le_bytes();
	let mut i = 0;
	while i < N {
		out[i] = kind[i % 4].wrapping_add(keypair[i % 4]);
		i += 1;
	}
	out
}

/// Stand-in for `F`. Reads `kind` and `index`, writes `value` in place.
pub fn f(adrs: &Adrs, value: &mut [u8; N]) {
	let kind = adrs.kind.to_le_bytes();
	let index = adrs.index.to_le_bytes();
	let mut i = 0;
	while i < N {
		value[i] = value[i].wrapping_add(kind[i % 4]).wrapping_add(index[i % 4]);
		i += 1;
	}
}

/// Stand-in for `H` with the sibling on the left (`node_is_left = false`).
pub fn h(adrs: &Adrs, node: &mut [u8; N], sibling: &[u8; N]) {
	let height = adrs.height.to_le_bytes();
	let mut i = 0;
	while i < N {
		node[i] = sibling[i].wrapping_add(node[i]).wrapping_add(height[i % 4]);
		i += 1;
	}
}

pub fn chain(adrs: &mut Adrs, value: &mut [u8; N], start: u32, steps: u32) {
	let mut taken = 0;
	while taken < steps {
		adrs.set_hash(start + taken);
		f(adrs, value);
		taken += 1;
	}
}

pub fn leaf(xmss: bool, adrs: &mut Adrs, index: u32, out: &mut [u8; N]) {
	if xmss {
		adrs.set_type_and_clear(WOTS_HASH);
		adrs.set_keypair(index);
		*out = secret_from_adrs(adrs);
		chain(adrs, out, 0, 15);
	} else {
		*out = secret_from_adrs(adrs);
		adrs.set_tree_height(0);
		adrs.set_tree_index(index);
		f(adrs, out);
	}
}

/// Iterative XMSS/FORS node. `height` is at most 14.
pub fn node(xmss: bool, adrs: &mut Adrs, index: u32, height: u32, out: &mut [u8; N]) {
	let mut left_nodes = [[0u8; N]; MAX_HEIGHT];
	let first_leaf = index << height;
	let limit = 1u32 << height;
	let mut offset = 0u32;
	while offset < limit {
		let leaf_index = first_leaf + offset;
		leaf(xmss, adrs, leaf_index, out);
		let mut level = 0u32;
		while level < height && ((offset >> level) & 1) == 1 {
			if xmss {
				adrs.set_type_and_clear(TREE);
			}
			adrs.set_tree_height(level + 1);
			adrs.set_tree_index(leaf_index >> (level + 1));
			h(adrs, out, &left_nodes[level as usize]);
			level += 1;
		}
		if (level as usize) < height as usize && (level as usize) < MAX_HEIGHT {
			left_nodes[level as usize] = *out;
		}
		offset += 1;
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn rec(xmss: bool, adrs: &Adrs, index: u32, height: u32) -> [u8; N] {
		if height == 0 {
			let mut out = [0u8; N];
			let mut local = *adrs;
			leaf(xmss, &mut local, index, &mut out);
			out
		} else {
			let left = rec(xmss, adrs, index << 1, height - 1);
			let right = rec(xmss, adrs, (index << 1) + 1, height - 1);
			let mut local = *adrs;
			if xmss {
				local.set_type_and_clear(TREE);
			}
			local.set_tree_height(height);
			local.set_tree_index(index);
			let mut node = right;
			h(&local, &mut node, &left);
			node
		}
	}

	#[test]
	fn iterative_node_matches_recursion() {
		let adrs = Adrs { layer: 3, tree: 0x11, kind: 7, keypair: 9, height: 0, index: 0 };
		for xmss in [false, true] {
			for height in 0..5 {
				let mut out = [0u8; N];
				let mut local = adrs;
				node(xmss, &mut local, 2, height, &mut out);
				assert_eq!(out, rec(xmss, &adrs, 2, height), "xmss {xmss} height {height}");
				assert_eq!(local.layer, adrs.layer);
				assert_eq!(local.tree, adrs.tree);
			}
		}
	}

	#[test]
	fn sha256_abc() {
		let digest = sha256_one_block(b"abc");
		assert_eq!(
			digest,
			[
				0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
				0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
				0xf2, 0x00, 0x15, 0xad,
			]
		);
	}

	#[test]
	fn shake256_abc() {
		let digest = shake256_32(b"abc");
		assert_eq!(
			digest,
			[
				0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4,
				0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37,
				0xe7, 0x8b, 0x57, 0x39,
			]
		);
	}
}
