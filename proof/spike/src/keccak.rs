//! One Keccak-f[1600] round and the 24-round permutation, in the shape of
//! `dilithium/src/fips202.rs`. Rate 136 and domain byte `0x1F` are SHAKE256.

const ROUNDS: usize = 24;
const SHAKE256_RATE: usize = 136;

const ROUND_CONSTANTS: [u64; ROUNDS] = [
	0x0000000000000001,
	0x0000000000008082,
	0x800000000000808a,
	0x8000000080008000,
	0x000000000000808b,
	0x0000000080000001,
	0x8000000080008081,
	0x8000000000008009,
	0x000000000000008a,
	0x0000000000000088,
	0x0000000080008009,
	0x000000008000000a,
	0x000000008000808b,
	0x800000000000008b,
	0x8000000000008089,
	0x8000000000008003,
	0x8000000000008002,
	0x8000000000000080,
	0x000000000000800a,
	0x800000008000000a,
	0x8000000080008081,
	0x8000000000008080,
	0x0000000080000001,
	0x8000000080008008,
];

fn rol(lane: u64, offset: u32) -> u64 {
	lane.rotate_left(offset)
}

fn chi(row: [u64; 5]) -> [u64; 5] {
	let [a, e, i, o, u] = row;
	[a ^ (!e & i), e ^ (!i & o), i ^ (!o & u), o ^ (!u & a), u ^ (!a & e)]
}

pub fn keccakf1600_round(lanes: [u64; 25], round_constant: u64) -> [u64; 25] {
	let bca = lanes[0] ^ lanes[5] ^ lanes[10] ^ lanes[15] ^ lanes[20];
	let bce = lanes[1] ^ lanes[6] ^ lanes[11] ^ lanes[16] ^ lanes[21];
	let bci = lanes[2] ^ lanes[7] ^ lanes[12] ^ lanes[17] ^ lanes[22];
	let bco = lanes[3] ^ lanes[8] ^ lanes[13] ^ lanes[18] ^ lanes[23];
	let bcu = lanes[4] ^ lanes[9] ^ lanes[14] ^ lanes[19] ^ lanes[24];

	let da = bcu ^ rol(bce, 1);
	let de = bca ^ rol(bci, 1);
	let di = bce ^ rol(bco, 1);
	let d_o = bci ^ rol(bcu, 1);
	let du = bco ^ rol(bca, 1);

	let [eba, ebe, ebi, ebo, ebu] = chi([
		lanes[0] ^ da,
		rol(lanes[6] ^ de, 44),
		rol(lanes[12] ^ di, 43),
		rol(lanes[18] ^ d_o, 21),
		rol(lanes[24] ^ du, 14),
	]);
	let [ega, ege, egi, ego, egu] = chi([
		rol(lanes[3] ^ d_o, 28),
		rol(lanes[9] ^ du, 20),
		rol(lanes[10] ^ da, 3),
		rol(lanes[16] ^ de, 45),
		rol(lanes[22] ^ di, 61),
	]);
	let [eka, eke, eki, eko, eku] = chi([
		rol(lanes[1] ^ de, 1),
		rol(lanes[7] ^ di, 6),
		rol(lanes[13] ^ d_o, 25),
		rol(lanes[19] ^ du, 8),
		rol(lanes[20] ^ da, 18),
	]);
	let [ema, eme, emi, emo, emu] = chi([
		rol(lanes[4] ^ du, 27),
		rol(lanes[5] ^ da, 36),
		rol(lanes[11] ^ de, 10),
		rol(lanes[17] ^ di, 15),
		rol(lanes[23] ^ d_o, 56),
	]);
	let [esa, ese, esi, eso, esu] = chi([
		rol(lanes[2] ^ di, 62),
		rol(lanes[8] ^ d_o, 55),
		rol(lanes[14] ^ du, 39),
		rol(lanes[15] ^ da, 41),
		rol(lanes[21] ^ de, 2),
	]);
	[
		eba ^ round_constant,
		ebe,
		ebi,
		ebo,
		ebu,
		ega,
		ege,
		egi,
		ego,
		egu,
		eka,
		eke,
		eki,
		eko,
		eku,
		ema,
		eme,
		emi,
		emo,
		emu,
		esa,
		ese,
		esi,
		eso,
		esu,
	]
}

pub fn keccakf1600(lanes: &mut [u64; 25]) {
	let mut round = 0;
	while round < ROUNDS {
		*lanes = keccakf1600_round(*lanes, ROUND_CONSTANTS[round]);
		round += 1;
	}
}

fn xor_byte(lanes: &mut [u64; 25], position: usize, byte: u8) {
	lanes[position / 8] ^= (byte as u64) << (8 * (position % 8));
}

/// SHAKE256, 32 output bytes. `message` must be shorter than the rate.
pub fn shake256_32(message: &[u8]) -> [u8; 32] {
	let mut lanes = [0u64; 25];
	let mut i = 0;
	while i < message.len() {
		xor_byte(&mut lanes, i, message[i]);
		i += 1;
	}
	xor_byte(&mut lanes, message.len(), 0x1f);
	lanes[SHAKE256_RATE / 8 - 1] ^= 1u64 << 63;
	keccakf1600(&mut lanes);
	let mut out = [0u8; 32];
	i = 0;
	while i < 32 {
		out[i] = (lanes[i / 8] >> (8 * (i % 8))) as u8;
		i += 1;
	}
	out
}
