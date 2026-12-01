// BIP-340 verification. All inputs to the group arithmetic are public.
use super::sha256;
use core::cmp::Ordering;
use core::ops::{Add, Mul, Sub};

type Words = [u64; 4]; // Little-endian limbs.
const FOLD: u64 = 0x1000003d1; // 2^256 == 2^32 + 977 (mod p).
const P: Words = [0xfffffffefffffc2f, u64::MAX, u64::MAX, u64::MAX];
const ORDER: Words = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    u64::MAX,
];

fn words(bytes: &[u8]) -> Words {
    let mut out = [0; 4];
    for (word, chunk) in out.iter_mut().rev().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    out
}

fn cmp(a: Words, b: Words) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

fn subtract(a: Words, b: Words) -> (Words, bool) {
    let mut out = [0; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(u64::from(borrow));
        out[i] = v;
        borrow = b1 || b2;
    }
    (out, borrow)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Field(Words);

impl Field {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn reduce(mut low: Words, mut high: u64) -> Self {
        while high != 0 {
            let mut carry = u128::from(high) * u128::from(FOLD);
            for word in &mut low {
                carry += u128::from(*word);
                *word = carry as u64;
                carry >>= 64;
            }
            high = carry as u64;
        }
        if cmp(low, P).is_ge() {
            low = subtract(low, P).0;
        }
        Self(low)
    }

    fn square(self) -> Self {
        self * self
    }

    fn squares(mut self, count: usize) -> Self {
        for _ in 0..count {
            self = self.square();
        }
        self
    }

    fn twice(self) -> Self {
        self + self
    }
}

impl Add for Field {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let mut out = [0; 4];
        let mut carry = 0u128;
        for (i, word) in out.iter_mut().enumerate() {
            carry += u128::from(self.0[i]) + u128::from(rhs.0[i]);
            *word = carry as u64;
            carry >>= 64;
        }
        Self::reduce(out, carry as u64)
    }
}

impl Sub for Field {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        let (diff, borrowed) = subtract(self.0, rhs.0);
        if borrowed {
            Self(subtract(diff, [FOLD, 0, 0, 0]).0)
        } else {
            Self(diff)
        }
    }
}

impl Mul for Field {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let mut product = [0u64; 8];
        for (i, a) in self.0.into_iter().enumerate() {
            let mut carry = 0u128;
            for (j, b) in rhs.0.into_iter().enumerate() {
                carry += u128::from(a) * u128::from(b) + u128::from(product[i + j]);
                product[i + j] = carry as u64;
                carry >>= 64;
            }
            product[i + 4] = carry as u64;
        }
        let mut low = [0; 4];
        let mut carry = 0u128;
        for (i, word) in low.iter_mut().enumerate() {
            carry += u128::from(product[i]) + u128::from(product[i + 4]) * u128::from(FOLD);
            *word = carry as u64;
            carry >>= 64;
        }
        Self::reduce(low, carry as u64)
    }
}

#[derive(Clone, Copy)]
struct Affine {
    x: Field,
    y: Field,
}

const GENERATOR: Affine = Affine {
    x: Field([
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
    ]),
    y: Field([
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ]),
};

impl Affine {
    fn lift_x(x: Words) -> Option<Self> {
        if cmp(x, P).is_ge() {
            return None;
        }
        let x = Field(x);
        let c = x.square() * x + Field([7, 0, 0, 0]);
        // c^((p+1)/4) is a square root if one exists. Build the runs of
        // ones in that exponent using x_k = c^(2^k - 1).
        let x2 = c.square() * c;
        let x3 = x2.square() * c;
        let x6 = x3.squares(3) * x3;
        let x9 = x6.squares(3) * x3;
        let x11 = x9.squares(2) * x2;
        let x22 = x11.squares(11) * x11;
        let x44 = x22.squares(22) * x22;
        let x88 = x44.squares(44) * x44;
        let x176 = x88.squares(88) * x88;
        let x220 = x176.squares(44) * x44;
        let x223 = x220.squares(3) * x3;
        // Binary exponent: 223 ones, 0, 22 ones, 0000, 11, 00.
        let mut y = ((x223.squares(23) * x22).squares(6) * x2).squares(2);
        if y.square() != c {
            return None;
        }
        if y.0[0] & 1 != 0 {
            y = Field::ZERO - y;
        }
        Some(Self { x, y })
    }

    fn negate(self) -> Self {
        Self {
            x: self.x,
            y: Field::ZERO - self.y,
        }
    }
}

// Jacobian coordinates represent (X/Z^2, Y/Z^3). Z=0 denotes infinity.
#[derive(Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
}

impl Point {
    const INFINITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ZERO,
    };

    fn double(self) -> Self {
        let xx = self.x.square();
        let yy = self.y.square();
        let s = (self.x * yy).twice().twice();
        let m = xx.twice() + xx;
        let x = m.square() - s.twice();
        let y = m * (s - x) - yy.square().twice().twice().twice();
        Self {
            x,
            y,
            z: (self.y * self.z).twice(),
        }
    }

    fn add_affine(self, other: Affine) -> Self {
        if self.z == Field::ZERO {
            return Self {
                x: other.x,
                y: other.y,
                z: Field::ONE,
            };
        }
        let zz = self.z.square();
        let h = other.x * zz - self.x;
        let r = other.y * (zz * self.z) - self.y;
        if h == Field::ZERO {
            return if r == Field::ZERO {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let hh = h.square();
        let hhh = h * hh;
        let v = self.x * hh;
        let x = r.square() - hhh - v.twice();
        let y = r * (v - x) - self.y * hhh;
        Self {
            x,
            y,
            z: self.z * h,
        }
    }

    fn equals_affine(self, other: Affine) -> bool {
        let zz = self.z.square();
        self.z != Field::ZERO && self.x == other.x * zz && self.y == other.y * (zz * self.z)
    }

    fn add_digit(self, digit: i8, point: Affine, negative: Affine) -> Self {
        match digit {
            1 => self.add_affine(point),
            -1 => self.add_affine(negative),
            _ => self,
        }
    }
}

// Replace runs of ones by signed digits so adjacent nonzero digits are avoided.
// The carry out of a run can extend a 256-bit scalar by one digit.
fn signed_digits(scalar: Words) -> [i8; 257] {
    let mut digits = [0; 257];
    for (limb, chunk) in scalar.into_iter().zip(digits.as_chunks_mut::<64>().0) {
        for (bit, digit) in chunk.iter_mut().enumerate() {
            *digit = ((limb >> bit) & 1) as i8;
        }
    }
    for i in 0..256 {
        if digits[i] == 2 || (digits[i] == 1 && digits[i + 1] == 1) {
            digits[i] -= 2;
            digits[i + 1] += 1;
        }
    }
    digits
}

pub(crate) fn verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), &'static str> {
    let s = words(&sig[32..]);
    if cmp(s, ORDER).is_ge() {
        return Err("invalid: invalid signature");
    }
    let Some(r) = Affine::lift_x(words(&sig[..32])) else {
        return Err("invalid: invalid signature");
    };
    let Some(public_key) = Affine::lift_x(words(key)) else {
        return Err("invalid: invalid public key");
    };

    let tag = sha256(b"BIP0340/challenge");
    let challenge = [tag.as_slice(), &tag, &sig[..32], key, msg].concat();
    let e = words(&sha256(&challenge));

    // Calculate sG - eP. Multiplication in the order-n group reduces e implicitly.
    let minus_key = public_key.negate();
    let minus_generator = GENERATOR.negate();
    let mut sum = Point::INFINITY;
    for (s_digit, e_digit) in signed_digits(s).into_iter().zip(signed_digits(e)).rev() {
        sum = sum.double();
        sum = sum.add_digit(s_digit, GENERATOR, minus_generator);
        sum = sum.add_digit(e_digit, minus_key, public_key);
    }
    if sum.equals_affine(r) {
        Ok(())
    } else {
        Err("invalid: signature verification failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::unhex;

    #[test]
    fn signed_digits_carry_across_limbs_and_past_the_top_bit() {
        let mut expected = [0; 257];
        expected[63] = -1;
        expected[66] = 1;
        assert_eq!(signed_digits([1 << 63, 3, 0, 0]), expected);

        let mut expected = [0; 257];
        expected[0] = -1;
        expected[256] = 1;
        assert_eq!(signed_digits([u64::MAX; 4]), expected);
    }

    #[test]
    fn bip340_verification_vectors() {
        // Verification inputs from bitcoin/bips, bip-0340/test-vectors.csv, with the
        // expected rejection reason in place of the TRUE/FALSE column.
        for (index, row) in include_str!("../../tests/data/bip340.tsv")
            .lines()
            .enumerate()
        {
            let fields: Vec<_> = row.split('\t').collect();
            let key = unhex(fields[0]).unwrap();
            let sig = unhex(fields[2]).unwrap();
            let msg: Vec<_> = fields[1]
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| unhex::<1>(core::str::from_utf8(pair).unwrap()).unwrap()[0])
                .collect();
            let expected = match fields[3] {
                "ok" => Ok(()),
                reason => Err(reason),
            };
            assert_eq!(
                verify(&key, &msg, &sig).map_err(|e| e.strip_prefix("invalid: ").unwrap()),
                expected,
                "vector {index}"
            );
        }
    }
}
