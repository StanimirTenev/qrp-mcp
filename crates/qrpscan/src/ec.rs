//! Elliptic-curve arithmetic for two of qrp-mcp's checks: `certificates.small_scalar_keys`
//! (a public point equal to k*G for k <= 256) and the ECDSA self-signature check
//! `cryptography` makes in `_self_signed`. `num-bigint`; scalar multiplication in Jacobian
//! coordinates (one inversion per product), the point addition affine.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::collections::HashMap;
use std::sync::OnceLock;

pub struct Curve {
    pub name: &'static str,
    pub p: BigUint,
    pub a: BigUint,
    pub b: BigUint,
    pub gx: BigUint,
    pub gy: BigUint,
    pub n: BigUint,
}

fn h(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).expect("hex constant")
}

/// The four curves of `certificates._CURVES` (SEC 2 v2.0), in its order, with b and the order.
pub fn curves() -> &'static [Curve] {
    static C: OnceLock<Vec<Curve>> = OnceLock::new();
    C.get_or_init(|| {
        let p521 = (BigUint::one() << 521u32) - BigUint::one();
        vec![
            Curve {
                name: "P-256",
                p: h("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
                a: h("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
                b: h("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
                gx: h("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
                gy: h("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
                n: h("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            },
            Curve {
                name: "P-384",
                p: h("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
                a: h("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc"),
                b: h("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
                gx: h("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
                gy: h("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
                n: h("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
            },
            Curve {
                name: "P-521",
                a: &p521 - BigUint::from(3u8),
                p: p521,
                b: h("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"),
                gx: h("c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"),
                gy: h("11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"),
                n: h("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"),
            },
            Curve {
                name: "secp256k1",
                p: h("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
                a: BigUint::zero(),
                b: BigUint::from(7u8),
                gx: h("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
                gy: h("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
                n: h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
            },
        ]
    })
}

pub fn curve(name: &str) -> Option<&'static Curve> {
    curves().iter().find(|c| c.name == name)
}

impl Curve {
    /// Bytes of a coordinate: `(p.bit_length() + 7) // 8`.
    pub fn size(&self) -> usize {
        (self.p.bits() as usize).div_ceil(8)
    }
    fn sub(&self, x: &BigUint, y: &BigUint) -> BigUint {
        ((x + &self.p) - (y % &self.p)) % &self.p
    }
    fn inv(&self, x: &BigUint) -> BigUint {
        x.modinv(&self.p).unwrap_or_default()
    }
    pub fn on_curve(&self, x: &BigUint, y: &BigUint) -> bool {
        if x >= &self.p || y >= &self.p {
            return false;
        }
        let lhs = (y * y) % &self.p;
        let rhs = (x * x * x + &self.a * x + &self.b) % &self.p;
        lhs == rhs
    }
    /// P + Q, with None the point at infinity.
    pub fn add(&self, pt: &Option<(BigUint, BigUint)>, q: &Option<(BigUint, BigUint)>) -> Option<(BigUint, BigUint)> {
        let (Some((x1, y1)), Some((x2, y2))) = (pt, q) else {
            return pt.clone().or_else(|| q.clone());
        };
        let slope = if x1 == x2 {
            if (y1 + y2) % &self.p == BigUint::zero() {
                return None;
            }
            (BigUint::from(3u8) * x1 * x1 + &self.a) * self.inv(&((BigUint::from(2u8) * y1) % &self.p)) % &self.p
        } else {
            self.sub(y2, y1) * self.inv(&self.sub(x2, x1)) % &self.p
        };
        let x3 = self.sub(&self.sub(&(&slope * &slope % &self.p), x1), x2);
        let y3 = self.sub(&(slope * self.sub(x1, &x3) % &self.p), y1);
        Some((x3, y3))
    }
    /// k * P by double-and-add, the same bits in the same order as the affine form, kept in
    /// Jacobian coordinates (x = X/Z^2, y = Y/Z^3) so there is one inversion at the end, not
    /// one per step. The same group law, so the same point (or None for the point at infinity).
    pub fn mul(&self, k: &BigUint, pt: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
        let p = &self.p;
        let base = (&pt.0 % p, &pt.1 % p);
        let mut acc: Option<(BigUint, BigUint, BigUint)> = None;
        for i in (0..k.bits()).rev() {
            acc = acc.and_then(|j| self.jdouble(&j));
            if k.bit(i) {
                acc = match acc {
                    None => Some((base.0.clone(), base.1.clone(), BigUint::one())),
                    Some(j) => self.jadd_affine(&j, &base),
                };
            }
        }
        let (x, y, z) = acc?;
        let zi = self.inv(&z);
        let zi2 = &zi * &zi % p;
        let zi3 = &zi2 * &zi % p;
        Some((x * zi2 % p, y * zi3 % p))
    }
    fn jdouble(&self, j: &(BigUint, BigUint, BigUint)) -> Option<(BigUint, BigUint, BigUint)> {
        let p = &self.p;
        let (x, y, z) = j;
        if y.is_zero() {
            return None;
        }
        let y2 = y * y % p;
        let s = (BigUint::from(4u8) * x % p) * &y2 % p;
        let z2 = z * z % p;
        let m = (BigUint::from(3u8) * (x * x % p) + &self.a * (&z2 * &z2 % p)) % p;
        let x3 = self.sub(&(&m * &m % p), &(BigUint::from(2u8) * &s % p));
        let y4 = &y2 * &y2 % p;
        let y3 = self.sub(&(&m * self.sub(&s, &x3) % p), &(BigUint::from(8u8) * y4 % p));
        let z3 = BigUint::from(2u8) * y % p * z % p;
        Some((x3, y3, z3))
    }
    fn jadd_affine(&self, j: &(BigUint, BigUint, BigUint), q: &(BigUint, BigUint)) -> Option<(BigUint, BigUint, BigUint)> {
        let p = &self.p;
        let (x1, y1, z1) = j;
        let z1s = z1 * z1 % p;
        let u2 = &q.0 * &z1s % p;
        let s2 = &q.1 * (&z1s * z1 % p) % p;
        if &u2 == x1 {
            if &s2 != y1 {
                return None;
            }
            return self.jdouble(j);
        }
        let h = self.sub(&u2, x1);
        let r = self.sub(&s2, y1);
        let h2 = &h * &h % p;
        let h3 = &h2 * &h % p;
        let u1h2 = x1 * &h2 % p;
        let x3 = self.sub(&self.sub(&(&r * &r % p), &h3), &(BigUint::from(2u8) * &u1h2 % p));
        let y3 = self.sub(&(&r * self.sub(&u1h2, &x3) % p), &(y1 * &h3 % p));
        let z3 = h * z1 % p;
        Some((x3, y3, z3))
    }
    /// The affine double-and-add (the form above is checked against it).
    #[cfg(test)]
    fn mul_affine(&self, k: &BigUint, pt: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
        let mut acc: Option<(BigUint, BigUint)> = None;
        let base = Some(pt.clone());
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if k.bit(i) {
                acc = self.add(&acc, &base);
            }
        }
        acc
    }
    /// ECDSA verification (SEC 1 4.1.4) of a digest.
    pub fn ecdsa_verify(&self, q: &(BigUint, BigUint), digest: &[u8], r: &BigUint, s: &BigUint) -> bool {
        if r.is_zero() || s.is_zero() || r >= &self.n || s >= &self.n {
            return false;
        }
        let mut e = BigUint::from_bytes_be(digest);
        let nbits = self.n.bits();
        let dbits = (digest.len() * 8) as u64;
        if dbits > nbits {
            e >>= (dbits - nbits) as usize;
        }
        let w = s.modinv(&self.n).unwrap_or_default();
        let u1 = (&e * &w) % &self.n;
        let u2 = (r * &w) % &self.n;
        let g = (self.gx.clone(), self.gy.clone());
        let pt = self.add(&self.mul(&u1, &g), &self.mul(&u2, q));
        match pt {
            Some((x, _)) => &(x % &self.n) == r,
            None => false,
        }
    }
}

/// `_small_multiples`: {k*G: k} for k = 1..256, built on first use per curve. The points are
/// those qrp-mcp's repeated addition of G gives; here they are summed in Jacobian coordinates
/// and taken back to affine with one inversion for all 256 (Montgomery's trick).
pub fn small_multiples(curve: &'static Curve) -> &'static HashMap<(BigUint, BigUint), u32> {
    static T: [OnceLock<HashMap<(BigUint, BigUint), u32>>; 4] = [const { OnceLock::new() }; 4];
    let i = curves().iter().position(|c| std::ptr::eq(c, curve)).unwrap();
    T[i].get_or_init(|| {
        let c = curve;
        let p = &c.p;
        let g = (c.gx.clone(), c.gy.clone());
        let mut points: Vec<(u32, (BigUint, BigUint, BigUint))> = vec![];
        let mut cur = Some((c.gx.clone(), c.gy.clone(), BigUint::one()));
        for k in 1..=SMALL_SCALAR_BOUND {
            if k > 1 {
                cur = cur.and_then(|j| c.jadd_affine(&j, &g));
            }
            if let Some(j) = &cur {
                points.push((k, j.clone()));
            }
        }
        // prefix[i] = z_0 * ... * z_(i-1); one inversion of the whole product.
        let mut prefix = vec![BigUint::one()];
        for (_, (_, _, z)) in &points {
            let last = prefix.last().unwrap();
            prefix.push(last * z % p);
        }
        let mut inv = c.inv(prefix.last().unwrap());
        let mut table = HashMap::new();
        for (idx, (k, (x, y, z))) in points.iter().enumerate().rev() {
            let zi = &inv * &prefix[idx] % p;
            inv = inv * z % p;
            let zi2 = &zi * &zi % p;
            let zi3 = &zi2 * &zi % p;
            table.insert((x * zi2 % p, y * zi3 % p), *k);
        }
        table
    })
}

pub const SMALL_SCALAR_BOUND: u32 = 256;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generators_on_their_curves_and_of_order_n() {
        for c in curves() {
            assert!(c.on_curve(&c.gx, &c.gy), "{}", c.name);
            let g = (c.gx.clone(), c.gy.clone());
            assert!(c.mul(&c.n, &g).is_none(), "{} order", c.name);
        }
    }
    #[test]
    fn small_multiples_agree_with_scalar_multiplication() {
        let c = curve("P-384").unwrap();
        let g = (c.gx.clone(), c.gy.clone());
        let four = c.mul(&BigUint::from(4u8), &g).unwrap();
        assert_eq!(small_multiples(c).get(&four), Some(&4));
        assert_eq!(small_multiples(c).len(), 256);
    }
    #[test]
    fn small_multiples_equal_repeated_affine_addition() {
        for c in curves() {
            let g = Some((c.gx.clone(), c.gy.clone()));
            let mut cur = g.clone();
            let mut want = HashMap::new();
            want.insert((c.gx.clone(), c.gy.clone()), 1u32);
            for k in 2..=SMALL_SCALAR_BOUND {
                cur = c.add(&cur, &g);
                want.insert(cur.clone().unwrap(), k);
            }
            assert_eq!(small_multiples(c), &want, "{}", c.name);
        }
    }
    #[test]
    fn jacobian_equals_affine() {
        for c in curves() {
            let g = (c.gx.clone(), c.gy.clone());
            let mut k = BigUint::from(0x9e3779b97f4a7c15u64);
            for step in 0..6u32 {
                k = (&k * &k + BigUint::from(step) + BigUint::one()) % &c.n;
                for kk in [k.clone(), BigUint::from(step), &c.n - BigUint::from(step), c.n.clone(), &c.n + BigUint::from(step)] {
                    assert_eq!(c.mul(&kk, &g), c.mul_affine(&kk, &g), "{} {}", c.name, kk);
                }
                let q = c.mul_affine(&BigUint::from(step + 2), &g).unwrap();
                assert_eq!(c.mul(&k, &q), c.mul_affine(&k, &q), "{} q", c.name);
            }
        }
    }
}
