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

/// The Brainpool r1 curves (RFC 5639; the constants as `openssl ecparam -param_enc explicit`
/// prints them), for checking points and self-signatures as `cryptography` does. Not in
/// `curves()`: `small_scalar_keys` reads only `_CURVES`' four.
pub fn brainpool() -> &'static [Curve] {
    static C: OnceLock<Vec<Curve>> = OnceLock::new();
    C.get_or_init(|| {
        vec![
            Curve {
                name: "brainpoolP256r1",
                p: h("a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377"),
                a: h("7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9"),
                b: h("26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6"),
                gx: h("8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262"),
                gy: h("547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997"),
                n: h("a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7"),
            },
            Curve {
                name: "brainpoolP384r1",
                p: h("8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53"),
                a: h("7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826"),
                b: h("04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11"),
                gx: h("1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e"),
                gy: h("8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315"),
                n: h("8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565"),
            },
            Curve {
                name: "brainpoolP512r1",
                p: h("aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3"),
                a: h("7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca"),
                b: h("3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723"),
                gx: h("81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822"),
                gy: h("7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892"),
                n: h("aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069"),
            },
        ]
    })
}

/// P-192 and P-224 (SEC 2 v2.0; the constants as `openssl ecparam -param_enc explicit` prints
/// them), which `cryptography` checks too (row 1024). Not in `curves()`, as above.
pub fn short_curves() -> &'static [Curve] {
    static C: OnceLock<Vec<Curve>> = OnceLock::new();
    C.get_or_init(|| {
        vec![
            Curve {
                name: "secp192r1",
                p: h("fffffffffffffffffffffffffffffffeffffffffffffffff"),
                a: h("fffffffffffffffffffffffffffffffefffffffffffffffc"),
                b: h("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1"),
                gx: h("188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012"),
                gy: h("07192b95ffc8da78631011ed6b24cdd573f977a11e794811"),
                n: h("ffffffffffffffffffffffff99def836146bc9b1b4d22831"),
            },
            Curve {
                name: "secp224r1",
                p: h("ffffffffffffffffffffffffffffffff000000000000000000000001"),
                a: h("fffffffffffffffffffffffffffffffefffffffffffffffffffffffe"),
                b: h("b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4"),
                gx: h("b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21"),
                gy: h("bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34"),
                n: h("ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d"),
            },
        ]
    })
}

/// A curve of `curves()`, `brainpool()` or `short_curves()` by name.
pub fn any_curve(name: &str) -> Option<&'static Curve> {
    curves().iter().chain(brainpool()).chain(short_curves()).find(|c| c.name == name)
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
    fn brainpool_generators_on_their_curves_and_of_order_n() {
        for c in brainpool() {
            assert!(c.on_curve(&c.gx, &c.gy), "{}", c.name);
            let g = (c.gx.clone(), c.gy.clone());
            assert!(c.mul(&c.n, &g).is_none(), "{} order", c.name);
            assert!(c.mul(&(&c.n - BigUint::one()), &g).is_some(), "{} n-1", c.name);
            // p = 3 mod 4, which the compressed-point square root in pki.rs relies on.
            assert_eq!(&c.p % BigUint::from(4u8), BigUint::from(3u8), "{} p mod 4", c.name);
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
