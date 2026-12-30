namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using HpsPolynomial = Org.BouncyCastle.Pqc.Math.Ntru.HpsPolynomial;
using NtruParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruParameterSet;
using NtruhpsParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruhpsParameterSet;
using NtruhrssParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruhrssParameterSet;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/*
 * An OW-CPA secure deterministic public key encryption scheme (DPKE).
 *
 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification</a> section 1.11
 */
internal partial class Ntruowcpa {
	private readonly NtruParameterSet @params;

	private readonly NtruSampling sampling;

	public Ntruowcpa(NtruParameterSet @params) {
		this.@params = @params;
		this.sampling = new NtruSampling(@params);
	}

	/*
	 * Generate a DPKE key pair.
	 *
	 * @param seed a random byte array
	 * @return DPKE key pair
	 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification</a> section 1.11.1
	 */
	public virtual OwcpaKeyPair Keypair(byte[] seed) {
		byte[] publicKey;
		byte[] privateKey = new byte[this.@params.OwcpaSecretKeyBytes()];
		int n = this.@params.N();
		int q = this.@params.Q();
		int i;
		PolynomialPair pair;
		Polynomial x3;
		Polynomial x4;
		Polynomial x5;
		x3 = this.@params.CreatePolynomial();
		x4 = this.@params.CreatePolynomial();
		x5 = this.@params.CreatePolynomial();
		Polynomial f;
		Polynomial g;
		Polynomial invfMod3 = x3;
		Polynomial gf = x3;
		Polynomial invgf = x4;
		Polynomial tmp = x5;
		Polynomial invh = x3;
		Polynomial h = x3;
		pair = sampling.SampleFg(seed);
		f = pair.F();
		g = pair.G();
		invfMod3.S3Inv(f);
		f.S3ToBytes(privateKey, 0);
		invfMod3.S3ToBytes(privateKey, @params.PackTrinaryBytes());
		f.Z3ToZq();
		g.Z3ToZq();
		if (this.@params is NtruhrssParameterSet) {
			/* g = 3*(x-1)*g */
			for (i = n - 1; i > 0; i--) {
				g.coeffs[i] = (short)(3 * (g.coeffs[i - 1] - g.coeffs[i]));
			}
			g.coeffs[0] = (short)(-(3 * g.coeffs[0]));
		}
		else {
			for (i = 0; i < n; i++) {
				g.coeffs[i] = (short)(3 * g.coeffs[i]);
			}
		}
		gf.RqMul(g, f);
		invgf.RqInv(gf);
		tmp.RqMul(invgf, f);
		invh.SqMul(tmp, f);
		byte[] sqRes = invh.SqToBytes(privateKey.Length - 2 * this.@params.PackTrinaryBytes());
		JavaSystem.Arraycopy(sqRes, 0, privateKey, 2 * this.@params.PackTrinaryBytes(), sqRes.Length);
		tmp.RqMul(invgf, g);
		h.RqMul(tmp, g);
		publicKey = h.RqSumZeroToBytes(this.@params.OwcpaPublicKeyBytes());
		return new OwcpaKeyPair(publicKey, privateKey);
	}

	/*
	 * DPKE encryption.
	 *
	 * @param r
	 * @param m
	 * @param publicKey
	 * @return DPKE ciphertext
	 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification</a> section 1.11.3
	 */
	public virtual byte[] Encrypt(Polynomial r, Polynomial m, byte[] publicKey) {
		int i;
		Polynomial x1 = @params.CreatePolynomial();
		Polynomial x2 = @params.CreatePolynomial();
		Polynomial h = x1;
		Polynomial liftm = x1;
		Polynomial ct = x2;
		h.RqSumZeroFromBytes(publicKey);
		ct.RqMul(r, h);
		liftm.Lift(m);
		for (i = 0; i < @params.N(); i++) {
			ct.coeffs[i] += liftm.coeffs[i];
		}
		return ct.RqSumZeroToBytes(@params.NtruCiphertextBytes());
	}

	/*
	 * DPKE decryption.
	 *
	 * @param ciphertext
	 * @param privateKey
	 * @return an instance of {@link OWCPADecryptResult} containing {@code packed_rm} and fail flag
	 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification</a> section 1.11.4
	 */
	public virtual OwcpaDecryptResult Decrypt(byte[] ciphertext, byte[] privateKey) {
		byte[] sk = privateKey;
		byte[] rm = new byte[@params.OwcpaMsgBytes()];
		int i;
		int fail;
		Polynomial x1 = @params.CreatePolynomial();
		Polynomial x2 = @params.CreatePolynomial();
		Polynomial x3 = @params.CreatePolynomial();
		Polynomial x4 = @params.CreatePolynomial();
		Polynomial c = x1;
		Polynomial f = x2;
		Polynomial cf = x3;
		Polynomial mf = x2;
		Polynomial finv3 = x3;
		Polynomial m = x4;
		Polynomial liftm = x2;
		Polynomial invh = x3;
		Polynomial r = x4;
		Polynomial b = x1;
		c.RqSumZeroFromBytes(ciphertext);
		f.S3FromBytes(sk);
		f.Z3ToZq();
		cf.RqMul(c, f);
		mf.RqToS3(cf);
		finv3.S3FromBytes(Arrays.CopyOfRange(sk, @params.PackTrinaryBytes(), sk.Length));
		m.S3Mul(mf, finv3);
		m.S3ToBytes(rm, @params.PackTrinaryBytes());
		fail = 0;
		/* Check that the unused bits of the last byte of the ciphertext are zero */
		fail |= CheckCiphertext(ciphertext);
		/* For the IND-CCA2 KEM we must ensure that c = Enc(h, (r,m)).             */
		/* We can avoid re-computing r*h + Lift(m) as long as we check that        */
		/* r (defined as b/h mod (q, Phi_n)) and m are in the message space.       */
		/* (m can take any value in S3 in NTRU_HRSS) */
		if (@params is NtruhpsParameterSet) {
			fail |= CheckM((HpsPolynomial)m);
		}
		/* b = c - Lift(m) mod (q, x^n - 1) */
		liftm.Lift(m);
		for (i = 0; i < @params.N(); i++) {
			b.coeffs[i] = (short)(c.coeffs[i] - liftm.coeffs[i]);
		}
		/* r = b / h mod (q, Phi_n) */
		invh.SqFromBytes(Arrays.CopyOfRange(sk, 2 * @params.PackTrinaryBytes(), sk.Length));
		r.SqMul(b, invh);
		/* NOTE: Our definition of r as b/h mod (q, Phi_n) follows Figure 4 of     */
		/*   [Sch18] https://eprint.iacr.org/2018/1174/20181203:032458.            */
		/* This differs from Figure 10 of Saito--Xagawa--Yamakawa                  */
		/*   [SXY17] https://eprint.iacr.org/2017/1005/20180516:055500             */
		/* where r gets a final reduction modulo p.                                */
		/* We need this change to use Proposition 1 of [Sch18].                    */
		/* Proposition 1 of [Sch18] shows that re-encryption with (r,m) yields c.  */
		/* if and only if fail==0 after the following call to owcpa_check_r        */
		/* The procedure given in Fig. 8 of [Sch18] can be skipped because we have */
		/* c(1) = 0 due to the use of poly_Rq_sum_zero_{to,from}bytes.             */
		fail |= CheckR(r);
		r.TrinaryZqToZ3();
		r.S3ToBytes(rm, 0);
		return new OwcpaDecryptResult(rm, fail);
	}

	private int CheckCiphertext(byte[] ciphertext) {
		/* A ciphertext is log2(q)*(n-1) bits packed into bytes.  */
		/* Check that any unused bits of the final byte are zero. */
		short t;
		t = (sbyte)ciphertext[@params.NtruCiphertextBytes() - 1];
		t = unchecked((short)(t & (0xff << (8 - (7 & (@params.LogQ() * @params.PackDegree()))))));
		/* We have 0 <= t < 256 */
		/* Return 0 on success (t=0), 1 on failure */
		return 1 & ((~t + 1) >>> 15);
	}

	private int CheckR(Polynomial r) {
		/* A valid r has coefficients in {0,1,q-1} and has r[N-1] = 0 */
		/* Note: We may assume that 0 <= r[i] <= q-1 for all i        */
		int i;
		int t = 0;
		// unsigned
		short c;
		// unsigned
		for (i = 0; i < @params.N() - 1; i++) {
			c = r.coeffs[i];
			t |= (c + 1) & (@params.Q() - 4);
			/* 0 iff c is in {-1,0,1,2} */
			t |= (c + 2) & 4;
			/* 1 if c = 2, 0 if c is in {-1,0,1} */
		}
		t |= r.coeffs[@params.N() - 1];
		/* Coefficient n-1 must be zero */
		/* We have 0 <= t < 2^16. */
		/* Return 0 on success (t=0), 1 on failure */
		return (1 & ((~t + 1) >>> 31));
	}

	/*
	 * Check that m is in message space, i.e.
	 * (1)  |{i : m[i] = 1}| = |{i : m[i] = 2}|, and
	 * (2)  |{i : m[i] != 0}| = NTRU_WEIGHT.
	 * Note: We may assume that m has coefficients in {0,1,2}.
	 *
	 * @param m
	 * @return 0 on success (t=0), 1 on failure
	 */
	private int CheckM(HpsPolynomial m) {
		int i;
		int t = 0;
		// unsigned
		short ps = 0;
		// unsigned
		short ms = 0;
		// unsigned
		for (i = 0; i < @params.N() - 1; i++) {
			ps = unchecked((short)(ps + (m.coeffs[i] & 1)));
			ms = unchecked((short)(ms + (m.coeffs[i] & 2)));
		}
		t |= ps ^ (ms >>> 1);
		t |= ms ^ ((NtruhpsParameterSet)@params).Weight();
		/* We have 0 <= t < 2^16. */
		/* Return 0 on success (t=0), 1 on failure */
		return (1 & ((~t + 1) >>> 31));
	}
}
