namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class Poly {
	private const int DilithiumN = MLDsaEngine.DilithiumN;

	private readonly int m_polyUniformNBlocks;

	private int[] m_coeffs;

	private readonly MLDsaEngine m_engine;

	private readonly Symmetric m_symmetric;

	public Poly(MLDsaEngine engine) {
		this.m_coeffs = new int[DilithiumN];
		this.m_engine = engine;
		this.m_symmetric = engine.Symmetric;
		this.m_polyUniformNBlocks = (768 + m_symmetric.stream128BlockBytes - 1) / m_symmetric.stream128BlockBytes;
	}

	internal virtual void CopyTo(Poly z) {
		JavaSystem.Arraycopy(m_coeffs, 0, z.m_coeffs, 0, DilithiumN);
	}

	internal virtual void Clear() {
		Arrays.Clear(m_coeffs);
	}

	public virtual int GetCoeffIndex(int i) {
		return this.m_coeffs[i];
	}

	public virtual int[] GetCoeffs() {
		return this.m_coeffs;
	}

	public virtual void SetCoeffIndex(int i, int val) {
		this.m_coeffs[i] = val;
	}

	public virtual void SetCoeffs(int[] coeffs) {
		this.m_coeffs = coeffs;
	}

	public virtual void UniformBlocks(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		int i;
		int ctr;
		int off;
		int buflen = m_polyUniformNBlocks * m_symmetric.stream128BlockBytes;
		byte[] buf = new byte[buflen + 2];
		m_symmetric.Stream128init(seed, nonce_);
		m_symmetric.Stream128squeezeBlocks(buf, 0, buflen);
		ctr = RejectUniform(this, 0, DilithiumN, buf, buflen);
		// ctr can be less than N
		while (ctr < DilithiumN) {
			off = buflen % 3;
			for (i = 0; i < off; ++i) {
				buf[i] = buf[buflen - off + i];
			}
			m_symmetric.Stream128squeezeBlocks(buf, off, m_symmetric.stream128BlockBytes);
			buflen = m_symmetric.stream128BlockBytes + off;
			ctr += RejectUniform(this, ctr, DilithiumN - ctr, buf, buflen);
		}
	}

	private static int RejectUniform(Poly outputPoly, int coeffOff, int len, byte[] inpBuf, int buflen) {
		int[] outCoeffs = outputPoly.m_coeffs;
		int ctr = 0;
		int pos = 0;
		int t;
		while (ctr < len && pos + 3 <= buflen) {
			t = (inpBuf[pos++] & 0xFF);
			t |= (inpBuf[pos++] & 0xFF) << 8;
			t |= (inpBuf[pos++] & 0xFF) << 16;
			t &= 0x7FFFFF;
			if (t < MLDsaEngine.DilithiumQ) {
				outCoeffs[coeffOff + ctr] = t;
				ctr++;
			}
		}
		return ctr;
	}

	public virtual void UniformEta(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		int ctr;
		int polyUniformEtaNBlocks;
		int eta = m_engine.GetDilithiumEta();
		if (m_engine.GetDilithiumEta() == 2) {
			polyUniformEtaNBlocks = ((136 + m_symmetric.stream256BlockBytes - 1) / m_symmetric.stream256BlockBytes);
			// TODO: change with class
		}
		else if (m_engine.GetDilithiumEta() == 4) {
			polyUniformEtaNBlocks = ((227 + m_symmetric.stream256BlockBytes - 1) / m_symmetric.stream256BlockBytes);
			// TODO: change with class
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Eta!");
		}
		int buflen = polyUniformEtaNBlocks * m_symmetric.stream256BlockBytes;
		byte[] buf = new byte[buflen];
		m_symmetric.Stream256init(seed, nonce_);
		m_symmetric.Stream256squeezeBlocks(buf, 0, buflen);
		ctr = RejectEta(this, 0, DilithiumN, buf, buflen, eta);
		while (ctr < MLDsaEngine.DilithiumN) {
			m_symmetric.Stream256squeezeBlocks(buf, 0, m_symmetric.stream256BlockBytes);
			ctr += RejectEta(this, ctr, DilithiumN - ctr, buf, m_symmetric.stream256BlockBytes, eta);
		}
		Arrays.Clear(buf);
	}

	// Constant-time note: rejection sampling of the secret s1/s2. Each nibble is written to the next
	// free slot and the slot is only taken (ctr advances) if the nibble is accepted, so no nibble's
	// acceptance is branched on directly; a rejected nibble left in slot coeffOff + ctr (ctr < len) is
	// overwritten by the next one. The ctr < len checks, here and in the loop condition, and the number
	// of bytes/SHAKE blocks consumed still depend on how many nibbles were accepted, so the reject COUNT
	// can leak through timing — never which nibbles were rejected or an accepted coefficient value.
	// Matches reference rej_eta; accepted by FIPS 204's side-channel model. See MLDSAEngine class javadoc.
	private static int RejectEta(Poly outputPoly, int coeffOff, int len, byte[] buf, int buflen, int eta) {
		int[] outCoeffs = outputPoly.m_coeffs;
		int ctr = 0;
		int pos = 0;
		int t0;
		int t1;
		while (ctr < len && pos < buflen) {
			t0 = (buf[pos] & 0xFF) & 0x0F;
			t1 = (buf[pos++] & 0xFF) >> 4;
			// (t - b) >>> 31 is 1 if t < b and 0 otherwise, as 0 <= t < 16
			if (eta == 2) {
				// t - (205 * t >> 10) * 5 is t mod 5 for 0 <= t < 16
				outCoeffs[coeffOff + ctr] = 2 - (t0 - (205 * t0 >> 10) * 5);
				ctr += (t0 - 15) >>> 31;
				if (ctr < len) {
					outCoeffs[coeffOff + ctr] = 2 - (t1 - (205 * t1 >> 10) * 5);
					ctr += (t1 - 15) >>> 31;
				}
			}
			else if (eta == 4) {
				outCoeffs[coeffOff + ctr] = 4 - t0;
				ctr += (t0 - 9) >>> 31;
				if (ctr < len) {
					outCoeffs[coeffOff + ctr] = 4 - t1;
					ctr += (t1 - 9) >>> 31;
				}
			}
		}
		return ctr;
	}

	public virtual void PolyNtt() {
		MergedLayerNtt.Ntt(this.m_coeffs);
	}

	public virtual void PointwiseMontgomery(Poly v, Poly w) {
		int[] thisCoeffs = this.m_coeffs;
		int[] vCoeffs = v.m_coeffs;
		int[] wCoeffs = w.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			thisCoeffs[i] = global::Org.BouncyCastle.Crypto.Signers.MLDsa.Reduce.MontgomeryReduce((long)vCoeffs[i] * (long)wCoeffs[i]);
		}
	}

	/// <summary>
	/// this = (u . v) * 2^-32 mod q, coefficient by coefficient in the NTT domain. The products are
	/// summed exactly and each coefficient is reduced once: u is a row of A (0 &lt;= u &lt; q) and v the
	/// NTT of a short vector (|v| &lt; 9q), so a sum over L &lt;= 7 terms is below 63 * q^2 &lt; 4.5 * 10^15
	/// in absolute value, inside the 2^31 * q (about 1.8 * 10^16) that montgomeryReduce maps into (-q, q).
	/// </summary>
	public virtual void PointwiseAccountMontgomery(PolyVec u, PolyVec v) {
		int L = m_engine.GetDilithiumL();
		long[] acc = new long[DilithiumN];
		for (int i = 0; i < L; ++i) {
			int[] ui = u.GetVectorIndex(i).m_coeffs;
			int[] vi = v.GetVectorIndex(i).m_coeffs;
			for (int k = 0; k < DilithiumN; ++k) {
				acc[k] += (long)ui[k] * (long)vi[k];
			}
		}
		int[] thisCoeffs = this.m_coeffs;
		for (int k = 0; k < DilithiumN; ++k) {
			thisCoeffs[k] = global::Org.BouncyCastle.Crypto.Signers.MLDsa.Reduce.MontgomeryReduce(acc[k]);
		}
		Arrays.Fill((ulong[])(object)(acc), unchecked((ulong)(0L)));
	}

	public virtual void AddPoly(Poly a) {
		int[] thisCoeffs = this.m_coeffs;
		int[] aCoeffs = a.m_coeffs;
		for (int i = 0; i < DilithiumN; i++) {
			thisCoeffs[i] += aCoeffs[i];
		}
	}

	public virtual void Reduce() {
		int[] thisCoeffs = this.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			thisCoeffs[i] = global::Org.BouncyCastle.Crypto.Signers.MLDsa.Reduce.Reduce32(thisCoeffs[i]);
		}
	}

	/// <summary>
	/// The inverse NTT, to the Montgomery domain. Every coefficient must be within 2^23 of 0 (see
	/// <c>MergedLayerNtt.invNttToMont(int[])</c>).
	/// </summary>
	public virtual void InvNttToMont() {
		MergedLayerNtt.InvNttToMont(this.m_coeffs);
	}

	public virtual void ConditionalAddQ() {
		int[] thisCoeffs = this.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			thisCoeffs[i] = global::Org.BouncyCastle.Crypto.Signers.MLDsa.Reduce.ConditionalAddQ(thisCoeffs[i]);
		}
	}

	public virtual void Power2Round(Poly a) {
		Rounding.Power2RoundAll(this.m_coeffs, a.m_coeffs);
	}

	public virtual byte[] PolyT1Pack() {
		byte[] @out = new byte[MLDsaEngine.DilithiumPolyT1PackedBytes];
		for (int i = 0; i < DilithiumN / 4; ++i) {
			@out[5 * i + 0] = (byte)(this.m_coeffs[4 * i + 0] >> 0);
			@out[5 * i + 1] = (byte)((this.m_coeffs[4 * i + 0] >> 8) | (this.m_coeffs[4 * i + 1] << 2));
			@out[5 * i + 2] = (byte)((this.m_coeffs[4 * i + 1] >> 6) | (this.m_coeffs[4 * i + 2] << 4));
			@out[5 * i + 3] = (byte)((this.m_coeffs[4 * i + 2] >> 4) | (this.m_coeffs[4 * i + 3] << 6));
			@out[5 * i + 4] = (byte)(this.m_coeffs[4 * i + 3] >> 2);
		}
		return @out;
	}

	public virtual void PolyT1Unpack(byte[] a) {
		int[] c = this.m_coeffs;
		for (int i = 0; i < DilithiumN / 4; ++i) {
			c[4 * i + 0] = (((a[5 * i + 0] & 0xFF) >> 0) | ((a[5 * i + 1] & 0xFF) << 8)) & 0x3FF;
			c[4 * i + 1] = (((a[5 * i + 1] & 0xFF) >> 2) | ((a[5 * i + 2] & 0xFF) << 6)) & 0x3FF;
			c[4 * i + 2] = (((a[5 * i + 2] & 0xFF) >> 4) | ((a[5 * i + 3] & 0xFF) << 4)) & 0x3FF;
			c[4 * i + 3] = (((a[5 * i + 3] & 0xFF) >> 6) | ((a[5 * i + 4] & 0xFF) << 2)) & 0x3FF;
		}
	}

	public virtual byte[] PolyEtaPack(byte[] @out, int outOff) {
		int[] c = this.m_coeffs;
		int eta = m_engine.GetDilithiumEta();
		byte[] t = new byte[8];
		if (eta == 2) {
			for (int i = 0; i < DilithiumN / 8; ++i) {
				t[0] = (byte)(eta - c[8 * i + 0]);
				t[1] = (byte)(eta - c[8 * i + 1]);
				t[2] = (byte)(eta - c[8 * i + 2]);
				t[3] = (byte)(eta - c[8 * i + 3]);
				t[4] = (byte)(eta - c[8 * i + 4]);
				t[5] = (byte)(eta - c[8 * i + 5]);
				t[6] = (byte)(eta - c[8 * i + 6]);
				t[7] = (byte)(eta - c[8 * i + 7]);
				@out[outOff + 3 * i + 0] = (byte)(((sbyte)t[0] >> 0) | ((sbyte)t[1] << 3) | ((sbyte)t[2] << 6));
				@out[outOff + 3 * i + 1] = (byte)(((sbyte)t[2] >> 2) | ((sbyte)t[3] << 1) | ((sbyte)t[4] << 4) | ((sbyte)t[5] << 7));
				@out[outOff + 3 * i + 2] = (byte)(((sbyte)t[5] >> 1) | ((sbyte)t[6] << 2) | ((sbyte)t[7] << 5));
			}
		}
		else if (eta == 4) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				t[0] = (byte)(eta - c[2 * i + 0]);
				t[1] = (byte)(eta - c[2 * i + 1]);
				@out[outOff + i] = (byte)((sbyte)t[0] | (sbyte)t[1] << 4);
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Eta needs to be 2 or 4!");
		}
		return @out;
	}

	public virtual void PolyEtaUnpack(byte[] a, int aOff) {
		int[] c = this.m_coeffs;
		int eta = m_engine.GetDilithiumEta();
		if (eta == 2) {
			for (int i = 0; i < DilithiumN / 8; ++i) {
				int @base = aOff + 3 * i;
				c[8 * i + 0] = (((a[@base + 0] & 0xFF) >> 0)) & 7;
				c[8 * i + 1] = (((a[@base + 0] & 0xFF) >> 3)) & 7;
				c[8 * i + 2] = ((a[@base + 0] & 0xFF) >> 6) | ((a[@base + 1] & 0xFF) << 2) & 7;
				c[8 * i + 3] = (((a[@base + 1] & 0xFF) >> 1)) & 7;
				c[8 * i + 4] = (((a[@base + 1] & 0xFF) >> 4)) & 7;
				c[8 * i + 5] = ((a[@base + 1] & 0xFF) >> 7) | ((a[@base + 2] & 0xFF) << 1) & 7;
				c[8 * i + 6] = (((a[@base + 2] & 0xFF) >> 2)) & 7;
				c[8 * i + 7] = (((a[@base + 2] & 0xFF) >> 5)) & 7;
				c[8 * i + 0] = eta - c[8 * i + 0];
				c[8 * i + 1] = eta - c[8 * i + 1];
				c[8 * i + 2] = eta - c[8 * i + 2];
				c[8 * i + 3] = eta - c[8 * i + 3];
				c[8 * i + 4] = eta - c[8 * i + 4];
				c[8 * i + 5] = eta - c[8 * i + 5];
				c[8 * i + 6] = eta - c[8 * i + 6];
				c[8 * i + 7] = eta - c[8 * i + 7];
			}
		}
		else if (eta == 4) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				c[2 * i + 0] = a[aOff + i] & 0x0F;
				c[2 * i + 1] = (a[aOff + i] & 0xFF) >> 4;
				c[2 * i + 0] = eta - c[2 * i + 0];
				c[2 * i + 1] = eta - c[2 * i + 1];
			}
		}
	}

	public virtual byte[] PolyT0Pack(byte[] @out, int outOff) {
		int[] c = this.m_coeffs;
		int[] t = new int[8];
		for (int i = 0; i < DilithiumN / 8; ++i) {
			t[0] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 0];
			t[1] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 1];
			t[2] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 2];
			t[3] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 3];
			t[4] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 4];
			t[5] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 5];
			t[6] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 6];
			t[7] = (1 << (MLDsaEngine.DilithiumD - 1)) - c[8 * i + 7];
			int @base = outOff + 13 * i;
			@out[@base + 0] = (byte)t[0];
			@out[@base + 1] = (byte)(t[0] >> 8);
			@out[@base + 1] = (byte)((sbyte)@out[@base + 1] | (sbyte)((byte)(t[1] << 5)));
			@out[@base + 2] = (byte)(t[1] >> 3);
			@out[@base + 3] = (byte)(t[1] >> 11);
			@out[@base + 3] = (byte)((sbyte)@out[@base + 3] | (sbyte)((byte)(t[2] << 2)));
			@out[@base + 4] = (byte)(t[2] >> 6);
			@out[@base + 4] = (byte)((sbyte)@out[@base + 4] | (sbyte)((byte)(t[3] << 7)));
			@out[@base + 5] = (byte)(t[3] >> 1);
			@out[@base + 6] = (byte)(t[3] >> 9);
			@out[@base + 6] = (byte)((sbyte)@out[@base + 6] | (sbyte)((byte)(t[4] << 4)));
			@out[@base + 7] = (byte)(t[4] >> 4);
			@out[@base + 8] = (byte)(t[4] >> 12);
			@out[@base + 8] = (byte)((sbyte)@out[@base + 8] | (sbyte)((byte)(t[5] << 1)));
			@out[@base + 9] = (byte)(t[5] >> 7);
			@out[@base + 9] = (byte)((sbyte)@out[@base + 9] | (sbyte)((byte)(t[6] << 6)));
			@out[@base + 10] = (byte)(t[6] >> 2);
			@out[@base + 11] = (byte)(t[6] >> 10);
			@out[@base + 11] = (byte)((sbyte)@out[@base + 11] | (sbyte)((byte)(t[7] << 3)));
			@out[@base + 12] = (byte)(t[7] >> 5);
		}
		return @out;
	}

	public virtual void PolyT0Unpack(byte[] a, int aOff) {
		int[] c = this.m_coeffs;
		int bias = 1 << (MLDsaEngine.DilithiumD - 1);
		for (int i = 0; i < DilithiumN / 8; ++i) {
			int @base = aOff + 13 * i;
			c[8 * i + 0] = ((a[@base + 0] & 0xFF) | ((a[@base + 1] & 0xFF) << 8)) & 0x1FFF;
			c[8 * i + 1] = ((((a[@base + 1] & 0xFF) >> 5) | ((a[@base + 2] & 0xFF) << 3)) | ((a[@base + 3] & 0xFF) << 11)) & 0x1FFF;
			c[8 * i + 2] = ((((a[@base + 3] & 0xFF) >> 2) | ((a[@base + 4] & 0xFF) << 6))) & 0x1FFF;
			c[8 * i + 3] = ((((a[@base + 4] & 0xFF) >> 7) | ((a[@base + 5] & 0xFF) << 1)) | ((a[@base + 6] & 0xFF) << 9)) & 0x1FFF;
			c[8 * i + 4] = ((((a[@base + 6] & 0xFF) >> 4) | ((a[@base + 7] & 0xFF) << 4)) | ((a[@base + 8] & 0xFF) << 12)) & 0x1FFF;
			c[8 * i + 5] = ((((a[@base + 8] & 0xFF) >> 1) | ((a[@base + 9] & 0xFF) << 7))) & 0x1FFF;
			c[8 * i + 6] = ((((a[@base + 9] & 0xFF) >> 6) | ((a[@base + 10] & 0xFF) << 2)) | ((a[@base + 11] & 0xFF) << 10)) & 0x1FFF;
			c[8 * i + 7] = (((a[@base + 11] & 0xFF) >> 3 | ((a[@base + 12] & 0xFF) << 5))) & 0x1FFF;
			c[8 * i + 0] = bias - c[8 * i + 0];
			c[8 * i + 1] = bias - c[8 * i + 1];
			c[8 * i + 2] = bias - c[8 * i + 2];
			c[8 * i + 3] = bias - c[8 * i + 3];
			c[8 * i + 4] = bias - c[8 * i + 4];
			c[8 * i + 5] = bias - c[8 * i + 5];
			c[8 * i + 6] = bias - c[8 * i + 6];
			c[8 * i + 7] = bias - c[8 * i + 7];
		}
	}

	public virtual void UniformGamma1(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		byte[] buf = new byte[m_engine.GetPolyUniformGamma1NBlocks() * m_symmetric.stream256BlockBytes];
		m_symmetric.Stream256init(seed, nonce_);
		m_symmetric.Stream256squeezeBlocks(buf, 0, m_engine.GetPolyUniformGamma1NBlocks() * m_symmetric.stream256BlockBytes);
		// todo this is final
		this.UnpackZ(buf);
		Arrays.Clear(buf);
	}

	private void UnpackZ(byte[] a) {
		int[] c = this.m_coeffs;
		int gamma1 = m_engine.GetDilithiumGamma1();
		if (gamma1 == (1 << 17)) {
			for (int i = 0; i < DilithiumN / 4; ++i) {
				c[4 * i + 0] = ((((a[9 * i + 0] & 0xFF)) | ((a[9 * i + 1] & 0xFF) << 8)) | ((a[9 * i + 2] & 0xFF) << 16)) & 0x3FFFF;
				c[4 * i + 1] = ((((a[9 * i + 2] & 0xFF) >> 2) | ((a[9 * i + 3] & 0xFF) << 6)) | ((a[9 * i + 4] & 0xFF) << 14)) & 0x3FFFF;
				c[4 * i + 2] = ((((a[9 * i + 4] & 0xFF) >> 4) | ((a[9 * i + 5] & 0xFF) << 4)) | ((a[9 * i + 6] & 0xFF) << 12)) & 0x3FFFF;
				c[4 * i + 3] = ((((a[9 * i + 6] & 0xFF) >> 6) | ((a[9 * i + 7] & 0xFF) << 2)) | ((a[9 * i + 8] & 0xFF) << 10)) & 0x3FFFF;
				c[4 * i + 0] = gamma1 - c[4 * i + 0];
				c[4 * i + 1] = gamma1 - c[4 * i + 1];
				c[4 * i + 2] = gamma1 - c[4 * i + 2];
				c[4 * i + 3] = gamma1 - c[4 * i + 3];
			}
		}
		else if (gamma1 == (1 << 19)) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				c[2 * i + 0] = ((((a[5 * i + 0] & 0xFF)) | ((a[5 * i + 1] & 0xFF) << 8)) | ((a[5 * i + 2] & 0xFF) << 16)) & 0xFFFFF;
				c[2 * i + 1] = ((((a[5 * i + 2] & 0xFF) >> 4) | ((a[5 * i + 3] & 0xFF) << 4)) | ((a[5 * i + 4] & 0xFF) << 12)) & 0xFFFFF;
				c[2 * i + 0] = gamma1 - c[2 * i + 0];
				c[2 * i + 1] = gamma1 - c[2 * i + 1];
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithiumn Gamma1!");
		}
	}

	public virtual void Decompose(Poly a) {
		int[] thisCoeffs = this.m_coeffs;
		int[] aCoeffs = a.m_coeffs;
		int gamma2 = m_engine.GetDilithiumGamma2();
		for (int i = 0; i < DilithiumN; ++i) {
			long packed = Rounding.Decompose(thisCoeffs[i], gamma2);
			aCoeffs[i] = (int)(packed >> 32);
			thisCoeffs[i] = (int)packed;
		}
	}

	internal virtual void PackW1(byte[] r, int rOff) {
		int[] c = this.m_coeffs;
		int gamma2 = m_engine.GetDilithiumGamma2();
		if (gamma2 == (MLDsaEngine.DilithiumQ - 1) / 88) {
			for (int i = 0; i < DilithiumN / 4; ++i) {
				r[rOff + 3 * i + 0] = (byte)((sbyte)((byte)c[4 * i + 0]) | (c[4 * i + 1] << 6));
				r[rOff + 3 * i + 1] = (byte)((sbyte)((byte)(c[4 * i + 1] >> 2)) | (c[4 * i + 2] << 4));
				r[rOff + 3 * i + 2] = (byte)((sbyte)((byte)(c[4 * i + 2] >> 4)) | (c[4 * i + 3] << 2));
			}
		}
		else if (gamma2 == (MLDsaEngine.DilithiumQ - 1) / 32) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				r[rOff + i] = (byte)(c[2 * i + 0] | (c[2 * i + 1] << 4));
			}
		}
	}

	// Constant-time note: SampleInBall. The do/while rejection and the c[b] read/write index on
	// a value b derived from the seed — but the seed here is the public commitment hash c~ (part of
	// the signature, recomputed by the verifier), so no secret is involved. The sign assignment is
	// branchless (1 - 2*(signs&1)). Matches reference poly_challenge.
	public virtual void Challenge(byte[] seed, int seedOff, int seedLen) {
		int[] c = this.m_coeffs;
		int b = 0;
		int pos;
		long signs;
		byte[] buf = new byte[m_symmetric.stream256BlockBytes];
		ShakeDigest shake256Digest = new ShakeDigest(256, CryptoServicePurpose.Internal);
		shake256Digest.BlockUpdate(seed, seedOff, seedLen);
		shake256Digest.Output(buf, 0, m_symmetric.stream256BlockBytes);
		signs = 0L;
		for (int i = 0; i < 8; ++i) {
			signs |= (long)(buf[i] & 0xFF) << 8 * i;
		}
		pos = 8;
		for (int i = 0; i < DilithiumN; ++i) {
			c[i] = 0;
		}
		for (int i = DilithiumN - m_engine.GetDilithiumTau(); i < DilithiumN; ++i) {
			do {
				if (pos >= m_symmetric.stream256BlockBytes) {
					shake256Digest.Output(buf, 0, m_symmetric.stream256BlockBytes);
					pos = 0;
				}
				b = (buf[pos++] & 0xFF);
			} while (b > i);
			c[i] = c[b];
			c[b] = (int)(1 - 2 * (signs & 1));
			signs = signs >> 1;
		}
	}

	public virtual bool CheckNorm(int B) {
		if (B > (MLDsaEngine.DilithiumQ - 1) / 8) {
			return true;
		}
		int[] c = this.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			// Constant-time: abs(ci) is computed branchlessly so a secret coefficient's
			// sign never leaks (FIPS 204 / poly_chknorm). The >= B test below may branch —
			// it only reveals the rejection event, which the abort loop leaks anyway — but
			// the abs above must stay branchless. Do not replace with a ternary or Math.abs.
			int ci = c[i];
			int t = ci >> 31;
			t = ci - (t & 2 * ci);
			if (t >= B) {
				return true;
			}
		}
		return false;
	}

	public virtual void Subtract(Poly inpPoly) {
		int[] thisCoeffs = this.m_coeffs;
		int[] inCoeffs = inpPoly.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			thisCoeffs[i] -= inCoeffs[i];
		}
	}

	public virtual int PolyMakeHint(Poly a0, Poly a1) {
		int[] thisCoeffs = this.m_coeffs;
		int[] a0Coeffs = a0.m_coeffs;
		int[] a1Coeffs = a1.m_coeffs;
		int s = 0;
		for (int i = 0; i < DilithiumN; ++i) {
			int h = Rounding.MakeHint(a0Coeffs[i], a1Coeffs[i], m_engine);
			thisCoeffs[i] = h;
			s += h;
		}
		return s;
	}

	public virtual void PolyUseHint(Poly a, Poly h) {
		int[] thisCoeffs = this.m_coeffs;
		int[] aCoeffs = a.m_coeffs;
		int[] hCoeffs = h.m_coeffs;
		int gamma2 = m_engine.GetDilithiumGamma2();
		for (int i = 0; i < DilithiumN; ++i) {
			thisCoeffs[i] = Rounding.UseHint(aCoeffs[i], hCoeffs[i], gamma2);
		}
	}

	public virtual void ZPack(byte[] z, int zOff) {
		int[] c = this.m_coeffs;
		int gamma1 = m_engine.GetDilithiumGamma1();
		if (gamma1 == (1 << 17)) {
			for (int i = 0; i < DilithiumN / 4; ++i) {
				int t0 = gamma1 - c[4 * i + 0];
				int t1 = gamma1 - c[4 * i + 1];
				int t2 = gamma1 - c[4 * i + 2];
				int t3 = gamma1 - c[4 * i + 3];
				z[zOff + 9 * i + 0] = (byte)t0;
				z[zOff + 9 * i + 1] = (byte)(t0 >> 8);
				z[zOff + 9 * i + 2] = (byte)((sbyte)((byte)(t0 >> 16)) | (t1 << 2));
				z[zOff + 9 * i + 3] = (byte)(t1 >> 6);
				z[zOff + 9 * i + 4] = (byte)((sbyte)((byte)(t1 >> 14)) | (t2 << 4));
				z[zOff + 9 * i + 5] = (byte)(t2 >> 4);
				z[zOff + 9 * i + 6] = (byte)((sbyte)((byte)(t2 >> 12)) | (t3 << 6));
				z[zOff + 9 * i + 7] = (byte)(t3 >> 2);
				z[zOff + 9 * i + 8] = (byte)(t3 >> 10);
			}
		}
		else if (gamma1 == (1 << 19)) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				int t0 = gamma1 - c[2 * i + 0];
				int t1 = gamma1 - c[2 * i + 1];
				z[zOff + 5 * i + 0] = (byte)t0;
				z[zOff + 5 * i + 1] = (byte)(t0 >> 8);
				z[zOff + 5 * i + 2] = (byte)((sbyte)((byte)(t0 >> 16)) | (t1 << 4));
				z[zOff + 5 * i + 3] = (byte)(t1 >> 4);
				z[zOff + 5 * i + 4] = (byte)(t1 >> 12);
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Gamma1!");
		}
	}

	internal virtual void ZUnpack(byte[] a) {
		int[] c = this.m_coeffs;
		int gamma1 = m_engine.GetDilithiumGamma1();
		if (gamma1 == (1 << 17)) {
			for (int i = 0; i < DilithiumN / 4; ++i) {
				c[4 * i + 0] = (((a[9 * i + 0] & 0xFF) | ((a[9 * i + 1] & 0xFF) << 8)) | ((a[9 * i + 2] & 0xFF) << 16)) & 0x3FFFF;
				c[4 * i + 1] = ((((a[9 * i + 2] & 0xFF) >>> 2) | ((a[9 * i + 3] & 0xFF) << 6)) | ((a[9 * i + 4] & 0xFF) << 14)) & 0x3FFFF;
				c[4 * i + 2] = ((((a[9 * i + 4] & 0xFF) >>> 4) | ((a[9 * i + 5] & 0xFF) << 4)) | ((a[9 * i + 6] & 0xFF) << 12)) & 0x3FFFF;
				c[4 * i + 3] = ((((a[9 * i + 6] & 0xFF) >>> 6) | ((a[9 * i + 7] & 0xFF) << 2)) | ((a[9 * i + 8] & 0xFF) << 10)) & 0x3FFFF;
				c[4 * i + 0] = gamma1 - c[4 * i + 0];
				c[4 * i + 1] = gamma1 - c[4 * i + 1];
				c[4 * i + 2] = gamma1 - c[4 * i + 2];
				c[4 * i + 3] = gamma1 - c[4 * i + 3];
			}
		}
		else if (gamma1 == (1 << 19)) {
			for (int i = 0; i < DilithiumN / 2; ++i) {
				c[2 * i + 0] = ((((a[5 * i + 0] & 0xFF)) | ((a[5 * i + 1] & 0xFF) << 8)) | ((a[5 * i + 2] & 0xFF) << 16)) & 0xFFFFF;
				c[2 * i + 1] = ((((a[5 * i + 2] & 0xFF) >>> 4) | ((a[5 * i + 3] & 0xFF) << 4)) | ((a[5 * i + 4] & 0xFF) << 12)) & 0xFFFFF;
				c[2 * i + 0] = gamma1 - c[2 * i + 0];
				c[2 * i + 1] = gamma1 - c[2 * i + 1];
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Gamma1!");
		}
	}

	public virtual void ShiftLeft() {
		int[] c = this.m_coeffs;
		for (int i = 0; i < DilithiumN; ++i) {
			c[i] <<= MLDsaEngine.DilithiumD;
		}
	}

	public override string ToString() {
		StringBuilder @out = new StringBuilder();
		@out.Append("[");
		for (int i = 0; i < m_coeffs.Length; i++) {
			@out.Append(m_coeffs[i]);
			if (i != m_coeffs.Length - 1) {
				@out.Append(", ");
			}
		}
		@out.Append("]");
		return @out.ToString();
	}
}
