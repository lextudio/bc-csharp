namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class Poly {
	private readonly int PolyUniformNBlocks;

	private int[] Coeffs;

	private readonly DilithiumEngine m_engine;

	private readonly int dilithiumN;

	private readonly global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Symmetric Symmetric;

	public Poly(DilithiumEngine engine) {
		this.dilithiumN = DilithiumEngine.DilithiumN;
		this.Coeffs = new int[dilithiumN];
		this.m_engine = engine;
		this.Symmetric = engine.Symmetric;
		this.PolyUniformNBlocks = (768 + Symmetric.Stream128BlockBytes - 1) / Symmetric.Stream128BlockBytes;
	}

	public virtual int GetCoeffIndex(int i) {
		return this.Coeffs[i];
	}

	public virtual int[] GetCoeffs() {
		return this.Coeffs;
	}

	public virtual void SetCoeffIndex(int i, int val) {
		this.Coeffs[i] = val;
	}

	public virtual void SetCoeffs(int[] coeffs) {
		this.Coeffs = coeffs;
	}

	public virtual void UniformBlocks(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		int i;
		int ctr;
		int off;
		int buflen = PolyUniformNBlocks * Symmetric.Stream128BlockBytes;
		byte[] buf = new byte[buflen + 2];
		Symmetric.Stream128Init(seed, unchecked((ushort)(nonce_)));
		Symmetric.Stream128SqueezeBlocks(buf, 0, buflen);
		ctr = RejectUniform(this, 0, dilithiumN, buf, buflen);
		// ctr can be less than N
		while (ctr < dilithiumN) {
			off = buflen % 3;
			for (i = 0; i < off; ++i) {
				buf[i] = buf[buflen - off + i];
			}
			Symmetric.Stream128SqueezeBlocks(buf, off, Symmetric.Stream128BlockBytes);
			buflen = Symmetric.Stream128BlockBytes + off;
			ctr += RejectUniform(this, ctr, dilithiumN - ctr, buf, buflen);
		}
	}

	private static int RejectUniform(Poly outputPoly, int coeffOff, int len, byte[] inpBuf, int buflen) {
		int ctr;
		int pos;
		int t;
		ctr = pos = 0;
		while (ctr < len && pos + 3 <= buflen) {
			t = (inpBuf[pos++] & 0xFF);
			t |= (inpBuf[pos++] & 0xFF) << 8;
			t |= (inpBuf[pos++] & 0xFF) << 16;
			t &= 0x7FFFFF;
			if (t < DilithiumEngine.DilithiumQ) {
				outputPoly.SetCoeffIndex(coeffOff + ctr, t);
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
			polyUniformEtaNBlocks = ((136 + Symmetric.Stream256BlockBytes - 1) / Symmetric.Stream256BlockBytes);
			// TODO: change with class
		}
		else if (m_engine.GetDilithiumEta() == 4) {
			polyUniformEtaNBlocks = ((227 + Symmetric.Stream256BlockBytes - 1) / Symmetric.Stream256BlockBytes);
			// TODO: change with class
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Eta!");
		}
		int buflen = polyUniformEtaNBlocks * Symmetric.Stream256BlockBytes;
		byte[] buf = new byte[buflen];
		Symmetric.Stream256Init(seed, unchecked((ushort)(nonce_)));
		Symmetric.Stream256SqueezeBlocks(buf, 0, buflen);
		ctr = RejectEta(this, 0, dilithiumN, buf, buflen, eta);
		while (ctr < DilithiumEngine.DilithiumN) {
			Symmetric.Stream256SqueezeBlocks(buf, 0, Symmetric.Stream256BlockBytes);
			ctr += RejectEta(this, ctr, dilithiumN - ctr, buf, Symmetric.Stream256BlockBytes, eta);
		}
	}

	private static int RejectEta(Poly outputPoly, int coeffOff, int len, byte[] buf, int buflen, int eta) {
		int ctr;
		int pos;
		int t0;
		int t1;
		ctr = pos = 0;
		while (ctr < len && pos < buflen) {
			t0 = (buf[pos] & 0xFF) & 0x0F;
			t1 = (buf[pos++] & 0xFF) >> 4;
			if (eta == 2) {
				if (t0 < 15) {
					t0 = t0 - (205 * t0 >> 10) * 5;
					outputPoly.SetCoeffIndex(coeffOff + ctr, 2 - t0);
					ctr++;
				}
				if (t1 < 15 && ctr < len) {
					t1 = t1 - (205 * t1 >> 10) * 5;
					outputPoly.SetCoeffIndex(coeffOff + ctr, 2 - t1);
					ctr++;
				}
			}
			else if (eta == 4) {
				if (t0 < 9) {
					outputPoly.SetCoeffIndex(coeffOff + ctr, 4 - t0);
					ctr++;
				}
				if (t1 < 9 && ctr < len) {
					outputPoly.SetCoeffIndex(coeffOff + ctr, 4 - t1);
					ctr++;
				}
				// System.out.printf("ctr %d coeff %d\n", ctr, outputPoly.getCoeffIndex(ctr - 1));
			}
		}
		return ctr;
	}

	public virtual void PolyNtt() {
		this.SetCoeffs(Ntt.DoNtt(this.Coeffs));
	}

	public virtual void PointwiseMontgomery(Poly v, Poly w) {
		int i;
		for (i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Reduce.MontgomeryReduce((long)((long)v.GetCoeffIndex(i) * (long)w.GetCoeffIndex(i))));
		}
	}

	public virtual void PointwiseAccountMontgomery(PolyVecL u, PolyVecL v) {
		int i;
		Poly t = new Poly(m_engine);
		this.PointwiseMontgomery(u.GetVectorIndex(0), v.GetVectorIndex(0));
		for (i = 1; i < m_engine.GetDilithiumL(); ++i) {
			t.PointwiseMontgomery(u.GetVectorIndex(i), v.GetVectorIndex(i));
			this.AddPoly(t);
		}
	}

	public virtual void AddPoly(Poly a) {
		int i;
		for (i = 0; i < dilithiumN; i++) {
			this.SetCoeffIndex(i, this.GetCoeffIndex(i) + a.GetCoeffIndex(i));
		}
	}

	public virtual void Reduce() {
		for (int i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Reduce.Reduce32(this.GetCoeffIndex(i)));
		}
	}

	public virtual void InvNttToMont() {
		this.SetCoeffs(Ntt.InvNttToMont(this.GetCoeffs()));
	}

	public virtual void ConditionalAddQ() {
		for (int i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Reduce.ConditionalAddQ(this.GetCoeffIndex(i)));
		}
	}

	public virtual void Power2Round(Poly a) {
		for (int i = 0; i < dilithiumN; ++i) {
			int[] p2r = Rounding.Power2Round(this.GetCoeffIndex(i));
			this.SetCoeffIndex(i, p2r[0]);
			a.SetCoeffIndex(i, p2r[1]);
		}
	}

	public virtual byte[] PolyT1Pack() {
		byte[] @out = new byte[DilithiumEngine.DilithiumPolyT1PackedBytes];
		for (int i = 0; i < dilithiumN / 4; ++i) {
			@out[5 * i + 0] = (byte)(this.Coeffs[4 * i + 0] >> 0);
			@out[5 * i + 1] = (byte)((this.Coeffs[4 * i + 0] >> 8) | (this.Coeffs[4 * i + 1] << 2));
			@out[5 * i + 2] = (byte)((this.Coeffs[4 * i + 1] >> 6) | (this.Coeffs[4 * i + 2] << 4));
			@out[5 * i + 3] = (byte)((this.Coeffs[4 * i + 2] >> 4) | (this.Coeffs[4 * i + 3] << 6));
			@out[5 * i + 4] = (byte)(this.Coeffs[4 * i + 3] >> 2);
		}
		return @out;
	}

	public virtual void PolyT1Unpack(byte[] a) {
		int i;
		for (i = 0; i < dilithiumN / 4; ++i) {
			this.SetCoeffIndex(4 * i + 0, (((a[5 * i + 0] & 0xFF) >> 0) | ((int)(a[5 * i + 1] & 0xFF) << 8)) & 0x3FF);
			this.SetCoeffIndex(4 * i + 1, (((a[5 * i + 1] & 0xFF) >> 2) | ((int)(a[5 * i + 2] & 0xFF) << 6)) & 0x3FF);
			this.SetCoeffIndex(4 * i + 2, (((a[5 * i + 2] & 0xFF) >> 4) | ((int)(a[5 * i + 3] & 0xFF) << 4)) & 0x3FF);
			this.SetCoeffIndex(4 * i + 3, (((a[5 * i + 3] & 0xFF) >> 6) | ((int)(a[5 * i + 4] & 0xFF) << 2)) & 0x3FF);
		}
	}

	public virtual byte[] PolyEtaPack(byte[] @out, int outOff) {
		int i;
		byte[] t = new byte[8];
		if (m_engine.GetDilithiumEta() == 2) {
			for (i = 0; i < dilithiumN / 8; ++i) {
				t[0] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 0));
				t[1] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 1));
				t[2] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 2));
				t[3] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 3));
				t[4] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 4));
				t[5] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 5));
				t[6] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 6));
				t[7] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(8 * i + 7));
				@out[outOff + 3 * i + 0] = (byte)(((sbyte)t[0] >> 0) | ((sbyte)t[1] << 3) | ((sbyte)t[2] << 6));
				@out[outOff + 3 * i + 1] = (byte)(((sbyte)t[2] >> 2) | ((sbyte)t[3] << 1) | ((sbyte)t[4] << 4) | ((sbyte)t[5] << 7));
				@out[outOff + 3 * i + 2] = (byte)(((sbyte)t[5] >> 1) | ((sbyte)t[6] << 2) | ((sbyte)t[7] << 5));
			}
		}
		else if (m_engine.GetDilithiumEta() == 4) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				t[0] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(2 * i + 0));
				t[1] = (byte)(m_engine.GetDilithiumEta() - this.GetCoeffIndex(2 * i + 1));
				@out[outOff + i] = (byte)((sbyte)t[0] | (sbyte)t[1] << 4);
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Eta needs to be 2 or 4!");
		}
		return @out;
	}

	public virtual void PolyEtaUnpack(byte[] a, int aOff) {
		int i;
		int eta = m_engine.GetDilithiumEta();
		if (m_engine.GetDilithiumEta() == 2) {
			for (i = 0; i < dilithiumN / 8; ++i) {
				int @base = aOff + 3 * i;
				this.SetCoeffIndex(8 * i + 0, (((a[@base + 0] & 0xFF) >> 0)) & 7);
				this.SetCoeffIndex(8 * i + 1, (((a[@base + 0] & 0xFF) >> 3)) & 7);
				this.SetCoeffIndex(8 * i + 2, ((a[@base + 0] & 0xFF) >> 6) | ((a[@base + 1] & 0xFF) << 2) & 7);
				this.SetCoeffIndex(8 * i + 3, (((a[@base + 1] & 0xFF) >> 1)) & 7);
				this.SetCoeffIndex(8 * i + 4, (((a[@base + 1] & 0xFF) >> 4)) & 7);
				this.SetCoeffIndex(8 * i + 5, ((a[@base + 1] & 0xFF) >> 7) | ((a[@base + 2] & 0xFF) << 1) & 7);
				this.SetCoeffIndex(8 * i + 6, (((a[@base + 2] & 0xFF) >> 2)) & 7);
				this.SetCoeffIndex(8 * i + 7, (((a[@base + 2] & 0xFF) >> 5)) & 7);
				this.SetCoeffIndex(8 * i + 0, eta - this.GetCoeffIndex(8 * i + 0));
				this.SetCoeffIndex(8 * i + 1, eta - this.GetCoeffIndex(8 * i + 1));
				this.SetCoeffIndex(8 * i + 2, eta - this.GetCoeffIndex(8 * i + 2));
				this.SetCoeffIndex(8 * i + 3, eta - this.GetCoeffIndex(8 * i + 3));
				this.SetCoeffIndex(8 * i + 4, eta - this.GetCoeffIndex(8 * i + 4));
				this.SetCoeffIndex(8 * i + 5, eta - this.GetCoeffIndex(8 * i + 5));
				this.SetCoeffIndex(8 * i + 6, eta - this.GetCoeffIndex(8 * i + 6));
				this.SetCoeffIndex(8 * i + 7, eta - this.GetCoeffIndex(8 * i + 7));
			}
		}
		else if (m_engine.GetDilithiumEta() == 4) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				this.SetCoeffIndex(2 * i + 0, a[aOff + i] & 0x0F);
				this.SetCoeffIndex(2 * i + 1, (a[aOff + i] & 0xFF) >> 4);
				this.SetCoeffIndex(2 * i + 0, eta - this.GetCoeffIndex(2 * i + 0));
				this.SetCoeffIndex(2 * i + 1, eta - this.GetCoeffIndex(2 * i + 1));
			}
		}
	}

	public virtual byte[] PolyT0Pack(byte[] @out, int outOff) {
		int i;
		int[] t = new int[8];
		for (i = 0; i < dilithiumN / 8; ++i) {
			t[0] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 0);
			t[1] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 1);
			t[2] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 2);
			t[3] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 3);
			t[4] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 4);
			t[5] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 5);
			t[6] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 6);
			t[7] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 7);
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
		int i;
		for (i = 0; i < dilithiumN / 8; ++i) {
			int @base = aOff + 13 * i;
			this.SetCoeffIndex(8 * i + 0, ((a[@base + 0] & 0xFF) | ((a[@base + 1] & 0xFF) << 8)) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 1, ((((a[@base + 1] & 0xFF) >> 5) | ((a[@base + 2] & 0xFF) << 3)) | ((a[@base + 3] & 0xFF) << 11)) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 2, ((((a[@base + 3] & 0xFF) >> 2) | ((a[@base + 4] & 0xFF) << 6))) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 3, ((((a[@base + 4] & 0xFF) >> 7) | ((a[@base + 5] & 0xFF) << 1)) | ((a[@base + 6] & 0xFF) << 9)) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 4, ((((a[@base + 6] & 0xFF) >> 4) | ((a[@base + 7] & 0xFF) << 4)) | ((a[@base + 8] & 0xFF) << 12)) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 5, ((((a[@base + 8] & 0xFF) >> 1) | ((a[@base + 9] & 0xFF) << 7))) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 6, ((((a[@base + 9] & 0xFF) >> 6) | ((a[@base + 10] & 0xFF) << 2)) | ((a[@base + 11] & 0xFF) << 10)) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 7, (((a[@base + 11] & 0xFF) >> 3 | ((a[@base + 12] & 0xFF) << 5))) & 0x1FFF);
			this.SetCoeffIndex(8 * i + 0, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 0)));
			this.SetCoeffIndex(8 * i + 1, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 1)));
			this.SetCoeffIndex(8 * i + 2, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 2)));
			this.SetCoeffIndex(8 * i + 3, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 3)));
			this.SetCoeffIndex(8 * i + 4, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 4)));
			this.SetCoeffIndex(8 * i + 5, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 5)));
			this.SetCoeffIndex(8 * i + 6, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 6)));
			this.SetCoeffIndex(8 * i + 7, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.GetCoeffIndex(8 * i + 7)));
		}
	}

	public virtual void UniformGamma1(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		byte[] buf = new byte[m_engine.GetPolyUniformGamma1NBlocks() * Symmetric.Stream256BlockBytes];
		Symmetric.Stream256Init(seed, unchecked((ushort)(nonce_)));
		Symmetric.Stream256SqueezeBlocks(buf, 0, m_engine.GetPolyUniformGamma1NBlocks() * Symmetric.Stream256BlockBytes);
		// todo this is final
		this.UnpackZ(buf);
	}

	private void UnpackZ(byte[] a) {
		int i;
		if (m_engine.GetDilithiumGamma1() == (1 << 17)) {
			for (i = 0; i < dilithiumN / 4; ++i) {
				this.SetCoeffIndex(4 * i + 0, ((((a[9 * i + 0] & 0xFF)) | ((a[9 * i + 1] & 0xFF) << 8)) | ((a[9 * i + 2] & 0xFF) << 16)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 1, ((((a[9 * i + 2] & 0xFF) >> 2) | ((a[9 * i + 3] & 0xFF) << 6)) | ((a[9 * i + 4] & 0xFF) << 14)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 2, ((((a[9 * i + 4] & 0xFF) >> 4) | ((a[9 * i + 5] & 0xFF) << 4)) | ((a[9 * i + 6] & 0xFF) << 12)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 3, ((((a[9 * i + 6] & 0xFF) >> 6) | ((a[9 * i + 7] & 0xFF) << 2)) | ((a[9 * i + 8] & 0xFF) << 10)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 0, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 0));
				this.SetCoeffIndex(4 * i + 1, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 1));
				this.SetCoeffIndex(4 * i + 2, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 2));
				this.SetCoeffIndex(4 * i + 3, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 3));
			}
		}
		else if (m_engine.GetDilithiumGamma1() == (1 << 19)) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				this.SetCoeffIndex(2 * i + 0, ((((a[5 * i + 0] & 0xFF)) | ((a[5 * i + 1] & 0xFF) << 8)) | ((a[5 * i + 2] & 0xFF) << 16)) & 0xFFFFF);
				this.SetCoeffIndex(2 * i + 1, ((((a[5 * i + 2] & 0xFF) >> 4) | ((a[5 * i + 3] & 0xFF) << 4)) | ((a[5 * i + 4] & 0xFF) << 12)) & 0xFFFFF);
				this.SetCoeffIndex(2 * i + 0, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 0));
				this.SetCoeffIndex(2 * i + 1, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 1));
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithiumn Gamma1!");
		}
	}

	public virtual void Decompose(Poly a) {
		int i;
		for (i = 0; i < dilithiumN; ++i) {
			int[] decomp = Rounding.Decompose(this.GetCoeffIndex(i), m_engine.GetDilithiumGamma2());
			this.SetCoeffIndex(i, decomp[1]);
			a.SetCoeffIndex(i, decomp[0]);
		}
	}

	public virtual byte[] W1Pack() {
		int i;
		byte[] @out = new byte[m_engine.GetDilithiumPolyW1PackedBytes()];
		if (m_engine.GetDilithiumGamma2() == (DilithiumEngine.DilithiumQ - 1) / 88) {
			for (i = 0; i < dilithiumN / 4; ++i) {
				@out[3 * i + 0] = (byte)((sbyte)((byte)this.GetCoeffIndex(4 * i + 0)) | (this.GetCoeffIndex(4 * i + 1) << 6));
				@out[3 * i + 1] = (byte)((sbyte)((byte)(this.GetCoeffIndex(4 * i + 1) >> 2)) | (this.GetCoeffIndex(4 * i + 2) << 4));
				@out[3 * i + 2] = (byte)((sbyte)((byte)(this.GetCoeffIndex(4 * i + 2) >> 4)) | (this.GetCoeffIndex(4 * i + 3) << 2));
			}
		}
		else if (m_engine.GetDilithiumGamma2() == (DilithiumEngine.DilithiumQ - 1) / 32) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				@out[i] = (byte)(this.GetCoeffIndex(2 * i + 0) | (this.GetCoeffIndex(2 * i + 1) << 4));
			}
		}
		return @out;
	}

	public virtual void Challenge(byte[] seed) {
		int i;
		int b = 0;
		int pos;
		long signs;
		byte[] buf = new byte[Symmetric.Stream256BlockBytes];
		ShakeDigest shake256Digest = new ShakeDigest(256);
		shake256Digest.BlockUpdate(seed, 0, m_engine.GetDilithiumCTilde());
		shake256Digest.Output(buf, 0, Symmetric.Stream256BlockBytes);
		signs = 0L;
		for (i = 0; i < 8; ++i) {
			signs |= (long)(buf[i] & 0xFF) << 8 * i;
		}
		pos = 8;
		for (i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, 0);
		}
		for (i = dilithiumN - m_engine.GetDilithiumTau(); i < dilithiumN; ++i) {
			do {
				if (pos >= Symmetric.Stream256BlockBytes) {
					shake256Digest.Output(buf, 0, Symmetric.Stream256BlockBytes);
					pos = 0;
				}
				b = (buf[pos++] & 0xFF);
			} while (b > i);
			this.SetCoeffIndex(i, this.GetCoeffIndex(b));
			this.SetCoeffIndex(b, (int)(1 - 2 * (signs & 1)));
			signs = (long)(signs >> 1);
		}
	}

	public virtual bool CheckNorm(int B) {
		int i;
		int t;
		if (B > (DilithiumEngine.DilithiumQ - 1) / 8) {
			return true;
		}
		for (i = 0; i < dilithiumN; ++i) {
			t = this.GetCoeffIndex(i) >> 31;
			t = this.GetCoeffIndex(i) - (t & 2 * this.GetCoeffIndex(i));
			if (t >= B) {
				return true;
			}
		}
		return false;
	}

	public virtual void Subtract(Poly inpPoly) {
		for (int i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, this.GetCoeffIndex(i) - inpPoly.GetCoeffIndex(i));
		}
	}

	public virtual int PolyMakeHint(Poly a0, Poly a1) {
		int i;
		int s = 0;
		for (i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, Rounding.MakeHint(a0.GetCoeffIndex(i), a1.GetCoeffIndex(i), m_engine));
			s += this.GetCoeffIndex(i);
		}
		return s;
	}

	public virtual void PolyUseHint(Poly a, Poly h) {
		for (int i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, Rounding.UseHint(a.GetCoeffIndex(i), h.GetCoeffIndex(i), m_engine.GetDilithiumGamma2()));
		}
	}

	public virtual byte[] ZPack() {
		byte[] outBytes = new byte[m_engine.GetDilithiumPolyZPackedBytes()];
		int i;
		int[] t = new int[4];
		if (m_engine.GetDilithiumGamma1() == (1 << 17)) {
			for (i = 0; i < dilithiumN / 4; ++i) {
				t[0] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 0);
				t[1] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 1);
				t[2] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 2);
				t[3] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 3);
				outBytes[9 * i + 0] = (byte)t[0];
				outBytes[9 * i + 1] = (byte)(t[0] >> 8);
				outBytes[9 * i + 2] = (byte)((sbyte)((byte)(t[0] >> 16)) | (t[1] << 2));
				outBytes[9 * i + 3] = (byte)(t[1] >> 6);
				outBytes[9 * i + 4] = (byte)((sbyte)((byte)(t[1] >> 14)) | (t[2] << 4));
				outBytes[9 * i + 5] = (byte)(t[2] >> 4);
				outBytes[9 * i + 6] = (byte)((sbyte)((byte)(t[2] >> 12)) | (t[3] << 6));
				outBytes[9 * i + 7] = (byte)(t[3] >> 2);
				outBytes[9 * i + 8] = (byte)(t[3] >> 10);
			}
		}
		else if (m_engine.GetDilithiumGamma1() == (1 << 19)) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				t[0] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 0);
				t[1] = m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 1);
				outBytes[5 * i + 0] = (byte)t[0];
				outBytes[5 * i + 1] = (byte)(t[0] >> 8);
				outBytes[5 * i + 2] = (byte)((sbyte)((byte)(t[0] >> 16)) | (t[1] << 4));
				outBytes[5 * i + 3] = (byte)(t[1] >> 4);
				outBytes[5 * i + 4] = (byte)(t[1] >> 12);
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Gamma1!");
		}
		return outBytes;
	}

	internal virtual void ZUnpack(byte[] a) {
		int i;
		if (m_engine.GetDilithiumGamma1() == (1 << 17)) {
			for (i = 0; i < dilithiumN / 4; ++i) {
				this.SetCoeffIndex(4 * i + 0, (((int)(a[9 * i + 0] & 0xFF) | (int)((a[9 * i + 1] & 0xFF) << 8)) | (int)((a[9 * i + 2] & 0xFF) << 16)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 1, (((int)((a[9 * i + 2] & 0xFF) >>> 2) | (int)((a[9 * i + 3] & 0xFF) << 6)) | (int)((a[9 * i + 4] & 0xFF) << 14)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 2, (((int)((a[9 * i + 4] & 0xFF) >>> 4) | (int)((a[9 * i + 5] & 0xFF) << 4)) | (int)((a[9 * i + 6] & 0xFF) << 12)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 3, (((int)((a[9 * i + 6] & 0xFF) >>> 6) | (int)((a[9 * i + 7] & 0xFF) << 2)) | (int)((a[9 * i + 8] & 0xFF) << 10)) & 0x3FFFF);
				this.SetCoeffIndex(4 * i + 0, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 0));
				this.SetCoeffIndex(4 * i + 1, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 1));
				this.SetCoeffIndex(4 * i + 2, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 2));
				this.SetCoeffIndex(4 * i + 3, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(4 * i + 3));
			}
		}
		else if (m_engine.GetDilithiumGamma1() == (1 << 19)) {
			for (i = 0; i < dilithiumN / 2; ++i) {
				this.SetCoeffIndex(2 * i + 0, (int)(((((int)(a[5 * i + 0] & 0xFF)) | (int)((a[5 * i + 1] & 0xFF) << 8)) | (int)((a[5 * i + 2] & 0xFF) << 16)) & 0xFFFFF));
				this.SetCoeffIndex(2 * i + 1, (int)(((((int)((a[5 * i + 2] & 0xFF) >>> 4)) | (int)((a[5 * i + 3] & 0xFF) << 4)) | (int)((a[5 * i + 4] & 0xFF) << 12)) & 0xFFFFF));
				this.SetCoeffIndex(2 * i + 0, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 0));
				this.SetCoeffIndex(2 * i + 1, m_engine.GetDilithiumGamma1() - this.GetCoeffIndex(2 * i + 1));
			}
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Gamma1!");
		}
	}

	public virtual void ShiftLeft() {
		for (int i = 0; i < dilithiumN; ++i) {
			this.SetCoeffIndex(i, this.GetCoeffIndex(i) << DilithiumEngine.DilithiumD);
		}
	}

	public override string ToString() {
		StringBuilder @out = new StringBuilder();
		@out.Append("[");
		for (int i = 0; i < Coeffs.Length; i++) {
			@out.Append(Coeffs[i]);
			if (i != Coeffs.Length - 1) {
				@out.Append(", ");
			}
		}
		@out.Append("]");
		return @out.ToString();
	}
}
