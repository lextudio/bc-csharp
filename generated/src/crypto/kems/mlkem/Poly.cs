namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IXof = Org.BouncyCastle.Crypto.IXof;

internal partial class Poly {
	private readonly short[] m_coeffs = new short[MLKemEngine.N];

	internal virtual short GetCoeffIndex(int i) {
		return m_coeffs[i];
	}

	internal virtual short[] Coeffs {
		get {
			return m_coeffs;
		}
	}

	internal virtual void SetCoeffIndex(int i, short val) {
		m_coeffs[i] = val;
	}

	internal virtual void Clear() {
		Arrays.Fill(m_coeffs, unchecked((short)(0)));
	}

	internal virtual void PolyNtt() {
		PlantardTransform.Ntt(m_coeffs);
		Reduce();
	}

	/// <summary>
	/// The inverse NTT, which also removes the factor of -2^-32 that <c>PolyVec.pointwiseAccumulate</c>
	/// leaves. Every coefficient must lie in [-(q + 1) / 2, q / 2], the range pointwiseAccumulate returns,
	/// and this is not checked: for coefficients in [0, q], the range <c>reduce()</c> returns, a sum in
	/// <see cref="PlantardTransform"/> overflows its short and the result is wrong.
	/// </summary>
	internal virtual void PolyInverseNtt() {
		PlantardTransform.InvNtt(m_coeffs);
	}

	internal virtual void Reduce() {
		for (int i = 0; i < MLKemEngine.N; i++) {
			m_coeffs[i] = global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.BarrettReduce(m_coeffs[i]);
		}
	}

	/// <summary>
	/// Fill cache[p] with b1 * zeta mod q for the p-th coefficient pair (b0, b1) of this polynomial,
	/// zeta being that pair's twiddle in the base multiplication.
	/// </summary>
	internal virtual void MulCache(short[] cache) {
		for (int i = 0; i < MLKemEngine.N / 4; i++) {
			int zeta = PlantardNtt.ZETAS[64 + i];
			cache[2 * i] = global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.PlantardMul(m_coeffs[4 * i + 1], zeta);
			// -zeta is not the encoding of the negated twiddle -c but that minus one: Plantard then
			// multiplies by ((2^32 * c) mod q) - q in place of (2^32 * c) mod q, congruent and exact
			// for every 16-bit coefficient, so the product is the same bit for bit (PlantardNttTest)
			cache[2 * i + 1] = global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.PlantardMul(m_coeffs[4 * i + 3], -zeta);
		}
	}

	internal virtual void Add(Poly b) {
		for (int i = 0; i < MLKemEngine.N; i++) {
			m_coeffs[i] = (short)(m_coeffs[i] + b.m_coeffs[i]);
		}
	}

	/// <summary>Remove the factor of -2^-32 that <c>PolyVec.pointwiseAccumulate</c> leaves.</summary>
	internal virtual void RemovePlantardFactor() {
		for (int i = 0; i < MLKemEngine.N; i++) {
			this.SetCoeffIndex(i, global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.PlantardMul(this.GetCoeffIndex(i), PlantardNtt.CONV_F));
		}
	}

	/// <summary>
	/// Compress to 4 bits. Every coefficient must lie in [-1667, 3331]; the result is then the same as for
	/// the coefficient mod q (CompressTest).
	/// </summary>
	internal virtual byte[] CompressPoly128() {
		byte[] t = new byte[8];
		byte[] r = new byte[128];
		int count = 0;
		for (int i = 0; i < MLKemEngine.N / 8; i++) {
			for (int j = 0; j < 8; j++) {
				/*t[j] =
				(byte)((((((short)this.getCoeffIndex(8 * i + j)) << 4)
				+
				(KyberEngine.KyberQ / 2)
				) / KyberEngine.KyberQ)
				& 15);*/
				// Fix for KyberSlash2: division by KyberQ above is not
				// constant time.
				int t_j = this.GetCoeffIndex(8 * i + j);
				t_j <<= 4;
				t_j += 1665;
				t_j *= 80635;
				t_j >>= 28;
				t_j &= 15;
				t[j] = (byte)t_j;
			}
			r[count + 0] = (byte)((sbyte)t[0] | ((sbyte)t[1] << 4));
			r[count + 1] = (byte)((sbyte)t[2] | ((sbyte)t[3] << 4));
			r[count + 2] = (byte)((sbyte)t[4] | ((sbyte)t[5] << 4));
			r[count + 3] = (byte)((sbyte)t[6] | ((sbyte)t[7] << 4));
			count += 4;
		}
		return r;
	}

	/// <summary>
	/// Compress to 5 bits. Every coefficient must lie in [-1667, 3331]; the result is then the same as for
	/// the coefficient mod q (CompressTest).
	/// </summary>
	internal virtual byte[] CompressPoly160() {
		byte[] t = new byte[8];
		byte[] r = new byte[160];
		int count = 0;
		for (int i = 0; i < MLKemEngine.N / 8; i++) {
			for (int j = 0; j < 8; j++) {
				/*t[j] =
				(byte)(((((this.getCoeffIndex(8 * i + j) << 5))
				+
				(KyberEngine.KyberQ / 2)
				) / KyberEngine.KyberQ
				) & 31
				);*/
				// Fix for KyberSlash2: division by KyberQ above is not
				// constant time.
				int t_j = this.GetCoeffIndex(8 * i + j);
				t_j <<= 5;
				t_j += 1664;
				t_j *= 40318;
				t_j >>= 27;
				t_j &= 31;
				t[j] = (byte)t_j;
			}
			r[count + 0] = (byte)(((sbyte)t[0] >> 0) | ((sbyte)t[1] << 5));
			r[count + 1] = (byte)(((sbyte)t[1] >> 3) | ((sbyte)t[2] << 2) | ((sbyte)t[3] << 7));
			r[count + 2] = (byte)(((sbyte)t[3] >> 1) | ((sbyte)t[4] << 4));
			r[count + 3] = (byte)(((sbyte)t[4] >> 4) | ((sbyte)t[5] << 1) | ((sbyte)t[6] << 6));
			r[count + 4] = (byte)(((sbyte)t[6] >> 2) | ((sbyte)t[7] << 3));
			count += 5;
		}
		return r;
	}

	internal virtual void DecompressPoly128(byte[] cBuf, int cOff) {
		int pos = cOff;
		for (int i = 0; i < MLKemEngine.N / 2; i++) {
			this.SetCoeffIndex(2 * i + 0, (short)((((short)((cBuf[pos] & 0xFF) & 15) * MLKemEngine.Q) + 8) >> 4));
			this.SetCoeffIndex(2 * i + 1, (short)((((short)((cBuf[pos] & 0xFF) >> 4) * MLKemEngine.Q) + 8) >> 4));
			pos += 1;
		}
	}

	internal virtual void DecompressPoly160(byte[] cBuf, int cOff) {
		int pos = cOff;
		byte[] t = new byte[8];
		for (int i = 0; i < MLKemEngine.N / 8; i++) {
			t[0] = (byte)((cBuf[pos + 0] & 0xFF) >> 0);
			t[1] = (byte)(((cBuf[pos + 0] & 0xFF) >> 5) | ((cBuf[pos + 1] & 0xFF) << 3));
			t[2] = (byte)((cBuf[pos + 1] & 0xFF) >> 2);
			t[3] = (byte)(((cBuf[pos + 1] & 0xFF) >> 7) | ((cBuf[pos + 2] & 0xFF) << 1));
			t[4] = (byte)(((cBuf[pos + 2] & 0xFF) >> 4) | ((cBuf[pos + 3] & 0xFF) << 4));
			t[5] = (byte)((cBuf[pos + 3] & 0xFF) >> 1);
			t[6] = (byte)(((cBuf[pos + 3] & 0xFF) >> 6) | ((cBuf[pos + 4] & 0xFF) << 2));
			t[7] = (byte)((cBuf[pos + 4] & 0xFF) >> 3);
			pos += 5;
			for (int j = 0; j < 8; j++) {
				this.SetCoeffIndex(8 * i + j, (short)(((t[j] & 31) * MLKemEngine.Q + 16) >> 5));
			}
		}
	}

	internal virtual void ToBytes(byte[] r, int off) {
		CondSubQ();
		for (int i = 0; i < MLKemEngine.N / 2; i++) {
			short t0 = m_coeffs[2 * i + 0];
			short t1 = m_coeffs[2 * i + 1];
			r[off + 3 * i + 0] = (byte)(t0 >> 0);
			r[off + 3 * i + 1] = (byte)((t0 >> 8) | (t1 << 4));
			r[off + 3 * i + 2] = (byte)(t1 >> 4);
		}
	}

	internal virtual void FromBytes(byte[] inpBytes, int inOff) {
		for (int i = 0; i < MLKemEngine.N / 2; ++i) {
			int index = inOff + (3 * i);
			int a0 = inpBytes[index + 0] & 0xFF;
			int a1 = inpBytes[index + 1] & 0xFF;
			int a2 = inpBytes[index + 2] & 0xFF;
			m_coeffs[2 * i + 0] = (short)(((a0 >> 0) | (a1 << 8)) & 0xFFF);
			m_coeffs[2 * i + 1] = (short)(((a1 >> 4) | (a2 << 4)) & 0xFFF);
		}
	}

	/// <summary>
	/// Every coefficient must lie in [0, q], the range of <c>reduce()</c>; the result is then the same as
	/// for the coefficient mod q (CompressTest).
	/// </summary>
	internal virtual void ToMsg(byte[] msg) {
		int LOWER = MLKemEngine.Q >>> 2;
		int UPPER = MLKemEngine.Q - LOWER;
		for (int i = 0; i < MLKemEngine.N / 8; i++) {
			msg[i] = 0;
			for (int j = 0; j < 8; j++) {
				int c_j = this.GetCoeffIndex(8 * i + j);
				// KyberSlash: division by Q is not constant time.
				//                int t = (((c_j << 1) + (KyberEngine.KyberQ / 2)) / KyberEngine.KyberQ) & 1;
				int t = ((LOWER - c_j) & (c_j - UPPER)) >>> 31;
				msg[i] |= (byte)(t << j);
			}
		}
	}

	internal virtual void FromMsg(byte[] msg, int msgOff) {
		for (int i = 0; i < MLKemEngine.N / 8; i++) {
			int msg_i = msg[msgOff + i] & 0xFF;
			for (int j = 0; j < 8; j++) {
				short mask = (short)(-((msg_i >> j) & 1));
				this.SetCoeffIndex(8 * i + j, (short)(mask & unchecked((short)((MLKemEngine.Q + 1) / 2))));
			}
		}
	}

	internal virtual void CondSubQ() {
		for (int i = 0; i < MLKemEngine.N; i++) {
			m_coeffs[i] = global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.CondSubQ(m_coeffs[i]);
		}
	}

	internal virtual void GetNoiseEta2(IXof xof, byte[] seed, int seedOff, byte nonce) {
		byte[] buf = new byte[2 * MLKemEngine.N / 4];
		Prf(xof, seed, seedOff, nonce, buf);
		Cbd.Eta2(this, buf);
		Arrays.Clear(buf);
	}

	internal virtual void GetNoiseEta3(IXof xof, byte[] seed, int seedOff, byte nonce) {
		byte[] buf = new byte[3 * MLKemEngine.N / 4];
		Prf(xof, seed, seedOff, nonce, buf);
		Cbd.Eta3(this, buf);
		Arrays.Clear(buf);
	}

	private static void Prf(IXof xof, byte[] seed, int seedOff, byte nonce, byte[] output) {
		xof.BlockUpdate(seed, seedOff, MLKemEngine.SymBytes);
		xof.Update(nonce);
		xof.OutputFinal(output, 0, output.Length);
	}

	internal virtual void Subtract(Poly b) {
		for (int i = 0; i < MLKemEngine.N; i++) {
			m_coeffs[i] = (short)(b.m_coeffs[i] - m_coeffs[i]);
		}
	}

	internal static int CheckModulus(byte[] a, int off) {
		int result = -1;
		for (int i = 0; i < MLKemEngine.N / 2; ++i) {
			int a0 = a[off + 3 * i + 0] & 0xFF;
			int a1 = a[off + 3 * i + 1] & 0xFF;
			int a2 = a[off + 3 * i + 2] & 0xFF;
			short c0 = (short)(((a0 >> 0) | (a1 << 8)) & 0xFFF);
			short c1 = (short)(((a1 >> 4) | (a2 << 4)) & 0xFFF);
			result &= global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.CheckModulus(c0);
			result &= global::Org.BouncyCastle.Crypto.Kems.MLKem.Reduce.CheckModulus(c1);
		}
		return result;
	}
}
