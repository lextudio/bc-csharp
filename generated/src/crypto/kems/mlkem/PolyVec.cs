namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class PolyVec {
	internal readonly Poly[] m_vec;

	internal PolyVec(int K) {
		this.m_vec = new Poly[K];
		for (int i = 0; i < K; i++) {
			m_vec[i] = new Poly();
		}
	}

	internal virtual Poly GetVectorIndex(int i) {
		return m_vec[i];
	}

	internal virtual void Clear() {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].Clear();
		}
	}

	internal virtual void PolyVecNtt() {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].PolyNtt();
		}
	}

	/// <summary>
	/// The forward NTT without the Barrett reduction of <c>Poly.polyNtt()</c>. Each of the 7 layers adds a
	/// Plantard product in [-(q + 1) / 2, q / 2] to a coefficient or subtracts it, so inputs of at most q in
	/// absolute value give outputs of at most q + 7 * (q + 1) / 2 = 14,984 (PlantardTransformTest). That is
	/// enough for the second operand of <c>pointwiseAccumulate</c> and for a sum with a coefficient of at
	/// most (q + 1) / 2 that is reduced before it is used.
	/// </summary>
	internal virtual void PolyVecNttUnreduced() {
		for (int i = 0; i < m_vec.Length; i++) {
			PlantardTransform.Ntt(m_vec[i].Coeffs);
		}
	}

	internal virtual void PolyVecInverseNtt() {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].PolyInverseNtt();
		}
	}

	/// <summary>
	/// Compress to 11 bits for k = 4 and to 10 bits otherwise. Every coefficient must lie in [-1667, 3331];
	/// the result is then the same as for the coefficient mod q (CompressTest).
	/// </summary>
	internal virtual void CompressPolyVec(byte[] rBuf, int rOff) {
		int pos = rOff;
		if (m_vec.Length == 4) {
			// PolyVecCompressedBytes == K * 352
			short[] t = new short[8];
			for (int i = 0; i < m_vec.Length; i++) {
				for (int j = 0; j < MLKemEngine.N / 8; j++) {
					for (int k = 0; k < 8; k++) {
						/*t[k] = (short)
						(
						(
						((this.getVectorIndex(i).getCoeffIndex(8 * j + k) << 11)
						+ (KyberEngine.KyberQ / 2))
						/ KyberEngine.KyberQ)
						& 0x7ff);*/
						// Fix for KyberSlash2: division by KyberQ above is not
						// constant time.
						long t_k = m_vec[i].GetCoeffIndex(8 * j + k);
						t_k <<= 11;
						// 5160669 / 2^34 approximates 1 / q closely enough to be exact on [-1667, 3331];
						// 645084 / 2^31 was exact only on [0, q]
						t_k += 1665;
						t_k *= 5160669;
						t_k >>= 34;
						t_k &= 0x7ff;
						t[k] = (short)t_k;
					}
					rBuf[pos + 0] = (byte)(t[0] >> 0);
					rBuf[pos + 1] = (byte)((t[0] >> 8) | (t[1] << 3));
					rBuf[pos + 2] = (byte)((t[1] >> 5) | (t[2] << 6));
					rBuf[pos + 3] = (byte)(t[2] >> 2);
					rBuf[pos + 4] = (byte)((t[2] >> 10) | (t[3] << 1));
					rBuf[pos + 5] = (byte)((t[3] >> 7) | (t[4] << 4));
					rBuf[pos + 6] = (byte)((t[4] >> 4) | (t[5] << 7));
					rBuf[pos + 7] = (byte)(t[5] >> 1);
					rBuf[pos + 8] = (byte)((t[5] >> 9) | (t[6] << 2));
					rBuf[pos + 9] = (byte)((t[6] >> 6) | (t[7] << 5));
					rBuf[pos + 10] = (byte)(t[7] >> 3);
					pos += 11;
				}
			}
		}
		else {
			// PolyVecCompressedBytes == K * 320
			short[] t = new short[4];
			for (int i = 0; i < m_vec.Length; i++) {
				for (int j = 0; j < MLKemEngine.N / 4; j++) {
					for (int k = 0; k < 4; k++) {
						/*t[k] = (short)
						(
						(
						((this.getVectorIndex(i).getCoeffIndex(4 * j + k) << 10)
						+ (KyberEngine.KyberQ / 2))
						/ KyberEngine.KyberQ)
						& 0x3ff);*/
						// Fix for KyberSlash2: division by KyberQ above is not
						// constant time.
						long t_k = m_vec[i].GetCoeffIndex(4 * j + k);
						t_k <<= 10;
						t_k += 1665;
						t_k *= 1290167;
						t_k >>= 32;
						t_k &= 0x3ff;
						t[k] = (short)t_k;
					}
					rBuf[pos + 0] = (byte)(t[0] >> 0);
					rBuf[pos + 1] = (byte)((t[0] >> 8) | (t[1] << 2));
					rBuf[pos + 2] = (byte)((t[1] >> 6) | (t[2] << 4));
					rBuf[pos + 3] = (byte)((t[2] >> 4) | (t[3] << 6));
					rBuf[pos + 4] = (byte)(t[3] >> 2);
					pos += 5;
				}
			}
		}
	}

	internal virtual void DecompressPolyVec(byte[] cBuf, int cOff) {
		int pos = cOff;
		if (m_vec.Length == 4) {
			// PolyVecCompressedBytes == K * 352
			short[] t = new short[8];
			for (int i = 0; i < m_vec.Length; i++) {
				for (int j = 0; j < MLKemEngine.N / 8; j++) {
					t[0] = (short)(((cBuf[pos] & 0xFF) >> 0) | ((short)(cBuf[pos + 1] & 0xFF) << 8));
					t[1] = (short)(((cBuf[pos + 1] & 0xFF) >> 3) | ((short)(cBuf[pos + 2] & 0xFF) << 5));
					t[2] = (short)(((cBuf[pos + 2] & 0xFF) >> 6) | ((short)(cBuf[pos + 3] & 0xFF) << 2) | ((short)((cBuf[pos + 4] & 0xFF) << 10)));
					t[3] = (short)(((cBuf[pos + 4] & 0xFF) >> 1) | ((short)(cBuf[pos + 5] & 0xFF) << 7));
					t[4] = (short)(((cBuf[pos + 5] & 0xFF) >> 4) | ((short)(cBuf[pos + 6] & 0xFF) << 4));
					t[5] = (short)(((cBuf[pos + 6] & 0xFF) >> 7) | ((short)(cBuf[pos + 7] & 0xFF) << 1) | ((short)((cBuf[pos + 8] & 0xFF) << 9)));
					t[6] = (short)(((cBuf[pos + 8] & 0xFF) >> 2) | ((short)(cBuf[pos + 9] & 0xFF) << 6));
					t[7] = (short)(((cBuf[pos + 9] & 0xFF) >> 5) | ((short)(cBuf[pos + 10] & 0xFF) << 3));
					pos += 11;
					for (int k = 0; k < 8; k++) {
						this.m_vec[i].SetCoeffIndex(8 * j + k, (short)(((t[k] & 0x7FF) * MLKemEngine.Q + 1024) >> 11));
					}
				}
			}
		}
		else {
			// PolyVecCompressedBytes == K * 320
			short[] t = new short[4];
			for (int i = 0; i < m_vec.Length; i++) {
				for (int j = 0; j < MLKemEngine.N / 4; j++) {
					t[0] = (short)(((cBuf[pos] & 0xFF) >> 0) | (short)((cBuf[pos + 1] & 0xFF) << 8));
					t[1] = (short)(((cBuf[pos + 1] & 0xFF) >> 2) | (short)((cBuf[pos + 2] & 0xFF) << 6));
					t[2] = (short)(((cBuf[pos + 2] & 0xFF) >> 4) | (short)((cBuf[pos + 3] & 0xFF) << 4));
					t[3] = (short)(((cBuf[pos + 3] & 0xFF) >> 6) | (short)((cBuf[pos + 4] & 0xFF) << 2));
					pos += 5;
					for (int k = 0; k < 4; k++) {
						this.m_vec[i].SetCoeffIndex(4 * j + k, (short)(((t[k] & 0x3FF) * MLKemEngine.Q + 512) >> 10));
					}
				}
			}
		}
	}

	/// <summary>
	/// This vector together with the products that its base multiplications need. Made once, it serves
	/// every product against this vector.
	/// </summary>
	internal virtual PolyVec.MulCache DoMulCache() {
		return new PolyVec.MulCache(this);
	}

	/// <summary>
	/// A vector in the NTT domain and, for each of its polynomials, the N / 2 products of
	/// <c>Poly.mulCache(short[])</c>. They are taken from the vector when this is made: the vector must
	/// not change while this is in use.
	/// </summary>
	internal partial class MulCache {
		internal readonly PolyVec vector;

		internal readonly short[][] products;

		internal MulCache(PolyVec vector) {
			this.vector = vector;
			this.products = global::Org.BouncyCastle.Sharpen.Arrays.New<short>(vector.m_vec.Length, MLKemEngine.N / 2);
			for (int i = 0; i < products.Length; i++) {
				vector.m_vec[i].MulCache(products[i]);
			}
		}

		/// <summary>
		/// Overwrite the products and drop them: a product with this afterwards throws a
		/// NullPointerException instead of using stale values.
		/// </summary>
		internal virtual void Clear() {
			for (int i = 0; i < products.Length; i++) {
				Arrays.Fill(products[i], unchecked((short)(0)));
				products[i] = null;
			}
		}
	}

	/// <summary>
	/// out = inp1 . inp2 * -2^-32 in the NTT domain, each output coefficient in [-(q + 1) / 2, q / 2].
	/// </summary>
	/// <remarks>
	/// The products are summed exactly and each output coefficient is reduced once, by a Plantard
	/// reduction. With |inp1| &lt;= 4095 (the 12-bit encoding, which a private key's s is not checked
	/// against q), |inp2| &lt;= 14,984 (the bound of <c>polyVecNttUnreduced()</c>) and its cached products
	/// at most (q + 1) / 2 in absolute value, a sum over k &lt;= 4 terms is at most 8 * 4095 * 14,984 =
	/// 490,875,840 in absolute value, inside the q^2 * 2^6 = 709,263,424 the Plantard reduction is exact
	/// for. Below 2^31 its result is the centred remainder (<c>Reduce.plantardMul</c>), so it is the same
	/// whichever representative of inp2 mod q is used. The factor of -2^-32 is removed by the inverse
	/// NTT's final scaling, or by <c>Poly.removePlantardFactor()</c>.
	/// </remarks>
	internal static void PointwiseAccumulate(Poly @out, PolyVec inp1, PolyVec.MulCache inp2) {
		int[] acc = new int[MLKemEngine.N];
		for (int i = 0; i < inp1.m_vec.Length; i++) {
			short[] a = inp1.m_vec[i].Coeffs;
			short[] b = inp2.vector.m_vec[i].Coeffs;
			short[] bz = inp2.products[i];
			for (int j = 0; j < MLKemEngine.N; j += 2) {
				int a0 = a[j];
				int a1 = a[j + 1];
				acc[j] += a0 * b[j] + a1 * bz[j >> 1];
				acc[j + 1] += a0 * b[j + 1] + a1 * b[j];
			}
		}
		short[] r = @out.Coeffs;
		for (int j = 0; j < MLKemEngine.N; j++) {
			r[j] = Reduce.PlantardReduce(acc[j]);
		}
		Arrays.Fill(acc, 0);
	}

	internal virtual void ReducePoly() {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].Reduce();
		}
	}

	internal virtual void AddPoly(PolyVec b) {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].Add(b.m_vec[i]);
		}
	}

	internal virtual void ToBytes(byte[] buf, int off) {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].ToBytes(buf, off + i * MLKemEngine.PolyBytes);
		}
	}

	internal virtual void FromBytes(byte[] buf, int off) {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].FromBytes(buf, off + i * MLKemEngine.PolyBytes);
		}
	}

	internal static int CheckModulus(MLKemEngine engine, byte[] inputBytes) {
		int result = -1;
		for (int i = 0, k = engine.K; i < k; i++) {
			result &= Poly.CheckModulus(inputBytes, i * MLKemEngine.PolyBytes);
		}
		return result;
	}
}
