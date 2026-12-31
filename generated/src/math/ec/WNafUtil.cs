namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IECPointMap = Org.BouncyCastle.Math.EC.IECPointMap;

public abstract partial class WNafUtilities {
	public static readonly string PrecompName = "bc_wnaf";

	private static readonly int[] DEFAULT_WINDOW_SIZE_CUTOFFS = new int[] { 13, 41, 121, 337, 897, 2305 };

	private const int MAX_WIDTH = 16;

	private static readonly byte[] EMPTY_BYTES = new byte[0];

	private static readonly int[] EMPTY_INTS = new int[0];

	private static readonly ECPoint[] EMPTY_POINTS = new ECPoint[0];

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(int val_confWidth) {
			this.val_confWidth = val_confWidth;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			WNafPreCompInfo existingWNaf = (existing is WNafPreCompInfo) ? (WNafPreCompInfo)existing : null;
			if (null != existingWNaf && existingWNaf.ConfWidth == val_confWidth) {
				existingWNaf.SetPromotionCountdown(0);
				return existingWNaf;
			}
			WNafPreCompInfo result = new WNafPreCompInfo();
			result.SetPromotionCountdown(0);
			result.SetConfWidth(val_confWidth);
			if (null != existingWNaf) {
				result.SetPreComp(existingWNaf.PreComp);
				result.SetPreCompNeg(existingWNaf.PreCompNeg);
				result.SetTwice(existingWNaf.Twice);
				result.SetWidth(existingWNaf.Width);
			}
			return result;
		}

		internal readonly int val_confWidth;
	}

	public static void ConfigureBasepoint(ECPoint p) {
		ECCurve c = p.Curve;
		if (null == c) {
			return;
		}
		BigInteger n = c.Order;
		int bits = (null == n) ? c.FieldSize + 1 : n.BitLength();
		int confWidth = JavaMath.Min(MAX_WIDTH, GetWindowSize(bits) + 3);
		c.Precompute(p, PrecompName, new IPreCompCallback_1(confWidth));
	}

	public static int[] GenerateCompactNaf(BigInteger k) {
		if ((k.BitLength() >>> 16) != 0) {
			throw new System.ArgumentException("'k' must have bitlength < 2^16");
		}
		if (k.Signum() == 0) {
			return EMPTY_INTS;
		}
		BigInteger _3k = k.ShiftLeft(1).Add(k);
		int bits = _3k.BitLength();
		int[] naf = new int[bits >> 1];
		BigInteger diff = _3k.Xor(k);
		int highBit = bits - 1;
		int length = 0;
		int zeroes = 0;
		for (int i = 1; i < highBit; ++i) {
			if (!diff.TestBit(i)) {
				++zeroes;
				continue;
			}
			int digit = k.TestBit(i) ? -1 : 1;
			naf[length++] = (digit << 16) | zeroes;
			zeroes = 1;
			++i;
		}
		naf[length++] = (1 << 16) | zeroes;
		if (naf.Length > length) {
			naf = Trim(naf, length);
		}
		return naf;
	}

	public static int[] GenerateCompactWindowNaf(int width, BigInteger k) {
		if (width == 2) {
			return GenerateCompactNaf(k);
		}
		if (width < 2 || width > 16) {
			throw new System.ArgumentException("'width' must be in the range [2, 16]");
		}
		if ((k.BitLength() >>> 16) != 0) {
			throw new System.ArgumentException("'k' must have bitlength < 2^16");
		}
		if (k.Signum() == 0) {
			return EMPTY_INTS;
		}
		int[] wnaf = new int[k.BitLength() / width + 1];
		// 2^width and a mask and sign bit set accordingly
		int pow2 = 1 << width;
		int mask = pow2 - 1;
		int sign = pow2 >>> 1;
		bool carry = false;
		int length = 0;
		int pos = 0;
		while (pos <= k.BitLength()) {
			if (k.TestBit(pos) == carry) {
				++pos;
				continue;
			}
			k = k.ShiftRight(pos);
			int digit = k.IntValue() & mask;
			if (carry) {
				++digit;
			}
			carry = (digit & sign) != 0;
			if (carry) {
				digit -= pow2;
			}
			int zeroes = length > 0 ? pos - 1 : pos;
			wnaf[length++] = (digit << 16) | zeroes;
			pos = width;
		}
		// Reduce the WNAF array to its actual length
		if (wnaf.Length > length) {
			wnaf = Trim(wnaf, length);
		}
		return wnaf;
	}

	public static byte[] GenerateJsf(BigInteger g, BigInteger h) {
		int digits = JavaMath.Max(g.BitLength(), h.BitLength()) + 1;
		byte[] jsf = new byte[digits];
		BigInteger k0 = g;
		BigInteger k1 = h;
		int j = 0;
		int d0 = 0;
		int d1 = 0;
		int offset = 0;
		while ((d0 | d1) != 0 || k0.BitLength() > offset || k1.BitLength() > offset) {
			int n0 = ((k0.IntValue() >>> offset) + d0) & 7;
			int n1 = ((k1.IntValue() >>> offset) + d1) & 7;
			int u0 = n0 & 1;
			if (u0 != 0) {
				u0 -= (n0 & 2);
				if ((n0 + u0) == 4 && (n1 & 3) == 2) {
					u0 = -u0;
				}
			}
			int u1 = n1 & 1;
			if (u1 != 0) {
				u1 -= (n1 & 2);
				if ((n1 + u1) == 4 && (n0 & 3) == 2) {
					u1 = -u1;
				}
			}
			if ((d0 << 1) == 1 + u0) {
				d0 ^= 1;
			}
			if ((d1 << 1) == 1 + u1) {
				d1 ^= 1;
			}
			if (++offset == 30) {
				offset = 0;
				k0 = k0.ShiftRight(30);
				k1 = k1.ShiftRight(30);
			}
			jsf[j++] = (byte)((u0 << 4) | (u1 & 0xF));
		}
		// Reduce the JSF array to its actual length
		if (jsf.Length > j) {
			jsf = Trim(jsf, j);
		}
		return jsf;
	}

	public static byte[] GenerateNaf(BigInteger k) {
		if (k.Signum() == 0) {
			return EMPTY_BYTES;
		}
		BigInteger _3k = k.ShiftLeft(1).Add(k);
		int digits = _3k.BitLength() - 1;
		byte[] naf = new byte[digits];
		BigInteger diff = _3k.Xor(k);
		for (int i = 1; i < digits; ++i) {
			if (diff.TestBit(i)) {
				naf[i - 1] = (byte)(k.TestBit(i) ? -1 : 1);
				++i;
			}
		}
		naf[digits - 1] = 1;
		return naf;
	}

	/// <summary>Computes the Window NAF (non-adjacent Form) of an integer.</summary>
	/// <param name="width">
	/// The width <c>w</c> of the Window NAF. The width is
	/// defined as the minimal number <c>w</c>, such that for any
	/// <c>w</c> consecutive digits in the resulting representation, at
	/// most one is non-zero.
	/// </param>
	/// <param name="k">The integer of which the Window NAF is computed.</param>
	/// <returns>
	/// The Window NAF of the given width, such that the following holds:
	/// <c>k = &amp;sum;i=0l-1 ki2i
	/// </c>, where the <c>ki</c> denote the elements of the
	/// returned <c>byte[]</c>.
	/// </returns>
	public static byte[] GenerateWindowNaf(int width, BigInteger k) {
		if (width == 2) {
			return GenerateNaf(k);
		}
		if (width < 2 || width > 8) {
			throw new System.ArgumentException("'width' must be in the range [2, 8]");
		}
		if (k.Signum() == 0) {
			return EMPTY_BYTES;
		}
		byte[] wnaf = new byte[k.BitLength() + 1];
		// 2^width and a mask and sign bit set accordingly
		int pow2 = 1 << width;
		int mask = pow2 - 1;
		int sign = pow2 >>> 1;
		bool carry = false;
		int length = 0;
		int pos = 0;
		while (pos <= k.BitLength()) {
			if (k.TestBit(pos) == carry) {
				++pos;
				continue;
			}
			k = k.ShiftRight(pos);
			int digit = k.IntValue() & mask;
			if (carry) {
				++digit;
			}
			carry = (digit & sign) != 0;
			if (carry) {
				digit -= pow2;
			}
			length += (length > 0) ? pos - 1 : pos;
			wnaf[length++] = (byte)digit;
			pos = width;
		}
		// Reduce the WNAF array to its actual length
		if (wnaf.Length > length) {
			wnaf = Trim(wnaf, length);
		}
		return wnaf;
	}

	public static int GetNafWeight(BigInteger k) {
		if (k.Signum() == 0) {
			return 0;
		}
		BigInteger _3k = k.ShiftLeft(1).Add(k);
		BigInteger diff = _3k.Xor(k);
		return diff.BitCount();
	}

	public static WNafPreCompInfo GetWNafPreCompInfo(ECPoint p) {
		return GetWNafPreCompInfo(p.Curve.GetPreCompInfo(p, PrecompName));
	}

	public static WNafPreCompInfo GetWNafPreCompInfo(IPreCompInfo preCompInfo) {
		return (preCompInfo is WNafPreCompInfo) ? (WNafPreCompInfo)preCompInfo : null;
	}

	/// <summary>Determine window width to use for a scalar multiplication of the given size.</summary>
	/// <param name="bits">the bit-length of the scalar to multiply by</param>
	/// <returns>the window size to use</returns>
	public static int GetWindowSize(int bits) {
		return GetWindowSize(bits, DEFAULT_WINDOW_SIZE_CUTOFFS, MAX_WIDTH);
	}

	/// <summary>Determine window width to use for a scalar multiplication of the given size.</summary>
	/// <param name="bits">the bit-length of the scalar to multiply by</param>
	/// <param name="maxWidth">the maximum window width to return</param>
	/// <returns>the window size to use</returns>
	public static int GetWindowSize(int bits, int maxWidth) {
		return GetWindowSize(bits, DEFAULT_WINDOW_SIZE_CUTOFFS, maxWidth);
	}

	/// <summary>Determine window width to use for a scalar multiplication of the given size.</summary>
	/// <param name="bits">the bit-length of the scalar to multiply by</param>
	/// <param name="windowSizeCutoffs">a monotonically increasing list of bit sizes at which to increment the window width</param>
	/// <returns>the window size to use</returns>
	public static int GetWindowSize(int bits, int[] windowSizeCutoffs) {
		return GetWindowSize(bits, windowSizeCutoffs, MAX_WIDTH);
	}

	/// <summary>Determine window width to use for a scalar multiplication of the given size.</summary>
	/// <param name="bits">the bit-length of the scalar to multiply by</param>
	/// <param name="windowSizeCutoffs">a monotonically increasing list of bit sizes at which to increment the window width</param>
	/// <param name="maxWidth">the maximum window width to return</param>
	/// <returns>the window size to use</returns>
	public static int GetWindowSize(int bits, int[] windowSizeCutoffs, int maxWidth) {
		int w = 0;
		for (; w < windowSizeCutoffs.Length; ++w) {
			if (bits < windowSizeCutoffs[w]) {
				break;
			}
		}
		return JavaMath.Max(2, JavaMath.Min(maxWidth, w + 2));
	}

	internal sealed class IPreCompCallback_2 : IPreCompCallback {
		internal IPreCompCallback_2(int val_minWidth, bool val_includeNegated, ECPoint val_p, ECCurve val_c) {
			this.val_minWidth = val_minWidth;
			this.val_includeNegated = val_includeNegated;
			this.val_p = val_p;
			this.val_c = val_c;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			WNafPreCompInfo existingWNaf = (existing is WNafPreCompInfo) ? (WNafPreCompInfo)existing : null;
			int width = JavaMath.Max(2, JavaMath.Min(MAX_WIDTH, val_minWidth));
			int reqPreCompLen = 1 << (width - 2);
			if (CheckExisting(existingWNaf, width, reqPreCompLen, val_includeNegated)) {
				existingWNaf.DecrementPromotionCountdown();
				return existingWNaf;
			}
			WNafPreCompInfo result = new WNafPreCompInfo();
			ECPoint[] preComp = null;
			ECPoint[] preCompNeg = null;
			ECPoint twiceP = null;
			if (null != existingWNaf) {
				int promotionCountdown = existingWNaf.DecrementPromotionCountdown();
				result.SetPromotionCountdown(promotionCountdown);
				int confWidth = existingWNaf.ConfWidth;
				result.SetConfWidth(confWidth);
				preComp = existingWNaf.PreComp;
				preCompNeg = existingWNaf.PreCompNeg;
				twiceP = existingWNaf.Twice;
			}
			width = JavaMath.Min(MAX_WIDTH, JavaMath.Max(result.ConfWidth, width));
			reqPreCompLen = 1 << (width - 2);
			int iniPreCompLen = 0;
			if (null == preComp) {
				preComp = EMPTY_POINTS;
			}
			else {
				iniPreCompLen = preComp.Length;
			}
			if (iniPreCompLen < reqPreCompLen) {
				preComp = WNafUtilities.ResizeTable(preComp, reqPreCompLen);
				if (reqPreCompLen == 1) {
					preComp[0] = val_p.Normalize();
				}
				else {
					int curPreCompLen = iniPreCompLen;
					if (curPreCompLen == 0) {
						preComp[0] = val_p;
						curPreCompLen = 1;
					}
					ECFieldElement iso = null;
					if (reqPreCompLen == 2) {
						preComp[1] = val_p.ThreeTimes();
					}
					else {
						ECPoint isoTwiceP = twiceP;
						ECPoint last = preComp[curPreCompLen - 1];
						if (null == isoTwiceP) {
							isoTwiceP = preComp[0].Twice();
							twiceP = isoTwiceP;
							/*
							 * For Fp curves with Jacobian projective coordinates, use a (quasi-)isomorphism
							 * where 'twiceP' is "affine", so that the subsequent additions are cheaper. This
							 * also requires scaling the initial point's X, Y coordinates, and reversing the
							 * isomorphism as part of the subsequent normalization.
							 *
							 *  NOTE: The correctness of this optimization depends on:
							 *      1) additions do not use the curve's A, B coefficients.
							 *      2) no special cases (i.e. Q +/- Q) when calculating 1P, 3P, 5P, ...
							 */
							if (!twiceP.IsInfinity && ECAlgorithms.IsFpCurve(val_c) && val_c.FieldSize >= 64) {
								switch (val_c.CoordinateSystem) {
								case ECCurve.CoordJacobian:
								case ECCurve.CoordJacobianChudnovsky:
								case ECCurve.CoordJacobianModified:
									{
										iso = twiceP.GetZCoord(0);
										// TODO Perhaps a method that replaces Z with one would be better
										isoTwiceP = val_c.CreateRawPoint(twiceP.XCoord, twiceP.YCoord);
										ECFieldElement iso2 = iso.Square();
										ECFieldElement iso3 = iso2.Multiply(iso);
										last = last.ScaleX(iso2).ScaleY(iso3);
										if (iniPreCompLen == 0) {
											preComp[0] = last;
										}
										break;
									}
								}
							}
						}
						while (curPreCompLen < reqPreCompLen) {
							/*
							 * Compute the new ECPoints for the precomputation array. The values 1, 3,
							 * 5, ..., 2^(width-1)-1 times p are computed
							 */
							preComp[curPreCompLen++] = last = last.Add(isoTwiceP);
						}
						if (null != iso && WNafUtilities.ContainsInfinity(preComp, iniPreCompLen, reqPreCompLen)) {
							/*
							 * P has small odd order, so the table met the Q +/- Q special cases the
							 * isomorphism does not handle (the doubling case would use the wrong A):
							 * rebuild it by plain addition on the curve itself.
							 */
							iso = null;
							if (iniPreCompLen == 0) {
								preComp[0] = val_p;
							}
							curPreCompLen = JavaMath.Max(1, iniPreCompLen);
							last = preComp[curPreCompLen - 1];
							while (curPreCompLen < reqPreCompLen) {
								preComp[curPreCompLen++] = last = last.Add(twiceP);
							}
						}
					}
					/*
					 * Having oft-used operands in affine form makes operations faster.
					 */
					val_c.NormalizeAll(preComp, iniPreCompLen, reqPreCompLen - iniPreCompLen, iso);
				}
			}
			if (val_includeNegated) {
				int pos;
				if (null == preCompNeg) {
					pos = 0;
					preCompNeg = new ECPoint[reqPreCompLen];
				}
				else {
					pos = preCompNeg.Length;
					if (pos < reqPreCompLen) {
						preCompNeg = WNafUtilities.ResizeTable(preCompNeg, reqPreCompLen);
					}
				}
				while (pos < reqPreCompLen) {
					preCompNeg[pos] = preComp[pos].Negate();
					++pos;
				}
			}
			result.SetPreComp(preComp);
			result.SetPreCompNeg(preCompNeg);
			result.SetTwice(twiceP);
			result.SetWidth(width);
			return result;
		}

		internal bool CheckExisting(WNafPreCompInfo existingWNaf, int width, int reqPreCompLen, bool includeNegated) {
			return null != existingWNaf && existingWNaf.Width >= JavaMath.Max(existingWNaf.ConfWidth, width) && CheckTable(existingWNaf.PreComp, reqPreCompLen) && (!includeNegated || CheckTable(existingWNaf.PreCompNeg, reqPreCompLen));
		}

		internal bool CheckTable(ECPoint[] table, int reqLen) {
			return null != table && table.Length >= reqLen;
		}

		internal readonly int val_minWidth;

		internal readonly bool val_includeNegated;

		internal readonly ECPoint val_p;

		internal readonly ECCurve val_c;
	}

	public static WNafPreCompInfo Precompute(ECPoint p, int minWidth, bool includeNegated) {
		ECCurve c = p.Curve;
		return (WNafPreCompInfo)c.Precompute(p, PrecompName, new IPreCompCallback_2(minWidth, includeNegated, p, c));
	}

	internal sealed class IPreCompCallback_3 : IPreCompCallback {
		internal IPreCompCallback_3(WNafPreCompInfo val_fromWNaf, bool val_includeNegated, IECPointMap val_pointMap) {
			this.val_fromWNaf = val_fromWNaf;
			this.val_includeNegated = val_includeNegated;
			this.val_pointMap = val_pointMap;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			WNafPreCompInfo existingWNaf = (existing is WNafPreCompInfo) ? (WNafPreCompInfo)existing : null;
			int width = val_fromWNaf.Width;
			int reqPreCompLen = val_fromWNaf.PreComp.Length;
			if (CheckExisting(existingWNaf, width, reqPreCompLen, val_includeNegated)) {
				existingWNaf.DecrementPromotionCountdown();
				return existingWNaf;
			}
			/*
			 * TODO Ideally this method would support incremental calculation, but given the
			 * existing use-cases it would be of little-to-no benefit.
			 */
			WNafPreCompInfo result = new WNafPreCompInfo();
			result.SetPromotionCountdown(val_fromWNaf.GetPromotionCountdown());
			ECPoint twiceFrom = val_fromWNaf.Twice;
			if (null != twiceFrom) {
				ECPoint twice = val_pointMap.Map(twiceFrom);
				result.SetTwice(twice);
			}
			ECPoint[] preCompFrom = val_fromWNaf.PreComp;
			ECPoint[] preComp = new ECPoint[preCompFrom.Length];
			for (int i = 0; i < preCompFrom.Length; ++i) {
				preComp[i] = val_pointMap.Map(preCompFrom[i]);
			}
			result.SetPreComp(preComp);
			result.SetWidth(width);
			if (val_includeNegated) {
				ECPoint[] preCompNeg = new ECPoint[preComp.Length];
				for (int i = 0; i < preCompNeg.Length; ++i) {
					preCompNeg[i] = preComp[i].Negate();
				}
				result.SetPreCompNeg(preCompNeg);
			}
			return result;
		}

		internal bool CheckExisting(WNafPreCompInfo existingWNaf, int width, int reqPreCompLen, bool includeNegated) {
			return null != existingWNaf && existingWNaf.Width >= width && CheckTable(existingWNaf.PreComp, reqPreCompLen) && (!includeNegated || CheckTable(existingWNaf.PreCompNeg, reqPreCompLen));
		}

		internal bool CheckTable(ECPoint[] table, int reqLen) {
			return null != table && table.Length >= reqLen;
		}

		internal readonly WNafPreCompInfo val_fromWNaf;

		internal readonly bool val_includeNegated;

		internal readonly IECPointMap val_pointMap;
	}

	public static WNafPreCompInfo PrecomputeWithPointMap(ECPoint p, IECPointMap pointMap, WNafPreCompInfo fromWNaf, bool includeNegated) {
		ECCurve c = p.Curve;
		return (WNafPreCompInfo)c.Precompute(p, PrecompName, new IPreCompCallback_3(fromWNaf, includeNegated, pointMap));
	}

	private static byte[] Trim(byte[] a, int length) {
		byte[] result = new byte[length];
		JavaSystem.Arraycopy(a, 0, result, 0, result.Length);
		return result;
	}

	private static int[] Trim(int[] a, int length) {
		int[] result = new int[length];
		JavaSystem.Arraycopy(a, 0, result, 0, result.Length);
		return result;
	}

	private static bool ContainsInfinity(ECPoint[] table, int from, int to) {
		for (int i = from; i < to; ++i) {
			if (table[i].IsInfinity) {
				return true;
			}
		}
		return false;
	}

	private static ECPoint[] ResizeTable(ECPoint[] a, int length) {
		ECPoint[] result = new ECPoint[length];
		JavaSystem.Arraycopy(a, 0, result, 0, a.Length);
		return result;
	}
}
