namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Zcash-format compressed point serialization for BLS12-381 G1 and G2,
/// matching the encoding used by Zcash, Eth2, Filecoin, and the IETF
/// pairing-friendly-curves draft.
/// </summary>
/// <remarks>
/// <para>
/// G1 compressed encoding is 48 bytes; G2 compressed encoding is 96 bytes.
/// The high three bits of the first byte are flags:
/// </para><list type="bullet">
///   <item><description>bit 7 (0x80): compressed (always set in this format)</description></item>
///   <item><description>bit 6 (0x40): infinity (set iff this is the point at infinity)</description></item>
///   <item><description>bit 5 (0x20): y-sign (set iff y &gt; -y in the encoded byte order)</description></item>
/// </list>
/// Because BLS12-381 Fp is 381 bits, the x-coordinate big-endian bytes have
/// three free top bits, which is where the flag bits live. For Fp&amp;sup2;
/// coordinates, Zcash convention orders <c>(c1, c0)</c> — the imaginary
/// part first.
/// <para>
/// The y-sign flag uses the lexicographic ordering of the encoded
/// <c>y</c> versus <c>-y</c>: for Fp this reduces to <c>y &gt; (p-1)/2</c>,
/// for Fp&amp;sup2; to "<c>y.c1 &gt; (p-1)/2</c>, or <c>y.c0 &gt; (p-1)/2</c> when
/// <c>y.c1 == 0</c>".
/// </para><para>
/// Decompression validates the curve equation and the flag combinations but
/// does not perform a prime-order subgroup check — callers that
/// need a <see cref="Bls12_381BasicScheme.KeyValidate">validated</see> public key or
/// a subgroup-checked signature should do that explicitly.</para>
/// </remarks>
public partial class Bls12_381Serialization {
	private const int G1_COMPRESSED_SIZE = 48;

	private const int G2_COMPRESSED_SIZE = 96;

	private const int FLAG_COMPRESSED = 0x80;

	private const int FLAG_INFINITY = 0x40;

	private const int FLAG_SIGN = 0x20;

	private const int FLAG_MASK = FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN;

	private static readonly BigInteger P = Fp2Element.P;

	private static readonly BigInteger HALF_P = P.ShiftRight(1);

	private Bls12_381Serialization() {
	}

	/// <summary>Compress a G1 point to its 48-byte Zcash-format encoding.</summary>
	public static byte[] CompressG1(ECPoint point) {
		if (point.IsInfinity) {
			byte[] result = new byte[G1_COMPRESSED_SIZE];
			result[0] = unchecked((byte)(FLAG_COMPRESSED | FLAG_INFINITY));
			return result;
		}
		ECPoint normalised = point.Normalize();
		BigInteger x = normalised.AffineXCoord.ToBigInteger();
		BigInteger y = normalised.AffineYCoord.ToBigInteger();
		byte[] result_1 = BigIntegers.AsUnsignedByteArray(G1_COMPRESSED_SIZE, x);
		int flags = FLAG_COMPRESSED | (YSignFp(y) << 5);
		result_1[0] |= (byte)flags;
		return result_1;
	}

	/// <summary>
	/// Decompress a 48-byte Zcash-format encoding back to a G1 point on the
	/// supplied curve. Validates the flag combinations and the curve
	/// equation; does not subgroup-check.
	/// </summary>
	public static ECPoint DecompressG1(byte[] bytes, ECCurve curve) {
		if (bytes == null || bytes.Length != G1_COMPRESSED_SIZE) {
			throw new System.ArgumentException("G1 compressed encoding must be " + G1_COMPRESSED_SIZE + " bytes");
		}
		int flags = bytes[0] & 0xff;
		if ((flags & FLAG_COMPRESSED) == 0) {
			throw new System.ArgumentException("G1 compressed flag must be set");
		}
		if ((flags & FLAG_INFINITY) != 0) {
			// Infinity: sign flag must be clear, x bytes (after stripping flags) must be zero.
			if ((flags & FLAG_SIGN) != 0) {
				throw new System.ArgumentException("G1 infinity encoding has sign flag set");
			}
			if (((sbyte)bytes[0] & ~FLAG_MASK & 0xff) != 0) {
				throw new System.ArgumentException("G1 infinity encoding has non-zero x");
			}
			for (int i = 1; i < G1_COMPRESSED_SIZE; ++i) {
				if (bytes[i] != 0) {
					throw new System.ArgumentException("G1 infinity encoding has non-zero x");
				}
			}
			return curve.Infinity;
		}
		int signFlag = (flags & FLAG_SIGN) != 0 ? 1 : 0;
		byte[] xBytes = new byte[G1_COMPRESSED_SIZE];
		JavaSystem.Arraycopy(bytes, 0, xBytes, 0, G1_COMPRESSED_SIZE);
		xBytes[0] &= unchecked((byte)(~FLAG_MASK));
		BigInteger x = new BigInteger(1, xBytes);
		if (x.CompareTo(P) >= 0) {
			throw new System.ArgumentException("G1 x-coordinate not in [0, p)");
		}
		BigInteger ySquared = x.Multiply(x).Mod(P).Multiply(x).Mod(P).Add(BigInteger.ValueOf(4)).Mod(P);
		// p ≡ 3 (mod 4) for BLS12-381 — sqrt via modPow((p+1)/4).
		BigInteger y = ySquared.ModPow(P.Add(BigInteger.ONE).ShiftRight(2), P);
		if (!y.Multiply(y).Mod(P).Equals(ySquared)) {
			throw new System.ArgumentException("G1 x-coordinate is not on the curve");
		}
		if (YSignFp(y) != signFlag) {
			y = P.Subtract(y);
		}
		return curve.CreatePoint(x, y);
	}

	/// <summary>Compress a G2 point to its 96-byte Zcash-format encoding.</summary>
	public static byte[] CompressG2(Bls12_381G2Point point) {
		byte[] result = new byte[G2_COMPRESSED_SIZE];
		if (point.IsInfinity) {
			result[0] = unchecked((byte)(FLAG_COMPRESSED | FLAG_INFINITY));
			return result;
		}
		Fp2Element x = point.X();
		Fp2Element y = point.Y();
		// Zcash convention: c1 occupies bytes [0, 48), c0 occupies [48, 96).
		byte[] c1Bytes = BigIntegers.AsUnsignedByteArray(G1_COMPRESSED_SIZE, x.C1());
		byte[] c0Bytes = BigIntegers.AsUnsignedByteArray(G1_COMPRESSED_SIZE, x.C0());
		JavaSystem.Arraycopy(c1Bytes, 0, result, 0, G1_COMPRESSED_SIZE);
		JavaSystem.Arraycopy(c0Bytes, 0, result, G1_COMPRESSED_SIZE, G1_COMPRESSED_SIZE);
		int flags = FLAG_COMPRESSED | (YSignFp2(y) << 5);
		result[0] |= (byte)flags;
		return result;
	}

	/// <summary>
	/// Decompress a 96-byte Zcash-format encoding back to a G2 point.
	/// Validates the flag combinations, that the recovered x is in Fp&amp;sup2;,
	/// and that <c>(x, y)</c> satisfies the G2 curve equation; does not
	/// subgroup-check.
	/// </summary>
	public static Bls12_381G2Point DecompressG2(byte[] bytes) {
		if (bytes == null || bytes.Length != G2_COMPRESSED_SIZE) {
			throw new System.ArgumentException("G2 compressed encoding must be " + G2_COMPRESSED_SIZE + " bytes");
		}
		int flags = bytes[0] & 0xff;
		if ((flags & FLAG_COMPRESSED) == 0) {
			throw new System.ArgumentException("G2 compressed flag must be set");
		}
		if ((flags & FLAG_INFINITY) != 0) {
			if ((flags & FLAG_SIGN) != 0) {
				throw new System.ArgumentException("G2 infinity encoding has sign flag set");
			}
			if (((sbyte)bytes[0] & ~FLAG_MASK & 0xff) != 0) {
				throw new System.ArgumentException("G2 infinity encoding has non-zero x");
			}
			for (int i = 1; i < G2_COMPRESSED_SIZE; ++i) {
				if (bytes[i] != 0) {
					throw new System.ArgumentException("G2 infinity encoding has non-zero x");
				}
			}
			return Bls12_381G2Point.Infinity;
		}
		int signFlag = (flags & FLAG_SIGN) != 0 ? 1 : 0;
		byte[] c1Bytes = new byte[G1_COMPRESSED_SIZE];
		JavaSystem.Arraycopy(bytes, 0, c1Bytes, 0, G1_COMPRESSED_SIZE);
		c1Bytes[0] &= unchecked((byte)(~FLAG_MASK));
		BigInteger xC1 = new BigInteger(1, c1Bytes);
		byte[] c0Bytes = new byte[G1_COMPRESSED_SIZE];
		JavaSystem.Arraycopy(bytes, G1_COMPRESSED_SIZE, c0Bytes, 0, G1_COMPRESSED_SIZE);
		BigInteger xC0 = new BigInteger(1, c0Bytes);
		if (xC0.CompareTo(P) >= 0 || xC1.CompareTo(P) >= 0) {
			throw new System.ArgumentException("G2 x-coordinate components not in [0, p)");
		}
		Fp2Element x = Fp2Element.Of(xC0, xC1);
		// y^2 = x^3 + 4*(1+I) over Fp^2.
		Fp2Element ySquared = x.Square().Mul(x).Add(Bls12_381G2Point.B);
		Fp2Element y = ySquared.SqrtOrNull();
		if (y == null) {
			throw new System.ArgumentException("G2 x-coordinate is not on the curve");
		}
		if (YSignFp2(y) != signFlag) {
			y = y.Neg();
		}
		return Bls12_381G2Point.Of(x, y);
	}

	private static int YSignFp(BigInteger y) {
		return y.CompareTo(HALF_P) > 0 ? 1 : 0;
	}

	private static int YSignFp2(Fp2Element y) {
		if (y.C1().Signum() != 0) {
			return y.C1().CompareTo(HALF_P) > 0 ? 1 : 0;
		}
		return y.C0().CompareTo(HALF_P) > 0 ? 1 : 0;
	}
}
