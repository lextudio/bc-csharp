namespace Org.BouncyCastle.Crypto.Agreement.Srp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Srp6Utilities {
	private static BigInteger ZERO = BigInteger.ValueOf(0);

	private static BigInteger ONE = BigInteger.ValueOf(1);

	public static BigInteger CalculateK(IDigest digest, BigInteger N, BigInteger g) {
		return HashPaddedPair(digest, N, N, g);
	}

	public static BigInteger CalculateU(IDigest digest, BigInteger N, BigInteger A, BigInteger B) {
		return HashPaddedPair(digest, N, A, B);
	}

	public static BigInteger CalculateX(IDigest digest, BigInteger N, byte[] salt, byte[] identity, byte[] password) {
		byte[] output = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(identity, 0, identity.Length);
		digest.Update(unchecked((byte)(':')));
		digest.BlockUpdate(password, 0, password.Length);
		digest.DoFinal(output, 0);
		digest.BlockUpdate(salt, 0, salt.Length);
		digest.BlockUpdate(output, 0, output.Length);
		digest.DoFinal(output, 0);
		return new BigInteger(1, output);
	}

	public static BigInteger GeneratePrivateValue(IDigest digest, BigInteger N, BigInteger g, SecureRandom random) {
		int minBits = JavaMath.Min(256, N.BitLength() / 2);
		BigInteger min = ONE.ShiftLeft(minBits - 1);
		BigInteger max = N.Subtract(ONE);
		return BigIntegers.CreateRandomInRange(min, max, random);
	}

	public static BigInteger ValidatePublicValue(BigInteger N, BigInteger val) {
		val = val.Mod(N);
		// Check that val % N != 0
		if (val.Equals(ZERO)) {
			throw new CryptoException("Invalid public value: 0");
		}
		return val;
	}

	/// <summary>
	/// Computes the client evidence message (M1) according to the standard routine:
	/// M1 = H( A | B | S )
	/// </summary>
	/// <param name="digest">The Digest used as the hashing function H</param>
	/// <param name="N">Modulus used to get the pad length</param>
	/// <param name="A">The public client value</param>
	/// <param name="B">The public server value</param>
	/// <param name="S">The secret calculated by both sides</param>
	/// <returns>M1 The calculated client evidence message</returns>
	public static BigInteger CalculateM1(IDigest digest, BigInteger N, BigInteger A, BigInteger B, BigInteger S) {
		return new BigInteger(1, CalculateM1Encoded(digest, N, A, B, S));
	}

	/// <summary>
	/// Computes the server evidence message (M2) according to the standard routine:
	/// M2 = H( A | M1 | S )
	/// </summary>
	/// <param name="digest">The Digest used as the hashing function H</param>
	/// <param name="N">Modulus used to get the pad length</param>
	/// <param name="A">The public client value</param>
	/// <param name="M1">The client evidence message</param>
	/// <param name="S">The secret calculated by both sides</param>
	/// <returns>M2 The calculated server evidence message</returns>
	public static BigInteger CalculateM2(IDigest digest, BigInteger N, BigInteger A, BigInteger M1, BigInteger S) {
		return new BigInteger(1, CalculateM2Encoded(digest, N, A, M1, S));
	}

	/// <summary>Computes the final Key according to the standard routine: Key = H(S)</summary>
	/// <param name="digest">The Digest used as the hashing function H</param>
	/// <param name="N">Modulus used to get the pad length</param>
	/// <param name="S">The secret calculated by both sides</param>
	/// <returns>the final Key value.</returns>
	public static BigInteger CalculateKey(IDigest digest, BigInteger N, BigInteger S) {
		int padLength = (N.BitLength() + 7) / 8;
		byte[] _S = GetPadded(S, padLength);
		digest.BlockUpdate(_S, 0, _S.Length);
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(1, output);
	}

	/// <summary>
	/// As <see cref="Srp6Utilities.CalculateM1"/>, but leaving
	/// the result in the digest's own fixed-width output form for <c>constantTimeEquals</c>.
	/// </summary>
	internal static byte[] CalculateM1Encoded(IDigest digest, BigInteger N, BigInteger A, BigInteger B, BigInteger S) {
		return HashPaddedTriplet(digest, N, A, B, S);
	}

	/// <summary>
	/// As <see cref="Srp6Utilities.CalculateM2"/>, but leaving
	/// the result in the digest's own fixed-width output form for <c>constantTimeEquals</c>.
	/// </summary>
	internal static byte[] CalculateM2Encoded(IDigest digest, BigInteger N, BigInteger A, BigInteger M1, BigInteger S) {
		return HashPaddedTriplet(digest, N, A, M1, S);
	}

	private static byte[] HashPaddedTriplet(IDigest digest, BigInteger N, BigInteger n1, BigInteger n2, BigInteger n3) {
		int padLength = (N.BitLength() + 7) / 8;
		byte[] n1_bytes = GetPadded(n1, padLength);
		byte[] n2_bytes = GetPadded(n2, padLength);
		byte[] n3_bytes = GetPadded(n3, padLength);
		digest.BlockUpdate(n1_bytes, 0, n1_bytes.Length);
		digest.BlockUpdate(n2_bytes, 0, n2_bytes.Length);
		digest.BlockUpdate(n3_bytes, 0, n3_bytes.Length);
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return output;
	}

	private static BigInteger HashPaddedPair(IDigest digest, BigInteger N, BigInteger n1, BigInteger n2) {
		int padLength = (N.BitLength() + 7) / 8;
		byte[] n1_bytes = GetPadded(n1, padLength);
		byte[] n2_bytes = GetPadded(n2, padLength);
		digest.BlockUpdate(n1_bytes, 0, n1_bytes.Length);
		digest.BlockUpdate(n2_bytes, 0, n2_bytes.Length);
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(1, output);
	}

	private static byte[] GetPadded(BigInteger n, int length) {
		byte[] bs = BigIntegers.AsUnsignedByteArray(n);
		if (bs.Length < length) {
			byte[] tmp = new byte[length];
			JavaSystem.Arraycopy(bs, 0, tmp, length - bs.Length, bs.Length);
			bs = tmp;
		}
		return bs;
	}

	/// <summary>
	/// Constant-time comparison of an evidence message received from the peer against the locally
	/// computed one.
	/// </summary>
	/// <param name="expectedEnc">the locally computed evidence message, as the digest produced it.</param>
	/// <param name="supplied">the evidence message received from the peer.</param>
	/// <returns>true if the two are equal.</returns>
	/// <remarks>
	/// The expected value is kept in its raw digest-output form so the comparison runs over a fixed
	/// number of bytes: read back as a BigInteger its encoding is minimal, so the length alone would
	/// vary with the secret-derived value. The supplied value is a non-negative digest output too,
	/// so one that is negative or too large to be one cannot match and is rejected before any
	/// comparison - a decision taken purely on what the peer sent, which reveals nothing.
	/// </remarks>
	internal static bool ConstantTimeEquals(byte[] expectedEnc, BigInteger supplied) {
		if (supplied.Signum() < 0 || supplied.BitLength() > expectedEnc.Length * 8) {
			return false;
		}
		byte[] suppliedEnc = BigIntegers.AsUnsignedByteArray(expectedEnc.Length, supplied);
		bool rv = Arrays.ConstantTimeAreEqual(expectedEnc, suppliedEnc);
		Arrays.Fill(suppliedEnc, unchecked((byte)(0)));
		return rv;
	}
}
