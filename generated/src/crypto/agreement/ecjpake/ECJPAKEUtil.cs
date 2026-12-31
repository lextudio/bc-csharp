namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Primitives needed for a EC J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// The recommended way to perform an EC J-PAKE exchange is by using
/// two <see cref="EcjpakeParticipant"/>s.  Internally, those participants
/// call these primitive operations in <see cref="EcjpakeUtil"/>.
/// </para><para>
/// The primitives, however, can be used without a <see cref="EcjpakeParticipant"/>
/// if needed.</para>
/// </remarks>
public partial class EcjpakeUtil {
	internal static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	internal static readonly BigInteger ONE = BigInteger.ValueOf(1);

	/// <summary>Return a value that can be used as x1, x2, x3 or x4 during round 1.</summary>
	/// <remarks>The returned value is a random value in the range <c>[1, n-1]</c>.</remarks>
	public static BigInteger GenerateX1(BigInteger n, SecureRandom random) {
		BigInteger min = ONE;
		BigInteger max = n.Subtract(ONE);
		return BigIntegers.CreateRandomInRange(min, max, random);
	}

	/// <summary>Converts the given password to a <c>BigInteger</c> mod n.</summary>
	public static BigInteger CalculateS(BigInteger n, byte[] password) {
		BigInteger s = (new BigInteger(1, password)).Mod(n);
		if (s.Signum() == 0) {
			throw new CryptoException("MUST ensure s is not equal to 0 modulo n");
		}
		return s;
	}

	/// <summary>Converts the given password to a <c>BigInteger</c> mod n.</summary>
	public static BigInteger CalculateS(BigInteger n, char[] password) {
		return CalculateS(n, Strings.ToUtf8ByteArray(password));
	}

	/// <summary>Calculate g^x as done in round 1.</summary>
	public static ECPoint CalculateGx(ECPoint g, BigInteger x) {
		// x is a round 1 private value: constant-time, not the curve's default wNAF multiplier
		// (the curve carries its order - ECJPAKECurve requires it)
		return ECAlgorithms.MultiplySecret(g, x);
	}

	/// <summary>Calculate ga as done in round 2.</summary>
	public static ECPoint CalculateGA(ECPoint gx1, ECPoint gx3, ECPoint gx4) {
		// ga = g^(x1+x3+x4) = g^x1 * g^x3 * g^x4
		return gx1.Add(gx3).Add(gx4);
	}

	/// <summary>Calculate x2 * s as done in round 2.</summary>
	public static BigInteger CalculateX2s(BigInteger n, BigInteger x2, BigInteger s) {
		return x2.Multiply(s).Mod(n);
	}

	/// <summary>Calculate A as done in round 2.</summary>
	public static ECPoint CalculateA(ECPoint gA, BigInteger x2s) {
		// A = ga^(x*s); x2s derives from the private x2 and the password: constant-time
		return ECAlgorithms.MultiplySecret(gA, x2s);
	}

	/// <summary>
	/// Calculate a zero knowledge proof of x using Schnorr's signature.
	/// The returned object has two fields {g^v, r = v-x*h} for x.
	/// </summary>
	public static ECSchnorrZkp CalculateZeroKnowledgeProof(ECPoint generator, BigInteger n, BigInteger x, ECPoint X, IDigest digest, string userID, SecureRandom random) {
		/* Generate a random v from [1, n-1], and compute V = G*v */
		BigInteger v = BigIntegers.CreateRandomInRange(BigInteger.ONE, n.Subtract(BigInteger.ONE), random);
		// v blinds x in the proof, so it is as secret as x itself: constant-time
		ECPoint V = ECAlgorithms.MultiplySecret(generator, v, n);
		BigInteger h = CalculateHashForZeroKnowledgeProof(generator, V, X, userID, digest);
		// h
		// r = v-x*h mod n
		return new ECSchnorrZkp(V, v.Subtract(x.Multiply(h)).Mod(n));
	}

	private static BigInteger CalculateHashForZeroKnowledgeProof(ECPoint g, ECPoint v, ECPoint x, string participantId, IDigest digest) {
		digest.Reset();
		UpdateDigestIncludingSize(digest, g);
		UpdateDigestIncludingSize(digest, v);
		UpdateDigestIncludingSize(digest, x);
		UpdateDigestIncludingSize(digest, participantId);
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(output);
	}

	private static void UpdateDigestIncludingSize(IDigest digest, ECPoint ecPoint) {
		byte[] byteArray = ecPoint.GetEncoded(true);
		digest.BlockUpdate(IntToByteArray(byteArray.Length), 0, 4);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigestIncludingSize(IDigest digest, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		digest.BlockUpdate(IntToByteArray(byteArray.Length), 0, 4);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	/// <summary>
	/// Validates the zero knowledge proof (generated by
	/// <see cref="EcjpakeUtil.CalculateZeroKnowledgeProof"/>)
	/// is correct.
	/// </summary>
	/// <exception cref="CryptoException">if the zero knowledge proof is not correct</exception>
	public static void ValidateZeroKnowledgeProof(ECPoint generator, ECPoint X, ECSchnorrZkp zkp, BigInteger q, BigInteger n, ECCurve curve, BigInteger coFactor, string userID, IDigest digest) {
		ECPoint V = zkp.GetV();
		BigInteger r = zkp.Getr();
		/* ZKP: {V=G*v, r} */
		BigInteger h = CalculateHashForZeroKnowledgeProof(generator, V, X, userID, digest);
		/* Public key validation based on the following paper (Sec 3)
		 * Antipa A., Brown D., Menezes A., Struik R. and Vanstone S.
		 * "Validation of elliptic curve public keys", PKC, 2002
		 * https://iacr.org/archive/pkc2003/25670211/25670211.pdf
		 */
		// 1. X != infinity
		if (X.IsInfinity) {
			throw new CryptoException("Zero-knowledge proof validation failed: X cannot equal infinity");
		}
		ECPoint x_normalized = X.Normalize();
		// 2. Check x and y coordinates are in Fq, i.e., x, y in [0, q-1]
		if (x_normalized.AffineXCoord.ToBigInteger().Signum() < 0 || x_normalized.AffineXCoord.ToBigInteger().CompareTo(q) >= 0 || x_normalized.AffineYCoord.ToBigInteger().Signum() < 0 || x_normalized.AffineYCoord.ToBigInteger().CompareTo(q) >= 0) {
			throw new CryptoException("Zero-knowledge proof validation failed: x and y are not in the field");
		}
		// 3. Check X lies on the curve
		try {
			curve.DecodePoint(X.GetEncoded(true));
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new CryptoException("Zero-knowledge proof validation failed: x does not lie on the curve", e);
		}
		// 4. Check that nX = infinity.
		// It is equivalent - but more more efficient - to check the coFactor*X is not infinity
		if (X.Multiply(coFactor).IsInfinity) {
			throw new CryptoException("Zero-knowledge proof validation failed: Nx cannot be infinity");
		}
		// Now check if V = G*r + X*h.
		// Given that {G, X} are valid points on curve, the equality implies that V is also a point on curve.
		if (!V.Equals(generator.Multiply(r).Add(X.Multiply(h.Mod(n))))) {
			throw new CryptoException("Zero-knowledge proof validation failed: V must be a point on the curve");
		}
	}

	/// <summary>
	/// Validates that the given participant ids are not equal.
	/// (For the J-PAKE exchange, each participant must use a unique id.)
	/// </summary>
	/// <exception cref="CryptoException">if the participantId strings are equal.</exception>
	public static void ValidateParticipantIdsDiffer(string participantId1, string participantId2) {
		if (participantId1.Equals(participantId2)) {
			throw new CryptoException("Both participants are using the same participantId (" + participantId1 + "). This is not allowed. " + "Each participant must use a unique participantId.");
		}
	}

	/// <summary>
	/// Validates that the given participant ids are equal.
	/// This is used to ensure that the payloads received from
	/// each round all come from the same participant.
	/// </summary>
	/// <exception cref="CryptoException">if the participantId strings are equal.</exception>
	public static void ValidateParticipantIdsEqual(string expectedParticipantId, string actualParticipantId) {
		if (!expectedParticipantId.Equals(actualParticipantId)) {
			throw new CryptoException("Received payload from incorrect partner (" + actualParticipantId + "). Expected to receive payload from " + expectedParticipantId + ".");
		}
	}

	/// <summary>Validates that the given object is not null.</summary>
	/// <param name="object">object in question</param>
	/// <param name="description">name of the object (to be used in exception message)</param>
	/// <remarks>Throws <c>NullPointerException</c> if the object is null.</remarks>
	public static void ValidateNotNull(object @object, string description) {
		if (@object == null) {
			throw new System.ArgumentNullException(null, description + " must not be null");
		}
	}

	/// <summary>
	/// Calculates the keying material, which can be done after round 2 has completed.
	/// A session key must be derived from this key material using a secure key derivation function (KDF).
	/// The KDF used to derive the key is handled externally (i.e. not by <see cref="EcjpakeParticipant"/>).
	/// </summary>
	/// <remarks>
	/// <code>
	/// KeyingMaterial = (B/g^{x2*x4*s})^x2
	/// </code>
	/// </remarks>
	public static BigInteger CalculateKeyingMaterial(BigInteger n, ECPoint gx4, BigInteger x2, BigInteger s, ECPoint B) {
		// both scalars are secret - x2*s combines a private value with the password, and x2 is
		// private - so both multiplications are constant-time
		ECPoint k = ECAlgorithms.MultiplySecret(B.Subtract(ECAlgorithms.MultiplySecret(gx4, x2.Multiply(s).Mod(n), n)), x2, n);
		k = k.Normalize();
		return k.AffineXCoord.ToBigInteger();
	}

	/// <summary>
	/// Calculates the MacTag (to be used for key confirmation), as defined by
	/// <see href="https://csrc.nist.gov/pubs/sp/800/56/a/r3/final">NIST SP 800-56A Revision 3</see>,
	/// Section 5.9.1 Unilateral Key Confirmation for Key Agreement Schemes.
	/// </summary>
	/// <remarks>
	/// <code>
	/// MacTag = HMAC(MacKey, MacLen, MacData)
	///
	/// MacKey = H(K || "ECJPAKE_KC")
	///
	/// MacData = "KC_1_U" || participantId || partnerParticipantId || gx1 || gx2 || gx3 || gx4
	///
	/// Note that both participants use "KC_1_U" because the sender of the round 3 message
	/// is always the initiator for key confirmation.
	///
	/// HMAC = HMac used with the given Digest
	/// H = The given Digest
	/// MacOutputBits = MacTagBits, hence truncation function omitted.
	/// MacLen = length of MacTag
	/// </code>
	/// </remarks>
	public static BigInteger CalculateMacTag(string participantId, string partnerParticipantId, ECPoint gx1, ECPoint gx2, ECPoint gx3, ECPoint gx4, BigInteger keyingMaterial, IDigest digest) {
		byte[] macKey = CalculateMacKey(keyingMaterial, digest);
		HMac mac = new HMac(digest);
		byte[] macOutput = new byte[mac.GetMacSize()];
		mac.Init(new KeyParameter(macKey));
		/*
		 * MacData = "KC_1_U" || participantId_Alice || participantId_Bob || gx1 || gx2 || gx3 || gx4.
		 */
		UpdateMac(mac, "KC_1_U");
		UpdateMac(mac, participantId);
		UpdateMac(mac, partnerParticipantId);
		UpdateMac(mac, gx1);
		UpdateMac(mac, gx2);
		UpdateMac(mac, gx3);
		UpdateMac(mac, gx4);
		mac.DoFinal(macOutput, 0);
		Arrays.Fill(macKey, unchecked((byte)(0)));
		return new BigInteger(macOutput);
	}

	/// <summary>
	/// Calculates the MacKey (i.e. the key to use when calculating the MagTag for key confirmation).
	/// </summary>
	/// <remarks>
	/// <code>
	/// MacKey = H(K || "ECJPAKE_KC")
	/// </code>
	/// </remarks>
	private static byte[] CalculateMacKey(BigInteger keyingMaterial, IDigest digest) {
		digest.Reset();
		UpdateDigest(digest, keyingMaterial);
		/*
		 * This constant is used to ensure that the macKey is NOT the same as the derived key.
		 */
		UpdateDigest(digest, "ECJPAKE_KC");
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return output;
	}

	/// <summary>Validates the MacTag received from the partner participant.</summary>
	/// <param name="partnerMacTag">the MacTag received from the partner.</param>
	/// <exception cref="CryptoException">if the participantId strings are equal.</exception>
	public static void ValidateMacTag(string participantId, string partnerParticipantId, ECPoint gx1, ECPoint gx2, ECPoint gx3, ECPoint gx4, BigInteger keyingMaterial, IDigest digest, BigInteger partnerMacTag) {
		/*
		 * Calculate the expected MacTag using the parameters as the partner
		 * would have used when the partner called calculateMacTag.
		 *
		 * i.e. basically all the parameters are reversed.
		 * participantId <-> partnerParticipantId
		 *            x1 <-> x3
		 *            x2 <-> x4
		 */
		BigInteger expectedMacTag = CalculateMacTag(partnerParticipantId, participantId, gx3, gx4, gx1, gx2, keyingMaterial, digest);
		if (!Arrays.ConstantTimeAreEqual(expectedMacTag.ToByteArray(), partnerMacTag.ToByteArray())) {
			throw new CryptoException("Partner MacTag validation failed. " + "Therefore, the password, MAC, or digest algorithm of each participant does not match.");
		}
	}

	private static void UpdateMac(IMac mac, ECPoint ecPoint) {
		byte[] byteArray = ecPoint.GetEncoded(true);
		mac.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateMac(IMac mac, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		mac.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigest(IDigest digest, ECPoint ecPoint) {
		byte[] byteArray = ecPoint.GetEncoded(true);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigest(IDigest digest, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigest(IDigest digest, BigInteger bigInteger) {
		byte[] byteArray = BigIntegers.AsUnsignedByteArray(bigInteger);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static byte[] IntToByteArray(int value) {
		return new byte[] { (byte)(value >>> 24), (byte)(value >>> 16), (byte)(value >>> 8), (byte)value };
	}
}
