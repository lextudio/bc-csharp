namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Primitives needed for a J-PAKE exchange.
 * <p>
 * The recommended way to perform a J-PAKE exchange is by using
 * two {@link JPAKEParticipant}s.  Internally, those participants
 * call these primitive operations in {@link JPAKEUtil}.
 * <p>
 * The primitives, however, can be used without a {@link JPAKEParticipant}
 * if needed.
 */
public partial class JPakeUtilities {
	internal static readonly BigInteger Zero = BigInteger.ValueOf(0);

	internal static readonly BigInteger One = BigInteger.ValueOf(1);

	/*
	 * Add a random multiple of q to a private exponent, so that the variable-time
	 * {@link BigInteger#modPow(BigInteger, BigInteger)} applied to it sees a different exponent on
	 * each call. The result is unchanged because every base J-PAKE raises is known to have order q:
	 * the generator g is checked with <code>g^q = 1</code> when the
	 * {@link JPAKEPrimeOrderGroup} is built, and each value received from the other participant is
	 * checked the same way by
	 * {@link #validateZeroKnowledgeProof(BigInteger, BigInteger, BigInteger, BigInteger, BigInteger[], String, Digest)}
	 * before it is ever used as a base. That is what makes a multiple of q sound here rather than
	 * one of p-1, and it matters for cost: the exponents are the size of q, so blinding with p-1
	 * would grow them to the size of p.
	 */
	private static BigInteger BlindExponent(BigInteger e, BigInteger q, SecureRandom random) {
		return BigIntegers.CreateBlindedExponent(e, q, CryptoServicesRegistrar.GetSecureRandom(random));
	}

	/*
	 * Return a value that can be used as x1 or x3 during round 1.
	 * <p>
	 * The returned value is a random value in the range <tt>[0, q-1]</tt>.
	 */
	public static BigInteger GenerateX1(BigInteger q, SecureRandom random) {
		BigInteger min = Zero;
		BigInteger max = q.Subtract(One);
		return BigIntegers.CreateRandomInRange(min, max, random);
	}

	/*
	 * Return a value that can be used as x2 or x4 during round 1.
	 * <p>
	 * The returned value is a random value in the range <tt>[1, q-1]</tt>.
	 */
	public static BigInteger GenerateX2(BigInteger q, SecureRandom random) {
		BigInteger min = One;
		BigInteger max = q.Subtract(One);
		return BigIntegers.CreateRandomInRange(min, max, random);
	}

	/*
	 * Converts the given password to a {@link BigInteger}
	 * for use in arithmetic calculations.
	 *
	 * @deprecated Use version including the modulus instead.
	 */
	public static BigInteger CalculateS(char[] password) {
		return new BigInteger(1, Strings.ToUtf8ByteArray(password));
	}

	/*
	 * Converts the given password to a {@link BigInteger} mod q.
	 */
	public static BigInteger CalculateS(BigInteger q, byte[] password) {
		BigInteger s = (new BigInteger(1, password)).Mod(q);
		if (s.Signum() == 0) {
			throw new CryptoException("MUST ensure s is not equal to 0 modulo q");
		}
		return s;
	}

	/*
	 * Converts the given password to a {@link BigInteger} mod q.
	 */
	public static BigInteger CalculateS(BigInteger q, char[] password) {
		return CalculateS(q, Strings.ToUtf8ByteArray(password));
	}

	/*
	 * Calculate g^x mod p as done in round 1.
	 *
	 * @deprecated x is a private ephemeral value, and this method has no q to randomise the
	 * exponent with, so it falls back to a multiple of p-1 - always sound, but it grows the exponent
	 * from the size of q to the size of p. Use
	 * {@link #calculateGx(BigInteger, BigInteger, BigInteger, BigInteger, SecureRandom)} instead.
	 */
	public static BigInteger CalculateGx(BigInteger p, BigInteger g, BigInteger x) {
		return g.ModPow(BlindExponent(x, p.Subtract(One), null), p);
	}

	/*
	 * Calculate g^x mod p as done in round 1.
	 * <p>
	 * x is the participant's private ephemeral value; leaking it lets an attacker brute-force the
	 * password, so the exponent is randomised with a multiple of q before it is raised.
	 *
	 * @param random source of the randomisation, may be null to take the default from
	 * {@link CryptoServicesRegistrar}.
	 */
	public static BigInteger CalculateGx(BigInteger p, BigInteger q, BigInteger g, BigInteger x, SecureRandom random) {
		return g.ModPow(BlindExponent(x, q, random), p);
	}

	/*
	 * Calculate ga as done in round 2.
	 */
	public static BigInteger CalculateGA(BigInteger p, BigInteger gx1, BigInteger gx3, BigInteger gx4) {
		// ga = g^(x1+x3+x4) = g^x1 * g^x3 * g^x4
		return gx1.Multiply(gx3).Multiply(gx4).Mod(p);
	}

	/*
	 * Calculate x2 * s as done in round 2.
	 */
	public static BigInteger CalculateX2s(BigInteger q, BigInteger x2, BigInteger s) {
		return x2.Multiply(s).Mod(q);
	}

	/*
	 * Calculate A as done in round 2.
	 */
	public static BigInteger CalculateA(BigInteger p, BigInteger q, BigInteger gA, BigInteger x2s) {
		return CalculateA(p, q, gA, x2s, null);
	}

	/*
	 * Calculate A as done in round 2.
	 * <p>
	 * x2s carries the password, so the exponent is randomised with a multiple of q before it is
	 * raised. gA is a product of values each checked to have order q, so it has order q too.
	 *
	 * @param random source of the randomisation, may be null to take the default from
	 * {@link CryptoServicesRegistrar}.
	 */
	public static BigInteger CalculateA(BigInteger p, BigInteger q, BigInteger gA, BigInteger x2s, SecureRandom random) {
		// A = ga^(x*s)
		return gA.ModPow(BlindExponent(x2s, q, random), p);
	}

	/*
	 * Calculate a zero knowledge proof of x using Schnorr's signature.
	 * The returned array has two elements {g^v, r = v-x*h} for x.
	 */
	public static BigInteger[] CalculateZeroKnowledgeProof(BigInteger p, BigInteger q, BigInteger g, BigInteger gx, BigInteger x, string participantId, IDigest digest, SecureRandom random) {
		BigInteger[] zeroKnowledgeProof = new BigInteger[2];
		/* Generate a random v, and compute g^v */
		BigInteger vMin = Zero;
		BigInteger vMax = q.Subtract(One);
		BigInteger v = BigIntegers.CreateRandomInRange(vMin, vMax, random);
		// r below is published, so recovering v from the timing of this call would give up x as
		// (v - r) / h. The exponent is randomised with a multiple of q before it is raised.
		BigInteger gv = g.ModPow(BlindExponent(v, q, random), p);
		BigInteger h = CalculateHashForZeroKnowledgeProof(g, gv, gx, participantId, digest);
		// h
		zeroKnowledgeProof[0] = gv;
		zeroKnowledgeProof[1] = v.Subtract(x.Multiply(h)).Mod(q);
		// r = v-x*h
		return zeroKnowledgeProof;
	}

	private static BigInteger CalculateHashForZeroKnowledgeProof(BigInteger g, BigInteger gr, BigInteger gx, string participantId, IDigest digest) {
		digest.Reset();
		UpdateDigestIncludingSize(digest, g);
		UpdateDigestIncludingSize(digest, gr);
		UpdateDigestIncludingSize(digest, gx);
		UpdateDigestIncludingSize(digest, participantId);
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(output);
	}

	/*
	 * Validates that g^x4 is not 1.
	 *
	 * @throws CryptoException if g^x4 is 1
	 */
	public static void ValidateGx4(BigInteger gx4) {
		if (gx4.Equals(One)) {
			throw new CryptoException("g^x validation failed.  g^x should not be 1.");
		}
	}

	/*
	 * Validates that ga is not 1.
	 * <p>
	 * As described by Feng Hao...
	 * <p>
	 * <blockquote>
	 * Alice could simply check ga != 1 to ensure it is a generator.
	 * In fact, as we will explain in Section 3, (x1 + x3 + x4 ) is random over Zq even in the face of active attacks.
	 * Hence, the probability for ga = 1 is extremely small - on the order of 2^160 for 160-bit q.
	 * </blockquote>
	 *
	 * @throws CryptoException if ga is 1
	 */
	public static void ValidateGa(BigInteger ga) {
		if (ga.Equals(One)) {
			throw new CryptoException("ga is equal to 1.  It should not be.  The chances of this happening are on the order of 2^160 for a 160-bit q.  Try again.");
		}
	}

	/*
	 * Validates the zero knowledge proof (generated by
	 * {@link #calculateZeroKnowledgeProof(BigInteger, BigInteger, BigInteger, BigInteger, BigInteger, String, Digest, SecureRandom)})
	 * is correct.
	 *
	 * @throws CryptoException if the zero knowledge proof is not correct
	 */
	public static void ValidateZeroKnowledgeProof(BigInteger p, BigInteger q, BigInteger g, BigInteger gx, BigInteger[] zeroKnowledgeProof, string participantId, IDigest digest) {
		/* sig={g^v,r} */
		BigInteger gv = zeroKnowledgeProof[0];
		BigInteger r = zeroKnowledgeProof[1];
		BigInteger h = CalculateHashForZeroKnowledgeProof(g, gv, gx, participantId, digest);
		if (!(gx.Signum() > 0 && gx.CompareTo(p) < 0 && gx.ModPow(q, p).Equals(One) && g.ModPow(r, p).Multiply(gx.ModPow(h, p)).Mod(p).Equals(gv))) {
			throw new CryptoException("Zero-knowledge proof validation failed");
		}
	}

	/*
	 * Calculates the keying material, which can be done after round 2 has completed.
	 * A session key must be derived from this key material using a secure key derivation function (KDF).
	 * The KDF used to derive the key is handled externally (i.e. not by {@link JPAKEParticipant}).
	 * <pre>
	 * KeyingMaterial = (B/g^{x2*x4*s})^x2
	 * </pre>
	 */
	public static BigInteger CalculateKeyingMaterial(BigInteger p, BigInteger q, BigInteger gx4, BigInteger x2, BigInteger s, BigInteger B) {
		return CalculateKeyingMaterial(p, q, gx4, x2, s, B, null);
	}

	/*
	 * Calculates the keying material, which can be done after round 2 has completed.
	 * A session key must be derived from this key material using a secure key derivation function (KDF).
	 * The KDF used to derive the key is handled externally (i.e. not by {@link JPAKEParticipant}).
	 * <pre>
	 * KeyingMaterial = (B/g^{x2*x4*s})^x2
	 * </pre>
	 * <p>
	 * One exponent carries the password and the other the private ephemeral x2, so both are
	 * randomised with a multiple of q before they are raised. gx4 and B have each been checked to
	 * have order q, so the product raised by the second call does too.
	 *
	 * @param random source of the randomisation, may be null to take the default from
	 * {@link CryptoServicesRegistrar}.
	 */
	public static BigInteger CalculateKeyingMaterial(BigInteger p, BigInteger q, BigInteger gx4, BigInteger x2, BigInteger s, BigInteger B, SecureRandom random) {
		BigInteger negX2s = BlindExponent(x2.Multiply(s).Negate().Mod(q), q, random);
		return gx4.ModPow(negX2s, p).Multiply(B).ModPow(BlindExponent(x2, q, random), p);
	}

	/*
	 * Validates that the given participant ids are not equal.
	 * (For the J-PAKE exchange, each participant must use a unique id.)
	 *
	 * @throws CryptoException if the participantId strings are equal.
	 */
	public static void ValidateParticipantIdsDiffer(string participantId1, string participantId2) {
		if (participantId1.Equals(participantId2)) {
			throw new CryptoException("Both participants are using the same participantId (" + participantId1 + "). This is not allowed. " + "Each participant must use a unique participantId.");
		}
	}

	/*
	 * Validates that the given participant ids are equal.
	 * This is used to ensure that the payloads received from
	 * each round all come from the same participant.
	 *
	 * @throws CryptoException if the participantId strings are equal.
	 */
	public static void ValidateParticipantIdsEqual(string expectedParticipantId, string actualParticipantId) {
		if (!expectedParticipantId.Equals(actualParticipantId)) {
			throw new CryptoException("Received payload from incorrect partner (" + actualParticipantId + "). Expected to receive payload from " + expectedParticipantId + ".");
		}
	}

	/*
	 * Validates that the given object is not null.
	 *
	 *  @param object object in question
	 * @param description name of the object (to be used in exception message)
	 * @throws NullPointerException if the object is null.
	 */
	public static void ValidateNotNull(object @object, string description) {
		if (@object == null) {
			throw new System.ArgumentNullException(null, description + " must not be null");
		}
	}

	/*
	 * Calculates the MacTag (to be used for key confirmation), as defined by
	 * <a href="https://csrc.nist.gov/publications/nistpubs/800-56A/SP800-56A_Revision1_Mar08-2007.pdf">NIST SP 800-56A Revision 1</a>,
	 * Section 8.2 Unilateral Key Confirmation for Key Agreement Schemes.
	 * <pre>
	 * MacTag = HMAC(MacKey, MacLen, MacData)
	 *
	 * MacKey = H(K || "JPAKE_KC")
	 *
	 * MacData = "KC_1_U" || participantId || partnerParticipantId || gx1 || gx2 || gx3 || gx4
	 *
	 * Note that both participants use "KC_1_U" because the sender of the round 3 message
	 * is always the initiator for key confirmation.
	 *
	 * HMAC = {@link HMac} used with the given {@link Digest}
	 * H = The given {@link Digest}
	 * MacLen = length of MacTag
	 * </pre>
	 */
	public static BigInteger CalculateMacTag(string participantId, string partnerParticipantId, BigInteger gx1, BigInteger gx2, BigInteger gx3, BigInteger gx4, BigInteger keyingMaterial, IDigest digest) {
		return new BigInteger(CalculateMacTagEncoded(participantId, partnerParticipantId, gx1, gx2, gx3, gx4, keyingMaterial, digest));
	}

	/*
	 * As {@link #calculateMacTag}, but leaving the result in the MAC's own fixed-width output form
	 * for {@link #constantTimeEquals}. Read back as a BigInteger the encoding is minimal, so its
	 * length would vary with the value.
	 */
	private static byte[] CalculateMacTagEncoded(string participantId, string partnerParticipantId, BigInteger gx1, BigInteger gx2, BigInteger gx3, BigInteger gx4, BigInteger keyingMaterial, IDigest digest) {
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
		return macOutput;
	}

	/*
	 * Calculates the MacKey (i.e. the key to use when calculating the MagTag for key confirmation).
	 * <pre>
	 * MacKey = H(K || "JPAKE_KC")
	 * </pre>
	 */
	private static byte[] CalculateMacKey(BigInteger keyingMaterial, IDigest digest) {
		digest.Reset();
		UpdateDigest(digest, keyingMaterial);
		/*
		 * This constant is used to ensure that the macKey is NOT the same as the derived key.
		 */
		UpdateDigest(digest, "JPAKE_KC");
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return output;
	}

	/*
	 * Validates the MacTag received from the partner participant.
	 *
	 * @param partnerMacTag the MacTag received from the partner.
	 * @throws CryptoException if the participantId strings are equal.
	 */
	public static void ValidateMacTag(string participantId, string partnerParticipantId, BigInteger gx1, BigInteger gx2, BigInteger gx3, BigInteger gx4, BigInteger keyingMaterial, IDigest digest, BigInteger partnerMacTag) {
		/*
		 * Calculate the expected MacTag using the parameters as the partner
		 * would have used when the partner called calculateMacTag.
		 *
		 * i.e. basically all the parameters are reversed.
		 * participantId <-> partnerParticipantId
		 *            x1 <-> x3
		 *            x2 <-> x4
		 */
		byte[] expectedMacTag = CalculateMacTagEncoded(partnerParticipantId, participantId, gx3, gx4, gx1, gx2, keyingMaterial, digest);
		if (!ConstantTimeEquals(expectedMacTag, partnerMacTag)) {
			throw new CryptoException("Partner MacTag validation failed. " + "Therefore, the password, MAC, or digest algorithm of each participant does not match.");
		}
	}

	/*
	 * Constant-time comparison of the partner's MacTag against the expected one.
	 * <p>
	 * The expected value is kept in the MAC's own output form so the comparison runs over a fixed
	 * number of bytes; read back as a BigInteger its encoding is minimal, so the length alone would
	 * vary with the secret-derived value. Note calculateMacTag reads the MAC output with the
	 * <i>signed</i> BigInteger(byte[]) constructor, so a MacTag is negative about half the time and
	 * the supplied value has to be encoded two's-complement and sign-extended to match:
	 * BigIntegers.asUnsignedByteArray zero-pads instead, which does not round-trip a negative tag.
	 * A value too wide to be a MacTag cannot match and is rejected before any comparison, a
	 * decision taken purely on what the partner sent.
	 *
	 * @param expectedEnc the locally computed MacTag, as the MAC produced it.
	 * @param supplied the MacTag received from the partner.
	 * @return true if the two are equal.
	 */
	private static bool ConstantTimeEquals(byte[] expectedEnc, BigInteger supplied) {
		int length = expectedEnc.Length;
		if (supplied.BitLength() >= length * 8) {
			return false;
		}
		byte[] suppliedEnc = new byte[length];
		if (supplied.Signum() < 0) {
			Arrays.Fill(suppliedEnc, unchecked((byte)(0xFF)));
		}
		byte[] minimal = supplied.ToByteArray();
		JavaSystem.Arraycopy(minimal, 0, suppliedEnc, length - minimal.Length, minimal.Length);
		bool rv = Arrays.ConstantTimeAreEqual(expectedEnc, suppliedEnc);
		Arrays.Fill(minimal, unchecked((byte)(0)));
		Arrays.Fill(suppliedEnc, unchecked((byte)(0)));
		return rv;
	}

	private static void UpdateDigest(IDigest digest, BigInteger bigInteger) {
		byte[] byteArray = BigIntegers.AsUnsignedByteArray(bigInteger);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigestIncludingSize(IDigest digest, BigInteger bigInteger) {
		byte[] byteArray = BigIntegers.AsUnsignedByteArray(bigInteger);
		digest.BlockUpdate(IntToByteArray(byteArray.Length), 0, 4);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigest(IDigest digest, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateDigestIncludingSize(IDigest digest, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		digest.BlockUpdate(IntToByteArray(byteArray.Length), 0, 4);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateMac(IMac mac, BigInteger bigInteger) {
		byte[] byteArray = BigIntegers.AsUnsignedByteArray(bigInteger);
		mac.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static void UpdateMac(IMac mac, string @string) {
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		mac.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	private static byte[] IntToByteArray(int value) {
		return new byte[] { (byte)(value >>> 24), (byte)(value >>> 16), (byte)(value >>> 8), (byte)value };
	}
}
