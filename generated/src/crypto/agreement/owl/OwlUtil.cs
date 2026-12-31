namespace Org.BouncyCastle.Crypto.Agreement.Owl;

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

/// <summary>Internal primitives needed for an Owl exchange.</summary>
/// <remarks>
/// These operations are package-private implementation details of
/// <see cref="OwlClient"/> / <see cref="OwlServer"/> (and the registration drivers
/// <see cref="OwlClientRegistration"/> / <see cref="OwlServerRegistration"/>). They are not
/// part of the public Owl API and may change without notice; callers should drive
/// exchanges through those classes rather than against these primitives directly.
/// </remarks>
internal partial class OwlUtil {
	internal static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	internal static readonly BigInteger ONE = BigInteger.ValueOf(1);

	/// <summary>Return a value that can be used as x1, x2, x3 or x4 during round 1.</summary>
	/// <param name="n">The order of the base point</param>
	/// <param name="random">SecureRandom</param>
	/// <returns>A random value within [1, n-1]</returns>
	/// <remarks>The returned value is a random value in the range <c>[1, n-1]</c>.</remarks>
	internal static BigInteger GenerateX1(BigInteger n, SecureRandom random) {
		BigInteger min = ONE;
		BigInteger max = n.Subtract(ONE);
		return BigIntegers.CreateRandomInRange(min, max, random);
	}

	/// <summary>
	/// Calculate X = [G] * x as done in round 1.
	/// Also used to calculate T = [G] * t as seen in the initial user registration
	/// </summary>
	/// <param name="g">Base point G</param>
	/// <param name="x">Scalar x</param>
	/// <returns>[G] * x</returns>
	internal static ECPoint CalculateGx(ECPoint g, BigInteger x) {
		// x is a private value - a round 1 secret, or at registration t = H(username||password):
		// constant-time, not the curve's default wNAF multiplier (the curve carries its order -
		// OwlCurve requires it)
		return ECAlgorithms.MultiplySecret(g, x);
	}

	/// <summary>Calculate the combined public key GA = X1 * X3 * X4 from three public keys X1, X3 and X4.</summary>
	/// <param name="gx1">Public key X1</param>
	/// <param name="gx3">Public key X3</param>
	/// <param name="gx4">Public key X4</param>
	/// <returns>The combined public key</returns>
	/// <exception cref="CryptoException">if any of the parameters are the infinity point on the elliptic curve.</exception>
	internal static ECPoint CalculateGA(ECPoint gx1, ECPoint gx3, ECPoint gx4) {
		if (gx1.IsInfinity) {
			throw new CryptoException("Public key X1 cannot be infinity");
		}
		if (gx3.IsInfinity) {
			throw new CryptoException("Public key X3 cannot be infinity");
		}
		if (gx4.IsInfinity) {
			throw new CryptoException("Public key X4 cannot be infinity");
		}
		ECPoint Gx = gx1.Add(gx3).Add(gx4);
		if (Gx.IsInfinity) {
			throw new CryptoException("The combined public key cannot be infinity");
		}
		return Gx;
	}

	/// <summary>Calculate x2 * pi mod n as done in second pass of Owl.</summary>
	/// <param name="n">The order of the base point</param>
	/// <param name="x2">The private key x2</param>
	/// <param name="pi">pi = H(t) mod n</param>
	/// <returns>x2 * pi mod n</returns>
	internal static BigInteger CalculateX2s(BigInteger n, BigInteger x2, BigInteger pi) {
		return x2.Multiply(pi).Mod(n);
	}

	/// <summary>
	/// Calculate the public key from a base point and a scalar - alpha or beta as done in the second pass.
	/// </summary>
	/// <param name="gA">Base point</param>
	/// <param name="x2pi">Scalar</param>
	/// <returns>[gA] * x2pi</returns>
	internal static ECPoint CalculateA(ECPoint gA, BigInteger x2pi) {
		// alpha = Galpha^(x*pi); x2pi combines a private value with the password-derived pi:
		// constant-time
		return ECAlgorithms.MultiplySecret(gA, x2pi);
	}

	/// <summary>
	/// Calculate t for the user's initial registration onto the server.
	/// t is calculated by H(username||password) mod n
	/// </summary>
	/// <param name="n">The order of the base point</param>
	/// <param name="string">xxx</param>
	/// <param name="digest">Instance of Digest</param>
	/// <returns>t = H(username||password) mod n</returns>
	/// <exception cref="CryptoException">if t = 0 mod n</exception>
	internal static BigInteger CalculateT(BigInteger n, string @string, IDigest digest) {
		BigInteger t = CalculateHash(@string, digest).Mod(n);
		if (t.Signum() == 0) {
			throw new CryptoException("MUST ensure t is not equal to 0 modulo n");
		}
		return t;
	}

	/// <summary>Calculate pi = H(t) mod(n) for initial registration.</summary>
	/// <param name="n">The order of the base point</param>
	/// <param name="t">t = H(username||password) mod n</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <returns>pi</returns>
	/// <exception cref="CryptoException">When pi = 0 mod n</exception>
	internal static BigInteger CalculatePi(BigInteger n, BigInteger t, IDigest digest) {
		BigInteger pi = CalculateHash(t, digest).Mod(n);
		if (pi.CompareTo(BigInteger.ZERO) == 0) {
			throw new CryptoException("MUST ensure that pi is not equal to 0 modulo n");
		}
		return pi;
	}

	/// <summary>
	/// Calculate a zero-knowledge proof of x using Schnorr's signature.
	/// The returned object has two fields {V = [G] * v, r = v-x*h} for x.
	/// </summary>
	/// <param name="generator">The base point on the curve</param>
	/// <param name="n">The order of the base point</param>
	/// <param name="x">The private key</param>
	/// <param name="X">The public key</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <param name="userID">The identity of the prover</param>
	/// <param name="random">Instance of a secure random number generator</param>
	/// <returns><see cref="ECSchnorrZkp"/></returns>
	internal static ECSchnorrZkp CalculateZeroknowledgeProof(ECPoint generator, BigInteger n, BigInteger x, ECPoint X, IDigest digest, string userID, SecureRandom random) {
		/* Generate a random v from [1, n-1], and compute V = G*v */
		BigInteger v = BigIntegers.CreateRandomInRange(BigInteger.ONE, n.Subtract(BigInteger.ONE), random);
		// v blinds x in the proof, so it is as secret as x itself: constant-time
		ECPoint V = ECAlgorithms.MultiplySecret(generator, v, n);
		BigInteger h = CalculateHashForZeroknowledgeProof(generator, V, X, userID, digest);
		// h
		// r = v-x*h mod n
		return new ECSchnorrZkp(V, v.Subtract(x.Multiply(h)).Mod(n));
	}

	private static BigInteger CalculateHash(string @string, IDigest digest) {
		digest.Reset();
		byte[] byteArray = Strings.ToUtf8ByteArray(@string);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(output);
	}

	private static BigInteger CalculateHash(BigInteger bigint, IDigest digest) {
		digest.Reset();
		byte[] byteArray = bigint.ToByteArray();
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(output);
	}

	private static BigInteger CalculateHashForZeroknowledgeProof(ECPoint g, ECPoint v, ECPoint x, string participantId, IDigest digest) {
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

	private static void UpdateDigestIncludingSize(IDigest digest, BigInteger bigInteger) {
		byte[] byteArray = bigInteger.ToByteArray();
		digest.BlockUpdate(IntToByteArray(byteArray.Length), 0, 4);
		digest.BlockUpdate(byteArray, 0, byteArray.Length);
		Arrays.Fill(byteArray, unchecked((byte)(0)));
	}

	/// <summary>
	/// Validates the zero-knowledge proof (generated by
	/// <c>calculateZeroknowledgeProof(ECPoint, BigInteger, BigInteger, ECPoint, Digest, String, SecureRandom)</c>)
	/// is correct.
	/// </summary>
	/// <param name="generator">The base point on the curve</param>
	/// <param name="X">The public key</param>
	/// <param name="zkp">The zero-knowledge proof <see cref="ECSchnorrZkp"/></param>
	/// <param name="q">The prime modulus for the coordinates</param>
	/// <param name="n">The oder of the base point</param>
	/// <param name="curve">The elliptic curve</param>
	/// <param name="coFactor">The co-factor</param>
	/// <param name="userID">The identity of the prover</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <exception cref="CryptoException">If the zero-knowledge proof is not correct</exception>
	internal static void ValidateZeroknowledgeProof(ECPoint generator, ECPoint X, ECSchnorrZkp zkp, BigInteger q, BigInteger n, ECCurve curve, BigInteger coFactor, string userID, IDigest digest) {
		ECPoint V = zkp.GetV();
		BigInteger r = zkp.Getr();
		/* ZKP: {V=G*v, r} */
		BigInteger h = CalculateHashForZeroknowledgeProof(generator, V, X, userID, digest);
		// First, ensure X is a valid public key
		ValidatePublicKey(X, curve, q, coFactor);
		// Now check if V = G*r + X*h.
		// Given that {G, X} are valid points on the curve, the equality implies that V is also a point on the curve.
		if (!V.Equals(generator.Multiply(r).Add(X.Multiply(h.Mod(n))))) {
			throw new CryptoException("Zero-knowledge proof validation failed: V = G*r + X*h must hold");
		}
	}

	/// <summary>
	/// Validates that the given participant ids are not equal.
	/// (For the Owl exchange, each participant must use a unique id.)
	/// </summary>
	/// <param name="participantId1">The identity of the first participant</param>
	/// <param name="participantId2">The identity of the second participate</param>
	/// <exception cref="CryptoException">if the participantId strings are equal.</exception>
	internal static void ValidateParticipantIdsDiffer(string participantId1, string participantId2) {
		if (participantId1.Equals(participantId2)) {
			throw new CryptoException("Both participants are using the same participantId (" + participantId1 + "). This is not allowed. " + "Each participant must use a unique participantId.");
		}
	}

	/// <summary>
	/// Validates that the given participant ids are equal.
	/// This is used to ensure that the payloads received from
	/// each round all come from the same participant (client/server).
	/// </summary>
	/// <param name="expectedParticipantId">The expected participant's identity</param>
	/// <param name="actualParticipantId">The actual participate's identity</param>
	/// <exception cref="CryptoException">if the participantId strings are equal.</exception>
	internal static void ValidateParticipantIdsEqual(string expectedParticipantId, string actualParticipantId) {
		if (!expectedParticipantId.Equals(actualParticipantId)) {
			throw new CryptoException("Received payload from incorrect partner (" + actualParticipantId + "). Expected to receive payload from " + expectedParticipantId + ".");
		}
	}

	/// <summary>Validates that the given object is not null.</summary>
	/// <param name="object">object in question</param>
	/// <param name="description">name of the object (to be used in exception message)</param>
	/// <remarks>Throws <c>NullPointerException</c> if the object is null.</remarks>
	internal static void ValidateNotNull(object @object, string description) {
		if (@object == null) {
			throw new System.ArgumentNullException(null, description + " must not be null");
		}
	}

	/// <summary>
	/// Calculates the keying material, which can be done after <see cref="OwlClient.AuthenticationFinish"/> has completed
	/// for client and when <see cref="OwlServer.AuthenticationServerEnd"/> has completed for server.
	/// A session key must be derived from this key material using a secure key derivation function (KDF).
	/// The KDF used to derive the key is handled externally (i.e. not by <see cref="OwlServer"/> or <see cref="OwlClient"/>).
	/// </summary>
	/// <param name="gx4">Public key X4 = x4 * [G]</param>
	/// <param name="x2">Private key x2</param>
	/// <param name="x2pi">Private key x2*pi</param>
	/// <param name="B">The public key Beta</param>
	/// <returns>Raw key material K = [Beta - [X4] * x2pi] * x2)</returns>
	/// <remarks>
	/// <code>
	/// KeyingMaterial = [Beta - [X4] * x2pi] * x2
	/// </code>
	/// </remarks>
	internal static ECPoint CalculateKeyingMaterial(ECPoint gx4, BigInteger x2, BigInteger x2pi, ECPoint B) {
		// both scalars are secret - x2pi combines a private value with the password-derived pi,
		// and x2 is private - so both multiplications are constant-time
		return ECAlgorithms.MultiplySecret(B.Subtract(ECAlgorithms.MultiplySecret(gx4, x2pi)), x2);
	}

	/// <summary>
	/// Calculates the 'transcript' which is, in order, everything communicated between the two parties
	/// in the login authentication protocol used to compute a common session key.
	/// Transcript is required for the calculation of r, as a compiler is used
	/// to prove the knowledge of t in an asymmetric setting.
	/// For more information: <see href="https://eprint.iacr.org/2023/768.pdf"> Owl: An Augmented Password-Authenticated
	/// Key Exchange Scheme </see>
	/// </summary>
	/// <param name="rawKey">Raw key material</param>
	/// <param name="clientId">Client identity</param>
	/// <param name="gx1">Public key X1</param>
	/// <param name="gx2">Public key X2</param>
	/// <param name="knowledgeProofX1">Zero-knowledge proof for X1</param>
	/// <param name="knowledgeProofX2">Zero-knowledge proof for X2</param>
	/// <param name="serverId">Server identity</param>
	/// <param name="gx3">Public key X3</param>
	/// <param name="gx4">Public key X4</param>
	/// <param name="knowledgeProofX3">Zero-knowledge proof for X3</param>
	/// <param name="knowledgeProofX4">Zero-knowledege proof for X4</param>
	/// <param name="beta">Public key Beta</param>
	/// <param name="knowledgeProofBeta">Zero-knowledge proof for Beta</param>
	/// <param name="alpha">Public key Alpha</param>
	/// <param name="knowledgeProofAlpha">Zero-knowledge proof for Alpha</param>
	/// <param name="digest">Instance of MAC</param>
	/// <returns>Transcript</returns>
	internal static BigInteger CalculateTranscript(ECPoint rawKey, string clientId, ECPoint gx1, ECPoint gx2, ECSchnorrZkp knowledgeProofX1, ECSchnorrZkp knowledgeProofX2, string serverId, ECPoint gx3, ECPoint gx4, ECSchnorrZkp knowledgeProofX3, ECSchnorrZkp knowledgeProofX4, ECPoint beta, ECSchnorrZkp knowledgeProofBeta, ECPoint alpha, ECSchnorrZkp knowledgeProofAlpha, IDigest digest) {
		digest.Reset();
		UpdateDigestIncludingSize(digest, rawKey);
		UpdateDigestIncludingSize(digest, clientId);
		UpdateDigestIncludingSize(digest, gx1);
		UpdateDigestIncludingSize(digest, gx2);
		UpdateDigestIncludingSize(digest, knowledgeProofX1.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofX1.Getr());
		UpdateDigestIncludingSize(digest, knowledgeProofX2.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofX2.Getr());
		UpdateDigestIncludingSize(digest, serverId);
		UpdateDigestIncludingSize(digest, gx3);
		UpdateDigestIncludingSize(digest, gx4);
		UpdateDigestIncludingSize(digest, knowledgeProofX3.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofX3.Getr());
		UpdateDigestIncludingSize(digest, knowledgeProofX4.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofX4.Getr());
		UpdateDigestIncludingSize(digest, beta);
		UpdateDigestIncludingSize(digest, knowledgeProofBeta.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofBeta.Getr());
		UpdateDigestIncludingSize(digest, alpha);
		UpdateDigestIncludingSize(digest, knowledgeProofAlpha.GetV());
		UpdateDigestIncludingSize(digest, knowledgeProofAlpha.Getr());
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return new BigInteger(output);
	}

	/// <summary>Calculates r = x1 - t * h mod n, where h is the hashed key+transcript.</summary>
	/// <param name="x1">Private key x1</param>
	/// <param name="t">t = H(username||password) mod n</param>
	/// <param name="hTranscript">Transcript</param>
	/// <param name="n">Order of the base point</param>
	/// <returns>r</returns>
	internal static BigInteger CalculateR(BigInteger x1, BigInteger t, BigInteger hTranscript, BigInteger n) {
		return x1.Subtract(t.Multiply(hTranscript)).Mod(n);
	}

	/// <summary>Validates r by checking [g] * r + [T] * h equals X1</summary>
	/// <param name="r">The client response r</param>
	/// <param name="gx1">Public key X1</param>
	/// <param name="h">Transcript</param>
	/// <param name="gt">Password verifier T</param>
	/// <param name="g">Base point</param>
	/// <param name="n">order of the base point</param>
	/// <exception cref="CryptoException">if the validation fails i.e the values do not equal.</exception>
	internal static void ValidateR(BigInteger r, ECPoint gx1, BigInteger h, ECPoint gt, ECPoint g, BigInteger n) {
		if (!g.Multiply(r).Add(gt.Multiply(h.Mod(n))).Equals(gx1)) {
			throw new CryptoException("Verification for r failed, g^r . T^h = X1 must be true");
		}
	}

	/// <summary>Validates that an EC point X is a valid public key on the designated elliptic curve.</summary>
	/// <param name="X">Public key</param>
	/// <param name="curve">Elliptic curve</param>
	/// <param name="q">Prime field for the coordinates</param>
	/// <param name="coFactor">Co-factor</param>
	/// <exception cref="CryptoException">if the public key validation fails</exception>
	internal static void ValidatePublicKey(ECPoint X, ECCurve curve, BigInteger q, BigInteger coFactor) {
		/* Public key validation based on the following paper (Sec 3)
		 * Antipa, A., Brown, D., Menezes, A., Struik, R. and Vanstone, S.,
		 * "Validation of elliptic curve public keys," PKC, 2002
		 * https://iacr.org/archive/pkc2003/25670211/25670211.pdf
		 */
		// 1. X != infinity
		if (X.IsInfinity) {
			throw new CryptoException("Public key validation failed: it cannot equal infinity");
		}
		ECPoint x_normalized = X.Normalize();
		// 2. Check x and y coordinates are in Fq, i.e., x, y in [0, q-1]
		if (x_normalized.AffineXCoord.ToBigInteger().Signum() < 0 || x_normalized.AffineXCoord.ToBigInteger().CompareTo(q) >= 0 || x_normalized.AffineYCoord.ToBigInteger().Signum() < 0 || x_normalized.AffineYCoord.ToBigInteger().CompareTo(q) >= 0) {
			throw new CryptoException("Public key validation failed: x and y coordiantes are not in the field");
		}
		// 3. Check X lies on the curve
		try {
			curve.DecodePoint(X.GetEncoded(true));
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new CryptoException("Public key validation failed: it does not lie on the curve");
		}
		// 4. Check that nX = infinity.
		// It is equivalent - but more efficient - to check the coFactor*X is not infinity
		if (X.Multiply(coFactor).IsInfinity) {
			throw new CryptoException("Public key validation failed: it is in a small order group");
		}
	}

	/// <summary>
	/// Calculates the MacTag (to be used for key confirmation), as defined by
	/// <see href="https://csrc.nist.gov/pubs/sp/800/56/a/r3/final">NIST SP 800-56A Revision 3</see>,
	/// Section 5.9.1 Unilateral Key Confirmation for Key Agreement Schemes.
	/// </summary>
	/// <param name="participantId">Participant's identity</param>
	/// <param name="partnerParticipantId">The other participant's identity</param>
	/// <param name="gx1">Public key X1</param>
	/// <param name="gx2">Public key X2</param>
	/// <param name="gx3">Public key X3</param>
	/// <param name="gx4">Public key X4</param>
	/// <param name="keyingMaterial">Keying material</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <returns>MacTag for key confirmation</returns>
	/// <remarks>
	/// <code>
	/// MacTag = HMAC(MacKey, MacLen, MacData)
	///
	/// MacKey = H(K || "Owl_KC")
	///
	/// MacData = "KC_1_U" || participantId || partnerParticipantId || gx1 || gx2 || gx3 || gx4
	///
	/// Note that both participants use "KC_1_U" because the sender of the key confirmation message
	/// is always the initiator for key confirmation.
	///
	/// HMAC = HMac used with the given Digest
	/// H = The given Digest
	/// MacOutputBits = MacTagBits, hence truncation function omitted.
	/// MacLen = length of MacTag
	/// </code>
	/// </remarks>
	internal static BigInteger CalculateMacTag(string participantId, string partnerParticipantId, ECPoint gx1, ECPoint gx2, ECPoint gx3, ECPoint gx4, BigInteger keyingMaterial, IDigest digest) {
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
	/// <param name="keyingMaterial">Keying material K</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <returns>H(K || "Owl_KC")</returns>
	/// <remarks>
	/// <code>
	/// MacKey = H(K || "Owl_KC")
	/// </code>
	/// </remarks>
	private static byte[] CalculateMacKey(BigInteger keyingMaterial, IDigest digest) {
		digest.Reset();
		UpdateDigest(digest, keyingMaterial);
		/*
		 * This constant is used to ensure that the macKey is NOT the same as the derived key.
		 */
		UpdateDigest(digest, "Owl_KC");
		byte[] output = new byte[digest.GetDigestSize()];
		digest.DoFinal(output, 0);
		return output;
	}

	/// <summary>Validates the MacTag received from the partner participant.</summary>
	/// <param name="participantId">The participant's identity</param>
	/// <param name="partnerParticipantId">The other participant's identity</param>
	/// <param name="gx1">Public key X1</param>
	/// <param name="gx2">Public key X2</param>
	/// <param name="gx3">Public key X3</param>
	/// <param name="gx4">Public key X4</param>
	/// <param name="keyingMaterial">Keying material</param>
	/// <param name="digest">Instance of a one-way hash</param>
	/// <param name="partnerMacTag">The MacTag received from the partner.</param>
	/// <exception cref="CryptoException">if the participantId strings are equal</exception>
	internal static void ValidateMacTag(string participantId, string partnerParticipantId, ECPoint gx1, ECPoint gx2, ECPoint gx3, ECPoint gx4, BigInteger keyingMaterial, IDigest digest, BigInteger partnerMacTag) {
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

	protected static byte[] IntToByteArray(int value) {
		return new byte[] { (byte)(value >>> 24), (byte)(value >>> 16), (byte)(value >>> 8), (byte)value };
	}
}
