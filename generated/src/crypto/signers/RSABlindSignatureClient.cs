namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaBlindSignatureParameters = Org.BouncyCastle.Crypto.Parameters.RsaBlindSignatureParameters;
using RsaBlindingEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindingEngine;
using RsaBlindingFactorGenerator = Org.BouncyCastle.Crypto.Generators.RsaBlindingFactorGenerator;
using RsaBlindingParameters = Org.BouncyCastle.Crypto.Parameters.RsaBlindingParameters;
using RsaEngine = Org.BouncyCastle.Crypto.Engines.RsaEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Client side of the RSA Blind Signature Scheme with Appendix (RSABSSA) defined
/// in RFC 9474. A single <see cref="RsaBlindSignatureClient.Blind"/> call performs both <c>Prepare</c>
/// (sec. 4.1) and <c>Blind</c> (sec. 4.2); <see cref="RsaBlindSignatureClient.Finalize"/>
/// performs <c>Finalize</c> (sec. 4.4). The <c>BlindSign</c> server step lives
/// in <see cref="RsaBlindSignatureServer"/> and the variant choices in
/// <see cref="RsaBlindSignatureParameters"/>.
/// </summary>
/// <remarks>
/// <para>
/// The client side is therefore two calls — <c>blind</c> then <c>finalize</c> —
/// with the server's <c>BlindSign</c> in between:
/// <code>RSABlindSignatureClient client = new RSABlindSignatureClient(
///     RSABlindSignatureParameters.RSABSSA_SHA384_PSS_RANDOMIZED, publicKey);
///
/// RSABlindSignatureClient.Blinded blinded = client.blind(msg);
///
/// // send blinded.getBlindedMessage() to the server; receive blind_sig
///
/// byte[] sig = client.finalize(blinded, blindSig);
/// // (blinded.getPreparedMessage(), sig) is the RSASSA-PSS pair verifiers check
/// </code>
/// The <c>SecureRandom</c> used for the prepare prefix, the EMSA-PSS salt, and
/// the blinding factor is supplied at construction; the
/// <c>(parameters, publicKey)</c> convenience constructor uses the
/// <see cref="CryptoServicesRegistrar"/> default.
/// </para><para>
/// <c>Blind</c> is expressed on the existing BC RSA blinding toolkit —
/// <see cref="RsaBlindingFactorGenerator"/>, <see cref="RsaBlindingParameters"/> and
/// <see cref="PssSigner"/> driven by an <see cref="RsaBlindingEngine"/> — the same
/// composition <c>PSSBlindTest</c> uses for Chaum RSA-PSS blind signing.
/// </para><para>
/// Each request's state is carried by the returned <see cref="RsaBlindSignatureClient.Blinded"/> (the blinded
/// message, the prepared message, and the secret unblinding value), so a single
/// instance is reusable across requests.
/// </para><para>
/// For randomised variants the resulting signature is over a prepared message
/// that prepends a fresh 32-byte prefix to <c>msg</c> (RFC 9474 sec. 4.1); that
/// prepared message — <see cref="RsaBlindSignatureClient.Blinded.PreparedMessage"/> — is what downstream
/// verifiers check the signature against, not the original <c>msg</c>.</para>
/// </remarks>
public partial class RsaBlindSignatureClient {
	private readonly RsaBlindSignatureParameters parameters;

	private readonly RsaKeyParameters publicKey;

	private readonly int modulusLen;

	private readonly SecureRandom random;

	/// <summary>
	/// Equivalent to <see cref="RsaBlindSignatureClient"/>
	/// with a <c>SecureRandom</c> obtained from <see cref="CryptoServicesRegistrar"/>.
	/// </summary>
	/// <param name="parameters">the RFC 9474 sec. 5 variant.</param>
	/// <param name="publicKey">the server's RSA public key.</param>
	public RsaBlindSignatureClient(RsaBlindSignatureParameters parameters, RsaKeyParameters publicKey) : this(parameters, publicKey, CryptoServicesRegistrar.SecureRandom) {
	}

	/// <param name="parameters">the RFC 9474 sec. 5 variant.</param>
	/// <param name="publicKey">the server's RSA public key.</param>
	/// <param name="random">
	/// source of randomness for the prepare prefix (randomised
	///                   variants), the EMSA-PSS salt, and the blinding factor;
	///                   must not be <c>null</c> — use
	///                   <see cref="RsaBlindSignatureClient"/>
	///                   for the <see cref="CryptoServicesRegistrar"/> default.
	/// </param>
	public RsaBlindSignatureClient(RsaBlindSignatureParameters parameters, RsaKeyParameters publicKey, SecureRandom random) {
		if (parameters == null) {
			throw new System.ArgumentNullException(null, "'parameters' cannot be null");
		}
		if (publicKey == null) {
			throw new System.ArgumentNullException(null, "'publicKey' cannot be null");
		}
		if (random == null) {
			throw new System.ArgumentNullException(null, "'random' cannot be null");
		}
		if (publicKey.IsPrivate) {
			throw new System.ArgumentException("RSA parameters should be for a public key");
		}
		this.parameters = parameters;
		this.publicKey = publicKey;
		this.modulusLen = BigIntegers.GetUnsignedByteLength(publicKey.Modulus);
		this.random = random;
	}

	/// <summary>
	/// RFC 9474 <c>Prepare</c> (sec. 4.1) followed by <c>Blind</c> (sec. 4.2):
	/// prepare <c>msg</c> (prepend a fresh 32-byte prefix for randomised
	/// variants, identity otherwise), EMSA-PSS encode it, draw an invertible
	/// blinding factor <c>r</c>, and blind the encoding to
	/// <c>z = encoded_msg * r^e mod n</c>. The returned <see cref="RsaBlindSignatureClient.Blinded"/> carries
	/// the prepared message, the <c>blinded_msg</c> to send to the server, and
	/// the secret unblinding value for <see cref="RsaBlindSignatureClient.Finalize"/>.
	/// </summary>
	/// <param name="msg">the application message to be signed.</param>
	/// <exception cref="CryptoException">
	/// if EMSA-PSS encoding fails (e.g. the modulus is too
	///                         small for the variant's hash/salt lengths) or the
	///                         encoded message is not coprime with the modulus.
	/// </exception>
	public virtual RsaBlindSignatureClient.Blinded Blind(byte[] msg) {
		if (msg == null) {
			throw new System.ArgumentNullException(null, "'msg' cannot be null");
		}
		BigInteger n = publicKey.Modulus;
		byte[] preparedMsg = Prepare(msg);
		// Draw the blinding factor through the canonical RSA blinding-factor generator
		// (the same primitive PSSBlindTest and the Chaum RSA-PSS path use); it already
		// enforces gcd(r, n) == 1.
		RsaBlindingFactorGenerator factorGenerator = new RsaBlindingFactorGenerator();
		factorGenerator.Init(new ParametersWithRandom(publicKey, random));
		BigInteger r = factorGenerator.GenerateBlindingFactor();
		// EMSA-PSS encode then multiply by r^e mod n in a single step: PSSSigner builds
		// the encoded block and RSABlindingEngine (its cipher, in encrypt mode) applies
		// the Chaum blinding. For PSS variants PSSSigner draws the salt from random; for
		// PSSZERO the salt length is zero and no salt is drawn.
		PssSigner blindEncoder = new PssSigner(new RsaBlindingEngine(), parameters.CreateDigest(), parameters.SaltLength);
		blindEncoder.Init(true, new ParametersWithRandom(new RsaBlindingParameters(publicKey, r), random));
		blindEncoder.BlockUpdate(preparedMsg, 0, preparedMsg.Length);
		byte[] blindedMsg = blindEncoder.GenerateSignature();
		// RFC 9474 sec. 4.2 step 4-5: reject an encoded message not coprime with n.
		// Because r (hence r^e) is coprime with n, gcd(blindedMsg, n) == gcd(encoded_msg, n),
		// so the check applies equally to the blinded value.
		if (!BigIntegers.FromUnsignedByteArray(blindedMsg).Gcd(n).Equals(BigInteger.ONE)) {
			throw new CryptoException("invalid input");
		}
		return new RsaBlindSignatureClient.Blinded(blindedMsg, preparedMsg, BigIntegers.ModOddInverse(n, r));
	}

	/// <summary>
	/// RFC 9474 <c>Finalize</c> (sec. 4.4): unblind the server's signature for
	/// the supplied <see cref="RsaBlindSignatureClient.Blinded"/> request and verify it as a standard
	/// RSASSA-PSS signature over the prepared message.
	/// </summary>
	/// <param name="blinded">the value returned by <see cref="RsaBlindSignatureClient.Blind"/> for this request.</param>
	/// <param name="blindSig">the <c>blind_sig</c> returned by the server.</param>
	/// <returns>
	/// the unblinded RSASSA-PSS signature; it verifies against
	///         <c>blinded.getPreparedMessage()</c>.
	/// </returns>
	/// <exception cref="CryptoException">
	/// if <c>blindSig</c> has the wrong length or the
	///                         unblinded signature fails RSASSA-PSS verification.
	/// </exception>
	/// <remarks>
	/// The method name follows the RFC 9474 sec. 4.4 <c>Finalize</c> step; it is
	/// an overload of <c>Object.finalize()</c> (distinct signature), not an override.
	/// </remarks>
	public virtual byte[] Finalize(RsaBlindSignatureClient.Blinded blinded, byte[] blindSig) {
		if (blinded == null) {
			throw new System.ArgumentNullException(null, "'blinded' cannot be null");
		}
		if (blindSig == null) {
			throw new System.ArgumentNullException(null, "'blindSig' cannot be null");
		}
		if (blindSig.Length != modulusLen) {
			throw new CryptoException("unexpected input size");
		}
		BigInteger n = publicKey.Modulus;
		BigInteger z = BigIntegers.FromUnsignedByteArray(blindSig);
		// Unblind: s = z * inv mod n. asUnsignedByteArray pads to modulus_len, so the
		// returned signature is always full length even when s has a leading zero byte.
		byte[] sig = BigIntegers.AsUnsignedByteArray(modulusLen, z.Multiply(blinded.inverse).Mod(n));
		// RFC 9474 sec. 4.4 step 5 / sec. 4.5: verify as a standard RSASSA-PSS signature
		// (RFC 8017 sec. 8.1.2 RSASSA-PSS-VERIFY) before returning, so a fault that
		// survived BlindSign is caught client-side too.
		PssSigner verifier = new PssSigner(new RsaEngine(), parameters.CreateDigest(), parameters.SaltLength);
		verifier.Init(false, publicKey);
		verifier.BlockUpdate(blinded.preparedMessage, 0, blinded.preparedMessage.Length);
		if (!verifier.VerifySignature(sig)) {
			throw new CryptoException("invalid signature");
		}
		return sig;
	}

	private byte[] Prepare(byte[] msg) {
		if (!parameters.IsRandomized) {
			return Arrays.Clone(msg);
		}
		byte[] prefix = new byte[RsaBlindSignatureParameters.RandomizedPrefixLen];
		random.NextBytes(prefix);
		return Arrays.Concatenate(prefix, msg);
	}

	/// <summary>
	/// Output of <see cref="RsaBlindSignatureClient.Blind"/>.
	/// <see cref="RsaBlindSignatureClient.Blinded.BlindedMessage"/> is sent to the server;
	/// <see cref="RsaBlindSignatureClient.Blinded.PreparedMessage"/> is the message the resulting signature is
	/// over. The instance is passed back to
	/// <see cref="RsaBlindSignatureClient.Finalize"/>, which uses the
	/// carried prepared message and the secret unblinding value (the latter is
	/// not exposed).
	/// </summary>
	public sealed partial class Blinded {
		internal readonly byte[] blindedMessage;

		internal readonly byte[] preparedMessage;

		internal readonly BigInteger inverse;

		internal Blinded(byte[] blindedMessage, byte[] preparedMessage, BigInteger inverse) {
			this.blindedMessage = blindedMessage;
			this.preparedMessage = preparedMessage;
			this.inverse = inverse;
		}

		public byte[] BlindedMessage {
			get {
				return Arrays.Clone(blindedMessage);
			}
		}

		public byte[] PreparedMessage {
			get {
				return Arrays.Clone(preparedMessage);
			}
		}
	}
}
