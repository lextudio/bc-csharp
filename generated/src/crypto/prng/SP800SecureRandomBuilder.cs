namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using CtrSP800Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.CtrSP800Drbg;
using DesEdeEngine = Org.BouncyCastle.Crypto.Engines.DesEdeEngine;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using HMacSP800Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.HMacSP800Drbg;
using HashSP800Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.HashSP800Drbg;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using IEntropySourceProvider = Org.BouncyCastle.Crypto.IEntropySourceProvider;
using IMac = Org.BouncyCastle.Crypto.IMac;
using ISP80090Drbg = Org.BouncyCastle.Crypto.Prng.Drbg.ISP80090Drbg;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Builder class for making SecureRandom objects based on SP 800-90A Deterministic Random Bit Generators (DRBG).
/// </summary>
/// <remarks>
/// <para>
/// A typical use, building a SecureRandom on a Hash DRBG at the default 256-bit security strength:
/// </para>
/// <code>
///     SecureRandom entropySource = new SecureRandom();
///
///     // SP 800-90A sec. 8.6.7: at least (security strength / 2) bits of entropy, or a value that does not repeat
///     byte[] nonce = new byte[16];
///     entropySource.nextBytes(nonce);
///
///     SecureRandom random = new SP800SecureRandomBuilder(entropySource, false)
///         .setPersonalizationString(Strings.toByteArray("example application, instance 1"))
///         .buildHash(new SHA512Digest(), nonce, false);
/// </code>
/// <para>
/// An HMAC DRBG is built the same way with <c>buildHMAC(new HMac(new SHA512Digest()), nonce, false)</c>, and a
/// CTR DRBG with <c>buildCTR(AESEngine.newInstance(), 256, nonce, false)</c>.
/// </para>
/// <para>
/// For full SP 800-90A compliance a nonce is required for all three: the Hash and HMAC DRBGs, and the CTR DRBG,
/// which always uses the derivation function. As above, the nonce may be taken from the same source, and at the
/// same time, as the entropy input; it may also be a value guaranteed not to repeat, such as a counter or a
/// timestamp (SP 800-90A Rev. 1 sec. 8.6.7). Alternatively the nonce may be null if each entropy request
/// supplies at least 1.5 times the security strength in entropy, which <see cref="SP800SecureRandomBuilder.SetEntropyBitsRequired"/>
/// configures: the nonce's entropy then arrives as part of the entropy input (SP 800-90A Rev. 1 sec. 8.6.7 and 9.1). The personalization string is optional but recommended: something that
/// distinguishes this instantiation, such as an application and instance name. Setting predictionResistant to true
/// reseeds from the entropy source on every request for bytes, at the cost of reading entropy each time.
/// </para>
/// </remarks>
public partial class SP800SecureRandomBuilder {
	private readonly SecureRandom random;

	private readonly IEntropySourceProvider entropySourceProvider;

	private byte[] personalizationString;

	private int securityStrength = 256;

	private int entropyBitsRequired = 256;

	/// <summary>
	/// Basic constructor, creates a builder using an EntropySourceProvider based on the default SecureRandom with
	/// predictionResistant set to false.
	/// </summary>
	/// <remarks>
	/// Any SecureRandom created from a builder constructed like this will make use of input passed to SecureRandom.setSeed() if
	/// the default SecureRandom does for its generateSeed() call.
	/// </remarks>
	public SP800SecureRandomBuilder() : this(CryptoServicesRegistrar.SecureRandom, false) {
	}

	/// <summary>
	/// Construct a builder with an EntropySourceProvider based on the passed in SecureRandom and the passed in value
	/// for prediction resistance.
	/// </summary>
	/// <param name="entropySource">the SecureRandom acting as a source of entropy for DRBGs made by this builder.</param>
	/// <param name="predictionResistant">true if the SecureRandom seeder can be regarded as predictionResistant.</param>
	/// <remarks>
	/// Any SecureRandom created from a builder constructed like this will make use of input passed to SecureRandom.setSeed() if
	/// the passed in SecureRandom does for its generateSeed() call.
	/// </remarks>
	public SP800SecureRandomBuilder(SecureRandom entropySource, bool predictionResistant) {
		this.random = entropySource;
		this.entropySourceProvider = new BasicEntropySourceProvider(random, predictionResistant);
	}

	/// <summary>
	/// Create a builder which makes creates the SecureRandom objects from a specified entropy source provider.
	/// </summary>
	/// <param name="entropySourceProvider">a provider of EntropySource objects.</param>
	/// <remarks>
	/// Note: If this constructor is used any calls to setSeed() in the resulting SecureRandom will be ignored.
	/// </remarks>
	public SP800SecureRandomBuilder(IEntropySourceProvider entropySourceProvider) {
		this.random = null;
		this.entropySourceProvider = entropySourceProvider;
	}

	/// <summary>Set the personalization string for DRBG SecureRandoms created by this builder</summary>
	/// <param name="personalizationString">the personalisation string for the underlying DRBG.</param>
	/// <returns>the current builder.</returns>
	public virtual SP800SecureRandomBuilder SetPersonalizationString(byte[] personalizationString) {
		this.personalizationString = Arrays.Clone(personalizationString);
		return this;
	}

	/// <summary>Set the security strength required for DRBGs used in building SecureRandom objects.</summary>
	/// <param name="securityStrength">the security strength (in bits)</param>
	/// <returns>the current builder.</returns>
	public virtual SP800SecureRandomBuilder SetSecurityStrength(int securityStrength) {
		this.securityStrength = securityStrength;
		return this;
	}

	/// <summary>
	/// Set the amount of entropy bits required for seeding and reseeding DRBGs used in building SecureRandom objects.
	/// </summary>
	/// <param name="entropyBitsRequired">the number of bits of entropy to be requested from the entropy source on each seed/reseed.</param>
	/// <returns>the current builder.</returns>
	public virtual SP800SecureRandomBuilder SetEntropyBitsRequired(int entropyBitsRequired) {
		this.entropyBitsRequired = entropyBitsRequired;
		return this;
	}

	/// <summary>Build a SecureRandom based on a SP 800-90A Hash DRBG.</summary>
	/// <param name="digest">digest algorithm to use in the DRBG underneath the SecureRandom.</param>
	/// <param name="nonce">
	/// nonce value to use in DRBG construction. SP 800-90A Rev. 1 sec. 8.6.7 requires either a
	/// value with at least (security strength / 2) bits of entropy, or a value expected to repeat no more often
	/// than a (security strength / 2)-bit random string would. The nonce may be null if the entropy source
	/// supplies the nonce's entropy along with the entropy input, that is, if
	/// <see cref="SP800SecureRandomBuilder.SetEntropyBitsRequired"/> is at least (3 * security strength / 2) and the source delivers that
	/// much entropy (SP 800-90A Rev. 1 sec. 8.6.7 and 9.1). A null nonce with less entropy than that is still
	/// accepted, but the resulting DRBG is then not compliant; this is not checked.
	/// </param>
	/// <param name="predictionResistant">
	/// specify whether the underlying DRBG in the resulting SecureRandom should reseed on each request for bytes.
	/// </param>
	/// <returns>a SecureRandom supported by a Hash DRBG.</returns>
	public virtual SP800SecureRandom BuildHash(IDigest digest, byte[] nonce, bool predictionResistant) {
		return new SP800SecureRandom(random, entropySourceProvider.Get(entropyBitsRequired), new SP800SecureRandomBuilder.HashDrbgProvider(digest, nonce, personalizationString, securityStrength), predictionResistant);
	}

	/// <summary>Build a SecureRandom based on a SP 800-90A CTR DRBG.</summary>
	/// <param name="cipher">the block cipher to base the DRBG on.</param>
	/// <param name="keySizeInBits">key size in bits to be used with the block cipher.</param>
	/// <param name="nonce">
	/// nonce value to use in DRBG construction. SP 800-90A Rev. 1 sec. 8.6.7 requires either a
	/// value with at least (security strength / 2) bits of entropy, or a value expected to repeat no more often
	/// than a (security strength / 2)-bit random string would. The nonce may be null if the entropy source
	/// supplies the nonce's entropy along with the entropy input, that is, if
	/// <see cref="SP800SecureRandomBuilder.SetEntropyBitsRequired"/> is at least (3 * security strength / 2) and the source delivers that
	/// much entropy (SP 800-90A Rev. 1 sec. 8.6.7 and 9.1). A null nonce with less entropy than that is still
	/// accepted, but the resulting DRBG is then not compliant; this is not checked.
	/// </param>
	/// <param name="predictionResistant">
	/// specify whether the underlying DRBG in the resulting SecureRandom should reseed on each request for bytes.
	/// </param>
	/// <returns>a SecureRandom supported by a CTR DRBG.</returns>
	public virtual SP800SecureRandom BuildCtr(IBlockCipher cipher, int keySizeInBits, byte[] nonce, bool predictionResistant) {
		return new SP800SecureRandom(random, entropySourceProvider.Get(entropyBitsRequired), new SP800SecureRandomBuilder.CtrDrbgProvider(cipher, keySizeInBits, nonce, personalizationString, securityStrength), predictionResistant);
	}

	/// <summary>Build a SecureRandom based on a SP 800-90A HMAC DRBG.</summary>
	/// <param name="hMac">HMAC algorithm to use in the DRBG underneath the SecureRandom.</param>
	/// <param name="nonce">
	/// nonce value to use in DRBG construction. SP 800-90A Rev. 1 sec. 8.6.7 requires either a
	/// value with at least (security strength / 2) bits of entropy, or a value expected to repeat no more often
	/// than a (security strength / 2)-bit random string would. The nonce may be null if the entropy source
	/// supplies the nonce's entropy along with the entropy input, that is, if
	/// <see cref="SP800SecureRandomBuilder.SetEntropyBitsRequired"/> is at least (3 * security strength / 2) and the source delivers that
	/// much entropy (SP 800-90A Rev. 1 sec. 8.6.7 and 9.1). A null nonce with less entropy than that is still
	/// accepted, but the resulting DRBG is then not compliant; this is not checked.
	/// </param>
	/// <param name="predictionResistant">
	/// specify whether the underlying DRBG in the resulting SecureRandom should reseed on each request for bytes.
	/// </param>
	/// <returns>a SecureRandom supported by a HMAC DRBG.</returns>
	public virtual SP800SecureRandom BuildHMac(IMac hMac, byte[] nonce, bool predictionResistant) {
		return new SP800SecureRandom(random, entropySourceProvider.Get(entropyBitsRequired), new SP800SecureRandomBuilder.HMacDrbgProvider(hMac, nonce, personalizationString, securityStrength), predictionResistant);
	}

	internal partial class HashDrbgProvider : IDrbgProvider {
		internal readonly IDigest mDigest;

		internal readonly byte[] mNonce;

		internal readonly byte[] mPersonalizationString;

		internal readonly int mSecurityStrength;

		internal HashDrbgProvider(IDigest digest, byte[] nonce, byte[] personalizationString, int securityStrength) {
			this.mDigest = digest;
			this.mNonce = nonce;
			this.mPersonalizationString = personalizationString;
			this.mSecurityStrength = securityStrength;
		}

		public virtual string GetAlgorithm() {
			return "HASH-DRBG-" + SP800SecureRandomBuilder.GetSimplifiedName(mDigest);
		}

		public virtual ISP80090Drbg Get(IEntropySource entropySource) {
			return new HashSP800Drbg(mDigest, mSecurityStrength, entropySource, mPersonalizationString, mNonce);
		}
	}

	internal partial class HMacDrbgProvider : IDrbgProvider {
		internal readonly IMac mHMac;

		internal readonly byte[] mNonce;

		internal readonly byte[] mPersonalizationString;

		internal readonly int mSecurityStrength;

		internal HMacDrbgProvider(IMac hMac, byte[] nonce, byte[] personalizationString, int securityStrength) {
			this.mHMac = hMac;
			this.mNonce = nonce;
			this.mPersonalizationString = personalizationString;
			this.mSecurityStrength = securityStrength;
		}

		public virtual string GetAlgorithm() {
			if (mHMac is HMac) {
				return "HMAC-DRBG-" + SP800SecureRandomBuilder.GetSimplifiedName(((HMac)mHMac).UnderlyingDigest);
			}
			return "HMAC-DRBG-" + mHMac.AlgorithmName;
		}

		public virtual ISP80090Drbg Get(IEntropySource entropySource) {
			return new HMacSP800Drbg(mHMac, mSecurityStrength, entropySource, mPersonalizationString, mNonce);
		}
	}

	internal partial class CtrDrbgProvider : IDrbgProvider {
		internal readonly IBlockCipher mBlockCipher;

		internal readonly int mKeySizeInBits;

		internal readonly byte[] mNonce;

		internal readonly byte[] mPersonalizationString;

		internal readonly int mSecurityStrength;

		internal CtrDrbgProvider(IBlockCipher blockCipher, int keySizeInBits, byte[] nonce, byte[] personalizationString, int securityStrength) {
			this.mBlockCipher = blockCipher;
			this.mKeySizeInBits = keySizeInBits;
			this.mNonce = nonce;
			this.mPersonalizationString = personalizationString;
			this.mSecurityStrength = securityStrength;
		}

		public virtual string GetAlgorithm() {
			if (mBlockCipher is DesEdeEngine) {
				return "CTR-DRBG-3KEY-TDES";
			}
			return "CTR-DRBG-" + mBlockCipher.AlgorithmName + mKeySizeInBits;
		}

		public virtual ISP80090Drbg Get(IEntropySource entropySource) {
			return new CtrSP800Drbg(mBlockCipher, mKeySizeInBits, mSecurityStrength, entropySource, mPersonalizationString, mNonce);
		}
	}

	private static string GetSimplifiedName(IDigest digest) {
		string name = digest.AlgorithmName;
		int dIndex = name.IndexOfOrdinal('-');
		if (dIndex > 0 && !name.StartsWithOrdinal("SHA3")) {
			return name.SubstringTo(0, dIndex) + name.Substring(dIndex + 1);
		}
		return name;
	}
}
