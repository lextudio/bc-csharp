namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Secret key of the SLH-DSA signature algorithms <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s"/>,
/// <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f"/> and <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s"/>
/// (RFC 9980 sec. 6.2.2.2): the fixed-length SLH-DSA secret key in the FIPS 205 encoding
/// (SK.seed || SK.prf || PK.seed || PK.root).
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6.2.2.2"/>
public partial class SlhDsaSecretBcpgKey : OctetArrayBcpgKey {
	private readonly int algorithm;

	/// <summary>
	/// Parse the secret key of the given SLH-DSA algorithm from the (decrypted) secret key material.
	/// </summary>
	/// <param name="algorithm">public key algorithm ID, one of the SLH-DSA code points</param>
	/// <param name="in">input stream positioned at the algorithm-specific secret key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public SlhDsaSecretBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the secret key of the given SLH-DSA algorithm.</summary>
	/// <param name="algorithm">public key algorithm ID, one of the SLH-DSA code points</param>
	/// <param name="key">
	/// the SLH-DSA secret key, 64 octets for the 128-bit parameter sets and 128 for SLH-DSA-SHAKE-256s
	/// </param>
	public SlhDsaSecretBcpgKey(int algorithm, byte[] key) : base(GetLength(algorithm), key) {
		this.algorithm = algorithm;
	}

	/// <summary>Return the public key algorithm ID this key belongs to.</summary>
	/// <value>one of the SLH-DSA code points</value>
	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the length of the SLH-DSA secret key (RFC 9980 Table 8).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>64 for SLH-DSA-SHAKE-128s and -128f, 128 for SLH-DSA-SHAKE-256s</returns>
	public static int GetLength(int algorithm) {
		return 2 * SlhDsaPublicBcpgKey.GetLength(algorithm);
	}
}
