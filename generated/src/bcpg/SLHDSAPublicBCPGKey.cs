namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Public key of the SLH-DSA signature algorithms <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s"/>,
/// <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f"/> and <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s"/>
/// (RFC 9980 sec. 6.2.2.1): the fixed-length SLH-DSA public key in the FIPS 205 encoding (PK.seed || PK.root).
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6.2.2.1"/>
public partial class SlhDsaPublicBcpgKey : OctetArrayBcpgKey {
	private readonly int algorithm;

	/// <summary>Parse the public key of the given SLH-DSA algorithm from the packet stream.</summary>
	/// <param name="algorithm">public key algorithm ID, one of the SLH-DSA code points</param>
	/// <param name="in">packet input stream positioned at the algorithm-specific key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public SlhDsaPublicBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the public key of the given SLH-DSA algorithm.</summary>
	/// <param name="algorithm">public key algorithm ID, one of the SLH-DSA code points</param>
	/// <param name="key">the SLH-DSA public key, 32 octets for the 128-bit parameter sets and 64 for SLH-DSA-SHAKE-256s</param>
	public SlhDsaPublicBcpgKey(int algorithm, byte[] key) : base(GetLength(algorithm), key) {
		this.algorithm = algorithm;
	}

	/// <summary>Return the public key algorithm ID this key belongs to.</summary>
	/// <value>one of the SLH-DSA code points</value>
	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the length of the SLH-DSA public key (RFC 9980 Table 8).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>32 for SLH-DSA-SHAKE-128s and -128f, 64 for SLH-DSA-SHAKE-256s</returns>
	public static int GetLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			return 32;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return 64;
		default:
			throw new System.ArgumentException("not an SLH-DSA algorithm: " + algorithm);
		}
	}

	/// <summary>Return the length of an SLH-DSA signature (RFC 9980 Table 8).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>7856 for SLH-DSA-SHAKE-128s, 17088 for SLH-DSA-SHAKE-128f, 29792 for SLH-DSA-SHAKE-256s</returns>
	public static int GetSignatureLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			return 7856;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			return 17088;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return 29792;
		default:
			throw new System.ArgumentException("not an SLH-DSA algorithm: " + algorithm);
		}
	}
}
