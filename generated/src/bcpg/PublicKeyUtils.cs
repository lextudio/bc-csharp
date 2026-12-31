namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;

/// <summary>Utility methods related to OpenPGP public key algorithms.</summary>
public partial class PublicKeyUtils {
	/// <summary>
	/// Return true, if the public key algorithm that corresponds to the given ID is capable of signing.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>true if algorithm can sign</returns>
	public static bool IsSigningAlgorithm(int publicKeyAlgorithm) {
		switch (publicKeyAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaSign:
		case IPublicKeyAlgorithmTags.Dsa:
		case IPublicKeyAlgorithmTags.Ecdsa:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
		case IPublicKeyAlgorithmTags.EddsaLegacy:
		case IPublicKeyAlgorithmTags.Ed25519:
		case IPublicKeyAlgorithmTags.Ed448:
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return true;
		default:
			return false;
		}
	}

	/// <summary>
	/// Return true, if the public key algorithm that corresponds to the given ID is capable of encryption.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>true if algorithm can encrypt</returns>
	public static bool IsEncryptionAlgorithm(int publicKeyAlgorithm) {
		switch (publicKeyAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.Ecdh:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
		case IPublicKeyAlgorithmTags.DiffieHellman:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.X448:
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return true;
		default:
			return false;
		}
	}

	/// <summary>
	/// Return true, if the public key algorithm is one of the post-quantum (PQ) or post-quantum/traditional (PQ/T)
	/// algorithms of RFC 9980: the ML-DSA + EdDSA and ML-KEM + ECDH composites and the SLH-DSA code points.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>true if the algorithm is specified by RFC 9980</returns>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-2.1"/>
	public static bool IsPQCAlgorithm(int publicKeyAlgorithm) {
		return IsMLDSACompositeAlgorithm(publicKeyAlgorithm) || IsSLHDSAAlgorithm(publicKeyAlgorithm) || IsMLKEMCompositeAlgorithm(publicKeyAlgorithm);
	}

	/// <summary>
	/// Return true, if the public key algorithm is one of the ML-DSA + EdDSA composite signature algorithms
	/// of RFC 9980 sec. 5.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>
	/// true for <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> and <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </returns>
	public static bool IsMLDSACompositeAlgorithm(int publicKeyAlgorithm) {
		return publicKeyAlgorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519 || publicKeyAlgorithm == IPublicKeyAlgorithmTags.MLDSA87_Ed448;
	}

	/// <summary>
	/// Return true, if the public key algorithm is one of the SLH-DSA signature algorithms of RFC 9980 sec. 6.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>
	/// true for <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s"/>, <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f"/>
	/// and <see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s"/>
	/// </returns>
	public static bool IsSLHDSAAlgorithm(int publicKeyAlgorithm) {
		return publicKeyAlgorithm == IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s || publicKeyAlgorithm == IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f || publicKeyAlgorithm == IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s;
	}

	/// <summary>
	/// Return true, if the public key algorithm is one of the ML-KEM + ECDH composite encryption algorithms
	/// of RFC 9980 sec. 4.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <returns>
	/// true for <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> and <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </returns>
	public static bool IsMLKEMCompositeAlgorithm(int publicKeyAlgorithm) {
		return publicKeyAlgorithm == IPublicKeyAlgorithmTags.Mlkem768X25519 || publicKeyAlgorithm == IPublicKeyAlgorithmTags.Mlkem1024X448;
	}

	/// <summary>
	/// Return true, if RFC 9980 permits the public key algorithm in a key packet of the given version.
	/// All PQ(/T) algorithms are to be used only in v6 keys, with the single exception of
	/// <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/>, which is also allowed in v4 encryption-capable
	/// subkeys (RFC 9980 sec. 3.5 and 4.3.2). The method has no opinion on algorithms outside RFC 9980 and
	/// returns true for them.
	/// </summary>
	/// <param name="publicKeyAlgorithm">public key algorithm id</param>
	/// <param name="keyVersion">key packet version</param>
	/// <returns>false if RFC 9980 forbids the algorithm in a key of that version, true otherwise</returns>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-3.5"/>
	public static bool IsAlgorithmAllowedForKeyVersion(int publicKeyAlgorithm, int keyVersion) {
		if (!IsPQCAlgorithm(publicKeyAlgorithm)) {
			return true;
		}
		if (keyVersion == PublicKeyPacket.Version6) {
			return true;
		}
		return publicKeyAlgorithm == IPublicKeyAlgorithmTags.Mlkem768X25519 && keyVersion == PublicKeyPacket.Version4;
	}

	/// <summary>
	/// Return true, if the passed in <see cref="PublicKeyPacket"/> is based on X25519, either the legacy variant
	/// via <see cref="IPublicKeyAlgorithmTags.Ecdh"/> over curve25519, or the modern
	/// <see cref="IPublicKeyAlgorithmTags.X25519"/>.
	/// </summary>
	/// <param name="publicKeyPacket">public key packet</param>
	/// <returns>true if the key is an X25519 key</returns>
	public static bool IsX25519Key(PublicKeyPacket publicKeyPacket) {
		int algorithm = ((int)publicKeyPacket.Algorithm);
		if (algorithm == IPublicKeyAlgorithmTags.X25519) {
			return true;
		}
		if (algorithm != IPublicKeyAlgorithmTags.Ecdh) {
			return false;
		}
		// the algorithm tag and the key packet body can disagree on malformed input, so type-check
		// rather than cast: an ECDH tag over a non-EC body is simply not an X25519 key.
		IBcpgKey key = publicKeyPacket.Key;
		if (!(key is ECPublicBcpgKey)) {
			return false;
		}
		return CryptlibObjectIdentifiers.curvey25519.Equals(((ECPublicBcpgKey)key).CurveOid);
	}
}
