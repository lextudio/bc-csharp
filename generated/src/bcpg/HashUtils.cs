namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class HashUtilities {
	/// <summary>Return the length of the salt per hash algorithm, used in OpenPGP v6 signatures.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#hash-algorithms-registry"/>
	/// <param name="hashAlgorithm">hash algorithm tag</param>
	/// <returns>size of the salt for the given hash algorithm in bytes</returns>
	public static int GetV6SignatureSaltSizeInBytes(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		switch (hashAlgorithm_) {
		case IHashAlgorithmTags.Sha256:
		case IHashAlgorithmTags.Sha224:
		case IHashAlgorithmTags.Sha3_256:
		case IHashAlgorithmTags.Sha3_256Old:
			return 16;
		case IHashAlgorithmTags.Sha384:
			return 24;
		case IHashAlgorithmTags.Sha512:
		case IHashAlgorithmTags.Sha3_512:
		case IHashAlgorithmTags.Sha3_512Old:
			return 32;
		default:
			throw new System.ArgumentException("Salt size not specified for Hash Algorithm with ID " + hashAlgorithm_);
		}
	}

	/// <summary>
	/// Return true, if the encountered saltLength matches the value the specification gives for the hashAlgorithm.
	/// </summary>
	/// <param name="hashAlgorithm">hash algorithm tag</param>
	/// <param name="saltSize">encountered salt size</param>
	/// <returns>true if the encountered size matches the spec</returns>
	/// <remarks>
	/// Note: LibrePGP allows for zero-length signature salt values, so this method only works for IETF OpenPGP v6.
	/// </remarks>
	public virtual bool SaltSizeMatchesSpec(int hashAlgorithm, int saltSize) {
		try {
			return saltSize == GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(hashAlgorithm));
		}
		catch (System.ArgumentException e) {
			return false;
		}
	}
}
