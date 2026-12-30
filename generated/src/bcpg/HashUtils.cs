namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class HashUtilities {
	/*
	 * Return the length of the salt per hash algorithm, used in OpenPGP v6 signatures.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#hash-algorithms-registry">
	 *     OpenPGP - Salt Size declarations</a>
	 * @param hashAlgorithm hash algorithm tag
	 * @return size of the salt for the given hash algorithm in bytes
	 */
	public static int GetV6SignatureSaltSizeInBytes(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		switch (hashAlgorithm_) {
		case IHashAlgorithmTags.SHA256:
		case IHashAlgorithmTags.SHA224:
		case IHashAlgorithmTags.SHA3_256:
		case IHashAlgorithmTags.SHA3_256_OLD:
			return 16;
		case IHashAlgorithmTags.SHA384:
			return 24;
		case IHashAlgorithmTags.SHA512:
		case IHashAlgorithmTags.SHA3_512:
		case IHashAlgorithmTags.SHA3_512_OLD:
			return 32;
		default:
			throw new System.ArgumentException("Salt size not specified for Hash Algorithm with ID " + hashAlgorithm_);
		}
	}

	/*
	 * Return true, if the encountered saltLength matches the value the specification gives for the hashAlgorithm.
	 * <p>
	 * Note: LibrePGP allows for zero-length signature salt values, so this method only works for IETF OpenPGP v6.
	 *
	 * @param hashAlgorithm hash algorithm tag
	 * @param saltSize encountered salt size
	 * @return true if the encountered size matches the spec
	 */
	public virtual bool SaltSizeMatchesSpec(int hashAlgorithm, int saltSize) {
		try {
			return saltSize == GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(hashAlgorithm));
		}
		catch (System.ArgumentException e) {
			return false;
		}
	}
}
