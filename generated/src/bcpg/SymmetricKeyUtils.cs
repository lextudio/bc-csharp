namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class SymmetricKeyUtilities : ISymmetricKeyAlgorithmTags {
	public static int GetKeyLengthInBits(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		switch (algorithm_) {
		case ISymmetricKeyAlgorithmTags.NULL:
			throw new System.ArgumentException("NULL is no encryption algorithm.");
		case ISymmetricKeyAlgorithmTags.DES:
			return 64;
		case ISymmetricKeyAlgorithmTags.IDEA:
		case ISymmetricKeyAlgorithmTags.CAST5:
		case ISymmetricKeyAlgorithmTags.BLOWFISH:
		case ISymmetricKeyAlgorithmTags.SAFER:
		case ISymmetricKeyAlgorithmTags.AES_128:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_128:
			return 128;
		case ISymmetricKeyAlgorithmTags.TRIPLE_DES:
		case ISymmetricKeyAlgorithmTags.AES_192:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_192:
			return 192;
		case ISymmetricKeyAlgorithmTags.AES_256:
		case ISymmetricKeyAlgorithmTags.TWOFISH:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_256:
			return 256;
		default:
			throw new System.ArgumentException("unknown symmetric algorithm: " + algorithm_);
		}
	}

	public static int GetKeyLengthInOctets(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		return (GetKeyLengthInBits((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(algorithm_)) + 7) / 8;
	}
}
