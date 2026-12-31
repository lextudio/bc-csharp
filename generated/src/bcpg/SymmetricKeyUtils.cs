namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class SymmetricKeyUtilities : ISymmetricKeyAlgorithmTags {
	public static int GetKeyLengthInBits(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		switch (algorithm_) {
		case ISymmetricKeyAlgorithmTags.Null:
			throw new System.ArgumentException("NULL is no encryption algorithm.");
		case ISymmetricKeyAlgorithmTags.Des:
			return 64;
		case ISymmetricKeyAlgorithmTags.Idea:
		case ISymmetricKeyAlgorithmTags.Cast5:
		case ISymmetricKeyAlgorithmTags.Blowfish:
		case ISymmetricKeyAlgorithmTags.Safer:
		case ISymmetricKeyAlgorithmTags.Aes128:
		case ISymmetricKeyAlgorithmTags.Camellia128:
			return 128;
		case ISymmetricKeyAlgorithmTags.TripleDes:
		case ISymmetricKeyAlgorithmTags.Aes192:
		case ISymmetricKeyAlgorithmTags.Camellia192:
			return 192;
		case ISymmetricKeyAlgorithmTags.Aes256:
		case ISymmetricKeyAlgorithmTags.Twofish:
		case ISymmetricKeyAlgorithmTags.Camellia256:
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
