namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using HkdfBytesGenerator = Org.BouncyCastle.Crypto.Generators.HkdfBytesGenerator;
using HkdfParameters = Org.BouncyCastle.Crypto.Parameters.HkdfParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class Hkdf {
	private static readonly byte[] VERSION_LABEL = GetBytes("HPKE-v1");

	private readonly HkdfBytesGenerator kdf;

	private readonly int hashLength;

	internal Hkdf(short kdfId) {
		IDigest hash;
		switch (kdfId) {
		case Hpke.kdf_HKDF_SHA256:
			hash = new Sha256Digest();
			break;
		case Hpke.kdf_HKDF_SHA384:
			hash = new Sha384Digest();
			break;
		case Hpke.kdf_HKDF_SHA512:
			hash = new Sha512Digest();
			break;
		default:
			throw new System.ArgumentException("invalid kdf id");
		}
		kdf = new HkdfBytesGenerator(hash);
		hashLength = hash.GetDigestSize();
	}

	internal virtual int GetHashSize() {
		return hashLength;
	}

	// todo remove suiteID
	protected internal virtual byte[] LabeledExtract(byte[] salt, byte[] suiteID, string label, byte[] ikm) {
		if (salt == null) {
			salt = new byte[hashLength];
		}
		byte[] labeledIKM = Arrays.Concatenate(VERSION_LABEL, suiteID, GetBytes(label), ikm);
		return kdf.ExtractPRK(salt, labeledIKM);
	}

	protected internal virtual byte[] LabeledExpand(byte[] prk, byte[] suiteID, string label, byte[] info, int L) {
		if (L > (1 << 16)) {
			throw new System.ArgumentException("Expand length cannot be larger than 2^16");
		}
		byte[] labeledInfo = Arrays.Concatenate(Pack.ShortToBigEndian((short)L), VERSION_LABEL, suiteID, GetBytes(label));
		kdf.Init(HkdfParameters.SkipExtractParameters(prk, Arrays.Concatenate(labeledInfo, info)));
		byte[] rv = new byte[L];
		kdf.GenerateBytes(rv, 0, rv.Length);
		return rv;
	}

	protected internal virtual byte[] Extract(byte[] salt, byte[] ikm) {
		if (salt == null) {
			salt = new byte[hashLength];
		}
		return kdf.ExtractPRK(salt, ikm);
	}

	protected internal virtual byte[] Expand(byte[] prk, byte[] info, int L) {
		if (L > (1 << 16)) {
			throw new System.ArgumentException("Expand length cannot be larger than 2^16");
		}
		kdf.Init(HkdfParameters.SkipExtractParameters(prk, info));
		byte[] rv = new byte[L];
		kdf.GenerateBytes(rv, 0, rv.Length);
		return rv;
	}

	private static byte[] GetBytes(string label) {
		/*
		 * RFC 9180 seems silent about this conversion, but all given labels are ASCII anyway.
		 *
		 * NOTE: String#getBytes not reliable because it depends on the platform's default charset.
		 */
		return Strings.ToByteArray(label);
	}
}
