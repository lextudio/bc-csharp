namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

public partial class DigestUtils {
	/*
	 * Retrieve oid of hash/XOF function used to calculate pre-hash signatures
	 * for pre-hash versions of slh-dsa and ml-dsa
	 */
	internal static readonly Map<string, DerObjectIdentifier> digestOids;

	public static DerObjectIdentifier GetDigestOid(string digestName) {
		if (digestOids.ContainsKey(digestName)) {
			return (DerObjectIdentifier)digestOids.Get(digestName);
		}
		throw new System.ArgumentException("unrecognised digest algorithm: " + digestName);
	}

	static DigestUtils() {
		digestOids = new HashMap<string, DerObjectIdentifier>();
		{
			digestOids.Put("SHA-1", X509ObjectIdentifiers.IdSha1);
			digestOids.Put("SHA-224", NistObjectIdentifiers.IdSha224);
			digestOids.Put("SHA-256", NistObjectIdentifiers.IdSha256);
			digestOids.Put("SHA-384", NistObjectIdentifiers.IdSha384);
			digestOids.Put("SHA-512", NistObjectIdentifiers.IdSha512);
			digestOids.Put("SHA-512/224", NistObjectIdentifiers.IdSha512_224);
			digestOids.Put("SHA-512/256", NistObjectIdentifiers.IdSha512_256);
			digestOids.Put("SHA3-224", NistObjectIdentifiers.IdSha3_224);
			digestOids.Put("SHA3-256", NistObjectIdentifiers.IdSha3_256);
			digestOids.Put("SHA3-384", NistObjectIdentifiers.IdSha3_384);
			digestOids.Put("SHA3-512", NistObjectIdentifiers.IdSha3_512);
			digestOids.Put("SHAKE128", NistObjectIdentifiers.IdShake128);
			digestOids.Put("SHAKE256", NistObjectIdentifiers.IdShake256);
		}
	}
}
