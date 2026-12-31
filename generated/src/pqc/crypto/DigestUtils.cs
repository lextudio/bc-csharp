namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial class DigestUtils {
	/// <summary>
	/// Retrieve oid of hash/XOF function used to calculate pre-hash signatures
	/// for pre-hash versions of slh-dsa and ml-dsa
	/// </summary>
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
			digestOids.Put("SHA-1", IX509ObjectIdentifiers.IdSha1);
			digestOids.Put("SHA-224", INistObjectIdentifiers.IdSha224);
			digestOids.Put("SHA-256", INistObjectIdentifiers.IdSha256);
			digestOids.Put("SHA-384", INistObjectIdentifiers.IdSha384);
			digestOids.Put("SHA-512", INistObjectIdentifiers.IdSha512);
			digestOids.Put("SHA-512/224", INistObjectIdentifiers.IdSha512_224);
			digestOids.Put("SHA-512/256", INistObjectIdentifiers.IdSha512_256);
			digestOids.Put("SHA3-224", INistObjectIdentifiers.IdSha3_224);
			digestOids.Put("SHA3-256", INistObjectIdentifiers.IdSha3_256);
			digestOids.Put("SHA3-384", INistObjectIdentifiers.IdSha3_384);
			digestOids.Put("SHA3-512", INistObjectIdentifiers.IdSha3_512);
			digestOids.Put("SHAKE128", INistObjectIdentifiers.IdShake128);
			digestOids.Put("SHAKE256", INistObjectIdentifiers.IdShake256);
		}
	}
}
