namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class DigestUtil {
	private static readonly Map<string, DerObjectIdentifier> nameToOid;

	private static readonly Map<DerObjectIdentifier, string> oidToName;

	/*
	 * The digest an XMSS parameter set names, by OID.
	 * <p>
	 * Each comparison has the constant on the left, which is what lets a null OID reach the refusal
	 * at the bottom rather than raising a NullPointerException on the first one - the answer
	 * {@link #getDigestName} already gives the same mistake, from a map lookup that takes a null
	 * key. The two are the pair a caller reaches this class through and they answered an absent OID
	 * two different ways, which the removal of WOTSPlusParameters' own null check turned from a
	 * detail into the whole of what an absent OID gets.
	 * </p>
	 *
	 * @param oid the tree digest OID.
	 * @return a fresh digest for it.
	 * @throws IllegalArgumentException if the OID is not one of the five, or is null.
	 */
	public static IDigest GetDigest(DerObjectIdentifier oid) {
		if (NistObjectIdentifiers.IdSha256.Equals(oid)) {
			return new Sha256Digest(CryptoServicePurpose.INTERNAL);
		}
		if (NistObjectIdentifiers.IdSha512.Equals(oid)) {
			return new Sha512Digest(CryptoServicePurpose.INTERNAL);
		}
		if (NistObjectIdentifiers.IdShake128.Equals(oid)) {
			return new ShakeDigest(128, CryptoServicePurpose.INTERNAL);
		}
		if (NistObjectIdentifiers.IdShake256.Equals(oid)) {
			return new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
		}
		if (NistObjectIdentifiers.IdShake256Len.Equals(oid)) {
			return new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
		}
		throw new System.ArgumentException("unrecognized digest OID: " + oid);
	}

	public static string GetDigestName(DerObjectIdentifier oid) {
		string name = oidToName.Get(oid);
		if (name != null) {
			return name;
		}
		throw new System.ArgumentException("unrecognized digest oid: " + oid);
	}

	public static DerObjectIdentifier GetDigestOID(string name) {
		DerObjectIdentifier oid = nameToOid.Get(name);
		if (oid != null) {
			return oid;
		}
		throw new System.ArgumentException("unrecognized digest name: " + name);
	}

	static DigestUtil() {
		nameToOid = new HashMap<string, DerObjectIdentifier>();
		oidToName = new HashMap<DerObjectIdentifier, string>();
		{
			nameToOid.Put("SHA-256", NistObjectIdentifiers.IdSha256);
			nameToOid.Put("SHA-512", NistObjectIdentifiers.IdSha512);
			nameToOid.Put("SHAKE128", NistObjectIdentifiers.IdShake128);
			nameToOid.Put("SHAKE256", NistObjectIdentifiers.IdShake256);
			nameToOid.Put("SHAKE256-LEN", NistObjectIdentifiers.IdShake256Len);
			oidToName.Put(NistObjectIdentifiers.IdSha256, "SHA-256");
			oidToName.Put(NistObjectIdentifiers.IdSha512, "SHA-512");
			oidToName.Put(NistObjectIdentifiers.IdShake128, "SHAKE128");
			oidToName.Put(NistObjectIdentifiers.IdShake256, "SHAKE256");
			oidToName.Put(NistObjectIdentifiers.IdShake256Len, "SHAKE256-LEN");
		}
	}
}
