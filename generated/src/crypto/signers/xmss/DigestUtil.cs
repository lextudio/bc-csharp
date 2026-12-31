namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class DigestUtil {
	private static readonly Map<string, DerObjectIdentifier> nameToOid;

	private static readonly Map<DerObjectIdentifier, string> oidToName;

	/// <summary>The digest an XMSS parameter set names, by OID.</summary>
	/// <param name="oid">the tree digest OID.</param>
	/// <returns>a fresh digest for it.</returns>
	/// <remarks>
	/// <para>
	/// Each comparison has the constant on the left, which is what lets a null OID reach the refusal
	/// at the bottom rather than raising a NullPointerException on the first one - the answer
	/// <see cref="DigestUtil.GetDigestName"/> already gives the same mistake, from a map lookup that takes a null
	/// key. The two are the pair a caller reaches this class through and they answered an absent OID
	/// two different ways, which the removal of WOTSPlusParameters' own null check turned from a
	/// detail into the whole of what an absent OID gets.
	/// </para><para>Throws <c>IllegalArgumentException</c> if the OID is not one of the five, or is null.</para>
	/// </remarks>
	public static IDigest GetDigest(DerObjectIdentifier oid) {
		if (INistObjectIdentifiers.IdSha256.Equals(oid)) {
			return new Sha256Digest(CryptoServicePurpose.Internal);
		}
		if (INistObjectIdentifiers.IdSha512.Equals(oid)) {
			return new Sha512Digest(CryptoServicePurpose.Internal);
		}
		if (INistObjectIdentifiers.IdShake128.Equals(oid)) {
			return new ShakeDigest(128, CryptoServicePurpose.Internal);
		}
		if (INistObjectIdentifiers.IdShake256.Equals(oid)) {
			return new ShakeDigest(256, CryptoServicePurpose.Internal);
		}
		if (INistObjectIdentifiers.IdShake256Len.Equals(oid)) {
			return new ShakeDigest(256, CryptoServicePurpose.Internal);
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
			nameToOid.Put("SHA-256", INistObjectIdentifiers.IdSha256);
			nameToOid.Put("SHA-512", INistObjectIdentifiers.IdSha512);
			nameToOid.Put("SHAKE128", INistObjectIdentifiers.IdShake128);
			nameToOid.Put("SHAKE256", INistObjectIdentifiers.IdShake256);
			nameToOid.Put("SHAKE256-LEN", INistObjectIdentifiers.IdShake256Len);
			oidToName.Put(INistObjectIdentifiers.IdSha256, "SHA-256");
			oidToName.Put(INistObjectIdentifiers.IdSha512, "SHA-512");
			oidToName.Put(INistObjectIdentifiers.IdShake128, "SHAKE128");
			oidToName.Put(INistObjectIdentifiers.IdShake256, "SHAKE256");
			oidToName.Put(INistObjectIdentifiers.IdShake256Len, "SHAKE256-LEN");
		}
	}
}
