namespace Org.BouncyCastle.Internal.Asn1.Kisa;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// Korea Information Security Agency (KISA)
/// ({iso(1) member-body(2) kr(410) kisa(200004)})
/// </summary>
/// <remarks>
/// See <see href="https://tools.ietf.org/html/rfc4010">RFC 4010</see>
/// Use of the SEED Encryption Algorithm
/// in Cryptographic Message Syntax (CMS),
/// and <see href="https://tools.ietf.org/html/rfc4269">RFC 4269</see>
/// The SEED Encryption Algorithm
/// </remarks>
public partial interface IKisaObjectIdentifiers {
	/// <summary>RFC 4010, 4269: id-seedCBC; OID 1.2.410.200004.1.4</summary>
	public static readonly DerObjectIdentifier id_seedCBC = new DerObjectIdentifier("1.2.410.200004.1.4");

	/// <summary>RFC 4269: id-seedMAC; OID 1.2.410.200004.1.7</summary>
	public static readonly DerObjectIdentifier id_seedMAC = new DerObjectIdentifier("1.2.410.200004.1.7");

	/// <summary>RFC 4269: pbeWithSHA1AndSEED-CBC; OID 1.2.410.200004.1.15</summary>
	public static readonly DerObjectIdentifier pbeWithSHA1AndSEED_CBC = new DerObjectIdentifier("1.2.410.200004.1.15");

	/// <summary>RFC 4010: id-npki-app-cmsSeed-wrap; OID 1.2.410.200004.7.1.1.1</summary>
	public static readonly DerObjectIdentifier id_npki_app_cmsSeed_wrap = new DerObjectIdentifier("1.2.410.200004.7.1.1.1");
}
