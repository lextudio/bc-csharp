namespace Org.BouncyCastle.Asn1.Anssi;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Object Identifiers belong to the French Agency, ANSSI.</summary>
public partial interface IAnssiObjectIdentifiers {
	public static readonly DerObjectIdentifier FRP256v1 = new DerObjectIdentifier("1.2.250.1.223.101.256.1");
}
