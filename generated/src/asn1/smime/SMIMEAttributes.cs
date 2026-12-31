namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

public partial interface ISmimeAttributes {
	public static readonly DerObjectIdentifier SmimeCapabilities = IPkcsObjectIdentifiers.Pkcs9AtSmimeCapabilities;

	public static readonly DerObjectIdentifier EncrypKeyPref = IPkcsObjectIdentifiers.IdAAEncrypKeyPref;
}
