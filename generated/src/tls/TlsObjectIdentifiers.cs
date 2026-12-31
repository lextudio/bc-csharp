namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

/// <summary>Object Identifiers associated with TLS extensions.</summary>
public partial interface ITlsObjectIdentifiers {
	/// <summary>RFC 7633</summary>
	public static readonly DerObjectIdentifier id_pe_tlsfeature = IX509ObjectIdentifiers.IdPE.Branch("24");
}
