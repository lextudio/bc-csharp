namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

/*
 * Object Identifiers associated with TLS extensions.
 */
public partial interface TlsObjectIdentifiers {
	/*
	 * RFC 7633
	 */
	public static readonly DerObjectIdentifier id_pe_tlsfeature = X509ObjectIdentifiers.IdPE.Branch("24");
}
