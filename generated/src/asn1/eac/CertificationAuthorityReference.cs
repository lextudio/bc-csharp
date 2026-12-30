namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;

public partial class CertificationAuthorityReference : CertificateHolderReference {
	public CertificationAuthorityReference(string countryCode, string holderMnemonic, string sequenceNumber) : base(countryCode, holderMnemonic, sequenceNumber) {
	}

	internal CertificationAuthorityReference(byte[] contents) : base(contents) {
	}
}
