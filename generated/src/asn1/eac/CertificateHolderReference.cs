namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;

public partial class CertificateHolderReference {
	private const string ReferenceEncoding = "ISO-8859-1";

	private string countryCode;

	private string holderMnemonic;

	private string sequenceNumber;

	public CertificateHolderReference(string countryCode, string holderMnemonic, string sequenceNumber) {
		this.countryCode = countryCode;
		this.holderMnemonic = holderMnemonic;
		this.sequenceNumber = sequenceNumber;
	}

	internal CertificateHolderReference(byte[] contents) {
		try {
			string concat = Strings.New(contents, ReferenceEncoding);
			this.countryCode = concat.SubstringTo(0, 2);
			this.holderMnemonic = concat.SubstringTo(2, concat.Length - 5);
			this.sequenceNumber = concat.Substring(concat.Length - 5);
		}
		catch (UnsupportedEncodingException e) {
			throw new System.InvalidOperationException(Strings.Of(e));
		}
	}

	public virtual string GetCountryCode() {
		return countryCode;
	}

	public virtual string GetHolderMnemonic() {
		return holderMnemonic;
	}

	public virtual string GetSequenceNumber() {
		return sequenceNumber;
	}

	public virtual byte[] GetEncoded() {
		string @ref = countryCode + holderMnemonic + sequenceNumber;
		try {
			return @ref.GetBytes(ReferenceEncoding);
		}
		catch (UnsupportedEncodingException e) {
			throw new System.InvalidOperationException(Strings.Of(e));
		}
	}
}
