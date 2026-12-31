namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using X500Name = Org.BouncyCastle.Asn1.X509.X509Name;

public partial class TrustedAuthority {
	protected short identifierType;

	protected object identifier;

	public TrustedAuthority(short identifierType, object identifier) {
		if (!IsCorrectType(identifierType, identifier)) {
			throw new System.ArgumentException("'identifier' is not an instance of the correct type");
		}
		this.identifierType = identifierType;
		this.identifier = identifier;
	}

	public virtual short IdentifierType {
		get {
			return identifierType;
		}
	}

	public virtual object Identifier {
		get {
			return identifier;
		}
	}

	public virtual byte[] CertSha1Hash {
		get {
			return Arrays.Clone((byte[])identifier);
		}
	}

	public virtual byte[] KeySha1Hash {
		get {
			return Arrays.Clone((byte[])identifier);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name X509Name {
		get {
			CheckCorrectType(global::Org.BouncyCastle.Tls.IdentifierType.x509_name);
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance((X500Name)identifier);
		}
	}

	/// <summary>Encode this <see cref="TrustedAuthority"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(identifierType, output_);
		switch (identifierType) {
		case global::Org.BouncyCastle.Tls.IdentifierType.cert_sha1_hash:
		case global::Org.BouncyCastle.Tls.IdentifierType.key_sha1_hash:
			{
				byte[] sha1Hash = (byte[])identifier;
				output_.Write(sha1Hash);
				break;
			}
		case global::Org.BouncyCastle.Tls.IdentifierType.pre_agreed:
			{
				break;
			}
		case global::Org.BouncyCastle.Tls.IdentifierType.x509_name:
			{
				X500Name dn = (X500Name)identifier;
				byte[] derEncoding = dn.GetEncoded(IAsn1Encoding.Der);
				TlsUtilities.WriteOpaque16(derEncoding, output_);
				break;
			}
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	/// <summary>Parse a <see cref="TrustedAuthority"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="TrustedAuthority"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static TrustedAuthority Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short identifier_type = TlsUtilities.ReadUint8(input_);
		object identifier;
		switch (identifier_type) {
		case global::Org.BouncyCastle.Tls.IdentifierType.cert_sha1_hash:
		case global::Org.BouncyCastle.Tls.IdentifierType.key_sha1_hash:
			{
				identifier = TlsUtilities.ReadFully(20, input_);
				break;
			}
		case global::Org.BouncyCastle.Tls.IdentifierType.pre_agreed:
			{
				identifier = null;
				break;
			}
		case global::Org.BouncyCastle.Tls.IdentifierType.x509_name:
			{
				byte[] derEncoding = TlsUtilities.ReadOpaque16(input_, 1);
				Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
				X500Name x500Name = X500Name.GetInstance(asn1);
				TlsUtilities.RequireDerEncoding(x500Name, derEncoding);
				identifier = x500Name;
				break;
			}
		default:
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return new TrustedAuthority(identifier_type, identifier);
	}

	protected virtual void CheckCorrectType(short expectedIdentifierType) {
		if (this.identifierType != expectedIdentifierType || !IsCorrectType(expectedIdentifierType, this.identifier)) {
			throw new System.InvalidOperationException("TrustedAuthority is not of type " + global::Org.BouncyCastle.Tls.IdentifierType.GetName(expectedIdentifierType));
		}
	}

	protected static bool IsCorrectType(short identifierType, object identifier) {
		switch (identifierType) {
		case global::Org.BouncyCastle.Tls.IdentifierType.cert_sha1_hash:
		case global::Org.BouncyCastle.Tls.IdentifierType.key_sha1_hash:
			return IsSHA1Hash(identifier);
		case global::Org.BouncyCastle.Tls.IdentifierType.pre_agreed:
			return identifier == null;
		case global::Org.BouncyCastle.Tls.IdentifierType.x509_name:
			return identifier is X500Name;
		default:
			throw new System.ArgumentException("'identifierType' is an unsupported IdentifierType");
		}
	}

	protected static bool IsSHA1Hash(object identifier) {
		return identifier is byte[] && ((byte[])identifier).Length == 20;
	}
}
