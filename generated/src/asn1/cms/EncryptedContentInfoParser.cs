namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using IAsn1TaggedObjectParser = Org.BouncyCastle.Asn1.IAsn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;

/// <summary>
/// Parser for <see href="https://tools.ietf.org/html/rfc5652#section-6.1">RFC 5652</see> EncryptedContentInfo object.
/// </summary>
/// <remarks>
/// <code>
/// EncryptedContentInfo ::= SEQUENCE {
///     contentType ContentType,
///     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
///     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class EncryptedContentInfoParser {
	private DerObjectIdentifier _contentType;

	private AlgorithmIdentifier _contentEncryptionAlgorithm;

	private IAsn1TaggedObjectParser _encryptedContent;

	public EncryptedContentInfoParser(IAsn1SequenceParser seq) {
		_contentType = (DerObjectIdentifier)seq.ReadObject();
		if (_contentType == null) {
			throw new System.IO.IOException("EncryptedContentInfo missing contentType");
		}
		IAsn1Convertible alg = seq.ReadObject();
		if (alg == null) {
			throw new System.IO.IOException("EncryptedContentInfo missing contentEncryptionAlgorithm");
		}
		_contentEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(alg.ToAsn1Object());
		IAsn1Convertible next = seq.ReadObject();
		if (next != null && !(next is IAsn1TaggedObjectParser)) {
			throw new System.IO.IOException("EncryptedContentInfo has an unexpected element where encryptedContent [0] is expected");
		}
		_encryptedContent = (IAsn1TaggedObjectParser)next;
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return _contentType;
		}
	}

	public virtual AlgorithmIdentifier ContentEncryptionAlgorithm {
		get {
			return _contentEncryptionAlgorithm;
		}
	}

	public virtual IAsn1Convertible GetEncryptedContent(int tag) {
		if (_encryptedContent == null) {
			return null;
		}
		return Asn1Utilities.ParseContextBaseUniversal(_encryptedContent, 0, false, tag);
	}
}
