namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using IAsn1SetParser = Org.BouncyCastle.Asn1.IAsn1SetParser;
using IAsn1TaggedObjectParser = Org.BouncyCastle.Asn1.IAsn1TaggedObjectParser;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// Parser for <see href="https://tools.ietf.org/html/rfc5652#section-5.1">RFC 5652</see>: <see cref="SignedData"/> object.
/// </summary>
/// <remarks>
/// <code>
/// SignedData ::= SEQUENCE {
///     version CMSVersion,
///     digestAlgorithms DigestAlgorithmIdentifiers,
///     encapContentInfo EncapsulatedContentInfo,
///     certificates [0] IMPLICIT CertificateSet OPTIONAL,
///     crls [1] IMPLICIT CertificateRevocationLists OPTIONAL,
///     signerInfos SignerInfos
///   }
/// </code>
/// </remarks>
public partial class SignedDataParser {
	private IAsn1SequenceParser _seq;

	private DerInteger _version;

	private object _nextObject;

	private bool _certsCalled;

	private bool _crlsCalled;

	public static SignedDataParser GetInstance(object o) {
		if (o is Asn1Sequence) {
			return new SignedDataParser(((Asn1Sequence)o).Parser);
		}
		if (o is IAsn1SequenceParser) {
			return new SignedDataParser((IAsn1SequenceParser)o);
		}
		throw new System.IO.IOException("unknown object encountered: " + o.GetType().GetName());
	}

	private SignedDataParser(IAsn1SequenceParser seq) {
		this._seq = seq;
		this._version = DerInteger.GetInstance(seq.ReadObject());
		if (_version == null) {
			throw new System.IO.IOException("SignedData missing version");
		}
	}

	public virtual DerInteger Version {
		get {
			return _version;
		}
	}

	public virtual IAsn1SetParser GetDigestAlgorithms() {
		object o = _seq.ReadObject();
		if (o == null) {
			throw new System.IO.IOException("SignedData missing digestAlgorithms");
		}
		if (o is Asn1Set) {
			return ((Asn1Set)o).Parser;
		}
		return (IAsn1SetParser)o;
	}

	public virtual ContentInfoParser GetEncapContentInfo() {
		IAsn1SequenceParser o = (IAsn1SequenceParser)_seq.ReadObject();
		if (o == null) {
			throw new System.IO.IOException("SignedData missing encapContentInfo");
		}
		return new ContentInfoParser(o);
	}

	public virtual IAsn1SetParser GetCertificates() {
		_certsCalled = true;
		_nextObject = _seq.ReadObject();
		if (_nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)_nextObject;
			if (o.HasContextTag(0)) {
				IAsn1SetParser certs = (IAsn1SetParser)o.ParseBaseUniversal(false, IBerTags.SetOf);
				_nextObject = null;
				return certs;
			}
		}
		return null;
	}

	public virtual IAsn1SetParser GetCrls() {
		if (!_certsCalled) {
			throw new System.IO.IOException("getCerts() has not been called.");
		}
		_crlsCalled = true;
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)_nextObject;
			if (o.HasContextTag(1)) {
				IAsn1SetParser crls = (IAsn1SetParser)o.ParseBaseUniversal(false, IBerTags.SetOf);
				_nextObject = null;
				return crls;
			}
		}
		return null;
	}

	public virtual IAsn1SetParser GetSignerInfos() {
		if (!_certsCalled || !_crlsCalled) {
			throw new System.IO.IOException("getCerts() and/or getCrls() has not been called.");
		}
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject == null) {
			throw new System.IO.IOException("SignedData missing signerInfos");
		}
		if (!(_nextObject is IAsn1SetParser)) {
			throw new System.IO.IOException("SignedData has an unexpected element where signerInfos is expected");
		}
		return new EndCheckedSetParser((IAsn1SetParser)_nextObject, _seq, "SignedData", "signerInfos");
	}
}
