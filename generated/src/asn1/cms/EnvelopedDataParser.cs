namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using IAsn1SetParser = Org.BouncyCastle.Asn1.IAsn1SetParser;
using IAsn1TaggedObjectParser = Org.BouncyCastle.Asn1.IAsn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// Parser of <see href="https://tools.ietf.org/html/rfc5652#section-6.1">RFC 5652</see> <see cref="EnvelopedData"/> object.
/// </summary>
/// <remarks>
/// <code>
/// EnvelopedData ::= SEQUENCE {
///     version CMSVersion,
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///     recipientInfos RecipientInfos,
///     encryptedContentInfo EncryptedContentInfo,
///     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class EnvelopedDataParser {
	private IAsn1SequenceParser _seq;

	private DerInteger _version;

	private IAsn1Convertible _nextObject;

	private bool _originatorInfoCalled;

	public EnvelopedDataParser(IAsn1SequenceParser seq) {
		this._seq = seq;
		this._version = DerInteger.GetInstance(seq.ReadObject());
		if (_version == null) {
			throw new System.IO.IOException("EnvelopedData missing version");
		}
	}

	public virtual DerInteger Version {
		get {
			return _version;
		}
	}

	public virtual OriginatorInfo GetOriginatorInfo() {
		_originatorInfoCalled = true;
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)_nextObject;
			if (o.HasContextTag(0)) {
				IAsn1SequenceParser originatorInfo = (IAsn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.Sequence);
				_nextObject = null;
				return OriginatorInfo.GetInstance(originatorInfo.GetLoadedObject());
			}
		}
		return null;
	}

	public virtual IAsn1SetParser GetRecipientInfos() {
		if (!_originatorInfoCalled) {
			GetOriginatorInfo();
		}
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject == null) {
			throw new System.IO.IOException("EnvelopedData missing recipientInfos");
		}
		IAsn1SetParser recipientInfos = (IAsn1SetParser)_nextObject;
		_nextObject = null;
		return recipientInfos;
	}

	public virtual EncryptedContentInfoParser GetEncryptedContentInfo() {
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject == null) {
			throw new System.IO.IOException("EnvelopedData missing encryptedContentInfo");
		}
		IAsn1SequenceParser o = (IAsn1SequenceParser)_nextObject;
		_nextObject = null;
		return new EncryptedContentInfoParser(o);
	}

	public virtual IAsn1SetParser GetUnprotectedAttrs() {
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject != null) {
			if (!(_nextObject is IAsn1TaggedObjectParser) || !((IAsn1TaggedObjectParser)_nextObject).HasContextTag(1)) {
				throw new System.IO.IOException("EnvelopedData has an unexpected element after encryptedContentInfo");
			}
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)_nextObject;
			_nextObject = null;
			IAsn1SetParser unprotectedAttrs = (IAsn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 1, false, IBerTags.SetOf);
			return new EndCheckedSetParser(unprotectedAttrs, _seq, "EnvelopedData", "unprotectedAttrs");
		}
		return null;
	}
}
