namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1SequenceParser = Org.BouncyCastle.Asn1.Asn1SequenceParser;
using Asn1SetParser = Org.BouncyCastle.Asn1.Asn1SetParser;
using Asn1TaggedObjectParser = Org.BouncyCastle.Asn1.Asn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * Parser of <a href="https://tools.ietf.org/html/rfc5652#section-6.1">RFC 5652</a> {@link EnvelopedData} object.
 * <p>
 * <pre>
 * EnvelopedData ::= SEQUENCE {
 *     version CMSVersion,
 *     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
 *     recipientInfos RecipientInfos,
 *     encryptedContentInfo EncryptedContentInfo,
 *     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL
 * }
 * </pre>
 */
public partial class EnvelopedDataParser {
	private Asn1SequenceParser _seq;

	private DerInteger _version;

	private IAsn1Convertible _nextObject;

	private bool _originatorInfoCalled;

	public EnvelopedDataParser(Asn1SequenceParser seq) {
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
		if (_nextObject is Asn1TaggedObjectParser) {
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)_nextObject;
			if (o.HasContextTag(0)) {
				Asn1SequenceParser originatorInfo = (Asn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.SEQUENCE);
				_nextObject = null;
				return OriginatorInfo.GetInstance(originatorInfo.GetLoadedObject());
			}
		}
		return null;
	}

	public virtual Asn1SetParser GetRecipientInfos() {
		if (!_originatorInfoCalled) {
			GetOriginatorInfo();
		}
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject == null) {
			throw new System.IO.IOException("EnvelopedData missing recipientInfos");
		}
		Asn1SetParser recipientInfos = (Asn1SetParser)_nextObject;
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
		Asn1SequenceParser o = (Asn1SequenceParser)_nextObject;
		_nextObject = null;
		return new EncryptedContentInfoParser(o);
	}

	public virtual Asn1SetParser GetUnprotectedAttrs() {
		if (_nextObject == null) {
			_nextObject = _seq.ReadObject();
		}
		if (_nextObject != null) {
			if (!(_nextObject is Asn1TaggedObjectParser) || !((Asn1TaggedObjectParser)_nextObject).HasContextTag(1)) {
				throw new System.IO.IOException("EnvelopedData has an unexpected element after encryptedContentInfo");
			}
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)_nextObject;
			_nextObject = null;
			Asn1SetParser unprotectedAttrs = (Asn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 1, false, IBerTags.SET_OF);
			return new EndCheckedSetParser(unprotectedAttrs, _seq, "EnvelopedData", "unprotectedAttrs");
		}
		return null;
	}
}
