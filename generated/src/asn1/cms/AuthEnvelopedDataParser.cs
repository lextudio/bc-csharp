namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1OctetStringParser = Org.BouncyCastle.Asn1.Asn1OctetStringParser;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using Asn1SequenceParser = Org.BouncyCastle.Asn1.Asn1SequenceParser;
using Asn1SetParser = Org.BouncyCastle.Asn1.Asn1SetParser;
using Asn1TaggedObjectParser = Org.BouncyCastle.Asn1.Asn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * Parse {@link AuthEnvelopedData} input stream.
 *
 * <pre>
 * AuthEnvelopedData ::= SEQUENCE {
 *   version CMSVersion,
 *   originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
 *   recipientInfos RecipientInfos,
 *   authEncryptedContentInfo EncryptedContentInfo,
 *   authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
 *   mac MessageAuthenticationCode,
 *   unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
 * </pre>
 */
public partial class AuthEnvelopedDataParser {
	private Asn1SequenceParser seq;

	private DerInteger version;

	private IAsn1Convertible nextObject;

	private bool originatorInfoCalled;

	private bool isData;

	public AuthEnvelopedDataParser(Asn1SequenceParser seq) {
		this.seq = seq;
		// "It MUST be set to 0."
		this.version = DerInteger.GetInstance(seq.ReadObject());
		if (version == null) {
			throw new System.IO.IOException("AuthEnvelopedData missing version");
		}
		if (!version.HasValue(0)) {
			throw new Asn1ParsingException("AuthEnvelopedData version number must be 0");
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual OriginatorInfo GetOriginatorInfo() {
		originatorInfoCalled = true;
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is Asn1TaggedObjectParser) {
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			if (o.HasContextTag(0)) {
				Asn1SequenceParser originatorInfo = (Asn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.SEQUENCE);
				nextObject = null;
				return OriginatorInfo.GetInstance(originatorInfo.GetLoadedObject());
			}
		}
		return null;
	}

	public virtual Asn1SetParser GetRecipientInfos() {
		if (!originatorInfoCalled) {
			GetOriginatorInfo();
		}
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthEnvelopedData missing recipientInfos");
		}
		Asn1SetParser recipientInfos = (Asn1SetParser)nextObject;
		nextObject = null;
		return recipientInfos;
	}

	public virtual EncryptedContentInfoParser GetAuthEncryptedContentInfo() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthEnvelopedData missing authEncryptedContentInfo");
		}
		Asn1SequenceParser o = (Asn1SequenceParser)nextObject;
		nextObject = null;
		EncryptedContentInfoParser encryptedContentInfoParser = new EncryptedContentInfoParser(o);
		isData = CmsObjectIdentifiers.Data.Equals(encryptedContentInfoParser.ContentType);
		return encryptedContentInfoParser;
	}

	public virtual Asn1SetParser GetAuthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is Asn1TaggedObjectParser) {
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			if (!o.HasContextTag(1)) {
				throw new System.IO.IOException("AuthEnvelopedData has an unexpected element after authEncryptedContentInfo");
			}
			nextObject = null;
			return (Asn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 1, false, IBerTags.SET_OF);
		}
		// "The authAttrs MUST be present if the content type carried in
		// EncryptedContentInfo is not id-data."
		if (!isData) {
			throw new System.IO.IOException("authAttrs must be present with non-data content");
		}
		return null;
	}

	public virtual Asn1OctetString GetMac() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthEnvelopedData missing mac");
		}
		IAsn1Convertible o = nextObject;
		nextObject = null;
		if (!(o is Asn1OctetStringParser)) {
			throw new System.IO.IOException("AuthEnvelopedData mac is not an OCTET STRING");
		}
		return Asn1OctetString.GetInstance(((Asn1OctetStringParser)o).GetLoadedObject());
	}

	public virtual Asn1SetParser GetUnauthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject != null) {
			if (!(nextObject is Asn1TaggedObjectParser) || !((Asn1TaggedObjectParser)nextObject).HasContextTag(2)) {
				throw new System.IO.IOException("AuthEnvelopedData has an unexpected element after mac");
			}
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			nextObject = null;
			Asn1SetParser unauthAttrs = (Asn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 2, false, IBerTags.SET_OF);
			return new EndCheckedSetParser(unauthAttrs, seq, "AuthEnvelopedData", "unauthAttrs");
		}
		return null;
	}
}
