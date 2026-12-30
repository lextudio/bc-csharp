namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1OctetStringParser = Org.BouncyCastle.Asn1.Asn1OctetStringParser;
using Asn1SequenceParser = Org.BouncyCastle.Asn1.Asn1SequenceParser;
using Asn1SetParser = Org.BouncyCastle.Asn1.Asn1SetParser;
using Asn1TaggedObjectParser = Org.BouncyCastle.Asn1.Asn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * Parse {@link AuthenticatedData} stream.
 * <pre>
 * AuthenticatedData ::= SEQUENCE {
 *       version CMSVersion,
 *       originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
 *       recipientInfos RecipientInfos,
 *       macAlgorithm MessageAuthenticationCodeAlgorithm,
 *       digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
 *       encapContentInfo EncapsulatedContentInfo,
 *       authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
 *       mac MessageAuthenticationCode,
 *       unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
 *
 * AuthAttributes ::= SET SIZE (1..MAX) OF Attribute
 *
 * UnauthAttributes ::= SET SIZE (1..MAX) OF Attribute
 *
 * MessageAuthenticationCode ::= OCTET STRING
 * </pre>
 */
public partial class AuthenticatedDataParser {
	private Asn1SequenceParser seq;

	private DerInteger version;

	private IAsn1Convertible nextObject;

	private bool originatorInfoCalled;

	public AuthenticatedDataParser(Asn1SequenceParser seq) {
		this.seq = seq;
		this.version = DerInteger.GetInstance(seq.ReadObject());
		if (version == null) {
			throw new System.IO.IOException("AuthenticatedData missing version");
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
			throw new System.IO.IOException("AuthenticatedData missing recipientInfos");
		}
		Asn1SetParser recipientInfos = (Asn1SetParser)nextObject;
		nextObject = null;
		return recipientInfos;
	}

	public virtual AlgorithmIdentifier GetMacAlgorithm() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthenticatedData missing macAlgorithm");
		}
		Asn1SequenceParser o = (Asn1SequenceParser)nextObject;
		nextObject = null;
		return AlgorithmIdentifier.GetInstance(o.ToAsn1Object());
	}

	public virtual AlgorithmIdentifier GetDigestAlgorithm() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is Asn1TaggedObjectParser) {
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			if (!o.HasContextTag(1)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected tag where digestAlgorithm [1] is expected: " + Asn1Utilities.GetTagText(o));
			}
			Asn1SequenceParser digestAlgorithm = (Asn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.SEQUENCE);
			nextObject = null;
			return AlgorithmIdentifier.GetInstance(digestAlgorithm.GetLoadedObject());
		}
		return null;
	}

	public virtual ContentInfoParser GetEncapsulatedContentInfo() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthenticatedData missing encapContentInfo");
		}
		Asn1SequenceParser o = (Asn1SequenceParser)nextObject;
		nextObject = null;
		return new ContentInfoParser(o);
	}

	public virtual Asn1SetParser GetAuthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is Asn1TaggedObjectParser) {
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			if (!o.HasContextTag(2)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected element after encapContentInfo");
			}
			nextObject = null;
			return (Asn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 2, false, IBerTags.SET_OF);
		}
		return null;
	}

	public virtual Asn1OctetString GetMac() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthenticatedData missing mac");
		}
		IAsn1Convertible o = nextObject;
		nextObject = null;
		if (!(o is Asn1OctetStringParser)) {
			throw new System.IO.IOException("AuthenticatedData mac is not an OCTET STRING");
		}
		return Asn1OctetString.GetInstance(((Asn1OctetStringParser)o).GetLoadedObject());
	}

	public virtual Asn1SetParser GetUnauthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject != null) {
			if (!(nextObject is Asn1TaggedObjectParser) || !((Asn1TaggedObjectParser)nextObject).HasContextTag(3)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected element after mac");
			}
			Asn1TaggedObjectParser o = (Asn1TaggedObjectParser)nextObject;
			nextObject = null;
			Asn1SetParser unauthAttrs = (Asn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 3, false, IBerTags.SET_OF);
			return new EndCheckedSetParser(unauthAttrs, seq, "AuthenticatedData", "unauthAttrs");
		}
		return null;
	}
}
