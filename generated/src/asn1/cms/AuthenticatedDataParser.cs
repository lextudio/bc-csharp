namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using IAsn1OctetStringParser = Org.BouncyCastle.Asn1.IAsn1OctetStringParser;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using IAsn1SetParser = Org.BouncyCastle.Asn1.IAsn1SetParser;
using IAsn1TaggedObjectParser = Org.BouncyCastle.Asn1.IAsn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>Parse <see cref="AuthenticatedData"/> stream.</summary>
/// <remarks>
/// <code>
/// AuthenticatedData ::= SEQUENCE {
///       version CMSVersion,
///       originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///       recipientInfos RecipientInfos,
///       macAlgorithm MessageAuthenticationCodeAlgorithm,
///       digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
///       encapContentInfo EncapsulatedContentInfo,
///       authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
///       mac MessageAuthenticationCode,
///       unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
///
/// AuthAttributes ::= SET SIZE (1..MAX) OF Attribute
///
/// UnauthAttributes ::= SET SIZE (1..MAX) OF Attribute
///
/// MessageAuthenticationCode ::= OCTET STRING
/// </code>
/// </remarks>
public partial class AuthenticatedDataParser {
	private IAsn1SequenceParser seq;

	private DerInteger version;

	private IAsn1Convertible nextObject;

	private bool originatorInfoCalled;

	public AuthenticatedDataParser(IAsn1SequenceParser seq) {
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
		if (nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)nextObject;
			if (o.HasContextTag(0)) {
				IAsn1SequenceParser originatorInfo = (IAsn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.Sequence);
				nextObject = null;
				return OriginatorInfo.GetInstance(originatorInfo.GetLoadedObject());
			}
		}
		return null;
	}

	public virtual IAsn1SetParser GetRecipientInfos() {
		if (!originatorInfoCalled) {
			GetOriginatorInfo();
		}
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject == null) {
			throw new System.IO.IOException("AuthenticatedData missing recipientInfos");
		}
		IAsn1SetParser recipientInfos = (IAsn1SetParser)nextObject;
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
		IAsn1SequenceParser o = (IAsn1SequenceParser)nextObject;
		nextObject = null;
		return AlgorithmIdentifier.GetInstance(o.ToAsn1Object());
	}

	public virtual AlgorithmIdentifier GetDigestAlgorithm() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)nextObject;
			if (!o.HasContextTag(1)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected tag where digestAlgorithm [1] is expected: " + Asn1Utilities.GetTagText(o));
			}
			IAsn1SequenceParser digestAlgorithm = (IAsn1SequenceParser)o.ParseBaseUniversal(false, IBerTags.Sequence);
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
		IAsn1SequenceParser o = (IAsn1SequenceParser)nextObject;
		nextObject = null;
		return new ContentInfoParser(o);
	}

	public virtual IAsn1SetParser GetAuthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject is IAsn1TaggedObjectParser) {
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)nextObject;
			if (!o.HasContextTag(2)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected element after encapContentInfo");
			}
			nextObject = null;
			return (IAsn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 2, false, IBerTags.SetOf);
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
		if (!(o is IAsn1OctetStringParser)) {
			throw new System.IO.IOException("AuthenticatedData mac is not an OCTET STRING");
		}
		return Asn1OctetString.GetInstance(((IAsn1OctetStringParser)o).GetLoadedObject());
	}

	public virtual IAsn1SetParser GetUnauthAttrs() {
		if (nextObject == null) {
			nextObject = seq.ReadObject();
		}
		if (nextObject != null) {
			if (!(nextObject is IAsn1TaggedObjectParser) || !((IAsn1TaggedObjectParser)nextObject).HasContextTag(3)) {
				throw new System.IO.IOException("AuthenticatedData has an unexpected element after mac");
			}
			IAsn1TaggedObjectParser o = (IAsn1TaggedObjectParser)nextObject;
			nextObject = null;
			IAsn1SetParser unauthAttrs = (IAsn1SetParser)Asn1Utilities.ParseContextBaseUniversal(o, 3, false, IBerTags.SetOf);
			return new EndCheckedSetParser(unauthAttrs, seq, "AuthenticatedData", "unauthAttrs");
		}
		return null;
	}
}
