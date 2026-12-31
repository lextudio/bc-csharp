namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The AuthorityInformationAccess object.</summary>
/// <remarks>
/// <code>
/// id-pe-authorityInfoAccess OBJECT IDENTIFIER ::= { id-pe 1 }
///
/// AuthorityInfoAccessSyntax  ::=
///      SEQUENCE SIZE (1..MAX) OF AccessDescription
/// AccessDescription  ::=  SEQUENCE {
///       accessMethod          OBJECT IDENTIFIER,
///       accessLocation        GeneralName  }
///
/// id-ad OBJECT IDENTIFIER ::= { id-pkix 48 }
/// id-ad-caIssuers OBJECT IDENTIFIER ::= { id-ad 2 }
/// id-ad-ocsp OBJECT IDENTIFIER ::= { id-ad 1 }
/// </code>
/// </remarks>
public partial class AuthorityInformationAccess : Asn1Encodable {
	private AccessDescription[] descriptions;

	private static AccessDescription[] Copy(AccessDescription[] descriptions) {
		AccessDescription[] result = new AccessDescription[descriptions.Length];
		JavaSystem.Arraycopy(descriptions, 0, result, 0, descriptions.Length);
		return result;
	}

	public static AuthorityInformationAccess GetInstance(object obj) {
		if (obj is AuthorityInformationAccess) {
			return (AuthorityInformationAccess)obj;
		}
		if (obj != null) {
			return new AuthorityInformationAccess(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static AuthorityInformationAccess FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.authorityInfoAccess));
	}

	private AuthorityInformationAccess(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1", "seq");
		}
		descriptions = new AccessDescription[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			descriptions[i] = AccessDescription.GetInstance(seq.GetObjectAt(i));
		}
	}

	public AuthorityInformationAccess(AccessDescription description) {
		this.descriptions = new AccessDescription[] { description };
	}

	public AuthorityInformationAccess(AccessDescription[] descriptions) {
		this.descriptions = Copy(descriptions);
	}

	/// <summary>create an AuthorityInformationAccess with the oid and location provided.</summary>
	public AuthorityInformationAccess(DerObjectIdentifier oid, GeneralName location) : this(new AccessDescription(oid, location)) {
	}

	/// <value>the access descriptions contained in this object.</value>
	public virtual AccessDescription[] AccessDescriptions {
		get {
			return Copy(descriptions);
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(descriptions);
	}

	public override string ToString() {
		return ("AuthorityInformationAccess: Oid(" + this.descriptions[0].AccessMethod.Id + ")");
	}
}
